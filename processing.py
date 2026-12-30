"""Story normalization, clustering, scoring, and IOC extraction."""

import logging
import re
from datetime import datetime, timezone
from difflib import SequenceMatcher
from email.utils import parsedate_to_datetime

from enrichment import extract_cve_ids

logger = logging.getLogger("cybersec_agent.processing")

IOC_PATTERNS = {
    "ipv4": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    ),
    "domain": re.compile(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
        r"(?:com|net|org|io|gov|edu|mil|co|ru|cn|tk|top|xyz|info|biz)\b"
    ),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "cve": re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE),
}

IOC_FALSE_POSITIVES = {
    "github.com", "google.com", "microsoft.com", "apple.com",
    "reddit.com", "twitter.com", "linkedin.com", "youtube.com",
    "amazon.com", "cloudflare.com", "wikipedia.org",
    "news.ycombinator.com", "duo.com", "threatpost.com",
    "www.cytidel.com", "ycombinator.com", "hn.algolia.com",
    "cybersecuritynews.com", "www.cybersecuritynews.com",
    "feeds.feedburner.com", "thehackernews.com",
    "www.thehackernews.com", "bleepingcomputer.com",
    "www.bleepingcomputer.com", "securelist.com", "www.securelist.com",
    "cisa.gov", "www.cisa.gov", "msrc.microsoft.com",
    "sec.cloudapps.cisco.com", "fortiguard.com", "www.fortiguard.com",
}

IGNORED_TITLE_TOKENS = {
    "a", "an", "and", "are", "as", "at", "by", "for", "from",
    "in", "into", "is", "its", "of", "on", "or", "the", "to",
    "with", "after", "amid", "could", "how", "new", "says", "say",
    "security", "cybersecurity", "hackers", "attacker", "attackers",
    "exploit", "exploits", "exploited", "flaw", "flaws",
    "vulnerability", "vulnerabilities", "critical", "zero", "day",
    "patch", "patches", "issue", "issues", "discovered", "lets",
    "let", "allow", "allows", "allowing",
}


def parse_date(date_value):
    if isinstance(date_value, datetime):
        return date_value if date_value.tzinfo else date_value.replace(tzinfo=timezone.utc)
    if isinstance(date_value, (int, float)):
        return datetime.fromtimestamp(date_value, tz=timezone.utc)
    if not date_value:
        return None
    if isinstance(date_value, str):
        try:
            parsed = datetime.fromisoformat(date_value.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except Exception:
            pass
        try:
            parsed = parsedate_to_datetime(date_value)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except Exception:
            pass
    return None


def title_tokens(title):
    tokens = set(re.findall(r"[a-z0-9]+", (title or "").lower()))
    return {
        token for token in tokens
        if token not in IGNORED_TITLE_TOKENS and not token.startswith("cve")
    }


def same_story_cluster(first, second):
    first_title = first.get("title", "")
    second_title = second.get("title", "")
    if first_title.strip() and first_title.strip().lower() == second_title.strip().lower():
        return True

    first_cves = set(extract_cve_ids(first_title, first.get("summary", "")))
    second_cves = set(extract_cve_ids(second_title, second.get("summary", "")))
    if first_cves and second_cves and not first_cves.intersection(second_cves):
        return False

    first_tokens = title_tokens(first_title)
    second_tokens = title_tokens(second_title)
    shared = first_tokens & second_tokens
    if len(shared) >= 3 and len(shared) / min(len(first_tokens), len(second_tokens)) >= 0.5:
        return True

    first_normalized = " ".join(sorted(first_tokens))
    second_normalized = " ".join(sorted(second_tokens))
    return bool(
        first_normalized
        and second_normalized
        and SequenceMatcher(None, first_normalized, second_normalized).ratio() >= 0.78
    )


def normalize_story(story, keywords, sanitize_text, fetch_summary, now=None):
    now = now or datetime.now(tz=timezone.utc)
    story.setdefault("points", 0)
    story.setdefault("comments", 0)
    story.setdefault("source", "Unknown")
    story.setdefault("title", "")
    story.setdefault("url", "")
    story.setdefault("created", "")
    story.setdefault("summary", "")

    story["title"] = sanitize_text(story.get("title", ""), max_length=220)
    story["summary"] = sanitize_text(story.get("summary", ""), max_length=360)

    published = parse_date(
        story.get("created") or story.get("published") or story.get("updated")
    )
    story["published"] = published.isoformat() if published else ""
    story["age_hours"] = (
        max(0.0, (now - published).total_seconds() / 3600)
        if published else None
    )
    if not story["summary"]:
        story["summary"] = sanitize_text(
            fetch_summary(story["url"]), max_length=360
        )
    story["key_phrases"] = [
        keyword for keyword in keywords
        if keyword.lower() in story["title"].lower()
        or keyword.lower() in story["summary"].lower()
    ]
    story["priority_score"] = story.get("points", 0)


def deduplicate_stories(stories):
    clusters = []
    for story in stories:
        title = (story.get("title") or "").strip()
        url = (story.get("url") or "").strip().lower()
        if not title and not url:
            continue
        cluster = next(
            (
                candidate for candidate in clusters
                if any(
                    url and url == (member.get("url") or "").strip().lower()
                    for member in candidate
                )
                or same_story_cluster(story, candidate[0])
            ),
            None,
        )
        if cluster is None:
            clusters.append([story])
        else:
            cluster.append(story)

    unique = []
    for cluster in clusters:
        def representative_key(story):
            published = parse_date(
                story.get("created") or story.get("published") or story.get("updated")
            )
            timestamp = published.timestamp() if published else float("-inf")
            return timestamp, story.get("points", 0), story.get("comments", 0)

        representative = max(cluster, key=representative_key).copy()
        representative["coverage_sources"] = list(dict.fromkeys(
            member.get("source", "Unknown")
            for member in cluster if member.get("source")
        ))
        representative["coverage_stories"] = [
            {
                "source": member.get("source", "Unknown"),
                "title": member.get("title", ""),
                "url": member.get("url", ""),
            }
            for member in cluster if member.get("url")
        ]
        representative["related_stories"] = len(cluster) - 1
        unique.append(representative)

    duplicates = len(stories) - len(unique)
    if duplicates > 0:
        logger.info("Grouped %s duplicate or closely related stories", duplicates)
    return unique


def score_story_relevance(story, keywords, return_reasons=False):
    title_lower = (story.get("title", "") or "").lower()
    summary_lower = (story.get("summary", "") or "").lower()
    score = (
        min(int(story.get("points", 0)), 100) * 1.5
        + min(int(story.get("comments", 0)), 50) * 0.8
    )
    reasons = []

    if story.get("cves"):
        score += 140
        reasons.append("cve")

    if any(
        keyword.lower() in title_lower or keyword.lower() in summary_lower
        for keyword in keywords
    ):
        score += sum(
            1 for keyword in keywords
            if keyword.lower() in title_lower or keyword.lower() in summary_lower
        ) * 18
        reasons.append("keyword")

    for text, points, reason in (
        ("ransomware", 60, "ransomware"),
        ("phishing", 40, "phishing"),
        ("zero-day", 70, "zero-day"),
        ("breach", 30, "breach"),
    ):
        if text in title_lower or text in summary_lower:
            score += points
            reasons.append(reason)

    age_hours = story.get("age_hours")
    if age_hours is not None:
        age_bonus = max(0.0, 48.0 - float(age_hours))
        score += age_bonus * 2.2
        if float(age_hours) <= 24:
            reasons.append("fresh")

    for cve in story.get("cves", []):
        tag = (cve.get("tag") or "").lower()
        if "critical" in tag:
            score += 80
            reasons.append("critical-cve")
        elif "high" in tag:
            score += 50
            reasons.append("high-cve")

    cves = story.get("cves", [])
    if any(cve.get("kev") for cve in cves):
        score += 200
        reasons.append("kev")
        if any(cve.get("kev_ransomware") for cve in cves):
            score += 60
            reasons.append("kev-ransomware")

    top_epss = max(
        (cve.get("epss") for cve in cves if cve.get("epss") is not None),
        default=None,
    )
    if top_epss is not None:
        if top_epss >= 0.5:
            score += 90
            reasons.append("epss-high")
        elif top_epss >= 0.1:
            score += 40
            reasons.append("epss-elevated")

    if story.get("watchlist_hits"):
        score += 350
        reasons.append("watchlist")

    score += len(story.get("key_phrases", [])) * 12
    story["priority_score"] = round(score, 2)
    if return_reasons:
        return story["priority_score"], reasons
    return story["priority_score"]


def prioritize_stories(stories, keywords):
    for story in stories:
        score_story_relevance(story, keywords)
    stories.sort(key=lambda story: story["priority_score"], reverse=True)


def extract_iocs(stories):
    iocs = {ioc_type: set() for ioc_type in IOC_PATTERNS}
    for story in stories:
        text = " ".join(
            str(story.get(field, "") or "")
            for field in ("title", "summary", "url")
        )
        for ioc_type, pattern in IOC_PATTERNS.items():
            for match in pattern.findall(text):
                if ioc_type == "domain" and match.lower() in IOC_FALSE_POSITIVES:
                    continue
                iocs[ioc_type].add(match.upper() if ioc_type == "cve" else match)
    return {ioc_type: sorted(values) for ioc_type, values in iocs.items()}


def save_ioc_report(ioc_dir, iocs, now=None):
    now = now or datetime.now()
    timestamp = now.strftime("%Y-%m-%d")
    filename = ioc_dir / f"ioc_watchlist_{timestamp}.txt"
    with filename.open("w", encoding="utf-8") as report:
        report.write(f"# Candidate IOC references — {timestamp}\n")
        report.write("# Extracted from news titles, summaries, and URLs; not validated for detection use.\n")
        report.write("# Generated by Cybersecurity News Evidence Briefing Agent\n\n")
        for ioc_type, values in iocs.items():
            if values:
                report.write(f"## {ioc_type.upper()}\n")
                report.write("".join(f"{ioc}\n" for ioc in values))
                report.write("\n")
    logger.info("IOC watchlist saved to: %s", filename)
    return filename
