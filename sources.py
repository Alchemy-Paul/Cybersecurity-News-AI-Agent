"""News source fetching."""

import html
import logging
import re
import time
from datetime import datetime

import requests


logger = logging.getLogger("cybersec_agent.sources")

RETRY_ATTEMPTS = 3
RETRY_BACKOFF = 1


def get_with_retries(url, **kwargs):
    """GET a URL with bounded exponential backoff."""
    for attempt in range(RETRY_ATTEMPTS):
        try:
            response = requests.get(url, **kwargs)
            response.raise_for_status()
            return response
        except requests.RequestException as exc:
            if attempt + 1 == RETRY_ATTEMPTS:
                raise
            delay = RETRY_BACKOFF * (2 ** attempt)
            logger.warning(
                "GET %s failed (attempt %s/%s): %s; retrying in %s seconds",
                url, attempt + 1, RETRY_ATTEMPTS, exc, delay
            )
            time.sleep(delay)


def fetch_hackernews(source):
    """Fetch recent Hacker News security stories."""
    stories = []
    try:
        response = get_with_retries(source["url"], timeout=10)
        data = response.json()
        for hit in data.get("hits", [])[:10]:
            stories.append({
                "title": hit.get("title", ""),
                "url": hit.get(
                    "url",
                    f"https://news.ycombinator.com/item?id={hit.get('objectID')}",
                ),
                "source": source["name"],
                "points": hit.get("points", 0),
                "comments": hit.get("num_comments", 0),
                "created": hit.get("created_at", ""),
            })
    except (requests.RequestException, ValueError) as exc:
        logger.error("Could not fetch %s: %s", source["name"], exc)
    return stories


def fetch_reddit(source):
    """Fetch recent Reddit posts."""
    stories = []
    try:
        response = get_with_retries(
            source["url"],
            headers={"User-Agent": "CybersecNewsAgent/1.0"},
            timeout=10,
        )
        data = response.json()
        for post in data.get("data", {}).get("children", [])[:10]:
            post_data = post.get("data", {})
            stories.append({
                "title": post_data.get("title", ""),
                "url": post_data.get("url", ""),
                "source": source["name"],
                "points": post_data.get("score", 0),
                "comments": post_data.get("num_comments", 0),
                "created": datetime.fromtimestamp(
                    post_data.get("created_utc", 0)
                ).isoformat(),
            })
    except (requests.RequestException, ValueError) as exc:
        logger.error("Could not fetch %s: %s", source["name"], exc)
    return stories


def fetch_kev(source):
    """Fetch recently added CISA KEV records as news stories."""
    stories = []
    try:
        response = get_with_retries(source["url"], timeout=10)
        vulnerabilities = response.json().get("vulnerabilities", [])
        latest = sorted(
            vulnerabilities,
            key=lambda item: item.get("dateAdded", ""),
            reverse=True,
        )[:12]
        for item in latest:
            cve_id = item.get("cveID", "")
            vendor_product = " ".join(
                value
                for value in (
                    item.get("vendorProject", ""),
                    item.get("product", ""),
                )
                if value
            )
            title = item.get("vulnerabilityName") or (
                f"{vendor_product} {cve_id} added to CISA KEV"
            )
            if cve_id and item.get("vulnerabilityName"):
                title = f"{title} ({cve_id})"
            details = [
                f"CVE: {cve_id}" if cve_id else "",
                item.get("vulnerabilityName", ""),
                f"Affected product: {vendor_product}" if vendor_product else "",
                f"Required action: {item['requiredAction']}"
                if item.get("requiredAction") else "",
                f"Due date: {item['dueDate']}" if item.get("dueDate") else "",
            ]
            stories.append({
                "title": title,
                "url": (
                    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                    f"?search={cve_id}"
                ),
                "source": source["name"],
                "points": 0,
                "comments": 0,
                "created": item.get("dateAdded", ""),
                "summary": " ".join(value for value in details if value),
            })
    except (requests.RequestException, ValueError, TypeError, AttributeError) as exc:
        logger.error("Could not fetch %s: %s", source["name"], exc)
    return stories


def fetch_rss(source):
    """Fetch recent stories from an RSS feed."""
    stories = []
    try:
        response = get_with_retries(
            source["url"],
            timeout=10,
            headers={"User-Agent": "CybersecNewsAgent/1.0"},
        )
        import feedparser

        feed = feedparser.parse(response.content)
        for entry in feed.entries[:12]:
            stories.append({
                "title": entry.get("title", ""),
                "url": entry.get("link", ""),
                "source": source["name"],
                "points": 0,
                "comments": 0,
                "created": entry.get("published", ""),
                "summary": entry.get("summary", ""),
            })
    except requests.RequestException as exc:
        logger.error(
            "Could not reach %s RSS after retries; skipping it and "
            "continuing with other feeds: %s", source["name"], exc
        )
    except (ValueError, TypeError, AttributeError) as exc:
        logger.exception(
            "Could not process %s RSS; skipping it and continuing with "
            "other feeds: %s", source["name"], exc
        )
    return stories


def fetch_story_summary(url):
    """Fetch a short article summary from the page."""
    if not url or url.startswith("https://news.ycombinator.com"):
        return ""
    headers = {"User-Agent": "CybersecNewsAgent/1.0"}
    try:
        response = requests.get(url, headers=headers, timeout=10)
        html_text = response.text
        for pattern in [
            r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']+)["\']',
            r'<meta[^>]+property=["\']og:description["\'][^>]+content=["\']([^"\']+)["\']',
            r'<meta[^>]+name=["\']twitter:description["\'][^>]+content=["\']([^"\']+)["\']',
        ]:
            match = re.search(pattern, html_text, re.IGNORECASE)
            if match:
                summary = html.unescape(match.group(1)).strip()
                if summary:
                    return summary.replace("\n", " ").strip()[:320]
        match = re.search(r"<p[^>]*>(.*?)</p>", html_text, re.IGNORECASE | re.DOTALL)
        if match:
            summary = re.sub(r"<[^>]+>", "", match.group(1))
            summary = html.unescape(summary).strip().replace("\n", " ")
            if summary:
                return summary[:320]
    except Exception:
        pass
    return ""
