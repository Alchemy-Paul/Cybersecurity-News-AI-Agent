"""CVE enrichment and watchlist orchestration."""

import logging

from enrichment import VulnEnricher, extract_cve_ids, severity_from_score
from watchlist import match_watchlist


logger = logging.getLogger("cybersec_agent.enrichment_pipeline")


def infer_severity_hint(title="", summary=""):
    """Return a keyword-only severity hint, never a CVSS score."""
    text = f"{title} {summary}".lower()
    if any(
        keyword in text
        for keyword in ("critical", "rce", "remote code execution", "auth bypass", "zero-day")
    ):
        return "critical"
    if any(
        keyword in text
        for keyword in ("high severity", "privilege escalation", "exploit")
    ):
        return "high"
    return ""


def enrich_cve_entry(cve_id, title="", summary="", record=None, sanitize_text=None):
    """Build a CVE entry without inventing unavailable scores."""
    record = record or {}
    score = record.get("score")
    severity, tag = severity_from_score(score)
    sanitize_text = sanitize_text or (lambda value, max_length=0: str(value or "")[:max_length])

    summary_text = (
        sanitize_text(record.get("description", ""), max_length=280)
        or sanitize_text(summary, max_length=280)
        or sanitize_text(title, max_length=280)
    )
    if (
        "auth bypass" in f"{title} {summary}".lower()
        and "auth bypass" not in summary_text.lower()
    ):
        summary_text = f"Auth bypass issue: {summary_text}".strip()

    kev_info = record.get("kev_info") or {}
    return {
        "id": cve_id.upper(),
        "score": score,
        "tag": tag,
        "severity": severity,
        "severity_hint": (
            infer_severity_hint(title, summary) if score is None else ""
        ),
        "summary": summary_text,
        "kev": record.get("kev"),
        "kev_ransomware": bool(kev_info.get("ransomware")),
        "kev_date_added": kev_info.get("date_added", ""),
        "epss": record.get("epss"),
        "epss_percentile": record.get("epss_percentile"),
        "vendors": record.get("vendors", []),
        "products": record.get("products", []),
        "nvd_description": sanitize_text(
            record.get("description", ""), max_length=360
        ),
        "nvd_available": record.get("nvd_available", False),
        "kev_source_available": record.get("kev") is not None,
        "epss_available": record.get(
            "epss_available", record.get("epss") is not None
        ),
    }


def tag_cve_stories(stories, config, enricher, sanitize_text):
    """Find CVEs and attach KEV, EPSS, and NVD enrichment."""
    logger.info("Scanning for CVEs and enriching with KEV / EPSS / NVD...")
    per_story = {}
    for index, story in enumerate(stories):
        ids = extract_cve_ids(story.get("title", ""), story.get("summary", ""))
        if ids:
            per_story[index] = ids

    all_ids = list(dict.fromkeys(
        cve_id for ids in per_story.values() for cve_id in ids
    ))
    records = (
        enricher.enrich(all_ids)
        if all_ids and config.get("enrich", True)
        else {}
    )

    for index, ids in per_story.items():
        story = stories[index]
        story["cves"] = [
            enrich_cve_entry(
                cve_id,
                story.get("title", ""),
                story.get("summary", ""),
                records.get(cve_id),
                sanitize_text,
            )
            for cve_id in ids
        ]


def apply_watchlist(stories, watchlist):
    """Flag stories by text or CVE vendor/product matches."""
    if not watchlist:
        return
    flagged = 0
    for story in stories:
        vendor_products = []
        for cve in story.get("cves", []):
            vendor_products.extend(cve.get("vendors", []))
            vendor_products.extend(cve.get("products", []))
        hits = match_watchlist(
            watchlist,
            texts=[story.get("title", ""), story.get("summary", "")],
            vendors_products=vendor_products,
        )
        story["watchlist_hits"] = hits
        if hits:
            flagged += 1
    logger.info(
        "%s stories match your watchlist (%s terms)", flagged, len(watchlist)
    )
