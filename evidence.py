"""Evidence briefing rendering."""

import logging
from datetime import datetime


logger = logging.getLogger("cybersec_agent.evidence")


def describe_cve(cve):
    """Render available CVE enrichment fields in one line."""
    kev = cve.get("kev")
    kev_text = (
        "KEV: unknown"
        if kev is None
        else ("KEV: EXPLOITED IN THE WILD" if kev else "KEV: not listed")
    )
    if cve.get("kev_ransomware"):
        kev_text += " (used in ransomware)"
    score = cve.get("score")
    cvss_text = f"CVSS {score}" if score is not None else "CVSS unknown"
    epss = cve.get("epss")
    epss_text = f"EPSS {epss:.1%}" if epss is not None else "EPSS unknown"
    return (
        f"{cve['id']} [{cve.get('tag', '⚪ UNKNOWN')} | "
        f"{cvss_text} | {epss_text} | {kev_text}]"
    )


def render_evidence_briefing(
    stories,
    watchlist,
    max_story_count,
    ai_questions,
    sanitize_text,
    now=None,
):
    """Render the deterministic evidence briefing plus optional AI questions."""
    now = now or datetime.now()
    briefing = "# Cybersecurity Daily Evidence Briefing\n\n"
    briefing += f"**Generated:** {now.strftime('%Y-%m-%d %H:%M')}\n\n"
    briefing += (
        "> News claims are attributed to their publisher. CVE details are cross-checked "
        "against linked NVD, CISA KEV, and FIRST EPSS records when those sources return "
        "data. Unavailable data is identified rather than inferred. A watchlist match "
        "does not confirm that a product is deployed or affected.\n\n"
    )

    top = stories[:max_story_count]
    flagged = [story for story in top if story.get("watchlist_hits")]
    if watchlist:
        briefing += "## Possible Watchlist Matches (not confirmed exposure)\n\n"
        if flagged:
            for story in flagged:
                hits = ", ".join(story["watchlist_hits"])
                briefing += (
                    f"- [{sanitize_text(story.get('title', 'Untitled'))}]"
                    f"({story.get('url', '')}) — matched watchlist term(s): {hits}. "
                    "This is not confirmation that the product is deployed or affected.\n"
                )
        else:
            briefing += "- No top stories matched the configured watchlist terms.\n"
        briefing += "\n"

    briefing += "## Reported Stories\n\n"
    for index, story in enumerate(top, 1):
        title = sanitize_text(story.get("title", "Untitled"))
        url = story.get("url", "")
        briefing += f"### {index}. [{title}]({url})\n"
        age_hours = story.get("age_hours")
        age_text = f"{age_hours:.1f} hours" if age_hours is not None else "unknown"
        briefing += (
            f"- **Reported by:** {sanitize_text(story.get('source', 'Unknown'))}\n"
            f"- **Published:** {story.get('published') or 'unknown'} "
            f"(age: {age_text})\n"
        )
        summary = sanitize_text(story.get("summary", ""), max_length=360)
        if summary:
            source = sanitize_text(story.get("source", "Unknown"))
            briefing += f"- **Publisher summary ({source}):** {summary}\n"
        if story.get("related_stories", 0):
            related = story.get("coverage_stories", [])
            links = [
                f"[{sanitize_text(item.get('source', 'Source'))}]"
                f"({item['url']})"
                for item in related
                if str(item.get("url", "")).startswith(("http://", "https://"))
            ]
            if links:
                briefing += f"- **Related coverage sources:** {', '.join(links)}\n"
            else:
                sources = ", ".join(story.get("coverage_sources", [])) or "unknown"
                briefing += (
                    f"- **Related coverage:** {story['related_stories']} other stories "
                    f"from {sources}\n"
                )
        for cve in story.get("cves", []):
            briefing += f"- **Enrichment:** {describe_cve(cve)}\n"
            if cve.get("nvd_description"):
                briefing += f"  - **NVD description:** {cve['nvd_description']}\n"
            affected = cve.get("vendors", []) + cve.get("products", [])
            if affected:
                values = ", ".join(sanitize_text(value) for value in affected)
                briefing += f"  - **NVD affected-product entries:** {values}\n"
            if cve.get("score") is None and cve.get("severity_hint"):
                briefing += (
                    "  - **Publisher headline severity (not an official score):** "
                    f"{cve['severity_hint']}\n"
                )
            cve_id = cve.get("id", "")
            kev_status = (
                "listed" if cve.get("kev") is True
                else "not listed" if cve.get("kev") is False
                else "unavailable"
            )
            checks = [
                (
                    f"NVD: {'record retrieved' if cve.get('nvd_available') else 'unavailable'} "
                    f"([NVD](https://nvd.nist.gov/vuln/detail/{cve_id}))"
                ),
                (
                    f"CISA KEV: {kev_status} "
                    "([catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog))"
                ),
                (
                    f"FIRST EPSS: {'score retrieved' if cve.get('epss_available') else 'unavailable'} "
                    f"([lookup](https://api.first.org/data/v1/epss?cve={cve_id}))"
                ),
            ]
            briefing += f"  - **Official cross-checks:** {'; '.join(checks)}\n"
        briefing += "\n"

    if ai_questions:
        briefing += (
            "## AI-Generated Triage Questions (hypotheses; verify before acting)\n\n"
            "> These questions are generated by an AI model and may still be mistaken. "
            "They are not findings, confirmed exposure, or remediation instructions.\n\n"
        )
        for question, story_ids in ai_questions:
            citations = ", ".join(f"[{story_id}]" for story_id in story_ids)
            briefing += f"- {question} {citations}\n"
        briefing += "\n"

    briefing += (
        "## Verification\n\n"
        "- Each story links to its publisher; CVE entries link to NVD, CISA KEV, "
        "and FIRST EPSS and show whether records or scores were available.\n"
        "- Source links support the listed claims but do not confirm that an "
        "affected product or version is present in your environment.\n"
        "- Confirm product and version applicability against your asset inventory "
        "before prioritizing remediation.\n"
        "- AI-generated questions are prompts for investigation, not verified findings "
        "or instructions to change systems.\n"
    )
    return briefing
