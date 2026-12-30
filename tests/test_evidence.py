from evidence import describe_cve, render_evidence_briefing


def test_describe_cve_marks_unknown_fields():
    description = describe_cve({
        "id": "CVE-2026-12345",
        "tag": "⚪ UNKNOWN",
        "score": None,
        "epss": None,
        "kev": None,
    })

    assert "CVE-2026-12345" in description
    assert "CVSS unknown" in description
    assert "EPSS unknown" in description
    assert "KEV: unknown" in description


def test_render_evidence_briefing_includes_watchlist_and_verification():
    story = {
        "title": "Fortinet advisory",
        "url": "https://example.com/advisory",
        "source": "Example",
        "published": "2026-11-06T09:00:00+00:00",
        "age_hours": 1,
        "summary": "A Fortinet vulnerability was reported.",
        "watchlist_hits": ["fortinet"],
        "cves": [],
    }

    briefing = render_evidence_briefing(
        [story],
        ["fortinet"],
        12,
        [],
        lambda text, max_length=0: str(text or "")[:max_length or None],
    )

    assert "## Possible Watchlist Matches" in briefing
    assert "### 1. [Fortinet advisory]" in briefing
    assert "## Verification" in briefing
