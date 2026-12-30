from processing import (
    deduplicate_stories,
    extract_iocs,
    parse_date,
    score_story_relevance,
)


def test_parse_date_supports_iso_and_unknown_values():
    parsed = parse_date("2026-11-06T09:00:00Z")

    assert parsed is not None
    assert parsed.tzinfo is not None
    assert parse_date("not a date") is None


def test_deduplicate_stories_retains_source_coverage():
    stories = [
        {
            "title": "OpenSSH vulnerability affects Alpine Linux",
            "url": "https://example.com/one",
            "source": "Source A",
            "points": 1,
            "comments": 0,
        },
        {
            "title": "OpenSSH vulnerability affects Alpine Linux",
            "url": "https://example.net/two",
            "source": "Source B",
            "points": 2,
            "comments": 0,
        },
    ]

    deduplicated = deduplicate_stories(stories)

    assert len(deduplicated) == 1
    assert deduplicated[0]["related_stories"] == 1
    assert deduplicated[0]["coverage_sources"] == ["Source A", "Source B"]


def test_story_scoring_rewards_cve_and_watchlist_matches():
    story = {
        "title": "Critical CVE in Fortinet appliance",
        "summary": "",
        "points": 0,
        "comments": 0,
        "cves": [{"tag": "🔴 CRITICAL", "kev": True, "epss": 0.8}],
        "watchlist_hits": ["fortinet"],
        "key_phrases": [],
    }

    score, reasons = score_story_relevance(
        story, ["CVE", "Fortinet"], return_reasons=True
    )

    assert score > 500
    assert {"cve", "critical-cve", "kev", "epss-high", "watchlist"} <= set(reasons)


def test_extract_iocs_filters_known_source_domains():
    iocs = extract_iocs([{
        "title": "CVE-2026-12345 affects example.com",
        "url": "https://github.com/example/report",
    }])

    assert iocs["cve"] == ["CVE-2026-12345"]
    assert "github.com" not in iocs["domain"]
    assert "example.com" in iocs["domain"]


def test_extract_iocs_scans_story_summaries():
    iocs = extract_iocs([{
        "title": "Security advisory",
        "summary": "Affected host 192.0.2.10 references 44d88612fea8a8f36de82e1278abb02f.",
        "url": "https://example.com/report",
    }])

    assert iocs["ipv4"] == ["192.0.2.10"]
    assert iocs["md5"] == ["44d88612fea8a8f36de82e1278abb02f"]
