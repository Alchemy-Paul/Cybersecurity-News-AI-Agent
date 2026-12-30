from app import CybersecNewsAgent, build_config
from enrichment import VulnEnricher
from tests.fakes import FakeHttp


def make_agent():
    agent = CybersecNewsAgent(config=build_config())
    agent.enricher = VulnEnricher(
        http=FakeHttp(),
        sleep=lambda _: None,
    )
    return agent


def test_enrich_cve_entry_never_invents_a_cvss_score():
    agent = make_agent()

    enriched = agent.enrich_cve_entry(
        "CVE-9999-99999",
        title="Critical auth bypass in VPN",
        summary="A security issue allows attackers to bypass login controls.",
    )

    assert enriched["score"] is None
    assert enriched["severity"] == "unknown"
    assert enriched["tag"] == "⚪ UNKNOWN"
    assert enriched["severity_hint"] == "critical"
    assert "auth bypass" in enriched["summary"].lower()


def test_cves_in_summary_are_detected():
    agent = make_agent()
    agent.stories = [{
        "title": "Patch now",
        "summary": "Tracked as CVE-2026-1111 in the wild.",
        "source": "X",
        "points": 0,
        "comments": 0,
        "age_hours": 1,
    }]

    agent.tag_cve_stories()

    assert [cve["id"] for cve in agent.stories[0]["cves"]] == ["CVE-2026-1111"]


def test_kev_outage_does_not_claim_not_exploited():
    agent = CybersecNewsAgent()
    agent.enricher = VulnEnricher(
        http=FakeHttp(fail={"kev"}),
        sleep=lambda _: None,
    )
    agent.stories = [{
        "title": "Bug CVE-2026-1111",
        "summary": "",
        "source": "X",
        "points": 0,
        "comments": 0,
        "age_hours": 1,
    }]

    agent.tag_cve_stories()
    entry = agent.stories[0]["cves"][0]

    assert entry["kev"] is None
    assert "KEV: unknown" in agent.describe_cve(entry)


def test_no_enrich_leaves_everything_unknown_and_offline():
    agent = CybersecNewsAgent(config=build_config())
    agent.config["enrich"] = False
    agent.stories = [{
        "title": "Bug CVE-2026-1111",
        "summary": "",
        "source": "X",
        "points": 0,
        "comments": 0,
        "age_hours": 1,
    }]

    agent.tag_cve_stories()

    assert agent.enricher is None
    assert agent.stories[0]["cves"][0]["severity"] == "unknown"


def test_watchlist_flags_story_by_text_and_cpe():
    agent = make_agent()
    agent.watchlist = ["fortios", "exchange server"]
    agent.stories = [
        {
            "title": "Patch CVE-2026-1111 today",
            "summary": "",
            "source": "X",
            "points": 0,
            "comments": 0,
            "age_hours": 1,
        },
        {
            "title": "Mail servers hit",
            "summary": "Microsoft Exchange Server under attack",
            "source": "X",
            "points": 0,
            "comments": 0,
            "age_hours": 1,
        },
    ]

    agent.tag_cve_stories()
    agent.apply_watchlist()

    assert agent.stories[0]["watchlist_hits"] == ["fortios"]
    assert agent.stories[1]["watchlist_hits"] == ["exchange server"]
