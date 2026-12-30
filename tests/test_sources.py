from unittest.mock import Mock, patch

import requests

import sources
from app import CONFIG


def test_config_prioritizes_cisa_and_vendor_advisories():
    configured = {source["name"]: source for source in CONFIG["news_sources"]}

    assert configured["CISA Known Exploited Vulnerabilities"]["type"] == "kev"
    assert "Microsoft Security Response Center" in configured
    assert "Cisco Security Advisories" in configured
    assert "Fortinet PSIRT Advisories" in configured
    assert sum(source["type"] == "hn" for source in configured.values()) == 1


def test_unreachable_rss_feed_retries_then_logs_and_continues():
    source = {
        "name": "Cybersecurity News",
        "url": "https://cybersecuritynews.com/feed/",
    }

    with patch(
        "sources.requests.get",
        side_effect=requests.ConnectionError("Network is unreachable"),
    ) as get:
        with patch("sources.time.sleep") as sleep:
            with patch("sources.logger") as logger:
                stories = sources.fetch_rss(source)

    assert stories == []
    assert get.call_count == 3
    assert [call.args[0] for call in sleep.call_args_list] == [1, 2]
    logger.error.assert_called_once()


def test_kev_feed_creates_recent_official_advisory_stories():
    payload = {
        "vulnerabilities": [{
            "cveID": "CVE-2026-1111",
            "vendorProject": "Fortinet",
            "product": "FortiOS",
            "vulnerabilityName": "Fortinet FortiOS authentication bypass",
            "dateAdded": "2026-11-06",
            "requiredAction": "Apply updates.",
            "dueDate": "2026-11-20",
        }]
    }
    response = Mock()
    response.json.return_value = payload

    with patch("sources.requests.get", return_value=response):
        stories = sources.fetch_kev({
            "name": "CISA Known Exploited Vulnerabilities",
            "url": "https://cisa.example/kev.json",
        })

    assert len(stories) == 1
    story = stories[0]
    assert "authentication bypass" in story["title"]
    assert "CVE-2026-1111" in story["title"]
    assert "CVE-2026-1111" in story["url"]
    assert "Required action: Apply updates." in story["summary"]
    assert story["created"] == "2026-11-06"
