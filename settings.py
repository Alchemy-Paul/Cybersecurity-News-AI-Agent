"""Typed application settings."""

from dataclasses import asdict, dataclass
from pathlib import Path

from enrichment import KEV_URL

DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent / "output"
DEFAULT_KEYWORDS = [
    "zero-day",
    "CVE",
    "ransomware",
    "APT",
    "threat actor",
    "vulnerability",
    "exploit",
    "breach",
    "malware",
    "phishing",
    "SIEM",
    "SOC",
    "incident response",
    "threat intelligence",
]
DEFAULT_NEWS_SOURCES = [
    {"name": "CISA Known Exploited Vulnerabilities", "url": KEV_URL, "type": "kev"},
    {"name": "Microsoft Security Response Center", "url": "https://api.msrc.microsoft.com/update-guide/rss", "type": "rss"},
    {"name": "Cisco Security Advisories", "url": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", "type": "rss"},
    {"name": "Fortinet PSIRT Advisories", "url": "https://www.fortiguard.com/rss/ir.xml", "type": "rss"},
    {"name": "Hacker News - Security (community discussion)", "url": "https://hn.algolia.com/api/v1/search?tags=story&query=cybersecurity,security,vulnerability,breach,exploit", "type": "hn"},
    {"name": "Cybersecurity News", "url": "https://cybersecuritynews.com/feed/", "type": "rss"},
    {"name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews", "type": "rss"},
    {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/", "type": "rss"},
    {"name": "Securelist", "url": "https://securelist.com/feed/", "type": "rss"},
]


@dataclass
class Settings:
    news_sources: list[dict]
    keywords_priority: list[str]
    output_dir: Path
    slack_webhook_url: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    smtp_to: str = ""
    discord_webhook_url: str = ""
    nvd_api_key: str = ""
    watchlist_file: str = ""
    max_story_count: int = 12
    send_to_slack: bool = False
    save_outputs: bool = True
    enrich: bool = True
    print_only: bool = False
    briefing_dir: Path | None = None
    ioc_dir: Path | None = None

    def to_dict(self):
        return asdict(self)
