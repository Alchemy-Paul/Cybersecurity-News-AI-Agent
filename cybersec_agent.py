#!/usr/bin/env python3
"""
Cybersecurity Daily Evidence Briefing Agent
Fetches and summarizes the latest cybersecurity news, vulnerabilities, and threats
Perfect for busy SOC analysts
"""

import html
import logging
import os
import re
import smtplib
import sys
import time
import requests
import feedparser
from datetime import datetime, timedelta, timezone
from pathlib import Path

import delivery
import ai
import cli
import processing
import reporting
import evidence
import enrichment_pipeline
import sources
from enrichment import KEV_URL, VulnEnricher, extract_cve_ids, severity_from_score
from watchlist import load_watchlist, match_watchlist


def load_env_file(path=".env"):
    env_path = Path(path)
    if not env_path.exists():
        return

    with env_path.open("r") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and value and key not in os.environ:
                os.environ[key] = value


load_env_file()

logger = logging.getLogger(__name__)

# Configuration
DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent / "output"
DEFAULT_GROQ_MODEL = ai.DEFAULT_GROQ_MODEL
DEFAULT_GROQ_ENDPOINT = ai.DEFAULT_GROQ_ENDPOINT
FEED_RETRY_ATTEMPTS = 3
FEED_RETRY_BACKOFF = 1

CONFIG = {
    "news_sources": [
        {
            "name": "CISA Known Exploited Vulnerabilities",
            "url": KEV_URL,
            "type": "kev"
        },
        {
            "name": "Microsoft Security Response Center",
            "url": "https://api.msrc.microsoft.com/update-guide/rss",
            "type": "rss"
        },
        {
            "name": "Cisco Security Advisories",
            "url": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
            "type": "rss"
        },
        {
            "name": "Fortinet PSIRT Advisories",
            "url": "https://www.fortiguard.com/rss/ir.xml",
            "type": "rss"
        },
        {
            "name": "Hacker News - Security (community discussion)",
            "url": "https://hn.algolia.com/api/v1/search?tags=story&query=cybersecurity,security,vulnerability,breach,exploit",
            "type": "hn"
        },
        {
            "name": "Cybersecurity News",
            "url": "https://cybersecuritynews.com/feed/",
            "type": "rss"
        },
        {
            "name": "The Hacker News",
            "url": "https://feeds.feedburner.com/TheHackersNews",
            "type": "rss"
        },
        {
            "name": "BleepingComputer",
            "url": "https://www.bleepingcomputer.com/feed/",
            "type": "rss"
        },
        {
            "name": "Securelist",
            "url": "https://securelist.com/feed/",
            "type": "rss"
        }
    ],
    "keywords_priority": [
        "zero-day", "CVE", "ransomware", "APT", "threat actor",
        "vulnerability", "exploit", "breach", "malware", "phishing",
        "SIEM", "SOC", "incident response", "threat intelligence"
    ],
    "output_dir": Path(os.getenv("OUTPUT_DIR", str(DEFAULT_OUTPUT_DIR))),
    "slack_webhook_url": os.getenv("SLACK_WEBHOOK_URL", ""),
    "smtp_host": os.getenv("SMTP_HOST", ""),
    "smtp_port": int(os.getenv("SMTP_PORT", "587")),
    "smtp_user": os.getenv("SMTP_USER", ""),
    "smtp_password": os.getenv("SMTP_PASSWORD", ""),
    "smtp_from": os.getenv("SMTP_FROM", ""),
    "smtp_to": os.getenv("SMTP_TO", ""),
    "discord_webhook_url": os.getenv("DISCORD_WEBHOOK_URL", ""),
    "nvd_api_key": os.getenv("NVD_API_KEY", ""),
    "watchlist_file": os.getenv("WATCHLIST_FILE", str(Path(__file__).resolve().parent / "watchlist.txt")),
}

class CybersecNewsAgent:
    def __init__(self):
        self.config = CONFIG
        self.stories = []
        self.iocs = {}
        self.config["output_dir"].mkdir(parents=True, exist_ok=True)
        self.config["output_dir"] = Path(self.config["output_dir"]).resolve()
        self.config["briefing_dir"] = self.config["output_dir"] / "briefings"
        self.config["ioc_dir"] = self.config["output_dir"] / "ioc_watchlists"
        self.config["briefing_dir"].mkdir(parents=True, exist_ok=True)
        self.config["ioc_dir"].mkdir(parents=True, exist_ok=True)
        self.config.setdefault("max_story_count", int(os.getenv("MAX_STORY_COUNT", "12")))
        self.config.setdefault("send_to_slack", bool(os.getenv("SLACK_WEBHOOK_URL", "")))
        self.config.setdefault("save_outputs", True)
        self.config.setdefault("enrich", True)
        self.watchlist = load_watchlist(self.config.get("watchlist_file"))
        self.enricher = None
        self.ai_questions = []

    def generate_ai_triage_questions(self, stories):
        """Ask Groq for cited questions, not factual claims or remediation commands."""
        return ai.generate_triage_questions(
            stories, self.sanitize_text, requests.post
        )

    def fetch_hackernews(self, source):
        """Fetch stories from Hacker News API"""
        self.stories.extend(sources.fetch_hackernews(source))
    
    def fetch_reddit(self, source):
        """Fetch posts from Reddit"""
        self.stories.extend(sources.fetch_reddit(source))

    def _get_with_retries(self, url, **kwargs):
        """GET a feed with bounded exponential backoff for transient HTTP errors."""
        return sources.get_with_retries(url, **kwargs)

    def fetch_kev(self, source):
        """Fetch recently added CISA KEV records as authoritative news stories."""
        self.stories.extend(sources.fetch_kev(source))
    
    def fetch_rss(self, source):
        """Fetch stories from RSS feeds"""
        self.stories.extend(sources.fetch_rss(source))

    def fetch_story_summary(self, url):
        """Fetch a short article summary from the page for richer briefing context."""
        return sources.fetch_story_summary(url)

    def parse_date(self, date_value):
        return processing.parse_date(date_value)

    @staticmethod
    def _title_tokens(title):
        return processing.title_tokens(title)

    @classmethod
    def _same_story_cluster(cls, first, second):
        return processing.same_story_cluster(first, second)

    def sanitize_text(self, text, max_length=0):
        if not text:
            return ""

        cleaned = re.sub(r"<[^>]+>", " ", str(text))
        cleaned = html.unescape(cleaned)
        cleaned = re.sub(r"\s+", " ", cleaned).strip()

        if max_length and len(cleaned) > max_length:
            if len(cleaned) <= max_length + 3:
                return cleaned

            truncated = cleaned[:max_length].rstrip()
            if truncated:
                truncated = truncated.rstrip(".,;:!? ")
                if " " in truncated:
                    truncated = truncated.rsplit(" ", 1)[0].rstrip()
                if truncated and truncated != cleaned:
                    truncated += "…"
                cleaned = truncated or cleaned[:max_length].rstrip()

        return cleaned

    @staticmethod
    def describe_cve(cve):
        """One-line description of the available CVE enrichment fields."""
        return evidence.describe_cve(cve)

    def normalize_story(self, story):
        processing.normalize_story(
            story,
            self.config["keywords_priority"],
            self.sanitize_text,
            self.fetch_story_summary,
        )

    def deduplicate_stories(self):
        self.stories = processing.deduplicate_stories(self.stories)

    def fetch_all_news(self):
        """Fetch news from all configured sources"""
        logger.info("Fetching latest cybersecurity news...")
        
        for source in self.config["news_sources"]:
            if source["type"] == "hn":
                self.fetch_hackernews(source)
            elif source["type"] == "rss":
                self.fetch_rss(source)
            elif source["type"] == "kev":
                self.fetch_kev(source)
        
        self.deduplicate_stories()
        for story in self.stories:
            self.normalize_story(story)

        # Sort by relevance (initial points) before deeper prioritization
        self.stories.sort(key=lambda x: x.get("points", 0), reverse=True)
        logger.info("Found %s stories", len(self.stories))
    
    def score_story_relevance(self, story, return_reasons=False):
        """Score stories based on engagement, recency, CVEs, severity, and keyword relevance."""
        return processing.score_story_relevance(
            story, self.config["keywords_priority"], return_reasons
        )

    def prioritize_stories(self):
        """Score stories based on relevance, recency, CVEs, and priority keywords."""
        processing.prioritize_stories(
            self.stories, self.config["keywords_priority"]
        )
    
    def generate_evidence_briefing(self):
        """Render verified-source data and optional, clearly labeled AI questions."""
        logger.info("Building the evidence briefing...")
        top = self.stories[: self.config.get("max_story_count", 12)]
        ai_questions = self.generate_ai_triage_questions(top)
        self.ai_questions = ai_questions
        return evidence.render_evidence_briefing(
            self.stories,
            self.watchlist,
            self.config.get("max_story_count", 12),
            ai_questions,
            self.sanitize_text,
        )
    
    def extract_iocs(self):
        """Extract Indicators of Compromise from story titles and URLs"""
        logger.info("Extracting IOCs from stories...")
        self.iocs = processing.extract_iocs(self.stories)
        
        # Print summary
        total = sum(len(v) for v in self.iocs.values())
        if total > 0:
            logger.info(
                "Extracted %s candidate IOC references from news metadata:", total
            )
            for ioc_type, values in self.iocs.items():
                if values:
                    logger.info("%s: %s found", ioc_type.upper(), len(values))
        else:
            logger.info("No IOCs found in current stories")
        
        return self.iocs

    def save_ioc_report(self):
        """Save IOCs to a separate watchlist file"""
        return processing.save_ioc_report(self.config["ioc_dir"], self.iocs)

    def infer_severity_hint(self, title="", summary=""):
        """Keyword guess at severity from the headline. A hint only, never a score."""
        return enrichment_pipeline.infer_severity_hint(title, summary)

    def enrich_cve_entry(self, cve_id, title="", summary="", record=None):
        """Build the CVE entry stored on a story.

        ``record`` comes from VulnEnricher. Without one (offline, lookup failure)
        severity stays "unknown": we never fabricate a CVSS score. A keyword-based
        ``severity_hint`` is kept separately and is clearly not a score.
        """
        return enrichment_pipeline.enrich_cve_entry(
            cve_id, title, summary, record, self.sanitize_text
        )

    def get_enricher(self):
        if self.enricher is None:
            cache_path = self.config["output_dir"] / "cache" / "enrichment_cache.json"
            self.enricher = VulnEnricher(cache_path=cache_path, nvd_api_key=self.config.get("nvd_api_key", ""))
        return self.enricher

    def tag_cve_stories(self):
        """Find CVE IDs in each story (title and summary) and enrich them with
        KEV, EPSS and NVD data. Must run before scoring so the data counts."""
        enricher = self.get_enricher() if self.config.get("enrich", True) else None
        if enricher is None:
            enricher = VulnEnricher()
        enrichment_pipeline.tag_cve_stories(
            self.stories, self.config, enricher, self.sanitize_text
        )

    def apply_watchlist(self):
        """Flag stories that mention, or whose CVEs affect, products on the watchlist."""
        enrichment_pipeline.apply_watchlist(self.stories, self.watchlist)

    def save_briefing(self, briefing):
        """Save briefing to file"""
        return reporting.save_briefing(self.config["briefing_dir"], briefing)

    def save_html_report(self, briefing):
        """Save a polished HTML report for local viewing in a browser."""
        return reporting.save_html_report(
            self.config["briefing_dir"], self.stories, briefing
        )

    def send_to_email(self, briefing):
        """Send the briefing to an email recipient when configured."""
        delivery.send_email(self.config, briefing, smtplib.SMTP)

    def send_to_discord(self, briefing):
        """Send the briefing to Discord via webhook when configured."""
        delivery.send_discord(self.config, briefing, requests.post)

    def send_to_slack(self, briefing):
        """Send the complete briefing with Markdown headings adapted for Slack."""
        delivery.send_slack(self.config, briefing, requests.post)

    def display_briefing(self, briefing):
        """Display briefing in terminal"""
        print("\n" + "="*80)
        print("📰 CYBERSECURITY DAILY EVIDENCE BRIEFING")
        print("="*80 + "\n")
        print(briefing)
        print("\n" + "="*80)
    
    def run(self):
        """Main execution flow"""
        logger.info("Cybersecurity News Briefing Agent starting")
        
        # Fetch news
        self.fetch_all_news()
        
        if not self.stories:
            logger.error("No stories found. Check your internet connection.")
            return
        
        # Enrich first (CVEs, KEV, EPSS, watchlist) so prioritisation can use it
        self.tag_cve_stories()
        self.apply_watchlist()

        # Prioritize
        self.prioritize_stories()

        # Extract IOCs
        self.extract_iocs()
        # Generate briefing content
        briefing = self.generate_evidence_briefing()
        if not briefing:
            logger.error("Failed to generate briefing.")
            return

        # Display
        self.display_briefing(briefing)

        if not self.config.get("print_only", False):
            if self.config.get("send_to_slack", True):
                self.send_to_slack(briefing)

            if all(self.config.get(key) for key in ("smtp_host", "smtp_from", "smtp_to")):
                self.send_to_email(briefing)
            if self.config.get("discord_webhook_url"):
                self.send_to_discord(briefing)

        # Save
        if self.config.get("save_outputs", True) and not self.config.get("print_only", False):
            filepath = self.save_briefing(briefing)
            self.save_ioc_report()
            self.save_html_report(briefing)
        
        logger.info("Done! Your briefing is ready.")
        logger.info("Briefings: %s", self.config["briefing_dir"])
        logger.info("IOC watchlists: %s", self.config["ioc_dir"])


def parse_args():
    return cli.parse_args(DEFAULT_OUTPUT_DIR)


def build_scheduler_files(output_dir):
    return cli.build_scheduler_files(output_dir)


def main():
    """Entry point"""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    args = parse_args()

    CONFIG["output_dir"] = Path(args.output_dir).resolve()
    CONFIG["max_story_count"] = args.max_stories
    CONFIG["send_to_slack"] = not args.no_slack and not args.print_only
    CONFIG["save_outputs"] = not args.no_save and not args.print_only
    CONFIG["print_only"] = args.print_only
    CONFIG["enrich"] = not args.no_enrich
    if args.watchlist:
        CONFIG["watchlist_file"] = args.watchlist

    if os.getenv("GENERATE_SCHEDULER_FILES", "").lower() in {"1", "true", "yes"}:
        build_scheduler_files(CONFIG["output_dir"])

    agent = CybersecNewsAgent()
    agent.run()


if __name__ == "__main__":
    main()
