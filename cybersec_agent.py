#!/usr/bin/env python3
"""Compatibility entry point for the cybersecurity news agent."""

import logging
import os
import requests
import smtplib
import time
from pathlib import Path

import ai
import cli
from app import CONFIG, CybersecNewsAgent, DEFAULT_OUTPUT_DIR, load_env_file


DEFAULT_GROQ_MODEL = ai.DEFAULT_GROQ_MODEL
DEFAULT_GROQ_ENDPOINT = ai.DEFAULT_GROQ_ENDPOINT
FEED_RETRY_ATTEMPTS = 3
FEED_RETRY_BACKOFF = 1


load_env_file()


def parse_args():
    return cli.parse_args(DEFAULT_OUTPUT_DIR)


def build_scheduler_files(output_dir):
    return cli.build_scheduler_files(output_dir)


def main():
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
