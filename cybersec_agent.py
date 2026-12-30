#!/usr/bin/env python3
"""Compatibility entry point for the cybersecurity news agent."""

import logging
import os
import smtplib  # noqa: F401
import time  # noqa: F401
from pathlib import Path

import requests  # noqa: F401

import cli
from app import (
    CONFIG,
    DEFAULT_OUTPUT_DIR,
    CybersecNewsAgent,
    load_env_file,
)
from app import DEFAULT_GROQ_ENDPOINT as DEFAULT_GROQ_ENDPOINT
from app import DEFAULT_GROQ_MODEL as DEFAULT_GROQ_MODEL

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
