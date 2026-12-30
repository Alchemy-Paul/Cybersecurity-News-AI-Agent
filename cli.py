"""Command-line and scheduler helpers."""

import argparse
import logging
import os
import sys
from pathlib import Path


logger = logging.getLogger("cybersec_agent.cli")


def parse_args(default_output_dir):
    parser = argparse.ArgumentParser(
        description="Fetch and summarize cybersecurity news"
    )
    parser.add_argument(
        "--output-dir",
        default=os.getenv("OUTPUT_DIR", str(default_output_dir)),
        help="Directory for generated briefings and IOC watchlists",
    )
    parser.add_argument(
        "--no-slack", action="store_true", help="Skip sending the briefing to Slack"
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Skip saving the briefing and IOC report to disk",
    )
    parser.add_argument(
        "--max-stories",
        type=int,
        default=int(os.getenv("MAX_STORY_COUNT", "12")),
        help="Maximum number of stories to include in the briefing",
    )
    parser.add_argument(
        "--no-enrich",
        action="store_true",
        help="Skip KEV / EPSS / NVD lookups (CVE severity will be unknown)",
    )
    parser.add_argument(
        "--watchlist",
        default=None,
        help="Path to a watchlist file of vendors/products you run",
    )
    parser.add_argument(
        "--print-only",
        action="store_true",
        help="Display the briefing without saving or sending it",
    )
    return parser.parse_args()


def build_scheduler_files(output_dir):
    """Create sample systemd and cron files for scheduled runs."""
    output_dir = Path(output_dir).resolve()
    service_dir = output_dir / "systemd"
    service_dir.mkdir(parents=True, exist_ok=True)

    systemd_unit = f"""[Unit]
Description=Cybersecurity Daily Briefing Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
WorkingDirectory={output_dir}
ExecStart={Path(sys.executable).resolve()} {output_dir / 'cybersec_agent.py'} --output-dir {output_dir} --no-slack
User={os.getenv('USER', 'root')}
Environment=PYTHONPATH={output_dir}

[Install]
WantedBy=multi-user.target
"""

    cron_entry = (
        f"{os.getenv('CRON_SCHEDULE', '0 8 * * *')} "
        f"{os.getenv('USER', 'root')} "
        f"{Path(sys.executable).resolve()} "
        f"{output_dir / 'cybersec_agent.py'} "
        f"--output-dir {output_dir} --no-slack "
        f"> {output_dir / 'cron.log'} 2>&1\n"
    )

    service_path = service_dir / "cybersec-agent.service"
    cron_path = output_dir / "cybersec-agent.cron"
    service_path.write_text(systemd_unit, encoding="utf-8")
    cron_path.write_text(cron_entry, encoding="utf-8")

    logger.info("Scheduler files written to %s and %s", service_dir, output_dir)
    return service_path, cron_path
