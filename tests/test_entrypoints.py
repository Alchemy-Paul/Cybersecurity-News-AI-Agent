import re
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_direct_entry_point_help():
    result = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "cybersec_agent.py"), "--help"],
        check=True,
        capture_output=True,
        text=True,
    )

    assert "Fetch and summarize cybersecurity news" in result.stdout
    assert "--output-dir" in result.stdout
    assert "--print-only" in result.stdout


def test_readme_cli_flags_match_help_output():
    readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    runtime_options = readme.split("## Runtime options", 1)[1].split(
        "## Output artifacts", 1
    )[0]
    command_flags = runtime_options.split("Command-line flags:", 1)[1]
    documented_flags = re.findall(r"(?m)^\s*-\s+`(--[^`]+)`", command_flags)
    help_output = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "cybersec_agent.py"), "--help"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    cli_flags = re.findall(r"(?<!\S)--[a-z][a-z-]*\b", help_output)

    assert documented_flags == cli_flags or set(documented_flags) == set(cli_flags)
