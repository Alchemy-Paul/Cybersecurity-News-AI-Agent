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
