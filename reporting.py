"""Report persistence helpers."""

import html
import logging
from datetime import datetime
from textwrap import dedent


logger = logging.getLogger(__name__)


def save_briefing(briefing_dir, briefing, now=None):
    """Save the Markdown briefing and return its path."""
    now = now or datetime.now()
    filename = briefing_dir / f"briefing_{now.strftime('%Y-%m-%d')}.md"

    with filename.open("w", encoding="utf-8") as report:
        report.write("# Cybersecurity Daily Evidence Briefing\n")
        report.write(f"**Generated:** {now.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        report.write("---\n\n")
        report.write(briefing)

    logger.info("Briefing saved to: %s", filename)
    return filename


def save_html_report(briefing_dir, stories, briefing, now=None):
    """Save a browser-readable HTML report and return its path."""
    now = now or datetime.now()
    filename = briefing_dir / f"briefing_{now.strftime('%Y-%m-%d')}.html"
    story_rows = "".join(
        "<li><strong>{}</strong><br/>{} — {} points</li>".format(
            html.escape(story.get("title", "")),
            html.escape(story.get("source", "")),
            story.get("points", 0),
        )
        for story in stories[:8]
    )
    html_body = dedent(f"""
    <!doctype html>
    <html lang="en">
    <head>
      <meta charset="utf-8">
      <title>Cybersecurity Daily Evidence Briefing</title>
      <style>
        body {{ font-family: Arial, sans-serif; margin: 2rem; color: #111827; }}
        h1, h2 {{ color: #0f172a; }}
        .card {{ border: 1px solid #d1d5db; border-radius: 8px; padding: 1rem; margin-bottom: 1rem; }}
        code {{ background: #f3f4f6; padding: 0.2rem 0.4rem; border-radius: 4px; }}
      </style>
    </head>
    <body>
      <h1>Cybersecurity Daily Evidence Briefing</h1>
      <p><strong>Generated:</strong> {now.strftime('%Y-%m-%d %H:%M:%S')}</p>
      <div class="card">
        <h2>Briefing</h2>
        <pre>{html.escape(briefing)}</pre>
      </div>
      <div class="card">
        <h2>Top Stories</h2>
        <ul>{story_rows}</ul>
      </div>
    </body>
    </html>
    """)

    filename.write_text(html_body, encoding="utf-8")
    logger.info("HTML report saved to: %s", filename)
    return filename
