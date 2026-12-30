from datetime import datetime

from reporting import save_briefing, save_html_report


def test_html_report_renders_markdown_and_security_badges(tmp_path):
    briefing = """## Reported Stories

### 1. [Example Story](https://example.com)
- **Enrichment:** CVE-1 [🔴 CRITICAL | KEV: EXPLOITED IN THE WILD]

> Evidence note
"""

    report = save_html_report(
        tmp_path,
        [],
        briefing,
        now=datetime(2026, 12, 30, 18, 36, 53),
    )
    content = report.read_text(encoding="utf-8")

    assert "<pre>" not in content
    assert '<h3>1. <a href="https://example.com" target="_blank"' in content
    assert 'class="story-card"' in content
    assert 'class="badge badge-critical"' in content
    assert 'class="badge badge-kev"' in content
    assert "<blockquote>" in content
    assert 'href="../index.html"' in content


def test_briefing_outputs_do_not_duplicate_header(tmp_path):
    briefing = """# Cybersecurity Daily Evidence Briefing

**Generated:** 2026-12-30 18:36

## Reported Stories
"""

    markdown_report = save_briefing(
        tmp_path,
        briefing,
        now=datetime(2026, 12, 30, 18, 36, 53),
    )
    html_report = save_html_report(
        tmp_path,
        [],
        briefing,
        now=datetime(2026, 12, 30, 18, 36, 53),
    )

    assert markdown_report.read_text(encoding="utf-8") == briefing
    html_content = html_report.read_text(encoding="utf-8")
    assert html_content.count("<h1>Cybersecurity Daily Evidence Briefing</h1>") == 1
    assert html_content.count("<h1>") == 1
