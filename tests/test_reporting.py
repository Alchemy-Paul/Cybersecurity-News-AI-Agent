from datetime import datetime

from reporting import save_html_report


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
