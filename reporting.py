"""Report persistence helpers."""

import html
import logging
import re
from datetime import datetime

import markdown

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
    rendered = markdown.markdown(briefing, extensions=["sane_lists"])
    rendered = re.sub(
        r'<a href="([^"]+)">',
        r'<a href="\1" target="_blank" rel="noopener noreferrer">',
        rendered,
    )
    rendered = re.sub(
        r"🔴 CRITICAL",
        '<span class="badge badge-critical">CRITICAL</span>',
        rendered,
    )
    rendered = re.sub(
        r"🟠 HIGH",
        '<span class="badge badge-high">HIGH</span>',
        rendered,
    )
    rendered = re.sub(
        r"KEV: EXPLOITED IN THE WILD",
        '<span class="badge badge-kev">KEV: EXPLOITED IN THE WILD</span>',
        rendered,
    )
    rendered = re.sub(
        r"(<h3>.*?</h3>.*?)(?=<h3>|$)",
        r'<article class="story-card">\1</article>',
        rendered,
        flags=re.DOTALL,
    )
    rendered = re.sub(
        r"</article>\s*(?=<h2>|$)",
        "</article>",
        rendered,
        flags=re.DOTALL,
    )

    html_body = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Cybersecurity Daily Evidence Briefing — {now.strftime('%Y-%m-%d')}</title>
  <style>
    :root {{ color-scheme: dark; --bg:#07111f; --panel:#0f172a; --panel-2:#111e33;
      --border:#26364d; --text:#e5eef8; --muted:#93a4b8; --cyan:#38bdf8;
      --critical:#fb7185; --high:#f59e0b; --kev:#c084fc; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; background:radial-gradient(circle at top right,#12233d 0,#07111f 38rem);
      color:var(--text); font-family:Inter,ui-sans-serif,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
      line-height:1.65; overflow-wrap:anywhere; }}
    a {{ color:var(--cyan); text-decoration-thickness:1px; text-underline-offset:.18em; }}
    a:hover {{ color:#7dd3fc; }}
    .nav {{ border-bottom:1px solid var(--border); background:rgba(7,17,31,.92); backdrop-filter:blur(12px); }}
    .nav-inner {{ max-width:1080px; margin:auto; padding:.85rem 1.25rem; display:flex;
      gap:1rem; align-items:center; justify-content:space-between; flex-wrap:wrap; }}
    .nav a {{ color:var(--text); font-weight:700; text-decoration:none; }}
    .nav-meta {{ color:var(--muted); font-size:.9rem; }}
    main {{ max-width:1080px; margin:0 auto; padding:2.25rem 1.25rem 4rem; }}
    .hero {{ padding-bottom:1.5rem; border-bottom:1px solid var(--border); margin-bottom:2rem; }}
    h1 {{ margin:.25rem 0 .35rem; font-size:clamp(2rem,6vw,3.6rem); line-height:1.08;
      letter-spacing:-.035em; }}
    h2 {{ margin:2.5rem 0 1rem; font-size:1.55rem; }}
    h3 {{ margin:0 0 1rem; line-height:1.35; font-size:1.25rem; }}
    .generated {{ color:var(--muted); margin:0; }}
    blockquote {{ margin:1.25rem 0; padding:.85rem 1.1rem; border-left:4px solid var(--cyan);
      background:rgba(56,189,248,.08); border-radius:0 .5rem .5rem 0; }}
    ul {{ padding-left:1.35rem; }} li {{ margin:.48rem 0; }}
    .story-card {{ padding:1.35rem; margin:1.15rem 0; background:linear-gradient(145deg,var(--panel),var(--panel-2));
      border:1px solid var(--border); border-radius:.85rem; box-shadow:0 12px 30px rgba(0,0,0,.18); }}
    .story-card ul {{ list-style:none; padding:0; }}
    .story-card li {{ padding:.55rem 0; border-bottom:1px solid rgba(148,163,184,.12); }}
    .story-card li:last-child {{ border:0; }}
    strong {{ color:#f8fafc; }}
    code {{ padding:.15rem .35rem; background:#1e293b; border-radius:.25rem; }}
    .badge {{ display:inline-block; margin:.1rem .2rem .1rem 0; padding:.15rem .55rem;
      border:1px solid currentColor; border-radius:999px; font-size:.72rem; font-weight:800;
      line-height:1.45; letter-spacing:.04em; white-space:normal; }}
    .badge-critical {{ color:var(--critical); background:rgba(251,113,133,.12); }}
    .badge-high {{ color:var(--high); background:rgba(245,158,11,.12); }}
    .badge-kev {{ color:var(--kev); background:rgba(192,132,252,.12); }}
    footer {{ margin-top:3rem; padding-top:1.25rem; border-top:1px solid var(--border);
      color:var(--muted); font-size:.88rem; }}
    @media (max-width:600px) {{ main {{ padding:1.35rem 1rem 3rem; }}
      .nav-inner {{ align-items:flex-start; flex-direction:column; gap:.35rem; }}
      .story-card {{ padding:1rem; border-radius:.65rem; }} }}
  </style>
</head>
<body>
  <nav class="nav" aria-label="Briefing navigation">
    <div class="nav-inner">
      <a href="../index.html">← All Briefings</a>
      <span class="nav-meta">{now.strftime('%Y-%m-%d')} · <a href="../feed.xml">feed.xml</a></span>
    </div>
  </nav>
  <main>
    <section class="hero">
      <h1>Cybersecurity Daily Evidence Briefing</h1>
      <p class="generated"><strong>Generated:</strong> {now.strftime('%Y-%m-%d %H:%M:%S')}</p>
    </section>
    <section class="briefing">{rendered}</section>
    <footer>Generated by Cybersecurity News Evidence Briefing Agent.</footer>
  </main>
</body>
</html>
"""
    filename.write_text(html_body, encoding="utf-8")
    logger.info("HTML report saved to: %s", filename)
    return filename
