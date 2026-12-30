from scripts.publish_pages import main


def test_static_site_publisher_creates_pages(monkeypatch, tmp_path):
    briefing_dir = tmp_path / "briefings"
    docs = tmp_path / "docs"
    briefing_dir.mkdir()
    (briefing_dir / "briefing_2026-12-30.html").write_text(
        "<!doctype html><title>Daily briefing</title>",
        encoding="utf-8",
    )

    monkeypatch.setattr(
        "sys.argv",
        [
            "publish_pages.py",
            "--briefing-dir",
            str(briefing_dir),
            "--docs",
            str(docs),
            "--site-url",
            "https://example.github.io/project",
        ],
    )

    main()

    assert (docs / "briefings" / "briefing_2026-12-30.html").exists()
    assert "briefing_2026-12-30.html" in (docs / "index.html").read_text(
        encoding="utf-8"
    )
    assert "briefing_2026-12-30.html" in (docs / "archive.html").read_text(
        encoding="utf-8"
    )
    assert "briefing_2026-12-30.html" in (docs / "feed.xml").read_text(
        encoding="utf-8"
    )
