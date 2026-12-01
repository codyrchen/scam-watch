from pathlib import Path

from watcher.sources import EXCERPT_CHARS, parse_reddit_rss, parse_telegram_preview

FIX = Path(__file__).parent / "fixtures"


def test_reddit_rss_parses_entries():
    posts = parse_reddit_rss((FIX / "reddit_scams.xml").read_text(), "Scams")
    assert [p.post_id for p in posts] == ["1abc001", "1abc002"]
    p = posts[0]
    assert p.source == "reddit:Scams"
    assert p.url.endswith("/1abc001/is_this_pig_butchering/")
    assert "goldvault-trade.io" in p.excerpt
    assert "example_user1" not in p.excerpt  # username footer stripped
    assert p.posted_at.tzinfo is not None
    assert posts[1].posted_at.isoformat().startswith("2026-12-05T13:40")  # falls back to <updated>


def test_telegram_preview_skips_media_only():
    posts = parse_telegram_preview((FIX / "telegram_preview.html").read_text(), "examplewarnings")
    assert len(posts) == 1
    assert posts[0].post_id == "101"
    assert posts[0].url == "https://t.me/examplewarnings/101"
    assert "northbridge-hr.work" in posts[0].excerpt


def test_excerpt_is_truncated():
    long = "<feed xmlns='http://www.w3.org/2005/Atom'><entry><id>t3_x</id><title>t</title>" \
           f"<content>{'a ' * 2000}</content><updated>2026-01-01T00:00:00Z</updated></entry></feed>"
    assert len(parse_reddit_rss(long, "Scams")[0].excerpt) <= EXCERPT_CHARS
