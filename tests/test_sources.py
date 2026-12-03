import json
from pathlib import Path

from watcher.sources import EXCERPT_CHARS, parse_mastodon_tag, parse_reddit_rss, parse_telegram_preview

FIX = Path(__file__).parent / "fixtures"


def test_reddit_rss_parses_entries():  # parser is unused (Reddit RSS shut down), kept for reference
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
    long = ("<div class='tgme_widget_message' data-post='ch/1'>"
            f"<div class='tgme_widget_message_text'>{'a ' * 2000}</div>"
            "<time datetime='2026-01-01T00:00:00+00:00'></time></div>")
    assert len(parse_telegram_preview(long, "ch")[0].excerpt) <= EXCERPT_CHARS


# Real mastodon.social #scam response (2026-12-01), trimmed to 4 statuses with account
# names, mention handles and profile ids replaced by "redacted".
def test_mastodon_real_fixture_parses():
    posts = parse_mastodon_tag((FIX / "mastodon_tag_scam.json").read_text(), "scam")
    assert [p.post_id for p in posts] == ["117713142816205126", "117713064117362904",
                                         "117712312750676928", "117712286357975059"]
    p = posts[0]
    assert p.source == "mastodon:scam"
    assert p.posted_at.isoformat() == "2026-12-01T21:20:16.177000+00:00"
    assert "x-appsystem[.]pro" in p.excerpt
    assert "https://phishdestroy.io/domain/x-appsystem.pro/" in p.excerpt  # split link spans rejoined
    assert "#AntiPhishing" in p.excerpt and "# AntiPhishing" not in p.excerpt
    assert posts[1].url == "https://infosec.exchange/@redacted/117713063986743078"  # origin link kept intact
    assert all(len(p.excerpt) <= EXCERPT_CHARS for p in posts)
    assert [p.is_bot for p in posts] == [True, True, False, False]  # account.bot from the real response


def test_mastodon_mentions_become_handle_placeholder():
    p = parse_mastodon_tag((FIX / "mastodon_tag_scam.json").read_text(), "scam")[3]
    assert "[handle]" in p.excerpt
    assert "redacted.example" not in p.excerpt and "@" not in p.excerpt


def status(**kw):
    base = {"id": "1", "created_at": "2026-12-01T00:00:00.000Z", "url": "https://mastodon.social/@x/1",
            "visibility": "public", "reblog": None, "spoiler_text": "", "content": "<p>hello</p>"}
    return {**base, **kw}


def test_mastodon_skips_reblogs_nonpublic_and_media_only():
    data = [status(id="1"), status(id="2", reblog={"id": "9"}), status(id="3", visibility="unlisted"),
            status(id="4", content="")]
    assert [p.post_id for p in parse_mastodon_tag(json.dumps(data), "scam")] == ["1"]


def test_mastodon_cw_becomes_title():
    p = parse_mastodon_tag(json.dumps([status(spoiler_text="crypto scam")]), "scam")[0]
    assert p.title == "crypto scam" and p.excerpt == "hello"
    assert p.is_bot is False  # no account info -> not a bot


def test_author_key_is_a_short_hash_never_the_handle():
    import json as _json
    statuses = [{"id": str(i), "url": f"https://mastodon.social/@x/{i}", "created_at": "2026-12-02T00:00:00Z",
                 "visibility": "public", "content": "<p>scam report</p>",
                 "account": {"url": f"https://mastodon.social/@{name}", "bot": False}}
                for i, name in enumerate(["lureqjglyg", "lureqjglyg", "someoneelse"])]
    a, b, c = parse_mastodon_tag(_json.dumps(statuses), "phishing")
    assert a.author_key == b.author_key != c.author_key
    assert len(a.author_key) == 16 and "lureqjglyg" not in a.author_key
