import sqlite3
from pathlib import Path

from agent.score import FakeClient
from enrich.blocklist import REFRESH_SECONDS, RETRY_SECONDS, Blocklist, is_listed, parse_openphish
from store import db
from tests.test_pipeline import pipe, post, score_json  # noqa: F401  (pytest fixture)

# Real OpenPhish feed lines (2026-12-01), query strings/fragments stripped, lines with "@" dropped.
FEED = (Path(__file__).parent / "fixtures" / "openphish_feed.txt").read_text()


def test_parse_real_openphish_feed():
    hosts = parse_openphish(FEED)
    assert "cashapp-secures.io" in hosts
    assert "quintavernoxium.com" in hosts  # www. stripped
    assert "z6tk9.new-tenant573489534.sbs" in hosts
    assert len(hosts) == 11  # two cashapp-secures.io lines collapse


def test_parse_ignores_junk_lines():
    assert parse_openphish("# comment\n\nnot a url\nhttps://Evil.IO/x\n") == {"evil.io"}


def test_is_listed_matches_domain_and_subdomains_only():
    hosts = parse_openphish(FEED)
    assert is_listed("cashapp-secures.io", hosts)
    assert is_listed("login.cashapp-secures.io", hosts)
    assert is_listed("www.quintavernoxium.com", hosts)
    assert not is_listed("blogspot.com", hosts)          # only yutiyaut.blogspot.com is listed
    assert not is_listed("backblazeb2.com", hosts)
    assert not is_listed("new-tenant573489534.sbs", hosts)
    assert not is_listed("goldvault-trade.io", hosts)


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def make(fetch):
    clock = Clock()
    return Blocklist("OpenPhish", "u", parse_openphish, fetch=fetch, clock=clock), clock


def test_blocklist_caches_and_refreshes():
    calls = []
    bl, clock = make(lambda url: calls.append(url) or FEED)
    assert bl.check("cashapp-secures.io") is True
    assert bl.check("example.com") is False
    assert len(calls) == 1
    clock.t = REFRESH_SECONDS + 1
    bl.check("example.com")
    assert len(calls) == 2


def test_blocklist_unknown_until_loaded_and_keeps_stale_copy():
    state = {"fail": True}

    def fetch(url):
        if state["fail"]:
            raise RuntimeError("down")
        return FEED

    bl, clock = make(fetch)
    assert bl.check("cashapp-secures.io") is None
    state["fail"] = False
    clock.t = RETRY_SECONDS - 1
    assert bl.check("cashapp-secures.io") is None   # waits before retrying
    clock.t = RETRY_SECONDS
    assert bl.check("cashapp-secures.io") is True
    state["fail"] = True
    clock.t += REFRESH_SECONDS
    assert bl.check("cashapp-secures.io") is True   # refresh failed, stale copy still used


def test_alert_shows_blocklist_status(pipe):  # noqa: F811
    pipe.blocklist, _ = make(lambda url: FEED)
    pipe.client = FakeClient([score_json(inds=(("domain", "cashapp-secures.io"),)),
                              score_json(inds=(("domain", "goldvault-trade.io"), ("org_name", "goldvault")))])
    pipe.handle(post("1", "cashapp refund page asking for login"))
    pipe.handle(post("2", "goldvault exchange wants a withdrawal tax"))
    assert "🛑 Already on OpenPhish" in pipe.sent[0]
    assert "Not on OpenPhish yet" in pipe.sent[1]
    assert "OpenPhish" not in pipe.sent[2]  # org_name: no blocklist line
    rows = pipe.conn.execute("SELECT kind, value, blocklisted FROM alerts ORDER BY id").fetchall()
    assert [tuple(r) for r in rows] == [("domain", "cashapp-secures.io", 1), ("domain", "goldvault-trade.io", 0),
                                        ("org_name", "goldvault", None)]


def test_alert_when_blocklist_unavailable(pipe):  # noqa: F811
    def down(url):
        raise RuntimeError("down")
    pipe.blocklist, _ = make(down)
    pipe.client = FakeClient([score_json()])
    pipe.handle(post("1", "goldvault story"))
    assert "OpenPhish check unavailable" in pipe.sent[0]


def test_old_database_gets_blocklisted_column(tmp_path):
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.execute("CREATE TABLE alerts (id INTEGER PRIMARY KEY, reason TEXT NOT NULL, kind TEXT NOT NULL, "
                "value TEXT NOT NULL, post_id INTEGER NOT NULL, cluster_size INTEGER NOT NULL, alerted_at TEXT, "
                "UNIQUE (reason, kind, value))")
    old.commit()
    old.close()
    cols = {r[1] for r in db.connect(str(path)).execute("PRAGMA table_info(alerts)")}
    assert "blocklisted" in cols


def test_old_database_gets_is_bot_column(tmp_path):
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.execute("CREATE TABLE posts (id INTEGER PRIMARY KEY, source TEXT NOT NULL, post_id TEXT NOT NULL, "
                "url TEXT NOT NULL, posted_at TEXT NOT NULL, detected_at TEXT NOT NULL, excerpt TEXT, "
                "simhash INTEGER NOT NULL, near_dup_of INTEGER, UNIQUE (source, post_id))")
    old.execute("INSERT INTO posts VALUES (1,'s','1','u','t','t','x',0,NULL)")
    old.commit()
    old.close()
    conn = db.connect(str(path))
    assert conn.execute("SELECT is_bot FROM posts").fetchone()[0] == 0  # existing rows default to human


def test_shared_hosting_parent_never_matches_other_tenants():
    hosts = parse_openphish("https://sites.google.com/view/listed-page\nhttps://other.vercel.app/x\n"
                            "https://vercel.app/\n")
    assert "sites.google.com/view/listed-page" in hosts
    assert is_listed("sites.google.com/view/listed-page", hosts)
    assert not is_listed("sites.google.com/view/acessopjonline", hosts)  # same host, different tenant
    assert not is_listed("cashapp-liart.vercel.app", hosts)              # vercel.app itself is listed
    assert is_listed("other.vercel.app", hosts)
    assert is_listed("login.other.vercel.app", hosts)                   # deeper under a listed tenant


def test_old_database_gets_author_key_column(tmp_path):
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.execute("CREATE TABLE posts (id INTEGER PRIMARY KEY, source TEXT NOT NULL, post_id TEXT NOT NULL, "
                "url TEXT NOT NULL, posted_at TEXT NOT NULL, detected_at TEXT NOT NULL, excerpt TEXT, "
                "simhash INTEGER NOT NULL, near_dup_of INTEGER, UNIQUE (source, post_id))")
    old.commit()
    old.close()
    assert "author_key" in {r[1] for r in db.connect(str(path)).execute("PRAGMA table_info(posts)")}
