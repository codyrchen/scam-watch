"""SQLite in WAL mode. Unique keys make duplicate posts/alerts impossible at the DB level."""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS posts (
    id          INTEGER PRIMARY KEY,
    source      TEXT NOT NULL,
    post_id     TEXT NOT NULL,
    url         TEXT NOT NULL,
    posted_at   TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    excerpt     TEXT,              -- short excerpt only; purged after 7 days
    simhash     INTEGER NOT NULL,
    near_dup_of INTEGER REFERENCES posts(id),
    is_bot      INTEGER NOT NULL DEFAULT 0,  -- automated account; never counts toward campaigns
    author_key  TEXT,              -- hash of the account; campaigns count distinct authors
    UNIQUE (source, post_id)
);
CREATE TABLE IF NOT EXISTS scores (
    post_id     INTEGER PRIMARY KEY REFERENCES posts(id),
    threat_type TEXT NOT NULL,
    severity    INTEGER NOT NULL,
    rationale   TEXT NOT NULL,
    confidence  REAL NOT NULL,
    model       TEXT,
    scored_at   TEXT NOT NULL,
    latency_ms  INTEGER,
    brands      TEXT,               -- impersonated brands, ", "-joined; context only
    indicators  TEXT                -- every indicator as "kind:value", "; "-joined (for evals)
);
-- every time an indicator is seen in a post
CREATE TABLE IF NOT EXISTS sightings (
    kind     TEXT NOT NULL,
    value    TEXT NOT NULL,
    post_id  INTEGER NOT NULL REFERENCES posts(id),
    seen_at  TEXT NOT NULL,
    UNIQUE (kind, value, post_id)
);
CREATE INDEX IF NOT EXISTS idx_sightings_kv ON sightings(kind, value, seen_at);
CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY,
    reason      TEXT NOT NULL,      -- 'new_indicator' | 'campaign'
    kind        TEXT NOT NULL,
    value       TEXT NOT NULL,
    post_id     INTEGER NOT NULL REFERENCES posts(id),
    cluster_size INTEGER NOT NULL,
    alerted_at  TEXT,
    blocklisted INTEGER,            -- domains: 1 listed, 0 not listed, NULL unknown / n.a.
    UNIQUE (reason, kind, value)    -- one alert per indicator per reason, ever
);
CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def connect(path: str = "scamwatch.db") -> sqlite3.Connection:
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.executescript(SCHEMA)
    # columns added after the first release
    for table, col, decl in (("alerts", "blocklisted", "INTEGER"),
                             ("posts", "is_bot", "INTEGER NOT NULL DEFAULT 0"),
                             ("scores", "brands", "TEXT"),
                             ("posts", "author_key", "TEXT"),
                             ("scores", "indicators", "TEXT")):
        if col not in {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
    return conn


def bump(conn: sqlite3.Connection, name: str, by: int = 1) -> None:
    conn.execute("INSERT INTO counters(name, n) VALUES (?, ?) "
                 "ON CONFLICT(name) DO UPDATE SET n = n + excluded.n", (name, by))


def purge_old_excerpts(conn: sqlite3.Connection, days: int = 7) -> int:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    cur = conn.execute("UPDATE posts SET excerpt = NULL WHERE detected_at < ? AND excerpt IS NOT NULL",
                       (cutoff,))
    conn.commit()
    return cur.rowcount
