"""Turn per-post indicators into alerts.

Two alert reasons:
- new_indicator: a domain / org_name never seen before, from a post scored severity >= 3.
- campaign: the same indicator appears in posts from >= CAMPAIGN_MIN distinct authors
  (non-near-duplicate) within CAMPAIGN_WINDOW. This is the interesting one: separate victims,
  same scam. Posts from bot accounts never count: feed bots repost the same indicator on a
  timer. One account posting the same lure three times is one author, not a campaign.

Platforms (telegram, whatsapp...) are too common to be "new", so they only count
toward campaigns when combined, never alone.

Impersonated brands (PayPal, Migros...) are context only: unrelated scammers copy the
same big brands all the time, so they never raise new_indicator and never count toward
campaigns. They're shown next to alerts so a reviewer knows what the scam pretends to be.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from agent.schema import IndicatorKind, Score
from store.db import now_iso

SEVERITY_MIN = 3
CAMPAIGN_MIN = 3
CAMPAIGN_WINDOW = timedelta(hours=6)
NOVEL_KINDS = {IndicatorKind.domain, IndicatorKind.org_name, IndicatorKind.wallet_prefix}


@dataclass
class AlertCandidate:
    reason: str
    kind: str
    value: str
    post_row_id: int
    cluster_size: int
    blocklisted: bool | None = None  # domains only


def record_and_check(conn: sqlite3.Connection, post_row_id: int, score: Score,
                     is_near_dup: bool, now: datetime | None = None) -> list[AlertCandidate]:
    now = now or datetime.now(timezone.utc)
    if not score.is_threat or score.severity < SEVERITY_MIN:
        return []
    out: list[AlertCandidate] = []
    since = (now - CAMPAIGN_WINDOW).isoformat()
    for ind in score.indicators:
        if ind.kind not in NOVEL_KINDS:
            continue
        prior = conn.execute("SELECT COUNT(*) FROM sightings WHERE kind=? AND value=?",
                             (ind.kind.value, ind.value)).fetchone()[0]
        conn.execute("INSERT OR IGNORE INTO sightings(kind, value, post_id, seen_at) VALUES (?,?,?,?)",
                     (ind.kind.value, ind.value, post_row_id, now.isoformat()))
        if is_near_dup:
            continue  # a copy-paste of an earlier post is not independent evidence
        if prior == 0:
            out.append(AlertCandidate("new_indicator", ind.kind.value, ind.value, post_row_id, 1))
        # count distinct authors of non-near-dup, non-bot posts with this indicator in the window
        # (a post with no known author counts as its own author)
        n = conn.execute(
            """SELECT COUNT(DISTINCT COALESCE(p.author_key, 'post:' || p.id))
               FROM sightings s JOIN posts p ON p.id = s.post_id
               WHERE s.kind=? AND s.value=? AND s.seen_at >= ? AND p.near_dup_of IS NULL AND p.is_bot = 0""",
            (ind.kind.value, ind.value, since)).fetchone()[0]
        if n >= CAMPAIGN_MIN:
            out.append(AlertCandidate("campaign", ind.kind.value, ind.value, post_row_id, n))
    return out


def insert_alert(conn: sqlite3.Connection, c: AlertCandidate) -> int | None:
    """Returns alert id, or None if this alert already exists (blocked by UNIQUE)."""
    cur = conn.execute(
        "INSERT OR IGNORE INTO alerts(reason, kind, value, post_id, cluster_size, blocklisted) VALUES (?,?,?,?,?,?)",
        (c.reason, c.kind, c.value, c.post_row_id, c.cluster_size,
         None if c.blocklisted is None else int(c.blocklisted)))
    return cur.lastrowid if cur.rowcount else None


def mark_alerted(conn: sqlite3.Connection, alert_id: int) -> None:
    conn.execute("UPDATE alerts SET alerted_at=? WHERE id=?", (now_iso(), alert_id))
