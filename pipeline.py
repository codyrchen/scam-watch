"""ingest -> dedupe -> score -> indicators -> alert, with the three timestamps."""
from __future__ import annotations

import logging
import os
import sqlite3
import time
from dataclasses import dataclass
from typing import Callable

from agent.score import LLMClient, ScoringError, client_from_env, score_post
from enrich.blocklist import Blocklist
from notify import discord
from store import db
from store.dedupe import find_near_dup, simhash
from store.indicators import insert_alert, mark_alerted, record_and_check
from watcher.sources import Post

log = logging.getLogger("pipeline")


@dataclass
class Pipeline:
    conn: sqlite3.Connection
    client: LLMClient
    send: Callable[[str], bool] = discord.send
    model_name: str = ""
    blocklist: Blocklist | None = None

    @classmethod
    def from_env(cls) -> "Pipeline":
        return cls(db.connect(os.getenv("DB_PATH", "scamwatch.db")), client_from_env(),
                   model_name=os.getenv("LLM_MODEL", "fake"), blocklist=Blocklist.openphish())

    def handle(self, post: Post) -> list[int]:
        """Returns ids of alerts sent for this post."""
        c = self.conn
        h = simhash(post.text)
        near = find_near_dup(c, h)
        cur = c.execute(
            "INSERT OR IGNORE INTO posts(source, post_id, url, posted_at, detected_at, excerpt, simhash, near_dup_of,"
            " is_bot) VALUES (?,?,?,?,?,?,?,?,?)",
            (post.source, post.post_id, post.url, post.posted_at.isoformat(), db.now_iso(),
             post.excerpt, h, near, int(post.is_bot)))
        if cur.rowcount == 0:
            db.bump(c, "duplicates_blocked")
            c.commit()
            return []
        row_id = cur.lastrowid
        db.bump(c, "posts_processed")
        if near is not None:
            db.bump(c, "near_duplicates")
        c.commit()

        t0 = time.perf_counter()
        try:
            score = score_post(post.text, self.client)
        except ScoringError:
            log.exception("scoring failed for %s/%s", post.source, post.post_id)
            db.bump(c, "scoring_failures")
            c.commit()
            return []
        latency_ms = int((time.perf_counter() - t0) * 1000)
        brands = score.brands
        c.execute("INSERT INTO scores(post_id, threat_type, severity, rationale, confidence, model, scored_at,"
                  " latency_ms, brands) VALUES (?,?,?,?,?,?,?,?,?)",
                  (row_id, score.threat_type.value, score.severity, score.rationale,
                   score.confidence, self.model_name, db.now_iso(), latency_ms, ", ".join(brands) or None))

        sent = []
        for cand in record_and_check(c, row_id, score, is_near_dup=near is not None):
            if cand.kind == "domain" and self.blocklist is not None:
                cand.blocklisted = self.blocklist.check(cand.value)
            alert_id = insert_alert(c, cand)
            if alert_id is None:
                db.bump(c, "alerts_blocked_dup")
                continue
            c.commit()
            msg = discord.format_alert(cand.reason, cand.kind, cand.value, cand.cluster_size,
                                       score.threat_type.value, score.severity, score.rationale, post.url,
                                       blocklist=self.blocklist.name if self.blocklist else None,
                                       blocklisted=cand.blocklisted, brands=brands)
            if self.send(msg):
                mark_alerted(c, alert_id)
                db.bump(c, "alerts_sent")
                sent.append(alert_id)
        c.commit()
        return sent
