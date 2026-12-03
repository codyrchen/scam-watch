"""ingest -> dedupe -> score -> indicators -> alert, with the three timestamps."""
from __future__ import annotations

import logging
import os
import sqlite3
import time
from dataclasses import dataclass
from typing import Callable

from agent.prefilter import skip_reason
from agent.schema import IndicatorKind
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

    def handle(self, post: Post, backfill: bool = False) -> list[int]:
        """Returns ids of alerts sent for this post.

        backfill=True (warm start): score the post and record its indicators, but never alert,
        so the backlog a source returns on its first poll doesn't flood Discord."""
        c = self.conn
        h = simhash(post.text)
        near = find_near_dup(c, h)
        cur = c.execute(
            "INSERT OR IGNORE INTO posts(source, post_id, url, posted_at, detected_at, excerpt, simhash, near_dup_of,"
            " is_bot, author_key) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (post.source, post.post_id, post.url, post.posted_at.isoformat(), db.now_iso(),
             post.excerpt, h, near, int(post.is_bot), post.author_key or None))
        if cur.rowcount == 0:
            db.bump(c, "duplicates_blocked")
            c.commit()
            return []
        row_id = cur.lastrowid
        db.bump(c, "posts_processed")
        if near is not None:
            db.bump(c, "near_duplicates")
        c.commit()

        if skip_reason(post.text):  # cheap rules first: no LLM call, no score, no alert
            db.bump(c, "prefiltered")
            c.commit()
            return []

        t0 = time.perf_counter()
        tokens_before = self._tokens()
        try:
            score = score_post(post.text, self.client)
        except ScoringError:
            log.exception("scoring failed for %s/%s", post.source, post.post_id)
            db.bump(c, "scoring_failures")
            self._bump_tokens(tokens_before)
            c.commit()
            return []
        self._bump_tokens(tokens_before)
        latency_ms = int((time.perf_counter() - t0) * 1000)
        brands = score.brands
        inds = "; ".join(f"{i.kind.value}:{i.value}" for i in score.indicators
                         if i.kind != IndicatorKind.impersonated_brand)
        c.execute("INSERT INTO scores(post_id, threat_type, severity, rationale, confidence, model, scored_at,"
                  " latency_ms, brands, indicators) VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (row_id, score.threat_type.value, score.severity, score.rationale,
                   score.confidence, self.model_name, db.now_iso(), latency_ms, ", ".join(brands) or None,
                   inds or None))

        candidates = record_and_check(c, row_id, score, is_near_dup=near is not None)  # records sightings
        if backfill:
            db.bump(c, "backfilled")
            c.commit()
            return []
        sent = []
        for cand in candidates:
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
            ok = self.send(msg)
            log.info("alert %s %s sent=%s\n%s", alert_id, cand.reason, ok, msg)
            if ok:
                mark_alerted(c, alert_id)
                db.bump(c, "alerts_sent")
                sent.append(alert_id)
            else:
                db.bump(c, "alerts_send_failed")
        c.commit()
        return sent

    def _tokens(self) -> tuple[int, int]:
        return getattr(self.client, "input_tokens", 0), getattr(self.client, "output_tokens", 0)

    def _bump_tokens(self, before: tuple[int, int]) -> None:
        after = self._tokens()
        db.bump(self.conn, "llm_input_tokens", after[0] - before[0])
        db.bump(self.conn, "llm_output_tokens", after[1] - before[1])
