"""Polling loop with per-source rate limits, jitter, and 429 backoff.

Run:   python -m watcher.poller
Replay a saved post through the full pipeline (for the demo):
       python -m watcher.poller --replay tests/fixtures/replay_post.json
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import random
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from watcher.sources import Post, RateLimited, mastodon_tag, telegram_preview

log = logging.getLogger("poller")

DEFAULT_MASTODON_TAGS = "scam,phishing,pigbutchering,cryptoscam,fraud"
# low-volume tags (a few posts a week): poll every 5-10 min instead of 30-60 s
DEFAULT_SLOW_TAGS = "pigbutchering,cryptoscam"
SLOW_INTERVAL = (300.0, 600.0)


def _env_list(name: str, default: str = "") -> list[str]:
    return [x.strip() for x in os.getenv(name, default).split(",") if x.strip()]


@dataclass
class SourceSchedule:
    name: str
    fetch: Callable[[], list[Post]]
    min_interval: float = 30.0
    max_interval: float = 60.0
    backoff_until: float = 0.0
    next_run: float = 0.0
    backoff_seconds: float = 900.0  # 15 min pause after a 429
    warmed: bool = False            # set after the first successful poll (warm start)

    def due(self, now: float) -> bool:
        return now >= max(self.next_run, self.backoff_until)

    def schedule_next(self, now: float, rng: random.Random = random) -> None:
        self.next_run = now + rng.uniform(self.min_interval, self.max_interval)

    def rate_limited(self, now: float) -> None:
        self.backoff_until = now + self.backoff_seconds


def build_schedules() -> list[SourceSchedule]:
    # read env here, not at import, so main() can load .env first
    slow = set(_env_list("MASTODON_SLOW_TAGS", DEFAULT_SLOW_TAGS))
    s = []
    for t in _env_list("MASTODON_TAGS", DEFAULT_MASTODON_TAGS):
        sch = SourceSchedule(f"mastodon:{t}", lambda t=t: mastodon_tag(t))
        if t in slow:
            sch.min_interval, sch.max_interval = SLOW_INTERVAL
        s.append(sch)
    # Only public channels whose whole purpose is scam warnings. Fill in after checking each one.
    s += [SourceSchedule(f"telegram:{ch}", lambda ch=ch: telegram_preview(ch)) for ch in _env_list("TELEGRAM_CHANNELS")]
    return s


def run_once(schedules: list[SourceSchedule], handle: Callable[..., object], now: float | None = None,
             started_at: datetime | None = None, count: Callable[[str], None] = lambda name: None) -> int:
    """Fetch every due source once; returns number of posts handed to `handle`.

    Warm start: until a source's first successful poll, posts published before `started_at`
    are handed over with backfill=True (scored and recorded, never alerted).
    `count` is called with polls_ok / fetch_failures / rate_limited so /healthz shows the poller
    is alive even when every fetch fails."""
    now = time.monotonic() if now is None else now
    n = 0
    for sch in schedules:
        if not sch.due(now):
            continue
        try:
            for post in sch.fetch():
                backfill = started_at is not None and not sch.warmed and post.posted_at < started_at
                handle(post, backfill=backfill)
                n += 1
            if not sch.warmed:
                log.info("first poll of %s ok", sch.name)
            sch.warmed = True
            count("polls_ok")
        except RateLimited:
            log.warning("429 from %s, backing off %ss", sch.name, sch.backoff_seconds)
            sch.rate_limited(now)
            count("rate_limited")
        except Exception:  # keep the loop alive; one bad source shouldn't kill the rest
            log.exception("fetch failed for %s", sch.name)
            count("fetch_failures")
        sch.schedule_next(now)
    return n


def load_replay(path: str) -> Post:
    d = json.load(open(path))
    return Post(
        source=d["source"], post_id=d["post_id"], url=d["url"],
        posted_at=datetime.now(timezone.utc),  # replay = "just posted"; say so on camera
        title=d.get("title", ""), excerpt=d["excerpt"],
    )


def main() -> None:
    from dotenv import load_dotenv

    from pipeline import Pipeline  # local import so tests don't need env config
    from store import db

    load_dotenv()  # .env in the working directory; real env vars win

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("--replay", help="JSON file with one post to push through the pipeline")
    args = ap.parse_args()

    pipe = Pipeline.from_env()
    if args.replay:
        post = load_replay(args.replay)
        # unique id per replay so dedupe doesn't swallow repeat demos
        post = Post(**{**post.__dict__, "post_id": f"{post.post_id}-replay-{int(time.time())}"})
        pipe.handle(post)
        return

    schedules = build_schedules()
    db_path = os.path.abspath(os.getenv("DB_PATH", "scamwatch.db"))
    log.info("poller started: pid=%d db=%s llm=%s/%s sources=%s", os.getpid(), db_path,
             os.getenv("LLM_PROVIDER", "fake"), pipe.model_name, ",".join(s.name for s in schedules) or "NONE")

    def count(name: str) -> None:
        db.bump(pipe.conn, name)
        pipe.conn.commit()

    count("poller_starts")  # visible in /healthz right away if the dashboard reads the same DB
    started_at = datetime.now(timezone.utc)
    next_purge = 0.0
    while True:
        run_once(schedules, pipe.handle, started_at=started_at, count=count)
        if time.monotonic() >= next_purge:  # excerpts are kept 7 days at most
            purged = db.purge_old_excerpts(pipe.conn)
            if purged:
                log.info("purged %d excerpts older than 7 days", purged)
            next_purge = time.monotonic() + 3600
        time.sleep(1.0)


if __name__ == "__main__":
    main()
