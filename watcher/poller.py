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

# Only public channels whose whole purpose is scam warnings. Fill in after checking each one.
TELEGRAM_CHANNELS: list[str] = [c for c in os.getenv("TELEGRAM_CHANNELS", "").split(",") if c]
MASTODON_TAGS: list[str] = [t for t in os.getenv("MASTODON_TAGS", "scam,phishing,pigbutchering,cryptoscam,fraud").split(",") if t]


@dataclass
class SourceSchedule:
    name: str
    fetch: Callable[[], list[Post]]
    min_interval: float = 30.0
    max_interval: float = 60.0
    backoff_until: float = 0.0
    next_run: float = 0.0
    backoff_seconds: float = 900.0  # 15 min pause after a 429

    def due(self, now: float) -> bool:
        return now >= max(self.next_run, self.backoff_until)

    def schedule_next(self, now: float, rng: random.Random = random) -> None:
        self.next_run = now + rng.uniform(self.min_interval, self.max_interval)

    def rate_limited(self, now: float) -> None:
        self.backoff_until = now + self.backoff_seconds


def build_schedules() -> list[SourceSchedule]:
    s = [SourceSchedule(f"mastodon:{t}", lambda t=t: mastodon_tag(t)) for t in MASTODON_TAGS]
    s += [SourceSchedule(f"telegram:{ch}", lambda ch=ch: telegram_preview(ch)) for ch in TELEGRAM_CHANNELS]
    return s


def run_once(schedules: list[SourceSchedule], handle: Callable[[Post], None], now: float | None = None) -> int:
    """Fetch every due source once; returns number of posts handed to `handle`."""
    now = time.monotonic() if now is None else now
    count = 0
    for sch in schedules:
        if not sch.due(now):
            continue
        try:
            for post in sch.fetch():
                handle(post)
                count += 1
        except RateLimited:
            log.warning("429 from %s, backing off %ss", sch.name, sch.backoff_seconds)
            sch.rate_limited(now)
        except Exception:  # keep the loop alive; one bad source shouldn't kill the rest
            log.exception("fetch failed for %s", sch.name)
        sch.schedule_next(now)
    return count


def load_replay(path: str) -> Post:
    d = json.load(open(path))
    return Post(
        source=d["source"], post_id=d["post_id"], url=d["url"],
        posted_at=datetime.now(timezone.utc),  # replay = "just posted"; say so on camera
        title=d.get("title", ""), excerpt=d["excerpt"],
    )


def main() -> None:
    from pipeline import Pipeline  # local import so tests don't need env config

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
    while True:
        run_once(schedules, pipe.handle)
        time.sleep(1.0)


if __name__ == "__main__":
    main()
