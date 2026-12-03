"""Pull fresh public posts into eval/labeled.csv as a new, unlabeled held-out split.

Use this when the prompt has already been tuned against the existing test split and you need
posts it has never seen. One request per Mastodon tag (5 requests total), same User-Agent and
public endpoint as the poller. Text is redacted and capped at EXCERPT_CHARS like everything else.

Skipped: posts already in the CSV (or near-duplicates of them, by simhash), near-duplicates of
each other, and posts the prefilter drops (they never reach the model, so they'd only be
labeling busywork; the prefilter is tested separately).

Run:   .venv/bin/python -m eval.fetch_fresh --split test2 --limit 40
Then:  .venv/bin/python eval/label.py --split test2
       .venv/bin/python -m eval.run_eval --split test2
"""
from __future__ import annotations

import argparse
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent.prefilter import skip_reason  # noqa: E402
from eval.label import CSV_PATH, load, save  # noqa: E402
from redact import redact  # noqa: E402
from store.dedupe import NEAR_DUP_BITS, hamming, simhash  # noqa: E402
from watcher.poller import DEFAULT_MASTODON_TAGS  # noqa: E402
from watcher.sources import EXCERPT_CHARS, fetch, mastodon_tag_url, parse_mastodon_tag  # noqa: E402


_SCANNERS = ("urldna.io", "phishdestroy.io", "urlscan.io", "beesint.com", "threadlinqs.com")
_LINKISH = re.compile(r"(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s?#]*)?", re.I)


def _links(text: str) -> set[str]:
    """Reported URLs (refanged, no query), minus the scanners' own analysis links."""
    t = text.replace("[.]", ".").replace("[:]", ":")
    found = {m.group(0).lower().rstrip("/.") for m in _LINKISH.finditer(t)}
    return {u for u in found if not any(s in u for s in _SCANNERS)}


def select_new(posts, existing_texts: list[str], limit: int) -> tuple[list, dict]:
    """Pick up to `limit` posts that aren't near-copies of anything seen; newest first.
    A post is a copy if its text is near-identical OR it reports a URL already in the set:
    reworded reposts of the same lure would otherwise leak tuned examples into a test split."""
    seen = [simhash(t) for t in existing_texts]
    seen_links = set().union(*(_links(t) for t in existing_texts))
    stats = {"duplicate": 0, "prefiltered": 0}
    out, ids = [], set()
    for p in sorted(posts, key=lambda p: p.posted_at, reverse=True):
        if p.post_id in ids:
            continue
        text = redact(p.text)[:EXCERPT_CHARS]
        h = simhash(text)
        links = _links(text)
        if any(hamming(h, s) <= NEAR_DUP_BITS for s in seen) or links & seen_links:
            stats["duplicate"] += 1
            continue
        if skip_reason(text):
            stats["prefiltered"] += 1
            continue
        seen.append(h)
        seen_links |= links
        ids.add(p.post_id)
        out.append((p, text))
        if len(out) >= limit:
            break
    return out, stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="test2")
    ap.add_argument("--limit", type=int, default=40)
    args = ap.parse_args()

    cols, rows = load()
    posts = []
    for tag in DEFAULT_MASTODON_TAGS.split(","):
        try:
            posts += parse_mastodon_tag(fetch(mastodon_tag_url(tag) + "?limit=40"), tag)
        except Exception as e:  # one failing tag shouldn't stop the rest
            print(f"skipped #{tag}: {e}")
        time.sleep(2)  # polite spacing between the five requests

    picked, stats = select_new(posts, [r["text"] for r in rows], args.limit)
    for p, text in picked:
        row = {c: "" for c in cols}
        row.update(id=f"m{p.post_id}", split=args.split, text=text)
        rows.append(row)
    save(cols, rows)
    print(f"fetched {len(posts)} posts; skipped {stats['duplicate']} duplicates and "
          f"{stats['prefiltered']} prefiltered; added {len(picked)} rows as split={args.split} to {CSV_PATH}")


if __name__ == "__main__":
    main()
