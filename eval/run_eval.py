"""Precision / recall on hand-labeled posts, plus latency from the live DB.

labeled.csv columns: id,split,text,threat_type,should_alert (+ severity,indicators,notes: model output and labeler notes, ignored here)
  split = tune | test   (tune the prompt on 'tune', report ONLY 'test')
  should_alert = 1 if a human would want this post to raise a flag (severity >= 3 threat)

Usage: python -m eval.run_eval --split test [--db scamwatch.db]
       python -m eval.run_eval --split tune --offline   # no API calls: uses the stored threat_type/severity

Posts the pipeline's prefilter skips count as "no alert", exactly as in production.
"""
from __future__ import annotations

import argparse
import csv
import statistics
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent.prefilter import skip_reason  # noqa: E402
from agent.score import client_from_env, score_post  # noqa: E402
from store import db  # noqa: E402
from store.indicators import SEVERITY_MIN  # noqa: E402


def confusion(pairs: list[tuple[bool, bool]]) -> dict:
    tp = sum(1 for y, p in pairs if y and p)
    fp = sum(1 for y, p in pairs if not y and p)
    fn = sum(1 for y, p in pairs if y and not p)
    tn = sum(1 for y, p in pairs if not y and not p)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "n": len(pairs),
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None}


def latency_report(conn) -> dict:
    rows = conn.execute("""SELECT p.posted_at, p.detected_at, a.alerted_at FROM alerts a
        JOIN posts p ON p.id = a.post_id WHERE a.alerted_at IS NOT NULL""").fetchall()
    d2a = sorted((datetime.fromisoformat(r[2]) - datetime.fromisoformat(r[1])).total_seconds() for r in rows)
    p2a = sorted((datetime.fromisoformat(r[2]) - datetime.fromisoformat(r[0])).total_seconds() for r in rows)

    def p90(xs):
        return xs[min(len(xs) - 1, int(0.9 * len(xs)))] if xs else None
    return {"alerts": len(rows),
            "detect_to_alert_median_s": statistics.median(d2a) if d2a else None,
            "detect_to_alert_p90_s": p90(d2a),
            "post_to_alert_median_s": statistics.median(p2a) if p2a else None}


def fmt(x):
    return "n/a" if x is None else f"{x:.2f}"


def main():
    from dotenv import load_dotenv
    load_dotenv()
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="test", help="tune | test | test2 ...")
    ap.add_argument("--csv", default=str(Path(__file__).parent / "labeled.csv"))
    ap.add_argument("--db")
    ap.add_argument("--offline", action="store_true",
                    help="score from the CSV's stored model output instead of calling the model")
    args = ap.parse_args()

    client = None if args.offline else client_from_env()
    pairs, skipped, unlabeled, misses = [], 0, 0, []
    for row in csv.DictReader(open(args.csv)):
        if row["split"] != args.split:
            continue
        if row["should_alert"] not in ("0", "1"):
            unlabeled += 1
            continue
        why = ""
        if skip_reason(row["text"]):
            skipped += 1
            pred, why = False, f"prefilter:{skip_reason(row['text'])}"
        elif args.offline:
            pred = row["threat_type"] != "not_threat" and int(row["severity"] or 0) >= SEVERITY_MIN
            why = f"{row['threat_type']} sev {row['severity']}"
        else:
            s = score_post(row["text"], client)
            pred = s.is_threat and s.severity >= SEVERITY_MIN
            why = f"{s.threat_type.value} sev {s.severity}: {s.rationale}"
        gold = row["should_alert"] == "1"
        pairs.append((gold, pred))
        if gold != pred:
            misses.append(("FP" if pred else "FN", row["id"], why, " ".join(row["text"].split())[:90]))
    if unlabeled:
        print(f"skipped {unlabeled} unlabeled rows")
    print(f"prefiltered {skipped} rows (counted as no alert)")
    c = confusion(pairs)
    print(f"split={args.split}  n={c['n']}  TP={c['tp']} FP={c['fp']} FN={c['fn']} TN={c['tn']}")
    print(f"precision={fmt(c['precision'])} ({c['tp']}/{c['tp'] + c['fp']})  "
          f"recall={fmt(c['recall'])} ({c['tp']}/{c['tp'] + c['fn']})")
    for kind, rid, why, text in sorted(misses):
        print(f"  {kind} id={rid}  [{why}]  {text}")
    if args.db:
        print(latency_report(db.connect(args.db)))


if __name__ == "__main__":
    main()
