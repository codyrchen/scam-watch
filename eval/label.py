"""Tiny local labeling page for eval/labeled.csv: one row at a time, keyboard only.

Run:   .venv/bin/python eval/label.py            (tune split)
       .venv/bin/python eval/label.py --split test
Open:  http://127.0.0.1:5001

Keys:  1 / 0  label should_alert and go to the next row
       ← / →  previous / next row
       u      jump to the next unlabeled row
       n      edit notes (Enter saves, Esc cancels)
       x      clear this row's label
Every change is written back to the CSV immediately (atomic replace). Local only: binds 127.0.0.1.
"""
from __future__ import annotations

import argparse
import csv
import os
import tempfile
from pathlib import Path

from flask import Flask, jsonify, request

CSV_PATH = Path(__file__).with_name("labeled.csv")
app = Flask(__name__)


def load() -> tuple[list[str], list[dict]]:
    with open(CSV_PATH, newline="") as f:
        r = csv.DictReader(f)
        return list(r.fieldnames or []), list(r)


def save(cols: list[str], rows: list[dict]) -> None:
    fd, tmp = tempfile.mkstemp(dir=CSV_PATH.parent, suffix=".tmp")
    with os.fdopen(fd, "w", newline="") as f:
        w = csv.DictWriter(f, cols)
        w.writeheader()
        w.writerows(rows)
    os.replace(tmp, CSV_PATH)  # never leaves a half-written CSV


@app.get("/rows")
def rows():
    _, rs = load()
    split = app.config["SPLIT"]
    return jsonify([r for r in rs if split == "all" or r["split"] == split])


@app.post("/label")
def label():
    d = request.get_json()
    cols, rs = load()
    for r in rs:
        if r["id"] == str(d["id"]):
            if "should_alert" in d:
                if d["should_alert"] not in ("1", "0", ""):
                    return jsonify(error="should_alert must be 1, 0 or empty"), 400
                r["should_alert"] = d["should_alert"]
            if "notes" in d:
                r["notes"] = d["notes"]
            save(cols, rs)
            return jsonify(ok=True)
    return jsonify(error="no such id"), 404


PAGE = """<!doctype html><meta charset=utf-8><title>label</title>
<style>
body{font:16px system-ui;max-width:820px;margin:2rem auto;padding:0 1rem;background:#fafafa;color:#222}
#bar{display:flex;justify-content:space-between;color:#666;font-size:14px}
#prog{height:4px;background:#ddd;margin:.5rem 0 1.5rem}#prog div{height:4px;background:#2a7}
#ex{background:#fff;border:1px solid #ddd;border-radius:8px;padding:1rem;white-space:pre-wrap;word-break:break-word;line-height:1.5}
#model{margin:1rem 0;font-size:14px;color:#444}#model b{color:#222}
#lab{font-size:28px;font-weight:600;margin:1rem 0}.y{color:#2a7}.n{color:#c33}.e{color:#aaa}
#notes{width:100%;font:14px system-ui;padding:.4rem}
#keys{color:#888;font-size:13px;margin-top:1.5rem}kbd{border:1px solid #ccc;border-radius:3px;padding:0 4px;background:#fff}
</style>
<div id=bar><span id=pos></span><span id=done></span></div><div id=prog><div></div></div>
<div id=ex></div>
<div id=model></div>
<div id=lab></div>
<input id=notes placeholder="notes (press n)" disabled>
<div id=keys><kbd>1</kbd> alert · <kbd>0</kbd> no alert · <kbd>←</kbd><kbd>→</kbd> move · <kbd>u</kbd> next unlabeled ·
<kbd>n</kbd> notes · <kbd>x</kbd> clear</div>
<script>
let rows = [], i = 0;
const $ = id => document.getElementById(id), notes = $("notes");
const post = d => fetch("/label", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(d)});
function show() {
  if (!rows.length) { $("ex").textContent = "No rows in this split."; return; }
  const r = rows[i], n = rows.filter(r => r.should_alert !== "").length;
  $("pos").textContent = `row ${i + 1} / ${rows.length} · id ${r.id} · ${r.split}`;
  $("done").textContent = `${n} labeled`;
  $("prog").firstChild.style.width = (100 * n / rows.length) + "%";
  $("ex").textContent = r.text || "(excerpt purged)";
  $("model").innerHTML = "";
  for (const [k, v] of [["model", `${r.threat_type} · sev ${r.severity}`], ["indicators", r.indicators || "—"]]) {
    const b = document.createElement("b"); b.textContent = k + ": ";
    $("model").append(b, v, document.createElement("br"));
  }
  const l = r.should_alert;
  $("lab").className = l === "1" ? "y" : l === "0" ? "n" : "e";
  $("lab").textContent = l === "1" ? "1 · should alert" : l === "0" ? "0 · no alert" : "unlabeled";
  notes.value = r.notes || "";
}
function move(d) { i = Math.max(0, Math.min(rows.length - 1, i + d)); show(); }
function nextUnlabeled() {
  for (let k = 1; k <= rows.length; k++) { const j = (i + k) % rows.length; if (rows[j].should_alert === "") { i = j; break; } }
  show();
}
async function setLabel(v) {
  rows[i].should_alert = v; await post({id: rows[i].id, should_alert: v});
  if (v !== "" && i < rows.length - 1) move(1); else show();
}
notes.addEventListener("keydown", async e => {
  if (e.key === "Enter") { rows[i].notes = notes.value; await post({id: rows[i].id, notes: notes.value}); }
  if (e.key === "Enter" || e.key === "Escape") { notes.value = rows[i].notes || ""; notes.disabled = true; notes.blur(); }
  e.stopPropagation();
});
document.addEventListener("keydown", e => {
  if (e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === "1" || e.key === "0") setLabel(e.key);
  else if (e.key === "x") setLabel("");
  else if (e.key === "ArrowRight") move(1);
  else if (e.key === "ArrowLeft") move(-1);
  else if (e.key === "u") nextUnlabeled();
  else if (e.key === "n") { notes.disabled = false; notes.focus(); e.preventDefault(); }
});
fetch("/rows").then(r => r.json()).then(d => {
  rows = d; i = Math.max(0, rows.findIndex(r => r.should_alert === "")); show();
});
</script>"""


@app.get("/")
def index():
    return PAGE


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="tune", help="tune, test, test2..., or all")
    ap.add_argument("--port", type=int, default=5001)
    args = ap.parse_args()
    app.config["SPLIT"] = args.split
    print(f"labeling {args.split} rows of {CSV_PATH} at http://127.0.0.1:{args.port}")
    app.run(host="127.0.0.1", port=args.port)
