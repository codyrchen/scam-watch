"""Read-only dashboard: / (recent posts), /alerts, /healthz.

/ and /alerts need HTTP Basic auth with DASHBOARD_PASSWORD (any username); without it set
they return 503, so a public deploy is never open by accident. /healthz stays open for the
platform health check and only returns counters.
"""
from __future__ import annotations

import hmac
import logging
import os
from datetime import datetime

from dotenv import load_dotenv
from flask import Flask, Response, jsonify, render_template_string, request
from markupsafe import escape

from redact import redact
from store import db

load_dotenv()  # .env in the working directory; real env vars win
app = Flask(__name__)
DB_PATH = os.getenv("DB_PATH", "scamwatch.db")
DB_PATH = DB_PATH if DB_PATH == ":memory:" else os.path.abspath(DB_PATH)
conn = db.connect(DB_PATH)
logging.getLogger("gunicorn.error").info("dashboard reading db=%s", DB_PATH)

PAGE = """<!doctype html><title>scam-watch</title>
<style>body{font:14px system-ui;margin:2rem;max-width:1100px}table{border-collapse:collapse;width:100%}
td,th{padding:.4rem;border-bottom:1px solid #ddd;text-align:left;vertical-align:top}
.s{display:inline-block;padding:0 .4rem;border-radius:4px;color:#fff}
.s1,.s2{background:#888}.s3{background:#c80}.s4,.s5{background:#c22}
.note{background:#f4f4f4;padding:.6rem;border-radius:6px}</style>
<p class=note>Public data only · human reviews every alert · built from Aslan's public product description; not affiliated.</p>
<p><a href="/">Posts</a> · <a href="/alerts">Alerts</a></p>
<h2>{{title}}</h2><table><tr>{% for h in heads %}<th>{{h}}</th>{% endfor %}</tr>
{% for r in rows %}<tr>{% for c in r %}<td>{{c|safe}}</td>{% endfor %}</tr>{% endfor %}</table>"""


def _secs(a: str | None, b: str | None) -> str:
    if not a or not b:
        return "—"
    return f"{(datetime.fromisoformat(b) - datetime.fromisoformat(a)).total_seconds():.1f}s"


@app.before_request
def require_password():
    if request.path == "/healthz":
        return None
    password = os.getenv("DASHBOARD_PASSWORD", "")
    if not password:
        return Response("Dashboard disabled: set DASHBOARD_PASSWORD.\n", 503, mimetype="text/plain")
    auth = request.authorization
    given = (auth.password or "") if auth else ""
    if not hmac.compare_digest(given.encode(), password.encode()):
        return Response("Password required.\n", 401, {"WWW-Authenticate": 'Basic realm="scam-watch"'},
                        mimetype="text/plain")
    return None


@app.get("/")
def feed():
    rows = conn.execute("""SELECT p.source, p.url, p.posted_at, p.detected_at, p.excerpt,
        s.threat_type, s.severity, s.rationale, s.brands FROM posts p LEFT JOIN scores s ON s.post_id = p.id
        ORDER BY p.id DESC LIMIT 100""").fetchall()
    out = [[r["source"],
            f'<span class="s s{r["severity"] or 1}">{r["severity"] or "-"}</span> {r["threat_type"] or "unscored"}'
            + (f'<br><small>impersonating {escape(r["brands"])}</small>' if r["brands"] else ""),
            redact(r["rationale"] or ""), redact((r["excerpt"] or "")[:160]),
            _secs(r["posted_at"], r["detected_at"]), f'<a href="{r["url"]}">link</a>'] for r in rows]
    return render_template_string(PAGE, title="Recent posts", rows=out,
                                  heads=["Source", "Score", "Rationale", "Excerpt (redacted)", "Post→detect", ""])


def _blocklist_cell(r) -> str:
    if r["kind"] != "domain":
        return "—"
    return {1: "listed", 0: "not listed"}.get(r["blocklisted"], "unknown")


@app.get("/alerts")
def alerts():
    rows = conn.execute("""SELECT a.reason, a.kind, a.value, a.cluster_size, a.alerted_at,
        a.blocklisted, s.brands, p.posted_at, p.detected_at, p.url FROM alerts a JOIN posts p ON p.id = a.post_id
        LEFT JOIN scores s ON s.post_id = a.post_id
        ORDER BY a.id DESC LIMIT 100""").fetchall()
    out = [[r["reason"], r["kind"], redact(r["value"]), r["cluster_size"], _blocklist_cell(r),
            escape(f'impersonating {r["brands"]}') if r["brands"] else "—",
            _secs(r["detected_at"], r["alerted_at"]), _secs(r["posted_at"], r["alerted_at"]),
            f'<a href="{r["url"]}">link</a>'] for r in rows]
    return render_template_string(PAGE, title="Alerts", rows=out,
                                  heads=["Reason", "Kind", "Indicator", "Posts", "Blocklist", "Context", "Detect→alert", "Post→alert", ""])


@app.get("/healthz")
def healthz():
    counters = {r["name"]: r["n"] for r in conn.execute("SELECT name, n FROM counters")}
    return jsonify(ok=True, db=DB_PATH, counters=counters)  # db: must match the poller's startup log


if __name__ == "__main__":
    app.run(port=int(os.getenv("PORT", 8000)))
