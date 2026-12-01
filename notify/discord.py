"""Discord webhook alert: link + one-line rationale. Set DISCORD_WEBHOOK_URL."""
from __future__ import annotations

import os

import requests

from redact import redact


def format_alert(reason: str, kind: str, value: str, cluster_size: int,
                 threat_type: str, severity: int, rationale: str, url: str,
                 blocklist: str | None = None, blocklisted: bool | None = None,
                 brands: list[str] | None = None) -> str:
    head = (f"🆕 New {kind}: `{value}`" if reason == "new_indicator"
            else f"📈 Campaign: `{value}` ({kind}) in {cluster_size} separate posts")
    if kind == "domain" and blocklist:
        head += {True: f"\n🛑 Already on {blocklist}", False: f"\nNot on {blocklist} yet",
                 None: f"\n{blocklist} check unavailable"}[blocklisted]
    if brands:
        head += f"\nimpersonating {', '.join(brands)}"
    # redact the text only; the post link stays intact so a reviewer can open it
    return (redact(f"{head}\n{threat_type} · sev {severity} · {rationale}")
            + f"\n{url}\n_Human review required before any action._")


def send(content: str, webhook_url: str | None = None, timeout: float = 10.0) -> bool:
    url = webhook_url or os.getenv("DISCORD_WEBHOOK_URL")
    if not url:
        print("[discord disabled]", content)
        return True
    r = requests.post(url, json={"content": content[:1900]}, timeout=timeout)
    return r.status_code in (200, 204)
