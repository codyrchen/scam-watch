"""Discord webhook alert: link + one-line rationale. Set DISCORD_WEBHOOK_URL."""
from __future__ import annotations

import os
import time

import requests

from redact import redact


def format_alert(reason: str, kind: str, value: str, cluster_size: int,
                 threat_type: str, severity: int, rationale: str, url: str,
                 blocklist: str | None = None, blocklisted: bool | None = None,
                 brands: list[str] | None = None) -> str:
    head = (f"🆕 New {kind}: `{value}`" if reason == "new_indicator"
            else f"📈 Campaign: `{value}` ({kind}) reported by {cluster_size} separate accounts")
    if kind == "domain" and blocklist:
        head += {True: f"\n🛑 Already on {blocklist}", False: f"\nNot on {blocklist} yet",
                 None: f"\n{blocklist} check unavailable"}[blocklisted]
    if brands:
        head += f"\nimpersonating {', '.join(brands)}"
    # redact the text only; the post link stays intact so a reviewer can open it
    return (redact(f"{head}\n{threat_type} · sev {severity} · {rationale}")
            + f"\n{url}\n_Human review required before any action._")


def _retry_after(r: requests.Response) -> float:
    try:
        return float(r.json().get("retry_after", 1.0))
    except ValueError:
        return float(r.headers.get("Retry-After", 1.0))


def send(content: str, webhook_url: str | None = None, timeout: float = 10.0,
         retries: int = 2, sleep=time.sleep) -> bool:
    url = webhook_url or os.getenv("DISCORD_WEBHOOK_URL")
    if not url:
        print("[discord disabled]", content)
        return True
    for attempt in range(retries + 1):
        r = requests.post(url, json={"content": content[:1900]}, timeout=timeout)
        if r.status_code != 429 or attempt == retries:
            return r.status_code in (200, 204)
        sleep(min(_retry_after(r), 10.0))  # Discord rate limit: wait as told, briefly
    return False
