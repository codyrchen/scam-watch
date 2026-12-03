"""Public blocklist lookup for domain indicators.

OpenPhish's free community feed needs no key. URLhaus file exports need an abuse.ch
Auth-Key since 2026-10-21, which means an account, so URLhaus is not used.
The feed is cached in memory and refreshed at most every REFRESH_SECONDS.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urlsplit

from agent.schema import PATH_HOSTED, shared_platform
from watcher.sources import fetch

log = logging.getLogger("blocklist")

OPENPHISH_URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
REFRESH_SECONDS = 6 * 3600  # feed updates about twice a day
RETRY_SECONDS = 300         # after a failed refresh


def _host(value: str) -> str:
    return value.strip().lower().removeprefix("www.").rstrip(".")


def parse_openphish(text: str) -> set[str]:
    hosts = set()
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith(("http://", "https://")):
            continue
        try:
            host = urlsplit(line).hostname
        except ValueError:
            continue
        if host:
            hosts.add(_host(host))
            if _host(host) in PATH_HOSTED:  # the tenant is the path: sites.google.com/view/x
                path = urlsplit(line).path.strip("/").lower()
                if path:
                    hosts.add(f"{_host(host)}/{path}")
    return hosts


def is_listed(domain: str, hosts: set[str]) -> bool:
    """True if the domain or one of its parents (2+ labels) is on the list.

    On shared hosting, parents stop at the tenant: a listed page on sites.google.com or
    other.vercel.app says nothing about foo.vercel.app."""
    value = _host(domain)
    if "/" in value:  # path-hosted tenant
        return value in hosts
    labels = value.split(".")
    platform = shared_platform(value)
    min_labels = len(platform.split(".")) + 1 if platform else 2
    return any(".".join(labels[i:]) in hosts for i in range(len(labels) - min_labels + 1))


@dataclass
class Blocklist:
    name: str
    url: str
    parse: Callable[[str], set[str]]
    fetch: Callable[[str], str] = fetch
    hosts: set[str] | None = None
    next_refresh: float = 0.0
    clock: Callable[[], float] = field(default=time.monotonic, repr=False)

    @classmethod
    def openphish(cls) -> "Blocklist":
        return cls("OpenPhish", OPENPHISH_URL, parse_openphish)

    def check(self, domain: str) -> bool | None:
        """True/False if the list is loaded, None if it has never loaded."""
        self._maybe_refresh()
        return None if self.hosts is None else is_listed(domain, self.hosts)

    def _maybe_refresh(self) -> None:
        now = self.clock()
        if now < self.next_refresh:
            return
        try:
            self.hosts = self.parse(self.fetch(self.url))
            self.next_refresh = now + REFRESH_SECONDS
        except Exception:  # keep the stale copy; alerts must not fail because a list is down
            log.exception("%s refresh failed", self.name)
            self.next_refresh = now + RETRY_SECONDS
