"""Public sources only: Telegram web previews (t.me/s/<channel>) and the anonymous
Mastodon hashtag timeline on mastodon.social.

The Reddit RSS parser below is UNUSED: Reddit shut down RSS on 2026-11-13 and is
closing its public API. It is kept for reference only and is not wired into the poller.

No logins, no accounts, no joining groups. Each fetch function takes the raw
document as text so parsing can be tested against saved fixtures; `fetch()`
is the only place that touches the network.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone

import requests
from bs4 import BeautifulSoup

USER_AGENT = "scam-watch/0.1 (student demo; public data only; contact: cchen7@go.olemiss.edu)"
EXCERPT_CHARS = 500  # store short excerpts only
ATOM = {"a": "http://www.w3.org/2005/Atom"}


class RateLimited(Exception):
    """Raised on HTTP 429 so the poller can back off for that source."""


@dataclass(frozen=True)
class Post:
    source: str          # e.g. "telegram:somechannel" or "mastodon:scam"
    post_id: str         # stable id from the source
    url: str
    posted_at: datetime  # UTC
    title: str
    excerpt: str         # truncated text, never the full post
    fetched_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    is_bot: bool = False  # account self-declares as automated (Mastodon account.bot)
    author_key: str = ""  # short hash of the account/channel; campaigns count distinct authors

    @property
    def text(self) -> str:
        return f"{self.title}\n\n{self.excerpt}".strip()


def author_key(account: str) -> str:
    """Stable, short, one-way key for an account, so the handle itself is never stored."""
    return hashlib.sha256(account.encode()).hexdigest()[:16] if account else ""


def fetch(url: str, timeout: float = 15.0) -> str:
    resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=timeout)
    if resp.status_code == 429:
        raise RateLimited(url)
    resp.raise_for_status()
    return resp.text


def _clean(text: str) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    return text[:EXCERPT_CHARS]


def _parse_dt(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ------------------------------------------------------ Reddit RSS (UNUSED)
# Reddit shut down RSS on 2026-11-13. Not used by the poller; do not re-enable,
# and do not replace it with old.reddit.com or HTML scraping.
def reddit_rss_url(subreddit: str) -> str:
    return f"https://www.reddit.com/r/{subreddit}/new/.rss"


def parse_reddit_rss(xml_text: str, subreddit: str) -> list[Post]:
    root = ET.fromstring(xml_text)
    posts = []
    for entry in root.findall("a:entry", ATOM):
        raw_id = entry.findtext("a:id", default="", namespaces=ATOM)
        link = entry.find("a:link", ATOM)
        content_html = entry.findtext("a:content", default="", namespaces=ATOM)
        body = BeautifulSoup(html.unescape(content_html), "html.parser").get_text(" ")
        body = re.sub(r"submitted by .*$", "", body, flags=re.S)  # drop username footer
        stamp = (entry.findtext("a:published", namespaces=ATOM)
                 or entry.findtext("a:updated", default="", namespaces=ATOM))
        posts.append(Post(
            source=f"reddit:{subreddit}",
            post_id=raw_id.removeprefix("t3_"),
            url=link.get("href") if link is not None else "",
            posted_at=_parse_dt(stamp),
            title=_clean(entry.findtext("a:title", default="", namespaces=ATOM)),
            excerpt=_clean(body),
        ))
    return posts


def reddit_rss(subreddit: str) -> list[Post]:
    return parse_reddit_rss(fetch(reddit_rss_url(subreddit)), subreddit)


# ----------------------------------------------------- Telegram web preview
def telegram_preview_url(channel: str) -> str:
    return f"https://t.me/s/{channel}"


def parse_telegram_preview(html_text: str, channel: str) -> list[Post]:
    soup = BeautifulSoup(html_text, "html.parser")
    posts = []
    for msg in soup.select("div.tgme_widget_message[data-post]"):
        data_post = msg["data-post"]  # "<channel>/<n>"
        text_el = msg.select_one(".tgme_widget_message_text")
        time_el = msg.select_one("time[datetime]")
        if text_el is None or time_el is None:
            continue  # media-only posts etc.
        posts.append(Post(
            source=f"telegram:{channel}",
            post_id=data_post.split("/")[-1],
            url=f"https://t.me/{data_post}",
            posted_at=_parse_dt(time_el["datetime"]),
            title="",
            excerpt=_clean(text_el.get_text(" ")),
            author_key=author_key(f"https://t.me/{channel}"),
        ))
    return posts


def telegram_preview(channel: str) -> list[Post]:
    return parse_telegram_preview(fetch(telegram_preview_url(channel)), channel)


# ------------------------------------------------- Mastodon hashtag timeline
# Anonymous access only. infosec.exchange requires auth for this endpoint (422);
# mastodon.social allows it. Don't add servers without checking their policy first.
MASTODON_INSTANCE = "mastodon.social"


def mastodon_tag_url(tag: str, instance: str = MASTODON_INSTANCE) -> str:
    return f"https://{instance}/api/v1/timelines/tag/{tag}"


def _mastodon_text(content_html: str) -> str:
    soup = BeautifulSoup(content_html, "html.parser")
    for a in soup.select("a.u-url.mention, span.h-card"):
        a.replace_with("[handle]")  # account names never reach the excerpt
    for br in soup.find_all("br"):
        br.replace_with(" ")
    for p in soup.find_all("p"):
        p.append(" ")
    # "" joins the split spans Mastodon uses inside links and hashtags
    return soup.get_text("")


def parse_mastodon_tag(json_text: str, tag: str) -> list[Post]:
    posts = []
    for status in json.loads(json_text):
        if status.get("reblog") or status.get("visibility") != "public":
            continue
        text = _clean(_mastodon_text(status.get("content", "")))
        if not text:
            continue  # media-only posts
        posts.append(Post(
            source=f"mastodon:{tag}",
            post_id=status["id"],
            url=status.get("url") or status.get("uri", ""),  # kept intact; only text is redacted
            posted_at=_parse_dt(status["created_at"]),
            title=_clean(status.get("spoiler_text", "")),
            excerpt=text,
            is_bot=bool((status.get("account") or {}).get("bot")),
            author_key=author_key((status.get("account") or {}).get("url", "")),
        ))
    return posts


def mastodon_tag(tag: str) -> list[Post]:
    return parse_mastodon_tag(fetch(mastodon_tag_url(tag)), tag)
