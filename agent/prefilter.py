"""Cheap rules that skip a post before it reaches the LLM.

Each rule comes from a pattern that was never worth an alert in the hand-labeled tune split:
- news sources that only repost coverage of finished cases (charges, sentencings, market drama)
- coding-practice "clone" projects on Vercel preview URLs (amazon-clone-web-<user>s-projects.vercel.app)

Keep this list short and specific: anything a human might want flagged goes to the model.
"""
from __future__ import annotations

import re

# Hosts whose posts are always news about closed cases or market drama, never a live indicator.
NEWS_HOSTS = frozenset({"newisty.com", "killbait.com", "insicurezzadigitale.com"})

_DEFANG = (("[.]", "."), ("(.)", "."), ("[:]", ":"), ("hxxp", "http"))
_URL_HOST = re.compile(r"https?://([a-z0-9.-]+)", re.I)
# Vercel names preview deploys <project>-<user>s-projects.vercel.app; a project called "*clone*"
# is a tutorial rebuild of a real site, not a phishing kit.
_VERCEL_CLONE = re.compile(r"\b[a-z0-9-]*clone[a-z0-9-]*-projects\.vercel\.app\b", re.I)


def _refang(text: str) -> str:
    for old, new in _DEFANG:
        text = text.replace(old, new)
    return text


def _on(host: str, suffixes: frozenset[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == s or host.endswith("." + s) for s in suffixes)


def skip_reason(text: str) -> str | None:
    """Why this post should skip scoring, or None to score it."""
    t = _refang(text)
    hosts = [h for h in _URL_HOST.findall(t)]
    if hosts and all(_on(h, NEWS_HOSTS) for h in hosts):
        return "news_source"
    if _VERCEL_CLONE.search(t):
        return "dev_clone_project"
    return None
