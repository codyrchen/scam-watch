from __future__ import annotations

import logging
import re
from enum import Enum

from pydantic import BaseModel, Field, ValidationError, ValidationInfo, field_validator

log = logging.getLogger("schema")


class ThreatType(str, Enum):
    romance_scam = "romance_scam"
    crypto_investment_fraud = "crypto_investment_fraud"
    phishing = "phishing"
    fake_job = "fake_job"
    other = "other"
    not_threat = "not_threat"


class IndicatorKind(str, Enum):
    domain = "domain"
    wallet_prefix = "wallet_prefix"   # first 6-8 chars only, never a full address
    platform = "platform"             # app/site where first contact happened
    org_name = "org_name"             # fake company / "investment platform" name
    impersonated_brand = "impersonated_brand"  # real brand the scam copies; context only, never alerts


# one name for the platform formerly called Twitter, so "X" (too short alone) and its aliases match
PLATFORM_ALIASES = {"x": "x (twitter)", "x.com": "x (twitter)", "twitter": "x (twitter)",
                    "twitter.com": "x (twitter)", "x (twitter)": "x (twitter)"}
MAX_INDICATORS = 10

# Shared hosting: anyone can get a subdomain here, so the bare platform domain says nothing about a
# scam; the tenant (foo.vercel.app) is the indicator. Small on purpose: platforms seen in real reports.
SHARED_HOSTING = frozenset({
    "vercel.app", "blogspot.com", "weebly.com", "weeblysite.com", "trycloudflare.com", "pages.dev",
    "workers.dev", "netlify.app", "github.io", "firebaseapp.com", "web.app", "bolt.host", "wixsite.com",
    "herokuapp.com", "glitch.me", "000webhostapp.com", "ngrok-free.app", "onrender.com", "webflow.io",
    "framer.app", "godaddysites.com", "square.site", "r2.dev", "azurewebsites.net", "appspot.com",
    "framer.media", "framer.website", "start.page", "wordpress.com", "carrd.co", "gitbook.io",
})
# Platforms where the tenant is a path, not a subdomain: keep host + path (sites.google.com/view/x).
# Includes Google Docs/Drive/Forms, user-content platforms and URL shorteners: there the path is
# the specific page or link, and the bare host would lump every report into one fake "campaign".
PATH_HOSTED = frozenset({
    "sites.google.com", "docs.google.com", "drive.google.com", "forms.gle", "powr.io", "5mp.eu",
    "urlz.li", "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rebrand.ly", "shorturl.at", "t.ly",
})
MAX_INDICATOR_CHARS = 80

# hxxp://evil[.]com -> http://evil.com, as security feeds write links so they aren't clickable
_DEFANG = (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("(dot)", "."), ("[:]", ":"),
           ("[://]", "://"), ("hxxp", "http"))
_HOSTNAME = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")


def shared_platform(host: str) -> str | None:
    """The shared-hosting suffix this host sits on (or is), else None."""
    return next((s for s in SHARED_HOSTING if host == s or host.endswith("." + s)), None)


def normalize_domain(v: str) -> str:
    """Refang, strip scheme/www/port/path, and validate. Raises ValueError for values that
    aren't a usable indicator: wildcards, junk, or a bare shared-hosting platform."""
    v = v.strip()
    for old, new in _DEFANG:
        v = re.sub(re.escape(old), new, v, flags=re.I)
    v = re.sub(r"^[a-z]+://", "", v, flags=re.I)
    host, _, path = v.partition("/")  # path keeps its case: doc ids and short links are case-sensitive
    host = host.lower().removeprefix("www.").split(":")[0].rstrip(".")
    path = re.split(r"[?#]", path)[0].strip("/")
    if not _HOSTNAME.match(host):
        raise ValueError(f"not a hostname: {host!r}")
    if host in PATH_HOSTED:
        if not path:
            raise ValueError(f"bare shared-hosting domain {host!r}; the tenant path is the indicator")
        return f"{host}/{path}"[:MAX_INDICATOR_CHARS]  # long doc ids: the prefix is still unique
    if host in SHARED_HOSTING:
        raise ValueError(f"bare shared-hosting domain {host!r}; the tenant subdomain is the indicator")
    return host

RATIONALE_WORDS = 25
RATIONALE_CHARS = 200


def truncate_rationale(text: str, max_words: int = RATIONALE_WORDS, max_chars: int = RATIONALE_CHARS) -> str:
    """Cut to the last sentence boundary within max_words, else at a word; add "…" if cut."""
    words = text.split()
    whole = " ".join(words)
    if len(words) <= max_words and len(whole) <= max_chars:
        return whole
    words = words[:max_words]
    while len(" ".join(words)) > max_chars - 2 and len(words) > 1:  # leave room for " …"
        words.pop()
    head = " ".join(words)
    ends = [i for i, w in enumerate(words) if w.endswith((".", "!", "?"))]
    if ends:
        return " ".join(words[:ends[-1] + 1]) + " …"
    return head.rstrip(",;:—-") + "…"


class Indicator(BaseModel):
    kind: IndicatorKind
    value: str = Field(min_length=2, max_length=MAX_INDICATOR_CHARS)

    @field_validator("value", mode="before")  # before the length checks, so "X" can become "x (twitter)"
    @classmethod
    def normalize(cls, v: str, info: ValidationInfo) -> str:
        if not isinstance(v, str):
            return v
        kind = info.data.get("kind")
        if kind == IndicatorKind.impersonated_brand:
            return v.strip()  # display-only; keep "PayPal" as written
        if kind == IndicatorKind.domain:
            return normalize_domain(v)
        v = v.strip().lower()
        for prefix in ("https://", "http://", "www."):
            v = v.removeprefix(prefix)
        v = v.rstrip("/")
        if kind == IndicatorKind.platform:
            v = PLATFORM_ALIASES.get(v, v)
        return v


class Score(BaseModel):
    threat_type: ThreatType
    severity: int = Field(ge=1, le=5)
    indicators: list[Indicator] = Field(default_factory=list, max_length=MAX_INDICATORS)
    rationale: str = Field(max_length=200)
    confidence: float = Field(ge=0.0, le=1.0)

    @field_validator("indicators", mode="before")
    @classmethod
    def drop_bad_indicators(cls, v):
        """One bad indicator must never fail the whole score: drop it, log it, keep the rest."""
        if not isinstance(v, list):
            return v
        good = []
        for item in v:
            try:
                good.append(Indicator.model_validate(item))
            except ValidationError as e:
                log.warning("dropped invalid indicator %r: %s", item, "; ".join(err["msg"] for err in e.errors()))
        if len(good) > MAX_INDICATORS:
            log.warning("dropped %d indicators over the limit of %d", len(good) - MAX_INDICATORS, MAX_INDICATORS)
        return good[:MAX_INDICATORS]

    @field_validator("rationale", mode="before")  # before the max_length check, so long text is cut, not rejected
    @classmethod
    def short_rationale(cls, v: str) -> str:
        return truncate_rationale(v) if isinstance(v, str) else v

    @property
    def brands(self) -> list[str]:
        """Impersonated brands, deduped case-insensitively, in order."""
        seen, out = set(), []
        for i in self.indicators:
            if i.kind == IndicatorKind.impersonated_brand and i.value.lower() not in seen:
                seen.add(i.value.lower())
                out.append(i.value)
        return out

    @property
    def is_threat(self) -> bool:
        return self.threat_type != ThreatType.not_threat
