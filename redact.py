"""Redact personal identifiers before anything is displayed or sent.
Wallets are truncated (prefix kept as an indicator) before the phone pattern runs,
so long digit runs inside addresses aren't mistaken for phone numbers."""
import re

_PATTERNS = [
    (re.compile(r"\b0x[a-fA-F0-9]{40}\b"), lambda m: m.group(0)[:8] + "…"),                  # ETH
    (re.compile(r"\b(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}\b"), lambda m: m.group(0)[:8] + "…"),  # BTC
    (re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b"), lambda m: m.group(0)[:8] + "…"),          # TRON
    # also defanged addresses inside feed URLs: john[.]long@example[.]com
    (re.compile(r"\b[\w.+-]+(?:\[\.\][\w+-]+)*@[\w-]+(?:(?:\.|\[\.\])[\w-]+)+"), "[email]"),
    (re.compile(r"(?<!\w)/?u/[\w-]{3,}"), "[user]"),
    (re.compile(r"(?<![\w@])@[\w_]{3,}"), "[handle]"),
    (re.compile(r"(?<!\w)\+?\d[\d\s().-]{8,}\d(?!\w)"), "[phone]"),
]


# A link's host and path keep their digits: article ids and tracking paths aren't phone numbers.
# Everything else still applies there (emails, handles like /@user/, wallets), and the query and
# fragment get full redaction: phishing links often carry the victim's number or email (?v=...).
_URL = re.compile(r"\b(?:https?|hxxps?)(?:://|\[:\]//)\S+", re.I)
_PHONE = _PATTERNS[-1]


def _redact_plain(text: str, patterns=_PATTERNS) -> str:
    for pat, repl in patterns:
        text = pat.sub(repl, text)
    return text


def redact(text: str) -> str:
    out, last = [], 0
    for m in _URL.finditer(text):
        out.append(_redact_plain(text[last:m.start()]))
        url = m.group(0)
        cut = min((i for i in (url.find("?"), url.find("#")) if i != -1), default=len(url))
        out.append(_redact_plain(url[:cut], [p for p in _PATTERNS if p is not _PHONE]) + _redact_plain(url[cut:]))
        last = m.end()
    out.append(_redact_plain(text[last:]))
    return "".join(out)
