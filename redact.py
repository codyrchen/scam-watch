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


def redact(text: str) -> str:
    for pat, repl in _PATTERNS:
        text = pat.sub(repl, text)
    return text
