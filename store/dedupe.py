"""Exact dedupe is the UNIQUE(source, post_id) key in db.py. This adds 64-bit simhash
for near-duplicates (cross-posts, copy-pasted warnings)."""
from __future__ import annotations

import hashlib
import re
import sqlite3

NEAR_DUP_BITS = 3  # Hamming distance <= this counts as near-duplicate


def _tokens(text: str) -> list[str]:
    words = re.findall(r"[a-z0-9]+", text.lower())
    return [" ".join(words[i:i + 3]) for i in range(max(1, len(words) - 2))]  # word 3-shingles


def simhash(text: str) -> int:
    v = [0] * 64
    for tok in _tokens(text):
        h = int.from_bytes(hashlib.blake2b(tok.encode(), digest_size=8).digest(), "big")
        for i in range(64):
            v[i] += 1 if (h >> i) & 1 else -1
    out = 0
    for i in range(64):
        if v[i] > 0:
            out |= 1 << i
    return out - (1 << 64) if out >= (1 << 63) else out  # fit SQLite signed INTEGER


def hamming(a: int, b: int) -> int:
    return bin((a ^ b) & ((1 << 64) - 1)).count("1")


def find_near_dup(conn: sqlite3.Connection, h: int, limit: int = 2000) -> int | None:
    """Linear scan over recent posts. Fine at demo scale; say so if asked."""
    for row in conn.execute("SELECT id, simhash FROM posts ORDER BY id DESC LIMIT ?", (limit,)):
        if hamming(h, row["simhash"]) <= NEAR_DUP_BITS:
            return row["id"]
    return None
