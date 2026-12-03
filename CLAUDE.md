# scam-watch — rules for Claude

See README.md for architecture. These rules are non-negotiable.

## Safety and data rules
- **Public data only.** The anonymous Mastodon tag timeline on mastodon.social and public Telegram web previews (`t.me/s/<channel>`). Nothing behind a login; don't add Mastodon servers that require auth (infosec.exchange does).
- **No Reddit.** Reddit RSS was shut down 2026-11-13 and its public API is closing. The Reddit parser in `watcher/sources.py` is unused; don't wire it back in, and never try old.reddit.com or scraping HTML pages.
- **Blocklists: keyless only.** OpenPhish's free feed is used; URLhaus now needs an abuse.ch Auth-Key (an account), so don't add it.
- **No logins or accounts.** Never create, use, or sign in to any account on any source. Never join groups or channels.
- **Never post or reply anywhere.** No posting, replying, commenting, DMing, voting, or impersonating anyone. The only outbound message is the Discord alert webhook to the operator.
- **Store only short excerpts.** At most `EXCERPT_CHARS` (500) characters per post; never store full post bodies. Keep the 7-day excerpt purge working.
- **Redact personal info.** Usernames, handles, emails, and phone numbers are redacted (`redact.py`); wallet addresses are cut to an 8-char prefix. This applies to test fixtures too: scrub real usernames before committing saved feeds.
- **Dashboard is password-protected** (`DASHBOARD_PASSWORD`); keep `/`, `/alerts` and `/export.csv` behind it. Only `/healthz` (counters, no post data) may be open.
- **Never commit `.env`** or any API key, webhook URL, or other secret. Only `.env.example` (with empty values) is committed.
- **Keep tests passing.** Run `.venv/bin/pytest -q` after every change; don't finish with failing tests.

## Dev
- Setup: `python -m venv .venv && .venv/bin/pip install -r requirements.txt`
- Network access lives only in `watcher/sources.fetch()`; parsers take raw text so they're tested against fixtures in `tests/fixtures/`.
- Use the `USER_AGENT` from `watcher/sources.py` for any request, and respect the polling/backoff limits in the README.
