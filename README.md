# scam-watch

A small agent that watches **public** scam-report feeds, uses an LLM to pull out scam indicators (domains, wallet prefixes, fake company names), and alerts a human when it sees a **new indicator** or the **same indicator across several independent posts** (a likely campaign).

Weekend build modeled on the publicly described pattern of human-supervised, model-agnostic monitoring agents (watch → score → dedupe → alert → human review). Not affiliated with any company and does not reflect anyone's internal systems.

## Scope and safety rules

- **Public data only.** The anonymous Mastodon hashtag timeline on mastodon.social (`/api/v1/timelines/tag/<tag>`, default `#scam #phishing #pigbutchering #cryptoscam #fraud`) and public Telegram channel web previews (`t.me/s/<channel>`). No logins, no accounts, no joining groups. (infosec.exchange requires auth for the tag timeline, so it isn't used.)
- **No Reddit.** Reddit shut down RSS on 2026-11-13 and is closing its public API, so it is not a source. Don't work around this with old.reddit.com or HTML scraping.
- **No personas, no posting.** Never posts, replies, DMs, or impersonates anyone.
- **Polite fetching.** Custom User-Agent, one request per source every 30–60 s with jitter (5–10 min for low-volume tags like #pigbutchering and #cryptoscam, `MASTODON_SLOW_TAGS`), 15-minute backoff on HTTP 429.
- **Minimal storage.** Post id, URL, timestamps, excerpt of 500 characters or less, model output. Excerpts are purged after 7 days (`store.db.purge_old_excerpts`).
- **Redaction.** Usernames, handles, emails, and phone numbers are redacted in the dashboard and alerts; Mastodon mentions are replaced with `[handle]` at parse time. Post links are left intact so a reviewer can open the source. Wallet addresses are cut down to an 8-character prefix.
- **Indicators describe scams, not people.** The prompt forbids outputting anything that identifies a victim or poster.
- **Impersonated brands are context, not indicators.** A real brand the scam copies (PayPal, Migros) is stored as `impersonated_brand` and shown as "impersonating X" in alerts and the dashboard, but never triggers a new-indicator alert or counts toward a campaign: unrelated scammers copy the same big brands constantly.
- **A human reviews every alert.** Alerts are leads, not conclusions.
- Before deploying, check each source's current terms (e.g. mastodon.social server rules, Telegram ToS).

## How it works

```
poller ──> sources (Mastodon tag API, t.me/s) ──> Post
              │
              ▼
pipeline: insert (UNIQUE source+post_id) ─> simhash near-dup ─> LLM score (JSON, pydantic, retries)
              │
              ▼
indicators: new_indicator?  campaign (≥3 separate authors in 6h)?  ─> alerts (UNIQUE) ─> Discord
              │
              ▼
enrich: domain already on OpenPhish? (listed / not listed / unknown) ─> shown in alert + dashboard
```

Three timestamps per alert: `posted_at` (source), `detected_at` (ingest), `alerted_at` (webhook sent).

**Warm start.** On each source's first successful poll, posts published before the poller started are scored and their indicators recorded, but they never alert (counted as `backfilled` in `/healthz`). Without this, the first poll's backlog (months old for slow tags) floods Discord and makes post→alert latency meaningless.

| Path | What |
|---|---|
| `watcher/sources.py` | Mastodon tag + Telegram preview parsers, `Post` dataclass (Reddit Atom parser kept but unused) |
| `watcher/poller.py` | per-source schedule, jitter, 429 backoff, `--replay` |
| `agent/` | prompt, pydantic schema, model-agnostic adapter (Anthropic / OpenAI / fake) |
| `store/` | SQLite WAL, simhash dedupe, indicator sightings and alert rules |
| `enrich/blocklist.py` | OpenPhish free feed lookup for domain indicators (cached, refreshed every 6 h) |
| `notify/discord.py` | webhook alert with link + one-line rationale |
| `app.py` | dashboard: `/`, `/alerts`, `/export.csv` (scored posts, redacted, for labeling), `/healthz` |
| `eval/run_eval.py` | precision/recall on the held-out split + latency report |

## Run

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # fill in; loaded automatically with python-dotenv (real env vars take precedence)
pytest -q              # tests never read .env
python -m watcher.poller                 # live
python app.py                            # dashboard on :8000
python -m watcher.poller --replay tests/fixtures/replay_post.json   # demo replay
```

## Deploy (Railway)

One service runs both processes (`start.sh`: poller in the background, gunicorn dashboard in the foreground), because a Railway volume attaches to a single service and both need the same SQLite file. If either process exits, the script exits and Railway restarts the service.

- Built from the `Dockerfile`; `railway.json` sets the start command (`bash start.sh`, overriding any start command set in the Railway UI), the `/healthz` health check and restart-on-failure. There is no Procfile: Railway would create one service per Procfile entry.
- Attach a volume mounted at `/data` and set `DB_PATH=/data/scamwatch.db`.
- Set the variables from `.env` in Railway (never commit them). `DASHBOARD_PASSWORD` is required: without it `/`, `/alerts` and `/export.csv` return 503. `/healthz` stays open and only returns counters.
- The poller purges excerpts older than 7 days every hour.

## Evaluation

`eval/labeled.csv` has hand-labeled posts with `split = tune | test`. Tune the prompt and threshold on `tune` only; report numbers from `test` only.

```bash
python -m eval.run_eval --split test --db scamwatch.db
```

`--offline` scores from the model output already stored in the CSV (no API calls), which is how to get a baseline before changing the prompt. Posts that `agent/prefilter.py` skips (news-only sources, Vercel "clone" practice projects) never reach the model and count as "no alert", in the eval and in production (`prefiltered` in `/healthz`).

## Results

_Fill in only with measured numbers. State the sample size and polling interval next to every figure._

- Run window: 
- Posts processed / duplicates blocked / alerts sent: 
- Held-out test set (prompt v1): n = 45, precision = 1.00 (9/9), recall = 0.56 (9/16). Zero false alerts, but too cautious: it missed brand or lure words that were run together or misspelled, treated page-loading scanners (urlDNA) like unverified bot flags, and had no rule for links aimed at a single victim. Prompt v2 fixes these with general rules; this test split was used to find them, so it no longer counts for v2.
- Fresh held-out set (prompt v2, 40 posts pulled with `eval/fetch_fresh.py` after v2 was written, one reworded repost of a tune post removed): n = 39, precision = 0.94 (15/16), recall = 0.83 (15/18). Misses: a lure on a user-content platform (POWR microblog), a Google Slides lure, and an invented name ending in "assets". The one false alert was a six-week-old official warning about WhatsApp account hijacking. Mostly feed-bot posts, as the live feed is, so treat it as rough.
- Tune set (51 hand-labeled posts, used to write the rules, so optimistic): stored model output before any changes: precision 0.54 (19/35), recall 0.90 (19/21) → after prefilter + label fixes: 0.70 / 0.91 → prompt v2: precision 0.95 (21/22), recall 1.00 (21/21). Most false alerts came from one feed bot (phishdestroy.io) flagging generic domains it hadn't checked, and from news posts about closed cases; the prefilter alone removed 8 posts with no real alert lost.
- Detect→alert latency: median , p90 
- Post→alert latency: median  (includes the 30–60 s polling interval and source feed lag)
- Cost per 1,000 posts:  (from `/healthz` counters `llm_input_tokens` / `llm_output_tokens`, which include retries)

## Known limits

- The Mastodon tag timeline only shows posts federated to mastodon.social, and many #scam / #phishing posts are automated phishing-feed bots. Bot accounts (`account.bot`) are scored and can raise new-indicator alerts but never count toward campaigns, and campaigns count distinct authors (a 16-char hash of the account, never the handle): in the 24h run, one non-bot account posting the same lure 3 times produced a false campaign.
- Domain indicators are refanged (`evil[.]com`, `hxxp://`), must be a real hostname (no wildcards), and on shared hosting (`vercel.app`, `blogspot.com`, `trycloudflare.com`, ... see `SHARED_HOSTING` in `agent/schema.py`) only the tenant subdomain counts, never the platform. Google Sites keeps its path. The OpenPhish check also stops at the tenant.
- Telegram previews can lag behind the live site, so post→alert time is bounded by the source, not the agent.
- The near-duplicate check is a linear scan over recent posts. That's fine at demo scale but would need LSH buckets for more volume.
- Blocklist enrichment uses OpenPhish's free feed only (a few hundred URLs, updated about twice a day), so "not listed" is weak evidence. URLhaus exports need an abuse.ch Auth-Key since 2026-10-21, which requires an account, so URLhaus isn't used.
- Small labeled set: treat precision and recall as rough.
- Redaction removes every phone number, email and handle, including scammers' own: a post listing scam call numbers or a fake account's handle reaches the model with its indicators already stripped, so those scams can't alert. Telling a scammer's number from a victim's is unsolved.
- An impersonated brand alone never alerts, by design, so an official warning that names only a targeted bank (no domain) scores severity 3 but produces no alert.
