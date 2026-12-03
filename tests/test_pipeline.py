import json
import random
from pathlib import Path
from datetime import datetime, timezone

import pytest

from agent.schema import truncate_rationale
from agent.score import FakeClient, ScoringError, score_post
from pipeline import Pipeline
from notify.discord import format_alert
from redact import redact
from store import db
from store.dedupe import hamming, simhash
from watcher.poller import SourceSchedule, build_schedules, run_once
from watcher.sources import Post, RateLimited


def score_json(threat="crypto_investment_fraud", sev=4, inds=(("domain", "goldvault-trade.io"),)):
    return json.dumps({"threat_type": threat, "severity": sev, "rationale": "deposit then withdrawal tax",
                       "confidence": 0.8, "indicators": [{"kind": k, "value": v} for k, v in inds]})


def post(pid, text, is_bot=False):
    return Post("telegram:examplewarnings", pid, f"https://t.me/examplewarnings/{pid}", datetime.now(timezone.utc), "",
                text, is_bot=is_bot)


@pytest.fixture
def pipe():
    sent = []
    p = Pipeline(db.connect(":memory:"), FakeClient(), send=lambda m: sent.append(m) or True)
    p.sent = sent
    return p


# ---- scoring
def test_score_parses_fenced_json_and_normalizes():
    s = score_post("x", FakeClient(["```json\n" + score_json(inds=(("domain", "https://www.Foo.io/"),)) + "\n```"]))
    assert s.indicators[0].value == "foo.io"


def test_score_retries_on_bad_json():
    c = FakeClient(["not json", score_json()])
    assert score_post("x", c).severity == 4 and c.calls == 2


def test_score_gives_up():
    with pytest.raises(ScoringError):
        score_post("x", FakeClient(["nope", "nope", "nope"]), retries=2)


# ---- rationale length
def test_rationale_under_limit_is_kept():
    assert truncate_rationale("  Fake   survey  lure. ") == "Fake survey lure."


def test_rationale_cut_at_last_sentence_within_25_words():
    text = ("Post warns of a fake Migros survey scam, a phishing lure impersonating a Swiss retailer. "
            "The linked article is a news report, not a scam page itself.")
    assert truncate_rationale(text) == ("Post warns of a fake Migros survey scam, a phishing lure "
                                        "impersonating a Swiss retailer. …")


def test_rationale_without_sentence_end_cut_at_word():
    out = truncate_rationale(" ".join(f"w{i}" for i in range(40)))
    assert out == " ".join(f"w{i}" for i in range(25)) + "…"


def test_long_rationale_is_trimmed_not_retried():
    long = "Supercalifragilistic " * 12 + "end."  # 13 words but well over 200 chars
    raw = json.loads(score_json())
    raw["rationale"] = long
    c = FakeClient([json.dumps(raw)])
    s = score_post("x", c)
    assert c.calls == 1 and len(s.rationale) <= 200 and s.rationale.endswith("…")


# ---- dedupe
def test_simhash_near_dup():
    a = "Fake recruiter Northbridge Staffing asks for a $200 equipment fee before you start the job"
    b = a + " !!"
    c = "Completely different post about a romance scammer on Hinge asking for gift cards"
    assert hamming(simhash(a), simhash(b)) <= 3
    assert hamming(simhash(a), simhash(c)) > 10


def test_exact_duplicate_blocked(pipe):
    pipe.client = FakeClient([score_json()])
    pipe.handle(post("1", "pig butchering goldvault"))
    pipe.handle(post("1", "pig butchering goldvault"))
    n = pipe.conn.execute("SELECT n FROM counters WHERE name='duplicates_blocked'").fetchone()[0]
    assert n == 1


# ---- alerts
def test_new_indicator_alert_once(pipe):
    pipe.client = FakeClient([score_json(), score_json()])
    assert len(pipe.handle(post("1", "first victim story about goldvault exchange deposit"))) == 1
    # same domain, different post: no second new_indicator alert
    assert pipe.handle(post("2", "totally separate person, also lost money, romance on whatsapp")) == []
    assert "goldvault-trade.io" in pipe.sent[0]


def test_campaign_alert_after_three_independent_posts(pipe):
    texts = ["Lost 4k to goldvault after a Hinge match moved me to WhatsApp",
             "My uncle was told to buy USDT and send to goldvault, now they want taxes",
             "Coworker pushed this trading app goldvault, withdrawals frozen, support asks fees"]
    pipe.client = FakeClient([score_json() for _ in texts])
    alerts = [pipe.handle(post(str(i), t)) for i, t in enumerate(texts)]
    reasons = [r["reason"] for r in pipe.conn.execute("SELECT reason FROM alerts ORDER BY id")]
    assert reasons == ["new_indicator", "campaign"]
    assert alerts[2]  # campaign fired on the third post
    assert "3 separate accounts" in pipe.sent[-1]


CAMPAIGN_TEXTS = ["Lost 4k to goldvault after a Hinge match moved me to WhatsApp",
                  "My uncle was told to buy USDT and send to goldvault, now they want taxes",
                  "Coworker pushed this trading app goldvault, withdrawals frozen, support asks fees",
                  "Sister got a text from a wrong number, ended up depositing on goldvault last week"]


def test_bot_posts_do_not_count_toward_campaigns(pipe):
    pipe.client = FakeClient([score_json() for _ in CAMPAIGN_TEXTS])
    pipe.handle(post("0", CAMPAIGN_TEXTS[0]))
    pipe.handle(post("1", CAMPAIGN_TEXTS[1], is_bot=True))
    pipe.handle(post("2", CAMPAIGN_TEXTS[2]))
    reasons = [r["reason"] for r in pipe.conn.execute("SELECT reason FROM alerts")]
    assert reasons == ["new_indicator"]  # 3 posts, but only 2 from humans
    pipe.handle(post("3", CAMPAIGN_TEXTS[3]))
    r = pipe.conn.execute("SELECT cluster_size FROM alerts WHERE reason='campaign'").fetchone()
    assert r["cluster_size"] == 3  # 3 human posts; the bot post is not counted


def test_bot_post_can_raise_new_indicator(pipe):
    pipe.client = FakeClient([score_json()])
    assert len(pipe.handle(post("1", "PHISHING DETECTED goldvault-trade.io", is_bot=True))) == 1
    assert pipe.conn.execute("SELECT is_bot FROM posts").fetchone()[0] == 1
    assert pipe.conn.execute("SELECT COUNT(*) FROM scores").fetchone()[0] == 1  # still scored


# ---- impersonated brands: context only
def test_impersonated_brand_keeps_case_and_dedupes():
    s = score_post("x", FakeClient([score_json(inds=(("impersonated_brand", " PayPal "),
                                                     ("impersonated_brand", "paypal"),
                                                     ("org_name", "GoldVault Pro")))]))
    assert s.brands == ["PayPal"]
    assert s.indicators[2].value == "goldvault pro"  # other kinds still normalized


def test_impersonated_brand_never_alerts_or_forms_campaign(pipe):
    pipe.client = FakeClient([score_json(inds=(("impersonated_brand", "Migros"),)) for _ in CAMPAIGN_TEXTS])
    for i, t in enumerate(CAMPAIGN_TEXTS):
        assert pipe.handle(post(str(i), t)) == []
    assert pipe.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0
    assert pipe.conn.execute("SELECT COUNT(*) FROM sightings").fetchone()[0] == 0
    assert pipe.conn.execute("SELECT brands FROM scores WHERE post_id=1").fetchone()[0] == "Migros"


def test_alert_text_shows_impersonated_brand(pipe):
    pipe.client = FakeClient([score_json(inds=(("domain", "migros-umfrage.ch"), ("impersonated_brand", "Migros")))])
    assert len(pipe.handle(post("1", "fake Migros survey asks for card details"))) == 1
    assert "impersonating Migros" in pipe.sent[0]


def test_low_severity_or_not_threat_never_alerts(pipe):
    pipe.client = FakeClient([score_json(sev=2), score_json(threat="not_threat")])
    assert pipe.handle(post("1", "a vague question about scams in general")) == []
    assert pipe.handle(post("2", "a weekly reminder post with no specifics")) == []


def test_alert_has_timestamps(pipe):
    pipe.client = FakeClient([score_json()])
    pipe.handle(post("1", "goldvault story"))
    r = pipe.conn.execute("SELECT a.alerted_at, p.detected_at, p.posted_at FROM alerts a "
                          "JOIN posts p ON p.id=a.post_id").fetchone()
    assert all(r)


# ---- redaction
def test_redact():
    out = redact("dm @scam_helper or u/someone, mail a.b@gmail.com, call +1 (555) 123-4567, "
                 "send to 0x1234567890abcdef1234567890abcdef12345678")
    for leaked in ("scam_helper", "someone", "gmail", "123-4567", "90abcdef1234"):
        assert leaked not in out
    assert "0x123456…" in out


def test_alert_keeps_link_intact_but_redacts_text():
    msg = format_alert("new_indicator", "domain", "goldvault-trade.io", 1, "crypto_investment_fraud", 4,
                       "victim @someone_real was told to pay", "https://infosec.exchange/@reporter/123")
    assert "https://infosec.exchange/@reporter/123" in msg
    assert "someone_real" not in msg


# ---- poller
def test_poller_backs_off_on_429():
    def boom():
        raise RateLimited("x")
    s = SourceSchedule("telegram:examplewarnings", boom)
    run_once([s], lambda p, **kw: None, now=100.0)
    assert not s.due(200.0)       # inside 15-min backoff
    assert s.due(100.0 + 901.0)


def test_poller_jitter_in_range():
    s = SourceSchedule("x", lambda: [])
    rng = random.Random(0)
    for _ in range(50):
        s.schedule_next(0.0, rng)
        assert 30.0 <= s.next_run <= 60.0


def test_no_reddit_sources(monkeypatch):
    monkeypatch.setenv("MASTODON_TAGS", "scam")
    monkeypatch.setenv("TELEGRAM_CHANNELS", "examplewarnings")
    names = [s.name for s in build_schedules()]
    assert names == ["mastodon:scam", "telegram:examplewarnings"]


def test_slow_tags_poll_every_5_to_10_min(monkeypatch):
    monkeypatch.delenv("MASTODON_TAGS", raising=False)
    monkeypatch.delenv("MASTODON_SLOW_TAGS", raising=False)
    monkeypatch.delenv("TELEGRAM_CHANNELS", raising=False)
    by_name = {s.name: s for s in build_schedules()}
    assert set(by_name) == {f"mastodon:{t}" for t in ("scam", "phishing", "pigbutchering", "cryptoscam", "fraud")}
    rng = random.Random(0)
    for name, s in by_name.items():
        slow = name in ("mastodon:pigbutchering", "mastodon:cryptoscam")
        for _ in range(20):
            s.schedule_next(0.0, rng)
            assert (300.0 <= s.next_run <= 600.0) if slow else (30.0 <= s.next_run <= 60.0)


# ---- cost counters and discord rate limits
class TokenClient(FakeClient):
    def complete(self, prompt, timeout):
        self.input_tokens = getattr(self, "input_tokens", 0) + 100
        self.output_tokens = getattr(self, "output_tokens", 0) + 20
        return super().complete(prompt, timeout)


def test_token_counters_include_retries(pipe):
    pipe.client = TokenClient(["not json", score_json()])
    pipe.handle(post("1", "goldvault"))
    n = dict(pipe.conn.execute("SELECT name, n FROM counters").fetchall())
    assert (n["llm_input_tokens"], n["llm_output_tokens"]) == (200, 40)


class Resp:
    def __init__(self, status, retry_after=None):
        self.status_code = status
        self.headers = {}
        self._json = {"retry_after": retry_after} if retry_after is not None else {}

    def json(self):
        return self._json


def test_discord_waits_on_429_then_sends(monkeypatch):
    from notify import discord
    replies = [Resp(429, 0.5), Resp(204)]
    monkeypatch.setattr(discord.requests, "post", lambda *a, **k: replies.pop(0))
    waits = []
    assert discord.send("hi", webhook_url="https://example.invalid/hook", sleep=waits.append)
    assert waits == [0.5]


def test_discord_gives_up_after_retries(monkeypatch):
    from notify import discord
    monkeypatch.setattr(discord.requests, "post", lambda *a, **k: Resp(429, 0.1))
    assert not discord.send("hi", webhook_url="https://example.invalid/hook", sleep=lambda s: None)


# ---- indicator validation (real model output from the live run: platform "X")
REAL_X = (Path(__file__).parent / "fixtures" / "score_platform_x.json").read_text()


def test_real_platform_x_output_scores_on_first_try():
    c = FakeClient([REAL_X])
    s = score_post("x", c)
    assert c.calls == 1
    assert [(i.kind.value, i.value) for i in s.indicators] == [
        ("impersonated_brand", "Microsoft"), ("platform", "x (twitter)"), ("org_name", "$clippy")]


@pytest.mark.parametrize("alias", ["X", "x.com", "Twitter", "https://twitter.com/", "www.x.com"])
def test_platform_aliases_normalize_to_x_twitter(alias):
    s = score_post("x", FakeClient([score_json(inds=(("platform", alias),))]))
    assert s.indicators[0].value == "x (twitter)"


def test_bad_indicator_is_dropped_and_logged_rest_kept(caplog):
    raw = json.loads(score_json(inds=(("domain", "goldvault-trade.io"), ("org_name", "Z"),
                                      ("domain", "y" * 120), ("wallet_prefix", "0x1234ab"))))
    raw["indicators"].append({"kind": "phone", "value": "+1 555"})  # unknown kind
    c = FakeClient([json.dumps(raw)])
    with caplog.at_level("WARNING", logger="schema"):
        s = score_post("x", c)
    assert c.calls == 1
    assert [(i.kind.value, i.value) for i in s.indicators] == [("domain", "goldvault-trade.io"),
                                                              ("wallet_prefix", "0x1234ab")]
    assert sum("dropped invalid indicator" in r.message for r in caplog.records) == 3


def test_more_than_ten_indicators_keeps_first_ten():
    inds = tuple(("domain", f"scam{i}.io") for i in range(13))
    s = score_post("x", FakeClient([score_json(inds=inds)]))
    assert [i.value for i in s.indicators] == [f"scam{i}.io" for i in range(10)]


# ---- warm start
def test_warm_start_backfills_first_poll_without_alerting(pipe):
    from datetime import timedelta
    start = datetime(2026, 12, 1, 22, 0, tzinfo=timezone.utc)

    def at(pid, text, when):
        return Post("mastodon:scam", pid, f"https://mastodon.social/@x/{pid}", when, "", text)

    old = at("1", "old post: goldvault-trade.io stole my deposit", start - timedelta(hours=3))
    new = at("2", "just now: fake recruiter northbridge-hr.work wants a fee", start + timedelta(seconds=5))
    later_old = at("3", "older post that federated late: cashapp-secures.io refund", start - timedelta(hours=1))
    repeat = at("4", "another victim of goldvault-trade.io today, withdrawals frozen", start + timedelta(minutes=2))
    pipe.client = FakeClient([score_json(inds=(("domain", "goldvault-trade.io"),)),
                              score_json(inds=(("domain", "northbridge-hr.work"),)),
                              score_json(inds=(("domain", "cashapp-secures.io"),)),
                              score_json(inds=(("domain", "goldvault-trade.io"),))])
    polls = [[old, new], [later_old, repeat]]
    s = SourceSchedule("mastodon:scam", lambda: polls.pop(0))

    run_once([s], pipe.handle, now=0.0, started_at=start)
    alerted = [r["value"] for r in pipe.conn.execute("SELECT value FROM alerts ORDER BY id")]
    assert alerted == ["northbridge-hr.work"]   # only the post published after start
    assert s.warmed

    run_once([s], pipe.handle, now=1000.0, started_at=start)
    alerted = [r["value"] for r in pipe.conn.execute("SELECT value FROM alerts ORDER BY id")]
    # after the first poll everything alerts normally; goldvault was recorded during backfill, so not "new"
    assert alerted == ["northbridge-hr.work", "cashapp-secures.io"]
    counters = dict(pipe.conn.execute("SELECT name, n FROM counters").fetchall())
    assert counters["backfilled"] == 1
    assert pipe.conn.execute("SELECT COUNT(*) FROM scores").fetchone()[0] == 4  # backfilled post was scored


def test_failed_first_poll_does_not_end_warm_start():
    def boom():
        raise RuntimeError("down")
    s = SourceSchedule("mastodon:scam", boom)
    run_once([s], lambda p, **kw: None, now=0.0, started_at=datetime.now(timezone.utc))
    assert not s.warmed


def test_poller_counts_every_poll_outcome():
    seen = []

    def boom():
        raise RuntimeError("403 from a datacenter IP")

    def limited():
        raise RateLimited("x")
    schedules = [SourceSchedule("ok", lambda: []), SourceSchedule("down", boom), SourceSchedule("429", limited)]
    run_once(schedules, lambda p, **kw: None, now=0.0, count=seen.append)
    assert sorted(seen) == ["fetch_failures", "polls_ok", "rate_limited"]


# ---- domain indicators (real values from the 24h Railway run)
def domains(*values):
    return [i.value for i in score_post(score_json(inds=[("domain", v) for v in values]),
                                        FakeClient([score_json(inds=[("domain", v) for v in values])])).indicators]


@pytest.mark.parametrize("raw,expected", [
    ("allegro[.]pl-ogloszenie9347235437[.]click", "allegro.pl-ogloszenie9347235437.click"),  # alert 6
    ("hxxps://evil(.)com/login?x=1", "evil.com"),
    ("hxxp://phish{.}example[dot]net", "phish.example.net"),
    ("www.Fake-Exchange.io:8443/", "fake-exchange.io"),
])
def test_defanged_domains_are_refanged(raw, expected):
    assert domains(raw) == [expected]


@pytest.mark.parametrize("bare", ["sites.google.com", "vercel.app", "blogspot.com", "weebly.com",
                                  "trycloudflare.com", "https://github.io/"])
def test_bare_shared_hosting_domain_is_dropped(bare, caplog):
    assert domains(bare, "goldvault-trade.io") == ["goldvault-trade.io"]
    assert "bare shared-hosting domain" in caplog.text


@pytest.mark.parametrize("tenant", ["cashapp-liart.vercel.app", "facebook-linkedin.blogspot.com",
                                    "btnnthdtrhbhtrhcfgtrhchtr.weebly.com",
                                    "bloomberg-occur-rejected-hearts.trycloudflare.com",
                                    "sites.google.com/view/acessopjonline"])
def test_shared_hosting_tenant_is_kept(tenant):
    assert domains(tenant) == [tenant]


@pytest.mark.parametrize("junk", ["amazon-clone-web-*.vercel.app", "not a domain", "localhost", "evil..com"])
def test_wildcards_and_non_hostnames_are_dropped(junk, caplog):
    assert domains(junk) == []
    assert "not a hostname" in caplog.text


def test_bare_shared_domain_never_alerts(pipe):
    pipe.client = FakeClient([score_json(threat="phishing", inds=[("domain", "sites.google.com")])])
    assert pipe.handle(post("1", "phishing page on google sites")) == []


# ---- campaigns count authors (the one campaign in the 24h run was 1 non-bot account x 3 posts)
def authored(pid, text, author):
    return Post("mastodon:phishing", pid, f"https://mastodon.social/@x/{pid}", datetime.now(timezone.utc), "",
                text, author_key=author)


def test_one_account_repeating_a_lure_is_not_a_campaign(pipe):
    pipe.client = FakeClient([score_json() for _ in CAMPAIGN_TEXTS])
    for i, t in enumerate(CAMPAIGN_TEXTS):
        pipe.handle(authored(str(i), t, "same-account"))
    assert [r["reason"] for r in pipe.conn.execute("SELECT reason FROM alerts")] == ["new_indicator"]


def test_campaign_counts_distinct_authors(pipe):
    pipe.client = FakeClient([score_json() for _ in CAMPAIGN_TEXTS])
    for i, (t, a) in enumerate(zip(CAMPAIGN_TEXTS, ["a", "a", "b", "c"])):
        pipe.handle(authored(str(i), t, a))
    r = pipe.conn.execute("SELECT cluster_size, post_id FROM alerts WHERE reason='campaign'").fetchone()
    assert r["cluster_size"] == 3 and r["post_id"] == 4  # a, b, c: fires on the 4th post, not the 3rd
