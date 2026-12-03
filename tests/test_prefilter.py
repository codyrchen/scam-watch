from agent.prefilter import skip_reason
from redact import redact
from tests.test_pipeline import pipe, post, score_json  # noqa: F401  (pipe is a fixture)


def test_skips_news_sources():
    t = ("Man charged in $16 million crypto scam https://newisty.com/blog/man-charged?utm_source=social "
         "#cryptoscam")
    assert skip_reason(t) == "news_source"
    assert skip_reason("Token plummets https://en.killbait.com/x.html #crypto") == "news_source"


def test_news_host_plus_scam_domain_is_scored():
    assert skip_reason("see https://newisty.com/a and the live site hxxps[:]//evil-swap[.]io") is None


def test_skips_vercel_clone_projects():
    t = "🎣 Phishing Spotlight amazon-clone-web-someones-projects[.]vercel[.]app 🌐 Stack: Vercel"
    assert skip_reason(t) == "dev_clone_project"


def test_keeps_real_phishing():
    for t in ("Possible Phishing on: hxxps[:]//hsbc-sec[.]com",
              "Possible Phishing on: hxxps[:]//facebook-five-nu[.]vercel[.]app",
              "🚨 PHISHING DETECTED 🚨 Suspicious URL: growth-waves[.]com"):
        assert skip_reason(t) is None


def test_prefiltered_post_is_never_scored(pipe):
    pipe.client.responses = [score_json()]
    assert pipe.handle(post("n1", "Charged in $37M scam https://newisty.com/blog/sec-charges")) == []
    assert pipe.client.calls == 0
    assert pipe.conn.execute("SELECT n FROM counters WHERE name='prefiltered'").fetchone()[0] == 1


def test_redacts_defanged_email_in_feed_url():
    out = redact("hxxps[:]//x[.]com/a.php#GJ1Family=john[.]long@refeyn[.]com scan")
    assert "refeyn" not in out and "john" not in out and "[email]" in out


def test_fetch_fresh_skips_seen_duplicate_and_prefiltered_posts():
    from datetime import datetime, timedelta, timezone
    from eval.fetch_fresh import select_new
    from watcher.sources import Post
    now = datetime.now(timezone.utc)
    mk = lambda i, text: Post("mastodon:scam", str(i), f"https://x/{i}", now - timedelta(minutes=i), "", text)
    seen = "🚨 PHISHING DETECTED 🚨 Suspicious URL: growth-waves[.]com Analysis at phishdestroy"
    posts = [mk(1, seen), mk(2, "Possible Phishing on hxxps[:]//paypal-verify[.]weebly[.]com scan"),
             mk(3, "Charged in scam https://newisty.com/blog/x"), mk(4, "Possible Phishing on hxxps[:]//paypal-verify[.]weebly[.]com scan"),
             mk(5, "call me at +1 555 123 4567 about the wallet-restore[.]xyz drainer")]
    out, stats = select_new(posts, [seen], limit=10)
    assert [p.post_id for p, _ in out] == ["2", "5"]
    assert stats == {"duplicate": 2, "prefiltered": 1}
    assert "555" not in out[1][1]  # redacted before it reaches the CSV
