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
