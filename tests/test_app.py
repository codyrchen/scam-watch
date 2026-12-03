import base64

import pytest

import app as dashboard


def basic(password, user="anyone"):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("DASHBOARD_PASSWORD", "correct horse")
    return dashboard.app.test_client()


@pytest.mark.parametrize("path", ["/", "/alerts", "/export.csv"])
def test_pages_need_password(client, path):
    r = client.get(path)
    assert r.status_code == 401 and "Basic" in r.headers["WWW-Authenticate"]
    assert client.get(path, headers=basic("wrong")).status_code == 401
    assert client.get(path, headers=basic("correct horse")).status_code == 200


def test_healthz_is_open(client):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.get_json()["ok"] is True


def test_no_password_configured_means_closed(monkeypatch):
    monkeypatch.delenv("DASHBOARD_PASSWORD", raising=False)
    c = dashboard.app.test_client()
    assert c.get("/", headers=basic("")).status_code == 503
    assert c.get("/healthz").status_code == 200


def test_healthz_shows_db_path(client):
    assert client.get("/healthz").get_json()["db"] == dashboard.DB_PATH


def test_export_csv_redacts_and_has_no_links(client):
    from datetime import datetime, timezone
    from agent.score import FakeClient
    from pipeline import Pipeline
    from watcher.sources import Post
    import json
    score = json.dumps({"threat_type": "phishing", "severity": 2, "rationale": "low-sev phishing", "confidence": 0.6,
                        "indicators": [{"kind": "domain", "value": "evil[.]com"},
                                       {"kind": "impersonated_brand", "value": "PayPal"}]})
    pipe = Pipeline(dashboard.conn, FakeClient([score]), send=lambda m: True)
    pipe.handle(Post("mastodon:scam", "exp1", "https://mastodon.social/@someone_real/exp1",
                     datetime.now(timezone.utc), "", "email me at victim@example.com about evil[.]com", is_bot=True))
    r = client.get("/export.csv", headers=basic("correct horse"))
    assert r.status_code == 200 and r.mimetype == "text/csv"
    body = r.get_data(as_text=True)
    assert body.splitlines()[0] == ",".join(dashboard.EXPORT_COLUMNS)
    row = next(l for l in body.splitlines() if "evil.com" in l)
    assert "domain:evil.com" in row            # stored even though severity 2 never records sightings
    assert "victim@example.com" not in body and "someone_real" not in body and "https://" not in body
    assert row.split(",")[3] == "1"           # is_bot
