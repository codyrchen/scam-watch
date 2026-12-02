import base64

import pytest

import app as dashboard


def basic(password, user="anyone"):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("DASHBOARD_PASSWORD", "correct horse")
    return dashboard.app.test_client()


@pytest.mark.parametrize("path", ["/", "/alerts"])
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
