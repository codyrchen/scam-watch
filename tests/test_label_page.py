import csv
import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("label_page", Path(__file__).parents[1] / "eval" / "label.py")
label_page = importlib.util.module_from_spec(spec)
spec.loader.exec_module(label_page)


@pytest.fixture
def client(tmp_path, monkeypatch):
    path = tmp_path / "labeled.csv"
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "split", "text", "threat_type", "severity", "indicators", "should_alert", "notes"])
        w.writerow(["7", "tune", "text, with comma", "phishing", "3", "domain:evil.com", "", ""])
        w.writerow(["8", "test", "other", "not_threat", "1", "", "", ""])
    monkeypatch.setattr(label_page, "CSV_PATH", path)
    label_page.app.config["SPLIT"] = "tune"
    return label_page.app.test_client(), path


def test_shows_only_the_chosen_split(client):
    c, _ = client
    assert [r["id"] for r in c.get("/rows").get_json()] == ["7"]


def test_label_and_notes_are_written_back(client):
    c, path = client
    assert c.post("/label", json={"id": "7", "should_alert": "1"}).status_code == 200
    assert c.post("/label", json={"id": "7", "notes": "missed indicator"}).status_code == 200
    rows = list(csv.DictReader(open(path)))
    assert rows[0]["should_alert"] == "1" and rows[0]["notes"] == "missed indicator"
    assert rows[0]["text"] == "text, with comma" and rows[1]["id"] == "8"  # rest of the file untouched


def test_rejects_bad_label_and_unknown_id(client):
    c, _ = client
    assert c.post("/label", json={"id": "7", "should_alert": "yes"}).status_code == 400
    assert c.post("/label", json={"id": "999", "should_alert": "1"}).status_code == 404
