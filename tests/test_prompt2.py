"""Regression coverage for dashboard scope, validation, layout and errors."""
import csv
import html as markup
import io
import json
import os
import re
import secrets
import shutil
import subprocess
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from flask import abort
from sqlalchemy import event

from app.app import create_app
from app.extensions import db
from app.models import Alert, Prediction, Upload
from app.services.ml_service import MLService
from ml.domain import PRESET_EXAMPLES


@pytest.fixture
def client(monkeypatch):
    password = secrets.token_urlsafe()
    monkeypatch.setenv("SENTINELIQ_ANALYST_PASSWORD", password)
    monkeypatch.setenv("SENTINELIQ_ADMIN_PASSWORD", secrets.token_urlsafe())
    app = create_app({"TESTING": True, "PROPAGATE_EXCEPTIONS": False,
                      "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:"})

    @app.get("/api/failure/<int:code>")
    @app.get("/failure/<int:code>")
    def failure(code):
        if code == 500:
            raise RuntimeError("private detail")
        abort(code)

    c = app.test_client()
    login = c.get("/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', login.text)[1]
    data = {"username": "analyst", "password": password, "csrf_token": token}
    assert c.post("/login", data=data).status_code == 302
    page = c.get("/")
    c.environ_base["HTTP_X_CSRFTOKEN"] = re.search(r'name="csrf-token" content="([^"]+)"', page.text)[1]
    with app.app_context():
        for i, source in enumerate(("csv", "simulation"), 1):
            upload = Upload(filename=source, source_type=source)
            pred = Prediction(upload=upload, predicted_class="DoS", protocol_type="tcp",
                              service=source, flag="SF", confidence=.99, risk_level="Critical",
                              created_at=datetime(2025, 1, 1, i), is_anomaly=True)
            db.session.add(Alert(prediction=pred, predicted_class="DoS", confidence=.99,
                                 risk_level="Critical", status="False positive", notes=source))
        db.session.commit()
    return c


def test_recent_hourly_sql(client):
    sql = []
    with client.application.app_context():
        start = datetime(2025, 12, 31, 15)
        rows = [dict(upload_id=1, protocol_type="tcp", service="http", flag="SF",
                     predicted_class="DoS", confidence=.9, risk_level="High",
                     created_at=start + timedelta(hours=max(0, i - 1000))) for i in range(1014)]
        db.session.execute(db.insert(Prediction), rows + [rows[-1]])
        db.session.commit()
        event.listen(db.engine, "before_cursor_execute", lambda c, cur, s, *a: sql.append(s.lower()))
    trend = client.get("/api/overview").json["attack_trend"]
    assert len(trend) == 12
    assert trend[0]["bucket"].endswith("12-31 17:00")
    assert trend[-1]["bucket"].endswith("01-01 04:00")
    assert [x["threats"] for x in trend] == [1] * 11 + [2]
    assert any("group by" in s and "limit" in s and "created_at" in s for s in sql)


@pytest.mark.parametrize("method,url", [("PATCH", "alerts/1"), ("POST", "alerts/bulk"),
                                        ("POST", "analyze/manual"), ("POST", "simulation/next")])
def test_json_objects_only(client, method, url, monkeypatch):
    def no_replay():
        raise AssertionError("Invalid input reached simulation")
    monkeypatch.setattr("app.blueprints.api.ml_service.get_simulation_dataset", no_replay)
    for body in ([1], [], "text", 1, False, None):
        r = client.open("/api/" + url, method=method, data=json.dumps(body),
                        content_type="application/json")
        assert r.status_code == 400 and r.json["error"]


def test_bulk_ids_atomic(client):
    for ids in (None, [], "1", [True], [0], [-1], ["1"], [1.5], [{}], [1, 999], [2**63]):
        r = client.post("/api/alerts/bulk", json={"alert_ids": ids, "status": "Resolved"})
        assert r.status_code == 400 and r.json["error"]
    assert client.get("/api/alerts").json["items"][0]["status"] == "False positive"


def test_csv_untrusted_columns(client):
    for prefix in "=+-@\t\r":
        with client.application.app_context():
            alert = db.session.get(Alert, 1)
            alert.notes = prefix + "1+1"
            alert.prediction.service = prefix + "test"
            db.session.commit()
        rows = csv.DictReader(io.StringIO(client.get("/api/alerts/export/csv").text, newline=""))
        row = next(r for r in rows if r["Alert ID"] == "1")
        assert row["Notes"].startswith("'") and row["Service"].startswith("'")
        assert row["Protocol"] == "tcp"


@pytest.mark.filterwarnings("error::sqlalchemy.exc.LegacyAPIWarning")
def test_no_legacy_lookups(client):
    assert client.get("/alerts/1").status_code == 200
    assert client.get("/api/alerts/1").status_code == 200
    assert client.patch("/api/alerts/1", json={"notes": "review"}).status_code == 200
    with client.session_transaction() as session:
        session["_user_id"] = "1"
    assert client.delete("/api/alerts/1").status_code == 200


def test_simulation_scope(client):
    for query, count in [("", 1), ("?include_simulation=0", 1), ("?include_simulation=1", 2)]:
        overview = client.get("/api/overview" + query).json
        for key in ("total_records", "threats", "anomalies", "critical_alerts", "false_positives"):
            assert overview["kpis"][key] == count
        assert len(overview["latest_alerts"]) == len(overview["attack_trend"]) == count
        assert overview["class_distribution"][0]["count"] == count
        for items in client.get("/api/analytics" + query).json.values():
            assert sum(item["count"] for item in items) == count
        queue = client.get("/api/alerts" + query).json
        assert queue["total"] == count
        assert sum(row["source_type"] == "simulation" for row in queue["items"]) == count - 1
        assert len(client.get("/api/alerts/export/csv" + query).text.splitlines()) == count + 1
    for page in ("/", "/analytics", "/alerts"):
        assert "Include simulation" in client.get(page).text


@pytest.mark.parametrize("code", [403, 404, 413, 500])
def test_error_formats(client, code):
    for prefix in ("", "/api"):
        r = client.get(f"{prefix}/failure/{code}")
        assert r.status_code == code and "private detail" not in r.text
        if prefix:
            assert r.is_json and r.json["error"]
        else:
            assert "SentinelIQ" in r.text and str(code) in r.text
    if code == 413:
        client.application.config["MAX_CONTENT_LENGTH"] = 100
        response = client.post("/api/analyze/csv", data={"file": (io.BytesIO(b"x" * 200), "a.csv")})
        assert response.status_code == 413 and response.json["error"]


def test_missing_model(client, monkeypatch, tmp_path):
    service = MLService(tmp_path / "absent.joblib", tmp_path / "missing.json")
    monkeypatch.setattr("app.blueprints.api.ml_service", service)
    sample = Path(__file__).resolve().parents[1] / "sample_data/demo_normal.csv"
    with sample.open("rb") as csv_file:
        r = client.post("/api/analyze/csv", data={"file": (csv_file, sample.name)})
        assert r.status_code == 503 and "python train_model.py" in r.json["error"]
    for endpoint, body in (("analyze/manual", PRESET_EXAMPLES["normal_http"]["data"]),
                           ("simulation/next", {})):
        r = client.post("/api/" + endpoint, json=body)
        assert r.status_code == 503 and "python train_model.py" in r.json["error"]
        assert str(tmp_path) not in r.text


def test_simulation_first_request(client, monkeypatch):
    # Detect recursive acquisition without hanging the test process.
    class Guard:
        busy = False

        def __enter__(self):
            assert not self.busy
            self.busy = True

        def __exit__(self, *args):
            self.busy = False

    service = MLService()
    service._lock = Guard()
    monkeypatch.setattr("app.blueprints.api.ml_service", service)
    r = client.post("/api/simulation/next", json={"sample_index": 0})
    assert r.status_code == 200 and r.json["mode"] == "simulation"


def browser_executable():
    return (shutil.which("google-chrome") or shutil.which("chromium") or
            shutil.which("chrome") or shutil.which("chrome.exe", path=os.path.join(
                  os.getenv("ProgramFiles", ""), "Google", "Chrome", "Application")))


def test_prefer_installed_chrome_over_chromium_launcher(monkeypatch):
    # Ubuntu may have a Chromium launcher even without a usable snap.
    paths = {"chromium": "/snap/bin/chromium", "google-chrome": "/usr/bin/google-chrome"}
    monkeypatch.setattr(shutil, "which", paths.get)
    assert browser_executable() == paths["google-chrome"]


@pytest.mark.parametrize("width", [390, 1440])
def test_header_in_chromium(client, tmp_path, width):
    chrome = browser_executable()
    if not chrome:
        pytest.skip("Chrome or Chromium required for layout checks")
    page = client.get("/performance").text
    header = re.search(r"<header.*?</header>", page, re.S)[0]
    css = (Path(client.application.static_folder) / "css/sentineliq.css").read_text()
    html = tmp_path / "header.html"
    html.write_text(f"""<!doctype html><style>{css}
    i[data-lucide] {{display:inline-block;width:24px;height:24px}}</style>
    <div class="app-shell"><div class="main-area">{header}</div></div>
    <script>
    const menu = document.querySelector('.mobile-menu-btn');
    const signOut = document.querySelector('form button').getBoundingClientRect();
    document.title = [innerWidth, menu.offsetWidth > 0, signOut.right <= innerWidth,
                      signOut.left >= 0, signOut.width > 0].join(',');
    </script>""", encoding="utf-8")
    frame = markup.escape(html.read_text(encoding="utf-8"))
    html.write_text(f'<iframe width="{width}" height="600" srcdoc="{frame}" '
                    'onload="document.title=this.contentDocument.title"></iframe>', encoding="utf-8")
    result = subprocess.run([chrome, "--headless", "--disable-gpu", "--no-first-run",
                             f"--user-data-dir={tmp_path / 'profile'}", "--window-size=1600,850",
                             "--dump-dom", html.as_uri()], capture_output=True, timeout=30, check=True)
    title = re.search(rb"<title>(.*?)</title>", result.stdout)[1].decode()
    assert title == f"{width},{str(width == 390).lower()},true,true,true"
