"""Integration tests for login, RBAC, pages, analysis APIs, triage workflow, and exports."""

import io
import os
import re
import secrets
import pandas as pd
import pytest

from app.app import create_app
from ml.domain import PRESET_EXAMPLES
from ml.preprocess import FEATURE_COLUMNS


@pytest.fixture
def client(tmp_path, monkeypatch):
    for role in ("ADMIN", "ANALYST"):
        monkeypatch.setenv(f"SENTINELIQ_{role}_PASSWORD", secrets.token_urlsafe(24))
    db_file = tmp_path / "test_sentineliq.db"
    test_app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file.as_posix()}",
    })
    assert test_app.debug is False
    with test_app.test_client() as test_client:
        yield test_client


def _login(client, username, password):
    client.environ_base.pop("HTTP_X_CSRFTOKEN", None)
    token = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/login").text)[1]
    response = client.post("/login", data={"username": username, "password": password, "csrf_token": token})
    if response.status_code == 302:
        page = client.get("/")
        client.environ_base["HTTP_X_CSRFTOKEN"] = re.search(r'name="csrf-token" content="([^"]+)"', page.text)[1]
    return response


def test_unauthenticated_access_redirects_or_401(client):
    assert client.get("/").status_code == 302
    assert client.get("/alerts").status_code == 302
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/metrics").status_code == 401


def test_invalid_and_valid_login(client):
    bad = _login(client, "admin", "wrong")
    assert bad.status_code == 401

    ok = _login(client, "analyst", os.environ["SENTINELIQ_ANALYST_PASSWORD"])
    assert ok.status_code == 302

    # All main pages render HTTP 200
    for path in ("/", "/analyze", "/monitor", "/alerts", "/analytics", "/performance", "/about"):
        resp = client.get(path)
        assert resp.status_code == 200, f"Page {path} failed"

    # Legacy UI elements must be gone
    overview_html = client.get("/").get_data(as_text=True)
    assert "IEEE" not in overview_html
    assert "First Sample" not in overview_html
    assert "Defense System" not in overview_html


def test_csv_manual_simulation_triage_exports_and_rbac(client):
    _login(client, "analyst", os.environ["SENTINELIQ_ANALYST_PASSWORD"])

    # CSV upload with DoS + Normal
    csv_df = pd.DataFrame([
        PRESET_EXAMPLES["normal_http"]["data"],
        PRESET_EXAMPLES["dos_syn_flood"]["data"],
    ])[FEATURE_COLUMNS]
    csv_bytes = csv_df.to_csv(index=False).encode("utf-8")
    up = client.post("/api/analyze/csv", data={"file": (io.BytesIO(csv_bytes), "demo.csv")}, content_type="multipart/form-data")
    assert up.status_code == 200
    up_data = up.get_json()
    assert up_data["total_records"] == 2
    assert "ground_truth" not in str(up_data["results"])

    # Manual prediction returns SHAP + advice
    man = client.post("/api/analyze/manual", json=PRESET_EXAMPLES["dos_syn_flood"]["data"])
    assert man.status_code == 200
    man_data = man.get_json()
    assert len(man_data["shap_explanation"]) == 5
    assert man_data["alert_id"] is not None
    alert_id = man_data["alert_id"]

    # Simulation replay returns ground truth only in simulation mode
    sim = client.post("/api/simulation/next", json={"sample_index": 0})
    assert sim.status_code == 200
    sim_data = sim.get_json()
    assert sim_data["mode"] == "simulation"
    assert "ground_truth" in sim_data

    # Alert detail & status/note update
    detail = client.get(f"/api/alerts/{alert_id}")
    assert detail.status_code == 200
    upd = client.patch(f"/api/alerts/{alert_id}", json={"status": "Investigating", "notes": "Checked firewall logs"})
    assert upd.status_code == 200
    assert upd.get_json()["alert"]["status"] == "Investigating"

    # Bulk update
    alerts_list = client.get("/api/alerts").get_json()["items"]
    ids = [a["id"] for a in alerts_list]
    bulk = client.post("/api/alerts/bulk", json={"alert_ids": ids, "status": "Resolved"})
    assert bulk.status_code == 200

    # Exports return valid CSV and PDF bytes
    csv_exp = client.get("/api/alerts/export/csv")
    assert csv_exp.status_code == 200
    assert "Alert ID" in csv_exp.get_data(as_text=True)

    pdf_exp = client.get("/api/alerts/export/pdf")
    assert pdf_exp.status_code == 200
    assert pdf_exp.data.startswith(b"%PDF")

    # Analyst cannot delete alerts (RBAC 403)
    assert client.delete(f"/api/alerts/{alert_id}").status_code == 403

    # Admin CAN delete alerts
    client.post("/logout")
    _login(client, "admin", os.environ["SENTINELIQ_ADMIN_PASSWORD"])
    assert client.delete(f"/api/alerts/{alert_id}").status_code == 200

def test_login_hides_credentials(client):
    page = client.get("/login").get_data(as_text=True)
    assert "Demo accounts" not in page
    for role in ("ADMIN", "ANALYST"):
        assert os.environ[f"SENTINELIQ_{role}_PASSWORD"] not in page


def test_unconfigured_apps_have_distinct_secrets(monkeypatch):
    monkeypatch.delenv("SENTINELIQ_SECRET_KEY", raising=False)
    config = {"SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:", "SKIP_DEFAULT_SEED": True}
    first, second = create_app(config), create_app(config)
    assert first.secret_key and first.secret_key != second.secret_key
