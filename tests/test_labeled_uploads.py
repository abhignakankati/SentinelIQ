"""Uploads with supplied labels must stay separate from model predictions."""
import io
import secrets

import pytest

from app.app import create_app
from app.models import Alert, Prediction, Upload, User

IP = ("ip_address,abuse_confidence_score,country_code,last_reported_at,country_name,continent,"
      "reported_date,reported_year,reported_month,reported_day,reported_hour,reported_weekday,"
      "label,risk_level,severity,time_zone_attack\n")
REPORT = '2001:db8::1,89,XX,2026-01-01 00:00:00+00:00,"Test, Region",Other,2026-01-01,2026,1,1,0,Thursday,Malicious,High,3,Night\n'
FLOW = ("timestamp,src_ip,dst_ip,src_port,dst_port,protocol,bytes_sent,bytes_received,"
        "user_agent,url,is_internal_traffic,label,attack_type\n")
EVENT = '2026-01-01 12:00:00,192.0.2.1,192.0.2.2,1234,80,TCP,100,40,"agent, test",,False,0,benign\n'


@pytest.fixture
def upload(monkeypatch):
    for role in ("ADMIN", "ANALYST"):
        monkeypatch.setenv(f"SENTINELIQ_{role}_PASSWORD", secrets.token_urlsafe())
    app = create_app({"TESTING": True})
    c = app.test_client()
    with app.app_context(), c.session_transaction() as session:
        session["_user_id"] = str(User.query.filter_by(role="Analyst").one().id)
        session["_csrf"] = secrets.token_urlsafe()
        token = session["_csrf"]

    def post(text):
        return c.post("/api/analyze/csv", headers={"X-CSRFToken": token},
                      data={"file": (io.BytesIO(text.encode("utf-8-sig")), "renamed.csv")})

    yield post
    with app.app_context():
        assert Prediction.query.count() == Alert.query.count() == Upload.query.count() == 0


def test_ip_reports(upload):
    response = upload(IP.upper() + REPORT * 10000)
    assert response.status_code == 200
    data = response.json
    assert data["mode"] == "ip_reports" and data["total_records"] == 10000
    assert data["flagged"] == 10000 and data["unique_ips"] == 1
    assert data["rows"][0][2] == "Test, Region"


def test_traffic_labels(upload):
    response = upload(FLOW + EVENT * 9999 + EVENT.replace("0,benign", "1,port-scan"))
    assert response.status_code == 200
    data = response.json
    assert data["mode"] == "traffic" and data["flagged"] == 1
    assert data["groups"]["Attack type"] == {"benign": 9999, "port-scan": 1}
    assert "agent, test" not in response.text


@pytest.mark.parametrize("text,message", [
    (FLOW + EVENT * 10001, "10,000"),
    (IP + REPORT.replace(",89,", ",101,"), "abuse_confidence_score"),
    (FLOW + EVENT.replace("0,benign", "1,benign"), "label"),
    (FLOW + EVENT.replace("192.0.2.1", "invalid"), "src_ip"),
    (FLOW + EVENT.replace(",80,", ",90000,"), "dst_port"),
    (IP + REPORT.strip() + ",extra", "columns"),
    (FLOW.replace(",attack_type", "") + EVENT, "attack_type"),
    (IP, "0 records"),
])
def test_invalid_labeled_upload(upload, text, message):
    response = upload(text)
    assert response.status_code == 400
    assert message in response.json["error"]
