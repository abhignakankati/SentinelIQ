"""Overview integration checks for offline assets, data scope and accessibility."""
import re
import secrets
from html.parser import HTMLParser

import pytest

from app.app import create_app
from app.models import User


class Resources(HTMLParser):
    def __init__(self):
        super().__init__()
        self.assets = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script":
            assert "src" in attrs
            self.assets.append(attrs["src"])
        if tag == "link":
            self.assets.append(attrs["href"])
        assert "style" not in attrs and not any(k.startswith("on") for k in attrs)


@pytest.fixture
def client(monkeypatch):
    for role in ("ADMIN", "ANALYST"):
        monkeypatch.setenv(f"SENTINELIQ_{role}_PASSWORD", secrets.token_urlsafe())
    app = create_app({"TESTING": True})
    c = app.test_client()
    with app.app_context(), c.session_transaction() as session:
        session["_user_id"] = str(User.query.filter_by(role="Analyst").one().id)
    return c


def test_overview_local_assets(client):
    page = client.get("/")
    assert page.status_code == 200
    assert "script-src 'self';" in page.headers["Content-Security-Policy"]
    parser = Resources()
    parser.feed(page.text)
    assert "/static/js/overview.js" in parser.assets
    assert "/static/favicon.svg" in parser.assets
    for path in parser.assets + ["/static/vendor/inter.woff2", "/static/vendor/jetbrains-mono.woff2"]:
        assert path.startswith("/static/") and client.get(path).status_code == 200
    assert 'aria-describedby="points"' in page.text
    assert 'role="alert"' in page.text


def test_overview_risk_and_queue_scope(client):
    with client.session_transaction() as session:
        token = session["_csrf"] = secrets.token_urlsafe()
    assert client.post("/api/simulation/next", json={"sample_index": 0},
                       headers={"X-CSRFToken": token}).status_code == 200
    for query, records in [("", 0), ("?include_simulation=1", 1)]:
        data = client.get("/api/overview" + query).json
        assert data["kpis"]["total_records"] == records
        assert data["risk_distribution"] == client.get("/api/analytics" + query).json["risk_distribution"]
        assert sum(i["count"] for i in data["risk_distribution"]) == len(data["latest_alerts"])
    page = client.get("/alerts?include_simulation=1")
    assert re.search(r'<input[^>]+id="includeSimulation"[^>]+\bchecked\b', page.text)


def test_workspace_pages_load_offline(client):
    for path in ("/analyze", "/alerts", "/monitor", "/analytics", "/performance", "/about"):
        page = client.get(path)
        assert page.status_code == 200
        parser = Resources()
        parser.feed(page.text)
        assert "'unsafe-inline'" not in page.headers["Content-Security-Policy"]
        assert parser.assets and all(url.startswith("/static/") for url in parser.assets)
        for url in parser.assets:
            assert client.get(url).status_code == 200


def test_sample_download_matches_form(client):
    from ml.preprocess import FEATURE_COLUMNS
    import csv
    import io

    html = client.get("/analyze").text
    assert html.count("<fieldset>") == 4
    assert html.count("data-preset=") == 3
    for name in FEATURE_COLUMNS:
        assert html.count(f'id="f_{name}"') == 1
    response = client.get("/analyze/sample.csv")
    assert response.status_code == 200
    assert "attachment" in response.headers["Content-Disposition"]
    rows = list(csv.reader(io.StringIO(response.text)))
    assert rows[0] == FEATURE_COLUMNS and len(rows) > 1


def test_detail_does_not_offer_inactive_queue_filter(client):
    from ml.domain import PRESET_EXAMPLES
    with client.session_transaction() as session:
        token = session["_csrf"] = secrets.token_urlsafe()
    record = PRESET_EXAMPLES["dos_syn_flood"]["data"]
    result = client.post("/api/analyze/manual", json=record, headers={"X-CSRFToken": token})
    detail = client.get("/alerts/" + str(result.json["alert_id"]))
    assert detail.status_code == 200
    assert "Include simulation" not in detail.text
    assert 'id="triage"' in detail.text
    Resources().feed(detail.text)


def test_format_time_supports_offsets_and_sqlite_utc():
    from pathlib import Path
    import shutil
    import subprocess

    if not shutil.which("node"):
        pytest.skip("Node is needed to run browser date helpers")
    helpers = Path(__file__).resolve().parents[1] / "app/static/js/sentineliq.js"
    check = """
    global.window = global;
    global.localStorage = {getItem: () => null};
    global.document = {documentElement:{setAttribute(){}},getElementById:()=>null};
    require(process.argv[1]);
    const time = SentinelIQ.formatTime;
    const utc = time("2026-01-01T09:00:00");
    if (utc !== time("2026-01-01T10:00:00+01:00") || utc !== time("2026-01-01T09:00:00Z")) process.exit(1);
    """
    subprocess.run(["node", "-e", check, str(helpers)], check=True)
