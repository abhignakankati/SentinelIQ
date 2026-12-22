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
