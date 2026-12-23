"""Security regressions using real Flask sessions and temporary databases."""
import io
import os
import re
import secrets
import subprocess
import sys
from pathlib import Path

import pytest

from app.app import create_app
from app.extensions import db
from app.models import User


@pytest.fixture
def app(monkeypatch):
    monkeypatch.delenv("SENTINELIQ_LOCAL_REGISTRATION", raising=False)
    monkeypatch.delenv("SENTINELIQ_REGISTRATION_CODE", raising=False)
    monkeypatch.delenv("SENTINELIQ_DEMO", raising=False)
    for role in ("ADMIN", "ANALYST"):
        monkeypatch.setenv(f"SENTINELIQ_{role}_PASSWORD", secrets.token_urlsafe())
    return create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:"})


def token(page):
    return re.search(r'name="csrf_token" value="([^"]+)"', page.text)[1]


def sign_in(client):
    csrf = token(client.get("/login"))
    data = {"username": "analyst", "password": os.environ["SENTINELIQ_ANALYST_PASSWORD"],
            "csrf_token": csrf}
    assert client.post("/login", data=data).status_code == 302
    return csrf


def test_csrf_forms_fetch_and_rotation(app):
    c = app.test_client()
    credentials = {"username": "analyst", "password": os.environ["SENTINELIQ_ANALYST_PASSWORD"]}
    assert c.post("/login", data=credentials).status_code == 400
    other = token(app.test_client().get("/login"))
    assert c.post("/login", data=dict(credentials, csrf_token=other)).status_code == 400
    old = sign_in(c)
    page = c.get("/analyze")
    current = token(page)
    assert current != old
    assert f'name="csrf-token" content="{current}"' in page.text
    assert "X-CSRFToken" in c.get("/static/js/sentineliq.js").text
    for method, url in [("POST", "analyze/manual"), ("POST", "analyze/csv"),
                        ("POST", "simulation/next"), ("PATCH", "alerts/1"),
                        ("DELETE", "alerts/1"), ("POST", "alerts/bulk")]:
        for invalid in ("", old, other, "ü"):
            r = c.open("/api/" + url, method=method, headers={"X-CSRFToken": invalid})
            assert r.status_code == 400 and r.json["error"]
    headers = {"X-CSRFToken": current}
    assert c.post("/api/simulation/next", json={"sample_index": 0}, headers=headers).status_code == 200
    sample = Path(__file__).resolve().parents[1] / "sample_data/demo_attacks.csv"
    data = {"file": (io.BytesIO(sample.read_bytes()), sample.name)}
    assert c.post("/api/analyze/csv", data=data, headers=headers).status_code == 200
    aid = c.get("/api/alerts").json["items"][0]["id"]
    url = f"/api/alerts/{aid}"
    assert c.patch(url, json={"status": "Resolved"}, headers=headers).status_code == 200
    assert c.delete(url, headers=headers).status_code == 403
    assert c.post("/logout").status_code == 400
    assert c.post("/logout", data={"csrf_token": current}).status_code == 302
    assert c.get("/api/overview").status_code == 401
    assert token(c.get("/login")) != current


def test_logout_is_post_only(app):
    assert app.test_client().get("/logout").status_code == 405


def test_headers_and_https_cookie(app):
    c = app.test_client()
    page = c.get("/login", base_url="https://localhost")
    headers = page.headers
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert headers["Referrer-Policy"] == "no-referrer"
    assert "no-store" in headers["Cache-Control"]
    for flag in ("HttpOnly", "SameSite=Lax", "Secure"):
        assert flag in headers["Set-Cookie"]
    assert "Strict-Transport-Security" in headers
    assert "Strict-Transport-Security" not in c.get("/login").headers


def test_rate_limit_and_recovery(app, monkeypatch):
    c = app.test_client()
    data = {"username": "analyst", "password": "invalid", "csrf_token": token(c.get("/login"))}
    for _ in range(5):
        assert c.post("/login", data=data).status_code == 401
    blocked = c.post("/login", data=data)
    assert blocked.status_code == 429 and 0 < int(blocked.headers["Retry-After"]) <= 60
    assert c.post("/login", data=data, headers={"X-Forwarded-For": "192.0.2.1"}).status_code == 429
    assert c.post("/login", data=data, environ_overrides={"REMOTE_ADDR": "192.0.2.2"}).status_code == 401
    import time
    later = time.monotonic() + 61
    monkeypatch.setattr(time, "monotonic", lambda: later)
    sign_in(c)


def test_import_and_testing_ignore_real_database(tmp_path, monkeypatch):
    target = tmp_path / "must-not-exist.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{target.as_posix()}")
    subprocess.run([sys.executable, "-c", "import app.app"], check=True)
    assert not target.exists()
    test_app = create_app({"TESTING": True, "SKIP_DEFAULT_SEED": True})
    with test_app.app_context():
        assert db.engine.url.database == ":memory:"
    assert not target.exists()


def test_persistent_local_key_and_env_override(tmp_path, monkeypatch):
    monkeypatch.delenv("SENTINELIQ_SECRET_KEY", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setattr("app.app.BASE_DIR", tmp_path)
    config = {"SKIP_DEFAULT_SEED": True}
    first = create_app(config)
    assert len(first.secret_key) >= 32
    assert (tmp_path / "instance/secret_key").read_text().strip() == first.secret_key
    assert create_app(config).secret_key == first.secret_key
    override = secrets.token_hex(32)
    monkeypatch.setenv("SENTINELIQ_SECRET_KEY", override)
    assert create_app(config).secret_key == override


def test_first_run_passwords_only_once(tmp_path, monkeypatch, capsys):
    for role in ("ADMIN", "ANALYST"):
        monkeypatch.delenv(f"SENTINELIQ_{role}_PASSWORD", raising=False)
    monkeypatch.delenv("SENTINELIQ_DEMO", raising=False)
    config = {"TESTING": True, "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path.as_posix()}/local.db"}
    first = create_app(config)
    printed = re.findall(r"Initial local password for (\w+): (\S+)", capsys.readouterr().err)
    assert len(printed) == 2 and printed[0][1] != printed[1][1]
    page = first.test_client().get("/login").text
    with first.app_context():
        for username, password in printed:
            assert password not in page
            assert User.query.filter_by(username=username).one().check_password(password)
    create_app(config)
    assert "Initial local password" not in capsys.readouterr().err


def test_demo_mode_only_shows_generated_credentials(monkeypatch, capsys):
    monkeypatch.setenv("SENTINELIQ_DEMO", "1")
    admin = secrets.token_urlsafe()
    monkeypatch.setenv("SENTINELIQ_ADMIN_PASSWORD", admin)
    monkeypatch.delenv("SENTINELIQ_ANALYST_PASSWORD", raising=False)
    demo = create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:"})
    generated = re.search(r"password for analyst: (\S+)", capsys.readouterr().err)[1]
    page = demo.test_client().get("/login").text
    assert generated in page and admin not in page


@pytest.mark.parametrize("role", ["admin", "analyst"])
def test_expired_session_on_write_requests_reauthentication(app, role):
    client = app.test_client()
    response = client.post("/login", data={
        "username": role, "password": os.environ[f"SENTINELIQ_{role.upper()}_PASSWORD"],
        "csrf_token": token(client.get("/login")),
    })
    assert response.status_code == 302
    stale = token(client.get("/analyze"))
    client.delete_cookie(app.config["SESSION_COOKIE_NAME"])
    response = client.post("/api/analyze/manual", json={}, headers={"X-CSRFToken": stale})
    assert response.status_code == 401
    assert response.json["error"]
    assert client.get("/api/overview").status_code == 401
    assert client.get("/alerts").location.startswith("/login")


def test_signup_disabled_without_configuration(app):
    c = app.test_client()
    assert "/register" not in c.get("/login").text
    assert c.get("/register").status_code == 404


def test_register_local_analyst(app):
    app.config["LOCAL_REGISTRATION"] = True
    c = app.test_client()
    assert "/register" in c.get("/login").text
    password = secrets.token_urlsafe()
    data = dict(username="New.User", password=password, confirm=password, role="Admin")
    assert c.post("/register", data=data).status_code == 400
    data["csrf_token"] = token(c.get("/register"))
    assert c.post("/register", data=data, environ_overrides={"REMOTE_ADDR": "192.0.2.5"}).status_code == 404
    assert c.post("/register", data=dict(data, password="short", confirm="short")).status_code == 400
    assert c.post("/register", data=dict(data, confirm="wrong")).status_code == 400
    assert c.post("/register", data=dict(data, username="bad name")).status_code == 400
    assert c.post("/register", data=data).location == "/login"
    with app.app_context():
        user = User.query.filter_by(username="New.User").one()
        assert user.role == "Analyst" and user.check_password(password)
        assert password != user.password_hash
    duplicate = c.post("/register", data=dict(data, username="new.user"))
    assert duplicate.status_code == 409 and password not in duplicate.text
    assert c.post("/login", data=data).location == "/"
    assert c.get("/register").location == "/"


def test_invite_required_and_rate_limited(app):
    invite = secrets.token_urlsafe()
    app.config.update(REGISTRATION_CODE=invite, LOCAL_REGISTRATION=True)
    c = app.test_client()
    password = secrets.token_urlsafe()
    data = dict(username="invited", password=password, confirm=password, csrf_token=token(c.get("/register")))
    for _ in range(5):
        response = c.post("/register", data=data)
        assert response.status_code == 403 and invite not in response.text
    assert c.post("/register", data=data).status_code == 429
    remote = {"REMOTE_ADDR": "192.0.2.5"}
    assert c.post("/register", data=dict(data, invitation=invite), environ_overrides=remote).status_code == 302
