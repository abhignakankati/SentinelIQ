"""Authentication boundaries across local and Firebase accounts."""
import os
import re
import secrets
from unittest.mock import Mock

import pytest

from app.app import create_app
from app.models import User


@pytest.fixture
def app(monkeypatch):
    for name in ("ADMIN", "ANALYST"):
        monkeypatch.setenv(f"SENTINELIQ_{name}_PASSWORD", secrets.token_urlsafe())
    return create_app({"TESTING": True, "LOCAL_REGISTRATION": True,
                       "REGISTRATION_CODE": None, "FIREBASE_WEB_API_KEY": None})


def submit(client, route, **fields):
    token = re.search(r'name="csrf_token" value="([^"]+)"', client.get(route).text)[1]
    return client.post(route, data={"csrf_token": token, **fields})


def account(client, password, **extra):
    return submit(client, "/register", username="River", password=password, confirm=password, **extra)


def test_password_boundary_and_recovery_link(app):
    c = app.test_client()
    assert "Forgot password?" in c.get("/login").text
    assert 'minlength="8"' in c.get("/register").text
    assert account(c, "a" * 7).status_code == 400
    password = secrets.token_hex(4)
    assert account(c, password).status_code == 302
    assert submit(c, "/login", username="river", password=password).location == "/"


@pytest.fixture
def firebase(app, monkeypatch):
    from app.services import firebase_auth
    app.config["FIREBASE_WEB_API_KEY"] = "test"
    calls = Mock()
    monkeypatch.setattr(firebase_auth, "_request", calls)
    return calls


def test_firebase_signup_login_and_reset(app, firebase):
    c = app.test_client()
    pw = secrets.token_hex(4)
    email = "river@example.org"
    firebase.side_effect = [{"localId": "uid1", "idToken": "signup-token"}, {}]
    assert account(c, pw, email=email, role="Admin").status_code == 302
    assert firebase.call_args_list[1].kwargs["requestType"] == "VERIFY_EMAIL"
    with app.app_context():
        u = User.query.filter_by(username="River").one()
        assert u.role == "Analyst" and not u.check_password(pw)
        assert u.private_workspace is not None
    firebase.side_effect = [{}]
    assert submit(c, "/forgot-password", username="river").status_code == 200
    firebase.assert_called_with("sendOobCode", requestType="PASSWORD_RESET", email=email)
    for uid, verified, expected in [("other", True, 401), ("uid1", False, 403), ("uid1", True, 302)]:
        firebase.side_effect = [{"localId": uid, "idToken": "auth-token"},
                                {"users": [{"localId": uid, "emailVerified": verified, "email": email}]}, {}]
        r = submit(c, "/login", username="River", password=pw)
        assert r.status_code == expected
        assert "auth-token" not in r.text
    assert c.get("/").status_code == 200


def test_recovery_privacy_and_throttling(app, firebase):
    c = app.test_client()
    assert c.post("/forgot-password").status_code == 400
    messages = [submit(c, "/forgot-password", username=name).text for name in ("admin", "unknown")]
    assert messages[0] == messages[1]
    firebase.assert_not_called()
    for _ in range(3):
        assert submit(c, "/forgot-password", username="unknown").status_code == 200
    assert submit(c, "/forgot-password", username="unknown").status_code == 429


def test_firebase_unavailable_does_not_create_local_user(app, firebase):
    from app.services.firebase_auth import FirebaseError
    firebase.side_effect = FirebaseError("UNAVAILABLE")
    c = app.test_client()
    assert account(c, secrets.token_urlsafe(), email="river@example.org").status_code == 503
    with app.app_context():
        assert User.query.filter_by(username="River").first() is None


def test_local_operator_recovery(app):
    new = secrets.token_hex(4)
    result = app.test_cli_runner().invoke(args=["auth", "reset-local-password", "admin"],
                                          input=f"{new}\n{new}\n")
    assert result.exit_code == 0 and new not in result.output
    assert submit(app.test_client(), "/login", username="admin", password=new).status_code == 302


def test_firebase_email_login_and_no_local_fallback(app, firebase):
    email = "river@example.org"
    password = secrets.token_urlsafe()
    c = app.test_client()
    firebase.side_effect = [{"localId": "uid1", "idToken": "signup-token"}, {}]
    assert account(c, password, email=email).status_code == 302
    app.config["FIREBASE_WEB_API_KEY"] = None
    firebase.side_effect = None
    with app.app_context():
        assert User.query.filter_by(username="River").one().password_hash == ""
    from app.services.firebase_auth import FirebaseError
    firebase.side_effect = FirebaseError("UNAVAILABLE")
    assert submit(c, "/login", username=email, password=password).status_code == 503
    app.config["FIREBASE_WEB_API_KEY"] = "test"
    firebase.side_effect = [{"localId": "uid1", "idToken": "login-token"},
                            {"users": [{"localId": "uid1", "emailVerified": True, "email": email}]}]
    assert submit(c, "/login", username=email, password=password).location == "/"


@pytest.mark.parametrize("invitation", [None, "", "   "])
def test_optional_invitation(app, firebase, invitation):
    app.config["REGISTRATION_CODE"] = secrets.token_urlsafe()
    c = app.test_client()
    form = c.get("/register").text
    assert "Invitation code (optional)" in form
    assert "required" not in re.search(r'<input[^>]*name="invitation"[^>]*>', form)[0]
    firebase.side_effect = [{"localId": "uid", "idToken": "token"}, {}]
    fields = {} if invitation is None else {"invitation": invitation}
    assert account(c, secrets.token_hex(4), email="river@example.org", **fields).status_code == 302
    with app.app_context():
        assert User.query.filter_by(username="River").one().private_workspace is not None


def test_wrong_invitation_does_not_register(app, firebase):
    app.config["REGISTRATION_CODE"] = secrets.token_urlsafe()
    c = app.test_client()
    response = account(c, secrets.token_hex(4), email="river@example.org", invitation="incorrect")
    assert response.status_code == 403
    assert b"leave it blank" in response.data
    firebase.assert_not_called()


def test_workspace_boundaries(app, firebase, monkeypatch):
    from app.extensions import db
    from app.models import Alert, Prediction, Upload

    code = secrets.token_urlsafe()
    app.config["REGISTRATION_CODE"] = code
    clients = {}
    ids = {}
    for name, invitation in [("River", ""), ("Brook", ""), ("Team", code)]:
        c = app.test_client()
        password = secrets.token_urlsafe()
        email = name.lower() + "@example.org"
        firebase.side_effect = [{"localId": name, "idToken": "token"}, {},
                                {"localId": name, "idToken": "token"},
                                {"users": [{"localId": name, "emailVerified": True, "email": email}]}]
        r = submit(c, "/register", username=name, password=password, confirm=password,
                   email=email, invitation=invitation, role="Admin", workspace="shared")
        assert r.status_code == 302
        assert submit(c, "/login", username=name, password=password).location == "/"
        with app.app_context():
            user = User.query.filter_by(username=name).one()
            assert user.role == "Analyst"
            upload = Upload(filename=name, source_type="csv", uploaded_by=user.id)
            pred = Prediction(upload=upload, predicted_class="DoS", protocol_type="tcp",
                              service=name, flag="SF", confidence=.99, risk_level="Critical")
            alert = Alert(prediction=pred, predicted_class="DoS", confidence=.99,
                          risk_level="Critical", status="New", notes=name)
            db.session.add(alert)
            db.session.commit()
            ids[name] = alert.id
        clients[name] = c

    admin = app.test_client()
    assert submit(admin, "/login", username="admin", password=os.environ["SENTINELIQ_ADMIN_PASSWORD"]).status_code == 302
    clients["admin"] = admin
    monkeypatch.setattr("app.blueprints.api.export_alerts_pdf",
                        lambda alerts, **kwargs: ",".join(a.notes for a in alerts).encode())
    for name, client in clients.items():
        own = "Team" if name == "admin" else name
        assert client.get("/").status_code == 200
        with client.session_transaction() as session:
            headers = {"X-CSRFToken": session["_csrf"]}
        for query in ("", "?include_simulation=1"):
            assert client.get("/api/overview" + query).json["kpis"]["total_records"] == 1
            assert client.get("/api/analytics" + query).json["by_service"] == [{"label": own, "count": 1}]
            assert client.get("/api/alerts" + query).json["total"] == 1
            assert client.get("/api/alerts/export/pdf" + query).text == own
            assert len(client.get("/api/alerts/export/csv" + query).text.splitlines()) == 2
        assert client.get(f"/api/alerts/{ids[own]}").status_code == 200
        for other, ident in ids.items():
            if other == own:
                continue
            assert client.get(f"/alerts/{ident}").status_code == 404
            assert client.get(f"/api/alerts/{ident}").status_code == 404
            assert client.patch(f"/api/alerts/{ident}", json={"notes": "x"}, headers=headers).status_code == 404
            assert client.post("/api/alerts/bulk", headers=headers, json={
                "alert_ids": [ids[own], ident], "status": "Resolved"}).status_code == 400
            if name == "admin":
                assert client.delete(f"/api/alerts/{ident}", headers=headers).status_code == 404
        assert client.get(f"/api/alerts/{ids[own]}").json["alert"]["status"] == "New"
