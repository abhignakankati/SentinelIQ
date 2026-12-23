"""SentinelIQ Flask application factory and entry point."""

import os
import secrets
import sys
from pathlib import Path

from flask import Flask, jsonify, redirect, render_template, request, url_for

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app.blueprints.api import api_bp
from app.blueprints.auth import auth_bp
from app.blueprints.pages import pages_bp
from app.extensions import db, login_manager
from app.models import User
from app.security import init_security, local_secret
from app.services.ml_service import ModelNotTrained


def seed_default_users() -> dict[str, str]:
    """Create default Admin and Analyst accounts if the users table is empty."""
    if User.query.first() is not None:
        return {}
    generated = {}

    def initial_password(role: str) -> str:
        configured = os.environ.get(f"SENTINELIQ_{role.upper()}_PASSWORD")
        if configured:
            return configured
        password = secrets.token_urlsafe(24)
        generated[role] = password
        return password

    admin_password = initial_password("admin")
    analyst_password = initial_password("analyst")

    admin = User(username="admin", full_name="SOC Administrator", role="Admin")
    admin.set_password(admin_password)

    analyst = User(username="analyst", full_name="Tier-1 Analyst", role="Analyst")
    analyst.set_password(analyst_password)

    db.session.add_all([admin, analyst])
    db.session.commit()
    for role, password in generated.items():
        print(f"Initial local password for {role}: {password}", file=sys.stderr)
    return generated


def create_app(test_config: dict | None = None) -> Flask:
    """Create and configure the SentinelIQ Flask application."""
    instance = BASE_DIR / "instance"
    flask_app = Flask(__name__, instance_path=str(instance))
    default_db_path = instance / "sentineliq.db"
    flask_app.config.from_mapping(
        SECRET_KEY=os.environ.get("SENTINELIQ_SECRET_KEY"),
        SQLALCHEMY_DATABASE_URI=os.environ.get("DATABASE_URL"),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        MAX_CONTENT_LENGTH=6 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SENTINELIQ_SECURE_COOKIES") == "1",
        FIREBASE_WEB_API_KEY=os.environ.get("FIREBASE_WEB_API_KEY"),
        LOCAL_REGISTRATION=os.environ.get("SENTINELIQ_LOCAL_REGISTRATION") == "1",
        REGISTRATION_CODE=os.environ.get("SENTINELIQ_REGISTRATION_CODE"),
        DEMO=os.environ.get("SENTINELIQ_DEMO") == "1",
    )
    config = flask_app.config
    if test_config and test_config.get("TESTING"):
        config["FIREBASE_WEB_API_KEY"] = None
    config.update(test_config or {})
    if flask_app.testing:
        config["SQLALCHEMY_DATABASE_URI"] = (test_config or {}).get(
            "SQLALCHEMY_DATABASE_URI", "sqlite:///:memory:"
        )
    if not config["SQLALCHEMY_DATABASE_URI"]:
        instance.mkdir(mode=0o700, parents=True, exist_ok=True)
        config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{default_db_path.as_posix()}"
    if not config["SECRET_KEY"]:
        ephemeral = flask_app.testing or config["SQLALCHEMY_DATABASE_URI"] == "sqlite:///:memory:"
        config["SECRET_KEY"] = secrets.token_hex(32) if ephemeral else local_secret(instance)

    init_security(flask_app)
    db.init_app(flask_app)
    login_manager.init_app(flask_app)

    @login_manager.user_loader
    def load_user(user_id: str):
        return db.session.get(User, int(user_id))

    @login_manager.unauthorized_handler
    def unauthorized():
        if request.path.startswith("/api/"):
            return jsonify({"error": "Authentication required."}), 401
        return redirect(url_for("auth.login", next=request.path))

    messages = {
        403: ("Access denied", "Your account does not have permission for this action."),
        404: ("Page not found", "Check the address or return to the dashboard."),
        413: ("Upload too large", "Choose a CSV file of 5 MB or less and try again."),
        500: ("Something went wrong", "We could not complete your request. Please try again."),
        503: ("Model not trained", "Run python train_model.py in the project folder before analyzing records."),
    }

    def error_response(error):
        code = 503 if isinstance(error, ModelNotTrained) else error.code
        title, message = messages[code]
        if request.path.startswith("/api/"):
            return jsonify(error=f"{title}. {message}"), code
        return render_template("error.html", code=code, title=title, message=message), code

    for code in (403, 404, 413, 500):
        flask_app.register_error_handler(code, error_response)
    flask_app.register_error_handler(ModelNotTrained, error_response)

    flask_app.register_blueprint(auth_bp)
    flask_app.register_blueprint(pages_bp)
    flask_app.register_blueprint(api_bp)

    with flask_app.app_context():
        db.create_all()
        if not flask_app.config.get("SKIP_DEFAULT_SEED"):
            generated = seed_default_users()
            if config["DEMO"]:
                flask_app.extensions["demo_accounts"] = generated

    return flask_app


if __name__ == "__main__":
    app = create_app()
    debug_enabled = os.environ.get("FLASK_DEBUG", "0") == "1"
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=debug_enabled, use_reloader=False)
