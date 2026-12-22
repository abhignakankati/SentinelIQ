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
from app.services.ml_service import ModelNotTrained


def seed_default_users() -> None:
    """Create default Admin and Analyst accounts if the users table is empty."""
    if User.query.count() > 0:
        return
    def initial_password(role: str) -> str:
        configured = os.environ.get(f"SENTINELIQ_{role.upper()}_PASSWORD")
        if configured:
            return configured
        password = secrets.token_urlsafe(24)
        print(f"Initial local password for {role}: {password}", file=sys.stderr)
        return password

    admin_password = initial_password("admin")
    analyst_password = initial_password("analyst")

    admin = User(username="admin", full_name="SOC Administrator", role="Admin")
    admin.set_password(admin_password)

    analyst = User(username="analyst", full_name="Tier-1 Analyst", role="Analyst")
    analyst.set_password(analyst_password)

    db.session.add_all([admin, analyst])
    db.session.commit()


def create_app(test_config: dict | None = None) -> Flask:
    """Create and configure the SentinelIQ Flask application."""
    flask_app = Flask(__name__, template_folder="templates", static_folder="static")

    default_db_path = BASE_DIR / "instance" / "sentineliq.db"
    default_db_path.parent.mkdir(parents=True, exist_ok=True)

    flask_app.config.from_mapping(
        SECRET_KEY=os.environ.get("SENTINELIQ_SECRET_KEY") or secrets.token_hex(32),
        SQLALCHEMY_DATABASE_URI=os.environ.get("DATABASE_URL", f"sqlite:///{default_db_path.as_posix()}"),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        MAX_CONTENT_LENGTH=6 * 1024 * 1024,
    )
    if test_config:
        flask_app.config.update(test_config)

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
            seed_default_users()

    return flask_app


app = create_app()


if __name__ == "__main__":
    debug_enabled = os.environ.get("FLASK_DEBUG", "0") == "1"
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=debug_enabled, use_reloader=False)
