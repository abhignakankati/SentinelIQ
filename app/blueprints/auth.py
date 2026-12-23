"""Authentication blueprint (Flask-Login with Admin and Analyst roles)."""

import re
import secrets
from urllib.parse import urlparse

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import User

auth_bp = Blueprint("auth", __name__)


def _is_safe_next_url(target: str) -> bool:
    if not target:
        return False
    parsed = urlparse(target)
    return not parsed.scheme and not parsed.netloc and target.startswith("/")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("pages.overview"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        if not username or not password:
            flash("Please enter both username and password.", "error")
            return render_template("login.html", username=username), 400

        limiter = current_app.extensions["login_limiter"]
        address = request.remote_addr
        retry = limiter.reserve(address)
        if retry:
            flash(f"Too many sign-in attempts. Try again in {retry} seconds.", "error")
            return render_template("login.html", username=username), 429, {"Retry-After": str(retry)}

        user = User.query.filter_by(username=username).first()
        if user is None or not user.check_password(password):
            flash("Invalid username or password.", "error")
            return render_template("login.html", username=username), 401

        limiter.reset(address)
        session.clear()
        login_user(user)
        next_url = request.args.get("next", "")
        if _is_safe_next_url(next_url):
            return redirect(next_url)
        return redirect(url_for("pages.overview"))

    return render_template("login.html", demo_accounts=current_app.extensions.get("demo_accounts"))


@auth_bp.post("/logout")
@login_required
def logout():
    logout_user()
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


def _registration_enabled():
    config = current_app.config
    return bool(config["REGISTRATION_CODE"]) or (
        config["LOCAL_REGISTRATION"] and request.remote_addr in {"127.0.0.1", "::1"}
    )


@auth_bp.context_processor
def registration_options():
    return {"can_register": _registration_enabled()}


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("pages.overview"))
    if not _registration_enabled():
        abort(404)
    code = current_app.config["REGISTRATION_CODE"]
    username = request.form.get("username", "").strip()

    def form(message=None, status=200):
        if message:
            flash(message, "error")
        return render_template("login.html", registering=True, username=username,
                               invite_required=bool(code)), status

    if request.method == "GET":
        return form()
    retry = current_app.extensions["registration_limiter"].reserve(request.remote_addr)
    if retry:
        return (*form(f"Too many attempts. Try again in {retry} seconds.", 429),
                {"Retry-After": str(retry)})
    if code and not secrets.compare_digest(code.encode(), request.form.get("invitation", "").encode()):
        return form("Enter a valid workspace invitation code.", 403)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{2,63}", username):
        return form("Use 3 to 64 letters, numbers, dots, underscores or hyphens. Start with a letter or number.", 400)
    password = request.form.get("password", "")
    if not 12 <= len(password) <= 128 or not password.strip():
        return form("Choose a password with 12 to 128 characters.", 400)
    if password != request.form.get("confirm"):
        return form("The passwords do not match.", 400)
    taken = "That username is taken. Choose another or sign in."
    if User.query.filter(db.func.lower(User.username) == username.lower()).first():
        return form(taken, 409)
    user = User(username=username, full_name=username, role="Analyst")
    user.set_password(password)
    db.session.add(user)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return form(taken, 409)
    flash("Account created. Sign in with your new username and password.", "info")
    return redirect(url_for("auth.login"))
