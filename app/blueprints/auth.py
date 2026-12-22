"""Authentication blueprint (Flask-Login with Admin and Analyst roles)."""

from urllib.parse import urlparse

from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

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
