"""Authentication blueprint (Flask-Login with Admin and Analyst roles)."""

import re
import secrets
from urllib.parse import urlparse

import click
from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import FirebaseIdentity, PrivateWorkspace, User
from app.services import firebase_auth as firebase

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

        user = _find_user(username)
        try:
            valid = user and (firebase.authenticate(user.firebase, password)
                              if user.firebase else user.check_password(password))
        except firebase.FirebaseError as exc:
            if str(exc) == "UNVERIFIED":
                flash("Verify your email before signing in. We sent a new verification link.", "info")
                return render_template("login.html", username=username), 403
            if str(exc) not in {"EMAIL_NOT_FOUND", "INVALID_PASSWORD", "INVALID_LOGIN_CREDENTIALS",
                                "USER_DISABLED", "INVALID_EMAIL"}:
                flash("Sign-in is temporarily unavailable. Please try again later.", "error")
                return render_template("login.html", username=username), 503
            valid = False
        if not valid:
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
    return {"can_register": _registration_enabled(),
            "firebase_enabled": bool(current_app.config.get("FIREBASE_WEB_API_KEY"))}


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("pages.overview"))
    if not _registration_enabled():
        abort(404)
    code = current_app.config["REGISTRATION_CODE"]
    optional = bool(current_app.config.get("FIREBASE_WEB_API_KEY"))
    username = request.form.get("username", "").strip()

    def form(message=None, status=200):
        if message:
            flash(message, "error")
        return render_template("login.html", registering=True, username=username,
                               show_invite=bool(code), optional_invite=optional,
                               email=request.form.get("email", "")), status

    if request.method == "GET":
        return form()
    retry = current_app.extensions["registration_limiter"].reserve(request.remote_addr)
    if retry:
        return (*form(f"Too many attempts. Try again in {retry} seconds.", 429),
                {"Retry-After": str(retry)})
    invitation = request.form.get("invitation", "")
    private = optional and (not code or not invitation.strip())
    if code and not private and not secrets.compare_digest(code.encode(), invitation.encode()):
        if optional:
            return form("Invalid invitation. Check your code or leave it blank for a private workspace.", 403)
        return form("Enter a valid workspace invitation code.", 403)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{2,63}", username):
        return form("Use 3 to 64 letters, numbers, dots, underscores or hyphens. Start with a letter or number.", 400)
    password = request.form.get("password", "")
    if not 8 <= len(password) <= 128 or not password.strip():
        return form("Choose a password with 8 to 128 characters.", 400)
    if password != request.form.get("confirm"):
        return form("The passwords do not match.", 400)
    taken = "That username is taken. Choose another or sign in."
    if username.lower() in {"admin", "analyst"}:
        return form("This username belongs to a built-in account. Sign in or choose a personal username.", 409)
    if _find_user(username):
        return form(taken, 409)
    user = User(username=username, full_name=username, role="Analyst")
    if private:
        user.private_workspace = PrivateWorkspace()
    token = None
    if current_app.config.get("FIREBASE_WEB_API_KEY"):
        email = request.form.get("email", "").strip().lower()
        if len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            return form("Enter a valid email address for verification and recovery.", 400)
        try:
            uid, token = firebase.signup(email, password)
        except firebase.FirebaseError as exc:
            if str(exc) in {"EMAIL_EXISTS", "INVALID_EMAIL", "INVALID_LOGIN_CREDENTIALS"}:
                return form("Cannot register this email. Check the address or try signing in.", 400)
            if str(exc) in {"WEAK_PASSWORD", "PASSWORD_DOES_NOT_MEET_REQUIREMENTS"}:
                return form("Choose a stronger password with at least 8 characters.", 400)
            return form("Registration is temporarily unavailable. Please try again later.", 503)
        user.firebase = FirebaseIdentity(uid=uid, email=email)
        user.password_hash = ""  # Firebase credentials are never copied to SQLite.
    else:
        user.set_password(password)
    db.session.add(user)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return form(taken, 409)
    if token:
        try:
            firebase.verify_email(token)
            flash("Account created. Check your email and verify the link before signing in.", "info")
        except firebase.FirebaseError:
            flash("Account created. Sign in to request another verification email.", "info")
    else:
        flash("Account created. Sign in with your new username and password.", "info")
    return redirect(url_for("auth.login"))


def _find_user(identifier):
    if "@" in identifier:
        return User.query.join(FirebaseIdentity).filter(FirebaseIdentity.email == identifier.lower()).first()
    return User.query.filter(db.func.lower(User.username) == identifier.lower()).first()


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if current_user.is_authenticated:
        return redirect(url_for("pages.overview"))

    def form():
        return render_template("login.html", recovering=True)

    if request.method == "GET":
        return form()
    if not current_app.config.get("FIREBASE_WEB_API_KEY"):
        return form(), 503
    retry = current_app.extensions["recovery_limiter"].reserve(request.remote_addr)
    if retry:
        flash(f"Too many requests. Try again in {retry} seconds.", "error")
        return form(), 429, {"Retry-After": str(retry)}
    identifier = request.form.get("username", "").strip()
    if not identifier or len(identifier) > 254:
        flash("Enter your username or recovery email.", "error")
        return form(), 400
    user = _find_user(identifier)
    if user and user.firebase:
        try:
            firebase.send_reset(user.firebase.email)
        except firebase.FirebaseError:
            current_app.logger.warning("Firebase password reset request failed.")
    flash("If this account has a recovery email, check your inbox and spam folder for a reset link.", "info")
    return form()


@auth_bp.cli.command("reset-local-password")
@click.argument("username")
def reset_local_password(username):
    """Allow a server operator to recover an existing local account."""
    user = _find_user(username.strip())
    if not user or user.firebase:
        raise click.ClickException("Choose an existing local account. Firebase users reset by email.")
    password = click.prompt("New password", hide_input=True, confirmation_prompt=True)
    if not 8 <= len(password) <= 128 or not password.strip():
        raise click.ClickException("Use 8 to 128 characters.")
    user.set_password(password)
    db.session.commit()
    click.echo("Password updated.")
