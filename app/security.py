"""Local session keys, request protection and per-process login throttling."""
import math
import os
import secrets
import tempfile
import threading
import time
from pathlib import Path

from flask import jsonify, render_template, request, session
from flask.sessions import SecureCookieSessionInterface
from flask_login import current_user


def local_secret(instance: Path) -> str:
    """Publish a complete, private key without overwriting a concurrent creator."""
    instance.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = instance / "secret_key"
    if not path.exists():
        with tempfile.NamedTemporaryFile(dir=instance, delete=False) as temp:
            temp.write(secrets.token_hex(32).encode("ascii"))
        try:
            # Windows rename refuses to overwrite. POSIX link has the same guarantee.
            if os.name == "nt":
                os.rename(temp.name, path)
            else:
                os.link(temp.name, path)
        except FileExistsError:
            pass
        finally:
            Path(temp.name).unlink(missing_ok=True)
    key = path.read_text(encoding="ascii").strip()
    if len(key) < 32:
        raise RuntimeError("Invalid instance/secret_key. Restore the local key or set SENTINELIQ_SECRET_KEY.")
    return key


class SessionCookies(SecureCookieSessionInterface):
    def get_cookie_secure(self, app):
        return request.is_secure or super().get_cookie_secure(app)


class LoginLimiter:
    """Reserve attempts before checking credentials, including concurrent requests."""
    limit = 5
    window = 60

    def __init__(self):
        self.attempts = {}
        self.lock = threading.Lock()
        self.next_cleanup = 0

    def reserve(self, address):
        with self.lock:
            now = time.monotonic()
            cutoff = now - self.window
            if now >= self.next_cleanup:
                self.attempts = {key: times for key, times in self.attempts.items()
                                 if times[-1] > cutoff}
                self.next_cleanup = now + self.window
            times = [t for t in self.attempts.get(address, []) if t > cutoff]
            if len(times) >= self.limit:
                return math.ceil(times[0] - cutoff)
            self.attempts[address] = times + [now]
            return 0

    def reset(self, address):
        with self.lock:
            self.attempts.pop(address, None)


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


def init_security(app):
    app.session_interface = SessionCookies()
    app.extensions["registration_limiter"] = LoginLimiter()
    app.extensions["recovery_limiter"] = LoginLimiter()
    app.extensions["login_limiter"] = LoginLimiter()
    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def verify_csrf():
        if request.method in ("GET", "HEAD", "OPTIONS") or request.url_rule is None:
            return
        # An expired session also loses its CSRF token. Let the UI request login.
        if request.path.startswith("/api/") and not current_user.is_authenticated:
            return app.login_manager.unauthorized()
        expected = session.get("_csrf")
        supplied = request.headers.get("X-CSRFToken") or request.form.get("csrf_token", "")
        if expected and supplied.isascii() and secrets.compare_digest(expected, supplied):
            return
        message = "Your form expired or could not be verified. Refresh the page and try again."
        if request.path.startswith("/api/"):
            return jsonify(error=message), 400
        return render_template("error.html", code=400, title="Request expired", message=message), 400

    @app.after_request
    def protect_response(response):
        headers = response.headers
        headers["X-Content-Type-Options"] = "nosniff"
        headers["X-Frame-Options"] = "DENY"
        headers["Referrer-Policy"] = "no-referrer"
        headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        headers["Content-Security-Policy"] = (
            "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
            "object-src 'none'; form-action 'self'; img-src 'self' data:; "
            "script-src 'self'; style-src 'self'; font-src 'self'"
        )
        if request.is_secure:
            headers["Strict-Transport-Security"] = "max-age=31536000"
        if request.endpoint != "static":
            headers["Cache-Control"] = "no-store"
        return response
