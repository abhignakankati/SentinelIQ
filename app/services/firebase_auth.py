"""Server-side Firebase Authentication. Never log credentials or return tokens to clients."""
import json
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from flask import current_app


class FirebaseError(Exception):
    """Only the Firebase error code is passed to the caller."""


def _request(action, **params):
    key = current_app.config.get("FIREBASE_WEB_API_KEY")
    if not key:
        raise FirebaseError("UNAVAILABLE")
    url = "https://identitytoolkit.googleapis.com/v1/accounts:" + action + "?" + urlencode({"key": key})
    req = Request(url, data=json.dumps(params).encode(), headers={"Content-Type": "application/json"})
    try:
        with urlopen(req, timeout=10) as response:
            return json.load(response)
    except HTTPError as exc:
        try:
            code = json.load(exc)["error"]["message"].split(" : ", 1)[0]
        except (OSError, ValueError, TypeError, KeyError, AttributeError, HTTPException):
            code = "UNAVAILABLE"
        raise FirebaseError(code) from None
    except (OSError, ValueError, HTTPException):
        raise FirebaseError("UNAVAILABLE") from None


def signup(email, password):
    result = _request("signUp", email=email, password=password, returnSecureToken=True)
    if not result.get("localId") or not result.get("idToken"):
        raise FirebaseError("UNAVAILABLE")
    return result["localId"], result["idToken"]


def verify_email(token):
    _request("sendOobCode", requestType="VERIFY_EMAIL", idToken=token)


def authenticate(identity, password):
    result = _request("signInWithPassword", email=identity.email, password=password,
                      returnSecureToken=True)
    if result.get("localId") != identity.uid or not result.get("idToken"):
        return False
    users = _request("lookup", idToken=result["idToken"]).get("users", [])
    if len(users) != 1 or users[0].get("localId") != identity.uid:
        return False
    if users[0].get("disabled") or users[0].get("email", "").lower() != identity.email:
        return False
    if users[0].get("emailVerified") is not True:
        verify_email(result["idToken"])
        raise FirebaseError("UNVERIFIED")
    return True


def send_reset(email):
    _request("sendOobCode", requestType="PASSWORD_RESET", email=email)
