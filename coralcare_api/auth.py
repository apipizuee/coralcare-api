"""JWT authentication helpers (FR1, NFR Security)."""
from datetime import datetime, timedelta, timezone
from functools import wraps
import jwt
from flask import current_app, request, g, jsonify


def make_token(subject_id, role, version=0):
    """version = the account's token_version. Changing the password or suspending the account raises
    token_version, so every token issued before that stops working (log out on all devices)."""
    now = datetime.now(timezone.utc)
    payload = {"sub": str(subject_id), "role": role, "ver": int(version or 0), "iat": now,
               "exp": now + timedelta(hours=current_app.config["TOKEN_HOURS"])}
    return jwt.encode(payload, current_app.config["SECRET_KEY"], algorithm="HS256")


def _decode():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    try:
        return jwt.decode(header[7:], current_app.config["SECRET_KEY"], algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


def login_required(role=None):
    """Decorator. role=None allows any logged-in account; role='admin' or 'user' restricts."""
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            payload = _decode()
            if payload is None:
                return jsonify(error="Authentication required"), 401
            if role and payload.get("role") != role:
                return jsonify(error="Not allowed for this account type"), 403
            g.account_id = int(payload["sub"])
            g.role = payload["role"]
            from .db import get_db
            table, key = ("user", "user_id") if g.role == "user" else ("admin", "admin_id")
            acc = get_db().query(f"SELECT * FROM {table} WHERE {key} = ?", (g.account_id,), one=True)
            if acc is None:
                return jsonify(error="Account not found. Please log in again."), 401
            if int(acc.get("token_version") or 0) != int(payload.get("ver", 0)):
                return jsonify(error="Your session has ended. Please log in again."), 401
            if g.role == "user" and acc.get("account_status") == "suspended":
                return jsonify(error="Your account has been suspended. Please contact the administrator."), 403
            return fn(*args, **kwargs)
        return wrapper
    return deco
