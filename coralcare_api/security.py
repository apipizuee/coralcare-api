"""Security helpers (examiner feedback: improve security).

- rate_limit: limits how often one IP address can call an endpoint (slows down password guessing,
  spam registrations and code guessing).
- security_headers: HTTP headers that stop browsers from caching or embedding API responses.
- audit: writes security-relevant actions (admin actions, lockouts, password changes) to audit_log.
"""
import time
from collections import defaultdict, deque
from functools import wraps
from threading import Lock

from flask import current_app, g, jsonify, request


class RateLimiter:
    """Sliding-window counter kept in memory: at most `limit` hits per `window` seconds per key.
    Trade-off: counters are lost when the server restarts and are not shared between several
    server processes; a cloud deployment would keep them in Redis instead."""

    def __init__(self):
        self.hits = defaultdict(deque)
        self.lock = Lock()

    def hit(self, key, limit, window):
        now = time.time()
        with self.lock:
            q = self.hits[key]
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                return int(q[0] + window - now) + 1      # seconds until the next hit is allowed
            q.append(now)
            return 0


def client_ip():
    """Address of the user. Behind a hosting proxy (TRUSTED_PROXIES = number of proxies) the address the
    proxy added is used; the left part of X-Forwarded-For is never trusted because a client can fake it."""
    from flask import current_app
    hops = int(current_app.config.get("TRUSTED_PROXIES", 0) or 0)
    if hops > 0:
        parts = [p.strip() for p in request.headers.get("X-Forwarded-For", "").split(",") if p.strip()]
        if len(parts) >= hops:
            return parts[-hops]
    return request.remote_addr or "?"


def rate_limit(limit, window, scope=None):
    """Decorator: at most `limit` requests per `window` seconds from one IP address."""
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            limiter = current_app.extensions["rate_limiter"]
            wait = limiter.hit(f"{scope or fn.__name__}:{client_ip()}", limit, window)
            if wait:
                resp = jsonify(error=f"Too many requests. Please try again in {wait} seconds.")
                resp.headers["Retry-After"] = str(wait)
                return resp, 429
            return fn(*args, **kwargs)
        return wrapper
    return deco


def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    if request.path.startswith("/api/"):
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp


def audit(db, action, target=None, details=None, actor_role=None, actor_id=None):
    """Append one line to the audit log. Never stores passwords or codes."""
    try:
        db.execute("INSERT INTO audit_log (actor_role, actor_id, action, target, details, ip_address, created_at) "
                   "VALUES (?, ?, ?, ?, ?, ?, ?)",
                   (actor_role or getattr(g, "role", None), actor_id or getattr(g, "account_id", None),
                    action, target, (details or "")[:255] or None, client_ip(),
                    time.strftime("%Y-%m-%d %H:%M:%S")))
    except Exception as e:  # logging must never break the request
        current_app.logger.warning("audit log failed: %s", e)
