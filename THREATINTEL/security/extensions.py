"""CSRF protection and rate limiting, written in plain Python so no extra libraries are needed."""
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque

from flask import abort, request, session


class CSRFError(Exception):
    code = 400
    description = "csrf"


def csrf_token():
    token = session.get("csrf")
    if not token:
        token = session["csrf"] = secrets.token_urlsafe(32)
    return token


class CSRFProtect:
    """Every POST/PUT/PATCH/DELETE must send the session token (header X-CSRFToken or form field csrf_token)."""

    def init_app(self, app):
        app.jinja_env.globals["csrf_token"] = csrf_token

        @app.before_request
        def _check():
            if not app.config.get("WTF_CSRF_ENABLED", True):
                return None
            if request.method in ("GET", "HEAD", "OPTIONS"):
                return None
            sent = request.headers.get("X-CSRFToken") or request.form.get("csrf_token") or ""
            expected = session.get("csrf", "")
            if not sent or not expected or not hmac.compare_digest(sent, expected):
                raise CSRFError()
            return None


_UNITS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400}


def parse_limit(spec):
    m = re.fullmatch(r"\s*(\d+)\s*(?:per|/)\s*(second|minute|hour|day)s?\s*", str(spec))
    if not m:
        raise ValueError(f"Bad rate limit: {spec!r}")
    return int(m.group(1)), _UNITS[m.group(2)]


class Limiter:
    """Sliding-window limiter kept in memory, per client address."""

    def __init__(self):
        self.app = None
        self.hits = defaultdict(deque)
        self.lock = threading.Lock()

    def init_app(self, app):
        self.app = app
        self.hits.clear()

        @app.before_request
        def _default():
            if request.path.startswith("/static/"):
                return None
            self._hit("default", app.config.get("RATE_LIMIT_DEFAULT", "300 per minute"))
            return None

    def _hit(self, bucket, spec):
        if self.app is None or not self.app.config.get("RATELIMIT_ENABLED", True):
            return
        count, window = parse_limit(spec)
        key = (request.remote_addr or "?", bucket)
        now = time.monotonic()
        with self.lock:
            dq = self.hits[key]
            while dq and now - dq[0] > window:
                dq.popleft()
            if len(dq) >= count:
                abort(429)
            dq.append(now)

    def limit(self, spec):
        def decorator(fn):
            import functools

            @functools.wraps(fn)
            def wrapper(*a, **kw):
                self._hit(fn.__name__, spec() if callable(spec) else spec)
                return fn(*a, **kw)
            return wrapper
        return decorator


csrf = CSRFProtect()
limiter = Limiter()
