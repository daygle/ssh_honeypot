"""Dashboard + API served alongside the honeypot."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import platform
import re
import secrets
import tempfile
import threading
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Annotated, Any, BinaryIO
from urllib.parse import parse_qs, quote, urlencode, urlparse

from fastapi import Depends, FastAPI, Query, Request, Response
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    StreamingResponse,
)
from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import blocklist as blocklist_feed
from . import config, db, honeypot, metrics
from . import report as incident_report

log = logging.getLogger("daygle.web")

# Process start, so the System page can show how long this server has run.
_STARTED_MONOTONIC = time.monotonic()

templates = Environment(
    loader=FileSystemLoader(Path(__file__).resolve().parent / "templates"),
    autoescape=select_autoescape(["html", "xml"]),
)


def _jinja_datefmt(ts: str, fmt: str | None = None) -> str:
    """Render an ISO-UTC timestamp string with a strftime-style format.

    The dashboard stores timestamps as ``%Y-%m-%dT%H:%M:%SZ``; this helper
    parses that form and applies the user-facing DATE_FORMAT.
    """
    if not ts:
        return "-"
    try:
        # Accept both the canonical Z form and a bare space form from older rows.
        clean = ts.replace("Z", "").strip()
        dt = datetime.strptime(clean, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC)
    except ValueError:
        return ts
    return dt.strftime(fmt or config.DATE_FORMAT)


templates.filters["datefmt"] = _jinja_datefmt


PASSWORD_HASH_ITERATIONS = 310_000


def admin_enabled() -> bool:
    """True when environment or first-run admin credentials are configured."""
    return bool(
        (config.WEB_ADMIN_USER and config.WEB_ADMIN_PASS)
        or db.admin_credentials()
    )


def _actor(request: Request) -> str:
    """Who made an admin request: the session user, the configured user, or 'admin'."""
    username = session_admin(request)
    if username:
        return username
    credentials = _admin_credentials()
    return credentials[0] if credentials else "admin"


def _uptime_label(started: float) -> str:
    seconds = max(0, int(time.monotonic() - started))
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def _server_summary() -> dict[str, Any]:
    """Read-only facts about the running deployment for the System page."""
    return {
        "honeypot_port": db.honeypot_settings()["port"],
        "listener": ("listening" if honeypot.listening() else "offline") if config.HONEYPOT_ENABLED else "disabled",
        "db_size": round(db.database_size_bytes() / (1024 * 1024), 2),
        "db_path": str(config.DB_PATH),
        "python": platform.python_version(),
        "uptime": _uptime_label(_STARTED_MONOTONIC),
        "setup_trust_local": config.SETUP_TRUST_LOCAL_NETWORK,
        "setup_token_on_disk": (config.DATA_DIR / "setup_token").exists(),
        "trusted_proxies": len(config.TRUSTED_PROXIES),
        "auto_purge": config.RETENTION_AUTO_PURGE,
        "purge_minutes": config.RETENTION_CHECK_MINUTES,
    }


def setup_required() -> bool:
    """Gate accountless installs, including upgrades, before serving telemetry."""
    if config.ALLOW_LEGACY_PUBLIC_DASHBOARD:
        return not (config.WEB_ADMIN_USER and config.WEB_ADMIN_PASS) and db.admin_setup_required()
    return not admin_enabled()


def _admin_credentials() -> tuple[str, str, str | None] | None:
    if config.WEB_ADMIN_USER and config.WEB_ADMIN_PASS:
        return config.WEB_ADMIN_USER, config.WEB_ADMIN_PASS, None
    stored = db.admin_credentials()
    if not stored:
        return None
    return stored["username"], stored["password_hash"], stored["salt"]


def _password_hash(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_HASH_ITERATIONS
    ).hex()


def _verify_admin_credentials(
    username: str, password: str, credentials: tuple[str, str, str | None] | None
) -> bool:
    """Constant-time check of a username/password pair against the admin account."""
    if not credentials:
        return False
    expected_user, expected_password, salt = credentials
    if not secrets.compare_digest(username.encode("utf-8"), expected_user.encode("utf-8")):
        return False
    if salt is None:
        return secrets.compare_digest(password.encode("utf-8"), expected_password.encode("utf-8"))
    try:
        salt_bytes = bytes.fromhex(salt)
    except ValueError:
        log.error("stored admin salt is not valid hex; refusing to sign in")
        return False
    return hmac.compare_digest(_password_hash(password, salt_bytes), expected_password)


class AuthThrottled(Exception):
    """Raised when a source IP has exceeded the failed-auth allowance."""


_AUTH_CACHE: dict[str, tuple[float, bool]] = {}
_AUTH_FAILURES: OrderedDict[str, list[float]] = OrderedDict()
_AUTH_PENDING: dict[str, int] = {}
_AUTH_LOCK = threading.Lock()
_AUTH_CACHE_MAX = 2048
# Cap the per-IP throttle map so a distributed failed-login spray cannot grow
# it without bound. Least-recently-active entries are evicted first.
_AUTH_FAILURES_MAX = 10_000


def _is_trusted_proxy(peer: str) -> bool:
    """True when the direct peer may set X-Forwarded-For."""
    if not config.TRUSTED_PROXIES:
        return False
    if peer in config.TRUSTED_PROXIES:
        return True
    try:
        addr = ipaddress.ip_address(peer.split("%", 1)[0])
    except ValueError:
        return False
    for entry in config.TRUSTED_PROXIES:
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def _forwarded_client(forwarded: str) -> str | None:
    """Pick the client from X-Forwarded-For, walking past trusted proxies.

    Proxies append to the header, so the rightmost entries are the ones they
    added. Reading from the right ignores a client-supplied leading value that
    would otherwise let an attacker rotate the auth-throttle key.
    """
    hops = [part.strip() for part in forwarded.split(",") if part.strip()]
    for candidate in reversed(hops):
        try:
            addr = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if not _is_trusted_proxy(str(addr)):
            return str(addr)
    # Every hop is trusted (or malformed); fall back to the leftmost valid one.
    for candidate in hops:
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return None


def _client_ip(request: Request) -> str:
    """Client address, honouring X-Forwarded-For only behind a trusted proxy."""
    peer = request.client.host if request.client else "unknown"
    if _is_trusted_proxy(peer):
        forwarded = _forwarded_client(request.headers.get("x-forwarded-for", ""))
        if forwarded:
            return forwarded
    return peer


def _trusted_client_ip(request: Request) -> str | None:
    """Client address for trust decisions, or None when the origin is unknown.

    Differs from _client_ip(): a request that carries X-Forwarded-For from a
    peer outside TRUSTED_PROXIES was forwarded by something we cannot
    attribute, so its peer address is the proxy, not the visitor. Reporting
    that as the client would let an unlisted reverse proxy look local.
    """
    peer = request.client.host if request.client else "unknown"
    forwarded = request.headers.get("x-forwarded-for", "").strip()
    if _is_trusted_proxy(peer):
        # Never authorize a visitor using the proxy's own LAN address.
        if len(request.headers.getlist("x-forwarded-for")) != 1:
            return None
        try:
            for hop in forwarded.split(","):
                ipaddress.ip_address(hop.strip())
        except ValueError:
            return None
        return _forwarded_client(forwarded)
    if forwarded:
        return None
    return peer


def _auth_cache_key(request: Request, credentials: tuple[str, str, str | None]) -> str:
    raw = request.headers.get("Authorization", "").encode("utf-8", "replace")
    return hmac.digest(repr(credentials).encode(), raw, "sha256").hex()


def _auth_cache_get(key: str) -> bool | None:
    now = time.monotonic()
    with _AUTH_LOCK:
        item = _AUTH_CACHE.get(key)
        if not item:
            return None
        cached_at, ok = item
        if now - cached_at > config.AUTH_CACHE_SECONDS:
            _AUTH_CACHE.pop(key, None)
            return None
        return ok


def _auth_cache_put(key: str, ok: bool) -> None:
    with _AUTH_LOCK:
        if len(_AUTH_CACHE) >= _AUTH_CACHE_MAX:
            _AUTH_CACHE.clear()
        _AUTH_CACHE[key] = (time.monotonic(), ok)


def _throttle_key(ip: str) -> str:
    return "auth:" + ip


def _basic_throttle_key(ip: str) -> str:
    """Failures from HTTP Basic, kept apart from the sign-in form's bucket.

    Browsers that cached credentials from the old built-in Basic prompt replay
    them on every navigation. Sharing one bucket let those stale attempts lock
    the operator out of the sign-in form itself.
    """
    return "basic:" + ip


def _check_throttle(key: str, *, reserve: bool = False) -> None:
    now = time.monotonic()
    with _AUTH_LOCK:
        bucket = [t for t in _AUTH_FAILURES.get(key, []) if now - t < config.AUTH_FAILURE_WINDOW_SECONDS]
        if bucket:
            _AUTH_FAILURES[key] = bucket
        else:
            _AUTH_FAILURES.pop(key, None)
        pending = _AUTH_PENDING.get(key, 0)
        if len(bucket) + pending >= config.AUTH_FAILURE_LIMIT:
            raise AuthThrottled
        if reserve:
            if not pending and len(_AUTH_PENDING) >= _AUTH_FAILURES_MAX:
                raise AuthThrottled
            _AUTH_PENDING[key] = pending + 1


def _record_auth_failure_locked(key: str) -> None:
    now = time.monotonic()
    bucket = [t for t in _AUTH_FAILURES.get(key, []) if now - t < config.AUTH_FAILURE_WINDOW_SECONDS]
    bucket.append(now)
    _AUTH_FAILURES[key] = bucket
    _AUTH_FAILURES.move_to_end(key)
    while len(_AUTH_FAILURES) > _AUTH_FAILURES_MAX:
        _AUTH_FAILURES.popitem(last=False)
    metrics.inc("auth_failures_total")


def _record_auth_failure(key: str) -> None:
    with _AUTH_LOCK:
        _record_auth_failure_locked(key)


def _finish_auth_attempt(key: str, verified: bool) -> None:
    """Release one reservation and update completed failures in the same critical section."""
    with _AUTH_LOCK:
        _AUTH_PENDING[key] -= 1
        if not _AUTH_PENDING[key]:
            del _AUTH_PENDING[key]
        if verified:
            _AUTH_FAILURES.pop(key, None)
        else:
            _record_auth_failure_locked(key)


SESSION_COOKIE_NAME = "daygle_session"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _from_other_site(request: Request) -> bool:
    """True when the browser reports the request as coming from another site.

    Together with the SameSite=Lax session cookie this is the CSRF guard for
    state-changing requests. A missing header (older browser, curl, API client)
    is treated as first-party so scripts keep working.
    """
    return request.headers.get("sec-fetch-site", "").strip().lower() not in {
        "",
        "same-origin",
        "none",
    }


def _hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _session_token(request: Request) -> str | None:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    return token or None


def session_admin(request: Request) -> str | None:
    """Username of the signed-in admin, or None without a live session."""
    token = _session_token(request)
    if not token:
        return None
    return db.admin_session_username(_hash_session_token(token))


def _request_is_https(request: Request) -> bool:
    """True when the browser reached us over TLS, directly or via a trusted proxy."""
    if request.url.scheme == "https":
        return True
    peer = request.client.host if request.client else ""
    if _is_trusted_proxy(peer):
        forwarded = request.headers.get("x-forwarded-proto", "")
        return forwarded.split(",")[0].strip().lower() == "https"
    return False


def _is_local_path(raw: str | None) -> bool:
    """True for a same-origin path: one leading slash, no authority tricks.

    A path that starts with `//` (or contains a backslash, which some browsers
    treat as a slash) is protocol-relative and leaves the site; control
    characters can split the header. Anything else is treated as a local path;
    the parsed form is checked separately with `urlparse`.
    """
    if not raw or not raw.startswith("/") or raw.startswith("//") or "\\" in raw:
        return False
    return all(ord(char) >= 32 for char in raw)


def _safe_next_path(raw: str | None) -> str:
    """Only a local path may be used as the post-login destination."""
    if not _is_local_path(raw):
        return "/"
    target = raw or ""
    if urlparse(target).scheme or urlparse(target).netloc:
        return "/"
    return target


def _basic_admin_auth(request: Request) -> bool:
    """Return True when the request presents valid admin basic-auth credentials.

    Successful Basic-auth headers are cached briefly so API polling does not run
    PBKDF2 on every request. Failed attempts are throttled per source IP.
    """
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Basic "):
        return False
    credentials = _admin_credentials()
    if not credentials:
        return False
    cache_key = _auth_cache_key(request, credentials)
    cached = _auth_cache_get(cache_key)
    if cached is not None:
        return cached
    key = _basic_throttle_key(_client_ip(request))
    _check_throttle(key, reserve=True)
    verified = False
    try:
        try:
            decoded = base64.b64decode(auth.split(" ", 1)[1], validate=True).decode("utf-8")
        except (IndexError, ValueError):
            return False
        user, _sep, password = decoded.partition(":")
        verified = _verify_admin_credentials(user, password, credentials)
    finally:
        _finish_auth_attempt(key, verified)
    if not verified:
        return False
    _auth_cache_put(cache_key, True)
    return True


def admin_auth(request: Request) -> bool:
    """True for a signed-in session, or valid Basic credentials.

    Browsers may attach cookies or Basic credentials to cross-site requests.
    """
    if request.method not in SAFE_METHODS and _from_other_site(request):
        return False
    return bool(session_admin(request)) or _basic_admin_auth(request)


def login_redirect(request: Request) -> RedirectResponse:
    """Send an unauthenticated browser to the sign-in form."""
    target = request.url.path
    if request.url.query:
        target += "?" + request.url.query
    return RedirectResponse(
        "/login?next=" + quote(target, safe=""),
        status_code=303,
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )


def json_error(
    status_code: int,
    detail: str,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"detail": detail}, headers=headers)


def api_auth_error() -> Response:
    # No Basic challenge: the dashboard uses a sign-in page, and a challenge
    # here would make browsers pop a credential prompt on a failed background
    # fetch. API clients can still send Basic credentials explicitly.
    return json_error(401, "dashboard authentication required")


async def _limited_body(request: Request, limit: int) -> bytearray | None:
    """Stop consuming even chunked requests as soon as they exceed the limit."""
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            return None
        body.extend(chunk)
    return body


class RequestRejected(Exception):
    """Ends a request from inside a dependency with a ready-made response."""

    def __init__(self, response: Response) -> None:
        super().__init__(response.status_code)
        self.response = response


async def _read_json_object(request: Request, max_bytes: int) -> dict[str, Any]:
    """Parse a small JSON request body, or raise RequestRejected."""
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        raise RequestRejected(json_error(415, "content-type must be application/json"))
    body = await _limited_body(request, max_bytes)
    if body is None:
        raise RequestRejected(json_error(413, "request body is too large"))
    try:
        data = json.loads(body.decode("utf-8"))
        # Escaped unpaired surrogates cannot be stored in SQLite or hashed as UTF-8.
        json.dumps(data, ensure_ascii=False, allow_nan=False).encode()
    except (ValueError, RecursionError):
        raise RequestRejected(json_error(400, "invalid json")) from None
    if not isinstance(data, dict):
        raise RequestRejected(json_error(400, "json object required"))
    return data


def _admin_guard(request: Request) -> JSONResponse | None:
    """Gate admin-only endpoints: 404 when disabled, 401 without valid auth."""
    if not admin_enabled():
        return json_error(404, "admin endpoints disabled")
    if not admin_auth(request):
        return json_error(401, "admin auth required")
    return None


def _admin_json(max_bytes: int) -> Callable[[Request], Awaitable[dict[str, Any]]]:
    """Dependency that authenticates an admin, then reads the JSON body.

    Reading the body needs the event loop, which the decoy SSH service shares.
    Doing it here lets the endpoints be plain functions: FastAPI runs those in a
    worker thread, so a write waiting for the SQLite lock cannot stall SSH.
    """

    async def read(request: Request) -> dict[str, Any]:
        denied = await asyncio.to_thread(_admin_guard, request)
        if denied:
            raise RequestRejected(denied)
        return await _read_json_object(request, max_bytes)

    return read


AdminJson = Annotated[dict[str, Any], Depends(_admin_json(65536))]
SmallAdminJson = Annotated[dict[str, Any], Depends(_admin_json(4096))]


def dashboard_requires_auth(request: Request) -> bool:
    """Require authentication when an account is configured."""
    return admin_enabled() and not admin_auth(request)


def page_requires_auth(request: Request) -> bool:
    """Auth check for HTML pages: a page is never answered with a 429.

    A browser that cached credentials from the old built-in Basic prompt keeps
    replaying them, and once those attempts hit the throttle the dashboard and
    the sign-in form were replaced by a 429 JSON body the operator could not
    clear. A page treats that as signed out and redirects to /login instead.
    """
    if not admin_enabled():
        return False
    try:
        return not admin_auth(request)
    except AuthThrottled:
        return True


def setup_available() -> bool:
    """Allow enrollment only while no account exists."""
    if config.WEB_ADMIN_USER and config.WEB_ADMIN_PASS:
        return False
    return db.admin_credentials() is None


def setup_response() -> RedirectResponse:
    """Send visitors to the setup form without putting the token in the URL.

    The one-time key is delivered out of band (DATA_DIR/setup_token, mode
    0600); echoing it in a redirect would hand it to any first visitor.
    """
    return RedirectResponse(
        "/setup",
        status_code=303,
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}

# The dashboard renders attacker-supplied strings (usernames, passwords,
# banners); a strict CSP is defence in depth on top of output escaping.
CSP_TEMPLATE = (
    "default-src 'none'; "
    "script-src 'nonce-{nonce}'; "
    "style-src 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

# The sign-in and setup pages are static forms with no scripts, so they get a
# tighter policy than the dashboard. `img-src data:` is only for the inline
# favicon in their <head>.
FORM_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; "
    "base-uri 'none'; frame-ancestors 'none'"
)


# Held while free disk space is judged and while a copy of the database is being
# written. Otherwise two downloads could claim the same free space, or the disk
# guard could take a temporary copy for a full disk and delete events.
_disk_copy_lock = threading.Lock()


def _enforce_disk_guard() -> int:
    """Delete the oldest events until the size and free-space limits hold.

    Deleting rows does not shrink the file; it frees pages that SQLite reuses
    for new events. So the limits are compared with the data in the file and
    with free disk plus reusable pages. Comparing the file size instead would
    never be satisfied and would delete every event.
    """
    max_bytes = config.DB_MAX_MB * 1024 * 1024
    min_free = config.MIN_FREE_MB * 1024 * 1024
    removed = 0
    with _disk_copy_lock:
        while removed < 100_000:
            used, reusable = db.page_usage_bytes()
            available = db.disk_free_bytes() + reusable
            too_big = bool(max_bytes and used > max_bytes)
            too_little_free = bool(min_free and available < min_free)
            if too_little_free and available + used < min_free:
                # Something else filled the disk: no deletion here could free enough.
                too_little_free = False
                if not too_big:
                    log.warning("free disk is below MIN_FREE_MB and deleting events cannot fix it")
            if not (too_big or too_little_free):
                break
            deleted = db.delete_oldest_events(1000)
            if not deleted:
                break
            removed += deleted
    return removed


def _enforce_storage_limits() -> dict[str, int]:
    """Apply age retention, the last-resort disk guard and the audit-log cap.

    Runs in a worker thread; it is safe to call from tests and the scheduler.
    A window of 0 means no automatic deletion of events at all, including the
    disk guard: upgraded databases stay at 0 until an admin opts in. The
    `admin_actions` cap is independent of that window - the audit log is not
    event history - and `record_admin_action` already applies it on every write;
    repeating it here trims a table that grew some other way, such as a restored
    backup.
    """
    pruned_actions = db.prune_admin_actions()
    days = db.retention_days()
    if days <= 0:
        return {"removed": 0, "pruned_actions": pruned_actions}

    removed = db.delete_events_older_than(days * 24)
    removed += _enforce_disk_guard()
    if removed:
        metrics.inc("retention_deleted_total", removed)
        log.info("retention removed %d events", removed)
        # No dashboard action triggers this deletion, so record it here as well:
        # otherwise an emptying feed is indistinguishable from one that never
        # received anything.
        db.record_admin_action(
            "retention", "retention_purged", f"retention_days={days} removed={removed}"
        )
    return {"removed": removed, "pruned_actions": pruned_actions}


async def _retention_worker() -> None:
    while True:
        try:
            await asyncio.to_thread(_enforce_storage_limits)
        except Exception:
            log.exception("retention check failed")
        await asyncio.sleep(config.RETENTION_CHECK_MINUTES * 60)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    db.init_db()
    for leftover in config.DB_PATH.parent.glob(f"{_BACKUP_DOWNLOAD_PREFIX}*"):
        # Only present if the app was killed while copying the database.
        leftover.unlink(missing_ok=True)
    if config.WEB_ADMIN_USER and config.WEB_ADMIN_PASS:
        # These credentials only change with a restart, so ending sessions here
        # makes rotating them lock out a copied cookie, as a password change does.
        db.delete_all_admin_sessions()
    if setup_available():
        log.warning(
            "Dashboard account setup is available. Read the one-time token from %s "
            "(mode 0600) and enter it at /setup over a secure connection. "
            "The token expires after %d minutes.",
            db.setup_token_path(),
            config.SETUP_TOKEN_TTL_MINUTES,
        )
    retention_task: asyncio.Task[None] | None = None
    try:
        await honeypot.start()
    except OSError as exc:
        # Preview environments cannot bind privileged/decoy ports; the
        # dashboard still runs so the UI is inspectable.
        log.warning("honeypot listener not started (%s) - dashboard only", exc)
    if config.RETENTION_AUTO_PURGE:
        retention_task = asyncio.create_task(_retention_worker())
    try:
        yield
    finally:
        if retention_task:
            retention_task.cancel()
            with suppress(asyncio.CancelledError):
                await retention_task
        # A settings save can restart the listener, so stop the current one
        # instead of the acceptor captured at startup.
        await honeypot.stop()
        await asyncio.to_thread(db.wait_for_pending)


# The interactive API docs are not part of the dashboard and would load
# third-party assets on an internet-facing host, so they are disabled.
app = FastAPI(
    title="Daygle SSH Honeypot",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


@app.exception_handler(AuthThrottled)
async def auth_throttled_handler(request: Request, exc: AuthThrottled) -> Response:
    return json_error(
        429,
        "too many failed authentication attempts; retry later",
        {"Retry-After": str(config.AUTH_FAILURE_WINDOW_SECONDS)},
    )


@app.exception_handler(RequestRejected)
async def request_rejected_handler(request: Request, exc: RequestRejected) -> Response:
    return exc.response


_LAN_NETWORKS = tuple(ipaddress.ip_network(cidr) for cidr in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7",
))


def _lan_client(request: Request) -> bool:
    client = _trusted_client_ip(request)
    if not client:
        return False
    try:
        addr = ipaddress.ip_address(client)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr in network for network in _LAN_NETWORKS)


_REQUEST_ID = re.compile(r"[A-Za-z0-9._:-]{1,64}")


@app.middleware("http")
async def security_headers(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    if config.WEB_LAN_ONLY and not _lan_client(request):
        return PlainTextResponse("Forbidden", status_code=403, headers={"Cache-Control": "no-store"})
    # Callers may supply an id, but not text that could forge other log fields.
    request_id = request.headers.get("X-Request-ID", "")
    if not _REQUEST_ID.fullmatch(request_id):
        request_id = secrets.token_hex(8)
    request.state.request_id = request_id
    metrics.inc("http_requests_total")
    started = time.monotonic()
    response = await call_next(request)
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    response.headers.setdefault("X-Request-ID", request_id)
    # Dashboard data is auth-gated and may contain attacker-supplied text, so no
    # browser or intermediary cache should retain it.
    response.headers.setdefault("Cache-Control", "no-store")
    if request.method != "GET" or request.url.path.startswith("/api/"):
        log.info(
            "request_id=%s method=%s path=%s status=%d duration_ms=%.1f",
            request_id,
            request.method,
            quote(request.url.path, safe="/:,"),
            response.status_code,
            (time.monotonic() - started) * 1000,
        )
    return response


def _setup_without_token(request: Request) -> bool:
    """True when this client may run first-run setup without the setup token.

    Local setup is an explicit opt-in for isolated networks.
    """
    if not config.SETUP_TRUST_LOCAL_NETWORK:
        return False
    return _lan_client(request)


def setup_token_page(*, invalid: bool = False) -> HTMLResponse:
    """Request the setup token without putting it into a URL.

    Bare "/setup" is where a fresh install's dashboard redirects, so this page
    has to tell the operator what to run instead of dead-ending them.
    """
    return HTMLResponse(
        templates.get_template("setup_required.html").render(
            token_path=str(db.setup_token_path()),
            invalid=invalid,
            ttl_minutes=config.SETUP_TOKEN_TTL_MINUTES,
        ),
        status_code=403 if invalid else 200,
        headers={
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": FORM_CSP,
        },
    )


# A 1024-character password can need 12 bytes per character once URL-encoded,
# and the setup form sends it twice.
_FORM_BODY_LIMIT = 32 * 1024


@app.get("/setup", response_class=HTMLResponse)
def setup_page(request: Request) -> Any:
    _check_throttle(_throttle_key("setup:" + _client_ip(request)))
    if not setup_available():
        return RedirectResponse("/", status_code=303)
    if not _setup_without_token(request):
        return setup_token_page()
    return _setup_form("")


def _setup_form(token: str) -> HTMLResponse:
    return HTMLResponse(
        templates.get_template("setup.html").render(
            error=None, setup_key=token, password_min_length=db.password_min_length()
        ),
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "Content-Security-Policy": FORM_CSP},
    )


@app.post("/setup", response_class=HTMLResponse)
async def setup_admin(request: Request) -> Any:
    if _from_other_site(request):
        return PlainTextResponse("Cross-site requests are not accepted here.", status_code=403)
    _check_throttle(_throttle_key("setup:" + _client_ip(request)))
    if not setup_available():
        return HTMLResponse("Setup has already been completed.", status_code=409, headers={"Cache-Control": "no-store"})
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        return HTMLResponse("Invalid setup form.", status_code=415, headers={"Cache-Control": "no-store"})
    body = await _limited_body(request, _FORM_BODY_LIMIT)
    if body is None:
        return HTMLResponse("Setup form is too large.", status_code=413, headers={"Cache-Control": "no-store"})
    values = parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
    submitted_token = values.get("setup_key", [""])[0]
    token_ok = db.validate_setup_token(submitted_token)
    if not token_ok and not _setup_without_token(request):
        _record_auth_failure(_throttle_key("setup:" + _client_ip(request)))
        return setup_token_page(invalid=True)
    if token_ok and "username" not in values:
        return _setup_form(submitted_token)
    username = values.get("username", [""])[0].strip()
    password = values.get("password", [""])[0]
    confirmation = values.get("password_confirm", [""])[0]
    error = None
    if not username or len(username) > 64 or ":" in username or any(ord(char) < 32 for char in username):
        error = "Choose a username between 1 and 64 characters."
    elif len(password) < db.password_min_length():
        error = f"Choose a password with at least {db.password_min_length()} characters."
    elif len(password) > 1024:
        error = "Password must be 1024 characters or fewer."
    elif password != confirmation:
        error = "The password confirmation does not match."
    if error:
        return HTMLResponse(
            templates.get_template("setup.html").render(
                error=error, setup_key=submitted_token, password_min_length=db.password_min_length()
            ),
            status_code=400,
            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "Content-Security-Policy": FORM_CSP},
        )

    salt = secrets.token_bytes(16)
    password_hash = await asyncio.to_thread(_password_hash, password, salt)
    if not await asyncio.to_thread(
        db.complete_admin_setup, username, salt.hex(), password_hash, submitted_token, require_token=token_ok
    ):
        return HTMLResponse("Setup has already been completed.", status_code=409, headers={"Cache-Control": "no-store"})
    return RedirectResponse("/", status_code=303, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})


def login_page(
    request: Request,
    *,
    error: str | None = None,
    username: str = "",
    next_path: str = "/",
    status_code: int = 200,
) -> HTMLResponse:
    html = templates.get_template("login.html").render(
        error=error,
        username=username,
        next_path=next_path,
        setup_available=setup_available(),
    )
    return HTMLResponse(
        html,
        status_code=status_code,
        headers={
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": FORM_CSP,
        },
    )


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request) -> Any:
    if setup_required():
        return setup_response()
    # Only a session skips the form: cached Basic credentials from the old
    # built-in prompt must not short-circuit (or throttle) the one page that
    # can sign the operator back in.
    if session_admin(request):
        return RedirectResponse("/", status_code=303, headers={"Cache-Control": "no-store"})
    return login_page(request, next_path=_safe_next_path(request.query_params.get("next")))


@app.post("/login", response_class=HTMLResponse)
async def login_submit(request: Request) -> Any:
    if _from_other_site(request):
        return login_page(
            request,
            error="Sign-in requests must come from this dashboard.",
            status_code=403,
        )
    if setup_required():
        return setup_response()
    if not admin_enabled():
        return login_page(
            request,
            error="No dashboard account exists yet. Create one at /setup first.",
            status_code=409,
        )
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        return login_page(request, error="Invalid sign-in form.", status_code=415)
    body = await _limited_body(request, _FORM_BODY_LIMIT)
    if body is None:
        return login_page(request, error="Sign-in form is too large.", status_code=413)
    values = parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
    username = values.get("username", [""])[0].strip()
    password = values.get("password", [""])[0]
    # This is the app's only open-redirect sink, so the rule is spelled out here
    # rather than only inside _safe_next_path: a helper that returns its argument
    # hides the check from static analysis, while a guard that dominates this
    # redirect does not. It deliberately uses `urlparse` and a plain `if` -
    # the shape CodeQL models for "target has no explicit host" - with the
    # browser-specific rules (`//`, backslashes, control characters) left in
    # _is_local_path.
    next_path = "/"
    requested = values.get("next", ["/"])[0]
    candidate = requested.replace("\\", "")
    if (
        candidate == requested
        and _is_local_path(candidate)
        and not urlparse(candidate).netloc
        and not urlparse(candidate).scheme
    ):
        next_path = candidate
    throttle_key = _throttle_key(_client_ip(request))
    try:
        _check_throttle(throttle_key, reserve=True)
    except AuthThrottled:
        return login_page(
            request,
            error="Too many failed sign-in attempts. Try again later.",
            username=username,
            next_path=next_path,
            status_code=429,
        )
    verified = False
    try:
        credentials = _admin_credentials()
        if credentials:
            verified = await asyncio.to_thread(_verify_admin_credentials, username, password, credentials)
    finally:
        # A cancelled request must not free a verification slot without accounting for it.
        _finish_auth_attempt(throttle_key, verified)
    if not credentials or not verified:
        return login_page(
            request,
            error="That username or password is not correct.",
            username=username,
            next_path=next_path,
            status_code=401,
        )
    token = secrets.token_urlsafe(32)
    if not await asyncio.to_thread(
        db.create_admin_session,
        _hash_session_token(token),
        username,
        config.SESSION_TTL_HOURS,
        expected_salt=credentials[2],
    ):
        return login_page(request, error="Credentials changed. Please sign in again.", status_code=401)
    response = RedirectResponse(next_path, status_code=303)
    response.set_cookie(
        SESSION_COOKIE_NAME,
        token,
        max_age=config.SESSION_TTL_HOURS * 3600,
        path="/",
        httponly=True,
        samesite="lax",
        secure=_request_is_https(request),
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.post("/logout")
def logout(request: Request) -> Response:
    if _from_other_site(request):
        return PlainTextResponse("Cross-site requests are not accepted here.", status_code=403)
    token = _session_token(request)
    if token:
        db.delete_admin_session(_hash_session_token(token))
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


EVENTS_PER_PAGE = 25
# One address can try hundreds of thousands of passwords, so its page lists only
# the most used ones and says how many there were.
IP_DETAIL_ROWS = 200
PAGE_SIZES = (25, 50, 100)
EVENT_SORTS = ("time", "ip", "username")
EVENT_METHODS = ("connect", "password", "pubkey")
CREDENTIAL_METHODS = ("password", "pubkey")
EVENT_RANGES = ("any", "1h", "24h", "7d", "30d", "custom")
RANGE_HOURS = {"1h": 1, "24h": 24, "7d": 24 * 7, "30d": 24 * 30}
FILTER_KEYS = ("ip", "username", "credential", "method", "range", "after", "before")


def _normalize_utc_bound(raw: str) -> str:
    """Turn a datetime-local or ISO value into the stored UTC timestamp form."""
    raw = raw.strip()
    if not raw:
        return ""
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is not None:
        try:
            dt = dt.astimezone(UTC).replace(tzinfo=None)
        except OverflowError:
            raise ValueError("time is out of range") from None
    # isoformat() pads the year to four digits, which strftime does not.
    return dt.isoformat(timespec="seconds") + "Z"


def _event_filters(
    request: Request, *, credentials_only: bool = False
) -> tuple[dict[str, str], dict[str, str], list[str]]:
    """Read event filters from the query string.

    Returns the SQL-ready filters, the raw form values to show back, and any
    validation errors. Bad time values are dropped rather than raising.
    """
    values = {key: request.query_params.get(key, "").strip() for key in FILTER_KEYS}
    errors: list[str] = []
    filters: dict[str, str] = {}
    for key in ("ip", "username", "credential"):
        if values[key]:
            filters[key] = values[key][:200]
    allowed = CREDENTIAL_METHODS if credentials_only else EVENT_METHODS
    if values["method"]:
        if values["method"] in allowed:
            filters["method"] = values["method"]
        else:
            errors.append("Unknown method filter.")
            values["method"] = ""
    rng = values["range"] or "any"
    if rng not in EVENT_RANGES:
        errors.append("Unknown time range filter.")
        rng = "any"
    values["range"] = rng
    if rng in RANGE_HOURS:
        filters["after"] = (
            datetime.now(UTC) - timedelta(hours=RANGE_HOURS[rng])
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
    elif rng == "custom":
        after = before = ""
        try:
            after = _normalize_utc_bound(values["after"])
        except ValueError:
            errors.append("The start time is not a valid date and time.")
            values["after"] = ""
        try:
            before = _normalize_utc_bound(values["before"])
        except ValueError:
            errors.append("The end time is not a valid date and time.")
            values["before"] = ""
        if after and before and after > before:
            errors.append("The start time must be before the end time.")
        else:
            if after:
                filters["after"] = after
            if before:
                filters["before"] = before
    return filters, values, errors


def _read_paging(request: Request) -> tuple[str, str, int]:
    """Read sort, direction and page size, falling back to safe defaults."""
    sort = request.query_params.get("sort", "time").strip().lower()
    if sort not in EVENT_SORTS:
        sort = "time"
    default_dir = "desc" if sort == "time" else "asc"
    direction = request.query_params.get("dir", "").strip().lower()
    if direction not in ("asc", "desc"):
        direction = default_dir
    raw = request.query_params.get("per_page", "").strip()
    try:
        per_page = int(raw)
    except ValueError:
        per_page = EVENTS_PER_PAGE
    if per_page not in PAGE_SIZES:
        per_page = EVENTS_PER_PAGE
    return sort, direction, per_page


def _sort_label(sort: str, direction: str) -> str:
    if sort == "time":
        return "Newest First" if direction == "desc" else "Oldest First"
    word = "IP" if sort == "ip" else "Username"
    return f"{word} A-Z" if direction == "asc" else f"{word} Z-A"


def _filter_params(values: dict[str, str]) -> dict[str, str]:
    """Query parameters that reproduce the active filters."""
    params = {key: values[key] for key in ("ip", "username", "credential", "method") if values.get(key)}
    rng = values.get("range", "any")
    if rng != "any":
        params["range"] = rng
    if rng == "custom":
        params.update({key: values[key] for key in ("after", "before") if values.get(key)})
    return params


def _paging_params(
    values: dict[str, str],
    *,
    sort: str,
    direction: str,
    per_page: int,
) -> dict[str, str]:
    """Filter and paging query parameters shared by links on a list page."""
    params = _filter_params(values)
    if sort != "time":
        params["sort"] = sort
    default_dir = "desc" if sort == "time" else "asc"
    if direction != default_dir:
        params["dir"] = direction
    if per_page != EVENTS_PER_PAGE:
        params["per_page"] = str(per_page)
    return params


def _sort_links(
    path: str,
    base_params: dict[str, str],
    sort: str,
    direction: str,
) -> dict[str, str]:
    """Header links that switch the sort column or flip its direction."""
    links: dict[str, str] = {}
    for key in EVENT_SORTS:
        default_dir = "desc" if key == "time" else "asc"
        new_dir = ("asc" if direction == "desc" else "desc") if key == sort else default_dir
        params = {k: v for k, v in base_params.items() if k not in ("sort", "dir")}
        if key != "time":
            params["sort"] = key
        if new_dir != default_dir:
            params["dir"] = new_dir
        links[key] = path + "?" + urlencode(params)
    return links


def _requested_page(request: Request, pages: int) -> int:
    try:
        requested = int(request.query_params.get("page", "1"))
    except ValueError:
        requested = 1
    return min(max(1, requested), pages)


def _page_count(total: int, per_page: int) -> int:
    return max(1, (total + per_page - 1) // per_page)


def _neighbours(rows: list[Any], has_more: bool, *, on_cursor: bool, backward: bool) -> tuple[bool, bool]:
    """Whether a page has a previous and a next page.

    A query only looks for more rows in its own direction; the other side exists
    because a cursor was followed from there.
    """
    came_from = bool(rows) and on_cursor
    return (has_more, came_from) if backward else (came_from, has_more)


def _event_listing(request: Request, page: str) -> dict[str, Any]:
    """Rows, pager, filters and links for the Activity and Credentials tables."""
    path = "/" + page
    credentials_only = page == "credentials"
    sort, direction, per_page = _read_paging(request)
    filters, values, errors = _event_filters(request, credentials_only=credentials_only)
    cursor = db.decode_event_cursor(request.query_params.get("cursor", ""), sort, direction)
    backward = bool(request.query_params.get("back")) and cursor is not None

    def fetch() -> tuple[list[dict[str, Any]], int, bool]:
        return db.query_events_page(
            filters,
            limit=per_page,
            credentials_only=credentials_only,
            sort=sort,
            direction=direction,
            cursor=cursor,
            backward=backward,
        )

    rows, total, has_more = fetch()
    if not rows and cursor is not None:
        # A stale cursor falls back to the first page instead of showing an
        # empty page with no Previous link.
        cursor, backward = None, False
        rows, total, has_more = fetch()
    pages = _page_count(total, per_page)
    current = _requested_page(request, pages) if cursor is not None else 1
    has_prev, has_next = _neighbours(rows, has_more, on_cursor=cursor is not None, backward=backward)

    params = _paging_params(values, sort=sort, direction=direction, per_page=per_page)

    def link(target: int, row: dict[str, Any], **extra: str) -> str:
        token = db.encode_event_cursor(sort, direction, row)
        return path + "?" + urlencode({**params, "page": target, "cursor": token, **extra})

    export_params = _filter_params(values)
    if credentials_only:
        export_params["credentials"] = "1"
    return {
        "rows": rows,
        "total": total,
        "page": current,
        "pages": pages,
        "prev": link(current - 1, rows[0], back="1") if rows and has_prev else None,
        "next": link(current + 1, rows[-1]) if rows and has_next else None,
        "export": "/export.csv" + ("?" + urlencode(export_params) if export_params else ""),
        "filters": values,
        "errors": errors,
        "filtered": bool(filters),
        "methods": CREDENTIAL_METHODS if credentials_only else EVENT_METHODS,
        "sort": sort,
        "dir": direction,
        "per_page": per_page,
        "sort_hint": _sort_label(sort, direction),
        "sort_links": _sort_links(path, params, sort, direction),
        # Only the default first page of Activity follows new events.
        "live": not credentials_only and not errors and not params and current == 1,
    }


def _ip_detail(request: Request, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> dict[str, Any]:
    """Summary, timeline page and block state for one source address."""
    ip = str(address)
    summary = db.get_ip_summary(ip)
    total = int(summary["total"])
    cursor_id = db.decode_id_cursor(request.query_params.get("cursor", ""))
    backward = bool(request.query_params.get("back")) and cursor_id is not None
    rows, has_more = db.get_ip_events_page(ip, limit=EVENTS_PER_PAGE, cursor_id=cursor_id, backward=backward)
    if not rows and cursor_id is not None:
        # A stale cursor (for example, after rows were deleted) falls back to
        # the first page instead of a dead end with no pager links.
        cursor_id, backward = None, False
        rows, has_more = db.get_ip_events_page(ip, limit=EVENTS_PER_PAGE)
    pages = _page_count(total, EVENTS_PER_PAGE)
    current = _requested_page(request, pages) if cursor_id is not None else 1
    has_prev, has_next = _neighbours(rows, has_more, on_cursor=cursor_id is not None, backward=backward)
    path = f"/ip/{quote(ip, safe='')}"
    manually_blocked = db.is_manual_block(ip)
    subnet_blocked = db.is_subnet_blocked(ip)
    allowlisted = db.is_allowlisted(ip)
    can_block = address.version == 4 and address.is_global
    return {
        "ip": ip,
        "summary": summary,
        "total": total,
        "events": rows,
        "page": current,
        "pages": pages,
        "prev": (
            f"{path}?page={current - 1}&cursor={db.encode_id_cursor(rows[0]['id'])}&back=1"
            if rows and has_prev
            else None
        ),
        "next": (
            f"{path}?page={current + 1}&cursor={db.encode_id_cursor(rows[-1]['id'])}"
            if rows and has_next
            else None
        ),
        "variety": db.count_ip_variety(ip),
        "credentials": db.get_ip_credentials(ip, limit=IP_DETAIL_ROWS),
        "banners": db.get_ip_banners(ip, limit=IP_DETAIL_ROWS),
        "manually_blocked": manually_blocked,
        "subnet_blocked": subnet_blocked,
        "allowlisted": allowlisted,
        "can_block": can_block,
        "in_blocklist": can_block and not allowlisted and (total > 0 or manually_blocked or subnet_blocked),
    }


def _configured_blocks(settings: dict[str, Any]) -> list[dict[str, Any]]:
    rows = db.blocklist_rows(
        min_events=settings["min_events"], window_hours=settings["window_hours"], limit=settings["max_ips"]
    )
    return blocklist_feed.select(rows)


def _feed_ips(stats: dict[str, Any]) -> list[dict[str, Any]]:
    """Source-IP feed rows with allowlisted addresses removed."""
    return db.without_allowlisted(stats["ips"])


def dashboard_page(request: Request, page: str, ip_address: str | None = None) -> Any:
    """Render one of the dashboard's dedicated pages behind the same guards."""
    if setup_required():
        return setup_response()
    if page_requires_auth(request):
        return login_redirect(request)
    if page == "ip":
        try:
            address = ipaddress.ip_address((ip_address or "").strip())
        except ValueError:
            return HTMLResponse(
                "<!doctype html><title>Not found</title><h1>Not found</h1>"
                "<p>That is not a valid IP address.</p>",
                status_code=404,
            )
    nonce = secrets.token_urlsafe(16)
    admin = admin_enabled()
    tab = request.query_params.get("tab")
    if page == "credentials":
        tab = "summary" if tab == "summary" else "attempts"
    elif page == "feed" and tab not in ("rules", "configuration"):
        tab = "blocked"
    show_feed = page == "feed" and tab == "blocked"
    stats = db.get_summary() if page == "overview" or show_feed else {"generated_at": db.now_iso()}
    retention = {
        "days": db.retention_days() if page == "system" else 0,
        "admin_enabled": admin,
    }
    trend_days = 30 if request.query_params.get("trend") == "30" else 7
    hp_settings = db.honeypot_settings()
    show_rules = page == "feed" and tab == "rules"
    listing = (
        _event_listing(request, page)
        if page == "activity" or (page == "credentials" and tab == "attempts")
        else None
    )
    html = templates.get_template("dashboard.html").render(
        page=page,
        tab=tab,
        stats=stats,
        trends=db.get_trends(trend_days) if page == "overview" else None,
        trend_days=trend_days,
        sessions=db.get_attack_sessions(limit=50) if page == "sessions" else [],
        listing=listing,
        saved_filters=db.list_saved_filters() if listing else [],
        page_sizes=PAGE_SIZES,
        cred_summary=db.get_credential_summary() if page == "credentials" and tab == "summary" else None,
        ip_detail=_ip_detail(request, address) if page == "ip" else None,
        blocked=_configured_blocks(hp_settings) if show_feed else [],
        feed_ips=_feed_ips(stats) if show_feed else [],
        manual_blocks=db.list_manual_blocks() if show_rules else [],
        allowlist_entries=db.allowlist_entries() if show_rules else [],
        subnet_blocks=db.subnet_blocks() if show_rules else [],
        honeypot_settings=hp_settings,
        honeypot_port=hp_settings["port"],
        csp_nonce=nonce,
        date_format=config.DATE_FORMAT,
        relative_format=config.RELATIVE_FORMAT,
        retention=retention,
        admin_name=session_admin(request),
        session_ttl_hours=config.SESSION_TTL_HOURS,
        server=_server_summary() if page == "system" else {},
        recent_actions=db.recent_admin_actions(50) if admin and page == "system" else [],
        password_changeable=db.admin_credentials() is not None,
        password_min_length=db.password_min_length(),
    )
    return HTMLResponse(html, headers={"Content-Security-Policy": CSP_TEMPLATE.format(nonce=nonce)})


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request) -> Any:
    return dashboard_page(request, "overview")


@app.get("/sessions", response_class=HTMLResponse)
def sessions_page(request: Request) -> Any:
    return dashboard_page(request, "sessions")


@app.get("/system", response_class=HTMLResponse)
def system_page(request: Request) -> Any:
    return dashboard_page(request, "system")


@app.get("/activity", response_class=HTMLResponse)
def activity_page(request: Request) -> Any:
    return dashboard_page(request, "activity")


@app.get("/credentials", response_class=HTMLResponse)
def credentials_page(request: Request) -> Any:
    return dashboard_page(request, "credentials")


@app.get("/ip/{ip_address}", response_class=HTMLResponse)
def ip_page(request: Request, ip_address: str) -> Any:
    return dashboard_page(request, "ip", ip_address=ip_address)


@app.get("/ip/{ip_address}/report")
def ip_report(request: Request, ip_address: str) -> Any:
    """Download a short Markdown incident report for one source IP."""
    if setup_required():
        return setup_response()
    if page_requires_auth(request):
        return login_redirect(request)
    try:
        address = ipaddress.ip_address(ip_address.strip())
    except ValueError:
        return PlainTextResponse("Not found\n", status_code=404)
    if getattr(address, "scope_id", None) is not None:
        return PlainTextResponse("Not found\n", status_code=404)
    ip = str(address)
    summary = db.get_ip_summary(ip)
    events, _ = db.get_ip_events_page(ip, limit=100)
    credentials = db.get_ip_credentials(ip, limit=50)
    banners = db.get_ip_banners(ip, limit=20)
    if address.version == 4 and address.is_global:
        rules = {
            "iptables": f"iptables -A INPUT -s {ip} -j DROP",
            "nftables": f"add element inet filter ssh_blocklist {{ {ip} }}",
            "fail2ban": ip,
        }
    else:
        rules = {
            "iptables": "not applicable (not a public IPv4 address)",
            "nftables": "not applicable (not a public IPv4 address)",
            "fail2ban": "not applicable (not a public IPv4 address)",
        }
    body = incident_report.render_incident_report(
        ip, summary, events, credentials, banners, rules, db.now_iso()
    )
    safe = ip.replace(":", "_")
    return PlainTextResponse(
        body,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="incident-{safe}.md"'},
    )


@app.get("/feed/export")
def export_configured_blocks(request: Request) -> Response:
    if setup_required():
        return setup_response()
    if page_requires_auth(request):
        return login_redirect(request)
    rows = _configured_blocks(db.honeypot_settings())
    return PlainTextResponse(
        blocklist_feed.render(rows, "plain"),
        headers={"Content-Disposition": 'attachment; filename="filtered-blocklist.txt"'},
    )


@app.get("/feed", response_class=HTMLResponse)
def feed_page(request: Request) -> Any:
    return dashboard_page(request, "feed")


@app.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request) -> Any:
    return dashboard_page(request, "settings")


@app.get("/api/stats")
def api_stats(request: Request) -> Any:
    if setup_required():
        return setup_response()
    if dashboard_requires_auth(request):
        return api_auth_error()
    stats = db.get_summary()
    stats["feed_ips"] = _feed_ips(stats)
    return stats


@app.get("/api/recent")
def api_recent(request: Request) -> Any:
    """The live part of the Activity page, without the overview's full-table figures."""
    if setup_required():
        return setup_response()
    if dashboard_requires_auth(request):
        return api_auth_error()
    return db.get_recent(EVENTS_PER_PAGE)


@app.get("/api/ips")
def api_ips(
    request: Request,
    limit: int = Query(default=config.API_IP_LIMIT, ge=1, le=config.API_IP_LIMIT),
    offset: int = Query(default=0, ge=0, le=2**63 - 1),
) -> Any:
    if setup_required():
        return setup_response()
    if dashboard_requires_auth(request):
        return api_auth_error()
    return db.get_ip_rows(limit=limit, offset=offset)


BLOCKLIST_FORMATS = ("plain", "json", "fail2ban", "iptables", "nftables")


@app.get("/ssh-blocklist.txt")
def blocklist(
    request: Request,
    min_events: int = Query(default=0, ge=0, le=100_000),
    window_hours: int = Query(default=0, ge=0, le=87_600),
    limit: int = Query(default=config.BLOCKLIST_MAX_IPS, ge=1, le=config.BLOCKLIST_MAX_IPS),
    fmt: str = Query(default="plain", alias="format"),
) -> Any:
    """Raw address list, or a threshold-filtered one, for the dashboard.

    This route is public and needs no sign-in, so a firewall or script can
    fetch the list directly. The host firewall can also consume
    ``python -m app.maintenance blocklist`` (see ``deploy/blocklist-sync.sh``).
    The default (no ``min_events``) returns every address ever seen, most recent
    first; ``min_events`` (and optionally ``window_hours``) narrows it to
    repeated sources. Both forms keep only globally routable IPv4 addresses,
    using the same validation as the CLI, so private and loopback ranges are
    never emitted for a firewall to block.
    """
    if fmt not in BLOCKLIST_FORMATS:
        return json_error(400, "format must be one of: " + ", ".join(BLOCKLIST_FORMATS))
    if min_events <= 0:
        rows = [{"ip": line} for line in db.blocklist_text().splitlines() if line]
    else:
        rows = db.blocklist_rows(min_events=min_events, window_hours=window_hours, limit=limit)
    selected = blocklist_feed.select(rows)
    if fmt == "json":
        payload = {
            "generated_at": db.now_iso(),
            "min_events": min_events,
            "window_hours": window_hours,
            "count": len(selected),
            "skipped": len(rows) - len(selected),
            "ips": selected,
        }
        return PlainTextResponse(blocklist_feed.render_json(payload))
    return PlainTextResponse(blocklist_feed.render(selected, fmt))


def _normalise_block_ip(raw: str) -> str | None:
    """Only globally routable IPv4 addresses go in the firewall blocklist."""
    try:
        address = ipaddress.ip_address(raw.strip())
    except ValueError:
        return None
    if address.version != 4 or not address.is_global:
        return None
    return str(address)


@app.post("/api/blocklist/{ip}")
def admin_block_ip(request: Request, ip: str) -> Any:
    """Admin-only: add an address to the manual blocklist."""
    denied = _admin_guard(request)
    if denied:
        return denied
    normalized = _normalise_block_ip(ip)
    if normalized is None:
        return json_error(400, "only public IPv4 addresses can be blocked")
    added = db.add_manual_block(normalized)
    if added:
        db.record_admin_action(_actor(request), "blocked_ip", normalized)
    return {"ok": True, "ip": normalized, "blocked": True, "added": added}


@app.delete("/api/blocklist/{ip}")
def admin_unblock_ip(request: Request, ip: str) -> Any:
    """Admin-only: remove an address from the manual blocklist."""
    denied = _admin_guard(request)
    if denied:
        return denied
    normalized = _normalise_block_ip(ip)
    if normalized is None:
        return json_error(400, "only public IPv4 addresses can be blocked")
    removed = db.remove_manual_block(normalized)
    if removed:
        db.record_admin_action(_actor(request), "unblocked_ip", normalized)
    return {"ok": True, "ip": normalized, "blocked": False, "removed": removed}


@app.post("/api/blocklist-bulk")
def admin_block_ips(request: Request, data: AdminJson) -> Any:
    """Admin-only: add many addresses to the manual blocklist."""
    raw_ips = data.get("ips")
    if not isinstance(raw_ips, list) or not raw_ips or len(raw_ips) > 500:
        return json_error(400, "ips must be a list of 1 to 500 addresses")
    blocked: list[str] = []
    skipped: list[str] = []
    for raw in raw_ips:
        normalized = _normalise_block_ip(raw) if isinstance(raw, str) else None
        if normalized is None:
            skipped.append(str(raw))
        else:
            blocked.append(normalized)
    added = db.add_manual_blocks(blocked)
    if added:
        db.record_admin_action(
            _actor(request), "blocked_ips", f"{added} added of {len(blocked)} selected"
        )
    return {"ok": True, "blocked": blocked, "added": added, "skipped": skipped}


def _parse_network(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(raw.strip(), strict=False)
    except ValueError:
        return None


def _normalise_subnet_cidr(raw: str) -> str | None:
    """Canonical network for a new subnet block, or None when it is not allowed."""
    network = _parse_network(raw)
    if network is None or not blocklist_feed.is_public_network(network) or network.prefixlen < 8:
        return None
    return str(network)


@app.post("/api/subnet-blocks")
def admin_block_subnet(request: Request, data: AdminJson) -> Any:
    """Admin-only: block a whole public IPv4 subnet (for example a /24)."""
    if data.get("cidr") is not None:
        cidr = _normalise_subnet_cidr(str(data["cidr"]))
    else:
        prefix_raw = data.get("prefix", 24)
        if isinstance(prefix_raw, (bool, float)):
            return json_error(400, "prefix must be an integer")
        try:
            prefix = int(prefix_raw)
        except (TypeError, ValueError):
            return json_error(400, "prefix must be an integer")
        cidr = _normalise_subnet_cidr(f"{data.get('ip', '')}/{prefix}")
    if cidr is None:
        return json_error(
            400, "subnet must be a public IPv4 network between /8 and /32 that contains no private range"
        )
    added = db.add_subnet_block(cidr)
    if added:
        db.record_admin_action(_actor(request), "blocked_subnet", cidr)
    return {"ok": True, "cidr": cidr, "blocked": True, "added": added}


@app.delete("/api/subnet-blocks/{cidr:path}")
def admin_unblock_subnet(request: Request, cidr: str) -> Any:
    denied = _admin_guard(request)
    if denied:
        return denied
    # Any network can be removed, including one stored before the current rules.
    network = _parse_network(cidr)
    if network is None:
        return json_error(400, "subnet must be a network in CIDR form")
    normalized = str(network)
    removed = db.remove_subnet_block(normalized)
    if removed:
        db.record_admin_action(_actor(request), "unblocked_subnet", normalized)
    return {"ok": True, "cidr": normalized, "blocked": False, "removed": removed}


@app.post("/api/allowlist")
def admin_allowlist_add(request: Request, data: AdminJson) -> Any:
    """Admin-only: add a trusted scanner IP or CIDR to the allowlist."""
    value = db.normalise_allowlist_entry(str(data.get("value", "")))
    if value is None:
        return json_error(400, "value must be an IP address or CIDR range")
    added = db.add_allowlist_entry(value)
    if added:
        db.record_admin_action(_actor(request), "allowlisted_ip", value)
    return {"ok": True, "value": value, "added": added}


@app.delete("/api/allowlist/{value:path}")
def admin_allowlist_remove(request: Request, value: str) -> Any:
    denied = _admin_guard(request)
    if denied:
        return denied
    normalized = db.normalise_allowlist_entry(value)
    if normalized is None:
        return json_error(400, "value must be an IP address or CIDR range")
    removed = db.remove_allowlist_entry(normalized)
    if removed:
        db.record_admin_action(_actor(request), "unallowlisted_ip", normalized)
    return {"ok": True, "value": normalized, "removed": removed}


@app.post("/api/events/bulk-delete")
def admin_bulk_delete_events(request: Request, data: AdminJson) -> Any:
    """Admin-only: delete a list of selected event ids."""
    raw_ids = data.get("ids")
    if not isinstance(raw_ids, list) or not raw_ids or len(raw_ids) > 500:
        return json_error(400, "ids must be a list of 1 to 500 event ids")
    ids: list[int] = []
    for raw in raw_ids:
        if isinstance(raw, (bool, float)):
            return json_error(400, "ids must be integers")
        try:
            event_id = int(raw)
        except (TypeError, ValueError):
            return json_error(400, "ids must be integers")
        if not 0 <= event_id <= 2**63 - 1:
            return json_error(400, "event id out of range")
        ids.append(event_id)
    deleted = db.delete_events_by_ids(ids)
    if deleted:
        db.record_admin_action(
            _actor(request), "deleted_events", f"bulk deleted {deleted} events"
        )
    return {"ok": True, "deleted": deleted}


@app.get("/api/saved-filters")
def api_saved_filters(request: Request) -> Any:
    if setup_required():
        return setup_response()
    if dashboard_requires_auth(request):
        return api_auth_error()
    return {"filters": db.list_saved_filters()}


@app.post("/api/saved-filters")
def admin_save_filter(request: Request, data: AdminJson) -> Any:
    name = str(data.get("name", "")).strip()
    path = str(data.get("path", "")).strip()
    query = str(data.get("query", ""))
    if not name or len(name) > 80:
        return json_error(400, "name must be 1 to 80 characters")
    if path not in ("/activity", "/credentials"):
        return json_error(400, "path must be /activity or /credentials")
    if len(query) > 2000:
        return json_error(400, "query is too long")
    filter_id = db.add_saved_filter(name, path, query)
    if filter_id is None:
        return json_error(400, "name is required")
    db.record_admin_action(_actor(request), "saved_filter_added", name)
    return {"ok": True, "id": filter_id}


@app.delete("/api/saved-filters/{filter_id:int}")
def admin_delete_saved_filter(request: Request, filter_id: int) -> Any:
    denied = _admin_guard(request)
    if denied:
        return denied
    removed = filter_id < 2**63 and db.delete_saved_filter(filter_id)
    if removed:
        db.record_admin_action(_actor(request), "saved_filter_deleted", str(filter_id))
    return {"ok": True, "id": filter_id, "removed": removed}


@app.get("/api/honeypot-settings")
def api_honeypot_settings(request: Request) -> Any:
    if setup_required():
        return setup_response()
    if dashboard_requires_auth(request):
        return api_auth_error()
    return {**db.honeypot_settings(), "enabled": config.HONEYPOT_ENABLED}


# Held from reading the old settings until the new ones are saved. Otherwise an
# overlapping request could leave the listener on one port and save another.
_honeypot_settings_lock = asyncio.Lock()


@app.patch("/api/honeypot-settings")
@app.put("/api/honeypot-settings")
async def admin_update_honeypot_settings(request: Request, data: AdminJson) -> Any:
    async with _honeypot_settings_lock:
        return await _update_honeypot_settings(request, data)


async def _update_honeypot_settings(request: Request, data: dict[str, Any]) -> Any:
    old = db.honeypot_settings()
    group = "all"
    if request.method == "PATCH":
        if set(data) == {"port", "banner"}:
            group = "listener"
        elif set(data) == {"min_events", "window_hours", "max_ips"}:
            group = "blocklist"
        else:
            return json_error(400, "provide either listener or blocklist settings")
        data = {**old, **data}
    port_raw = data.get("port")
    banner_raw = data.get("banner")
    min_raw = data.get("min_events")
    window_raw = data.get("window_hours")
    max_raw = data.get("max_ips")
    if isinstance(port_raw, bool) or not isinstance(port_raw, int):
        return json_error(400, "port must be an integer")
    if group != "blocklist" and not 1 <= port_raw <= 65535:
        return json_error(400, "port must be between 1 and 65535")
    if not isinstance(banner_raw, str):
        return json_error(400, "banner must be text")
    banner = " ".join(banner_raw.split())
    if not banner or len(banner) > 200:
        return json_error(400, "banner must be 1 to 200 characters")
    if group != "blocklist" and not (banner.isascii() and banner.isprintable()):
        return json_error(400, "banner must be printable ASCII")
    for name, raw, low, high in (
        ("min_events", min_raw, 1, 100_000),
        ("window_hours", window_raw, 0, 87_600),
        ("max_ips", max_raw, 1, 100_000),
    ):
        if isinstance(raw, bool) or not isinstance(raw, int):
            return json_error(400, f"{name} must be an integer")
        if not low <= raw <= high:
            return json_error(400, f"{name} must be between {low} and {high}")
    if config.HONEYPOT_ENABLED and (old["port"], old["banner"]) != (port_raw, banner):
        # Try the change before storing it, so a port that cannot be bound never
        # becomes the saved setting.
        try:
            await honeypot.restart({"port": port_raw, "banner": banner})
        except Exception:
            log.exception("could not restart honeypot with the requested settings")
            with suppress(Exception):
                await honeypot.restart()
            return json_error(400, f"could not listen on port {port_raw}")
    saved = await asyncio.to_thread(
        db.set_honeypot_settings,
        group=group,
        port=port_raw,
        banner=banner,
        min_events=min_raw,
        window_hours=window_raw,
        max_ips=max_raw,
    )
    await asyncio.to_thread(
        db.record_admin_action,
        _actor(request),
        "honeypot_settings_changed",
        f"port={saved['port']} banner={len(saved['banner'])} min_events={saved['min_events']} "
        f"window_hours={saved['window_hours']} max_ips={saved['max_ips']}",
    )
    return {"ok": True, **saved, "enabled": config.HONEYPOT_ENABLED}


# Backup downloads are copied beside the database: in the container /tmp is held
# in memory, so a large copy there could exceed the container's memory limit.
_BACKUP_DOWNLOAD_PREFIX = ".backup-download-"


class _OpenFileResponse(StreamingResponse):
    """Send an open file and close it, also when the client disconnects."""

    def __init__(self, file: BinaryIO, **kwargs: Any) -> None:
        super().__init__(iter(partial(file.read, 1024 * 1024), b""), **kwargs)
        self._file = file

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._file.close()


@app.get("/api/backup")
def admin_download_backup(request: Request) -> Any:
    """Admin-only: download a consistent SQLite backup file."""
    denied = _admin_guard(request)
    if denied:
        return denied
    with _disk_copy_lock:
        # Leave MIN_FREE_MB untouched while the copy is being sent, or the disk
        # guard would delete events to make room for it.
        reserve = config.MIN_FREE_MB * 1024 * 1024 if db.retention_days() > 0 else 0
        if db.disk_free_bytes() < sum(db.page_usage_bytes()) + reserve:
            return json_error(507, "not enough free disk space for a temporary copy of the database")
        fd, path = tempfile.mkstemp(
            prefix=_BACKUP_DOWNLOAD_PREFIX, suffix=".db", dir=config.DB_PATH.parent
        )
        os.close(fd)
        dest = Path(path)
        try:
            db.backup_to(dest)
            copy = dest.open("rb")
        except Exception:
            log.exception("could not create backup download")
            return json_error(500, "could not create backup")
        finally:
            # The open file stays readable, and its space is freed once it is
            # closed, even if the client disconnects halfway.
            dest.unlink(missing_ok=True)
    size = os.fstat(copy.fileno()).st_size
    db.record_admin_action(_actor(request), "downloaded_backup", f"{size} bytes")
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return _OpenFileResponse(
        copy,
        media_type="application/octet-stream",
        headers={
            "Content-Length": str(size),
            "Content-Disposition": f'attachment; filename="honeypot-backup-{stamp}.db"',
        },
    )


@app.get("/api/maintenance/integrity")
def admin_integrity_check(request: Request) -> Any:
    denied = _admin_guard(request)
    if denied:
        return denied
    result = db.integrity_check()
    return {"ok": result == "ok", "result": result}


@app.post("/api/maintenance/vacuum")
def admin_vacuum(request: Request) -> Any:
    denied = _admin_guard(request)
    if denied:
        return denied
    before = db.database_size_bytes()
    try:
        with _disk_copy_lock:
            db.vacuum()
    except Exception:
        log.exception("vacuum failed")
        return json_error(500, "could not vacuum the database")
    after = db.database_size_bytes()
    db.record_admin_action(
        _actor(request), "vacuumed_database", f"before={before} after={after}"
    )
    return {"ok": True, "before_bytes": before, "after_bytes": after}


@app.delete("/api/events")
def admin_purge(request: Request) -> Any:
    """Admin-only purge: delete events older than N hours and/or for specific IPs.

    Query params:
      older_than_hours  - purge events older than this many hours (whole table).
      ips               - comma-separated list of IPs to purge.

    Returns the counts of rows removed for each action.
    """
    denied = _admin_guard(request)
    if denied:
        return denied

    older_than = request.query_params.get("older_than_hours")
    older_hours: int | None = None
    if older_than is not None:
        try:
            older_hours = int(older_than)
        except ValueError:
            return json_error(400, "older_than_hours must be an integer")
        if older_hours < 1:
            return json_error(400, "older_than_hours must be >= 1")

        if older_hours > (datetime.now(UTC) - datetime.min.replace(tzinfo=UTC)).days * 24:
            return json_error(400, "older_than_hours exceeds the supported date range")

    ips_raw = request.query_params.get("ips", "")
    ips = [ip.strip() for ip in ips_raw.split(",") if ip.strip()] if ips_raw else []

    removed_older = db.delete_events_older_than(older_hours) if older_hours else 0
    removed_ips = db.delete_events_for_ips(ips) if ips else 0
    if removed_older or removed_ips:
        db.record_admin_action(
            _actor(request),
            "purged_events",
            f"older_than_hours={older_hours or 0} ips={len(ips)} removed={removed_older + removed_ips}",
        )

    return {
        "removed_older_than_hours": removed_older,
        "older_than_hours": older_hours,
        "removed_ips": removed_ips,
        "ips": ips,
        "total_removed": removed_older + removed_ips,
    }


@app.get("/api/retention")
def api_retention(request: Request, days: int | None = None) -> Any:
    """Current server-side retention window, persisted in app_settings.

    Returns the active retention_days (0 when not yet configured) and how many
    events would be removed by a purge to that window. Pass ?days=N to count for
    a window that is not saved yet, so the dashboard can warn before shrinking
    it without writing anything. Public only when no admin has been configured;
    otherwise admin auth is required.
    """
    if setup_required():
        return setup_response()
    if dashboard_requires_auth(request):
        return api_auth_error()
    active = db.retention_days()
    target = active if days is None else days
    if not 0 <= target <= 9999:
        return json_error(400, "days must be between 0 and 9999")
    return {
        "retention_days": active,
        "enabled": active > 0,
        "days": target,
        "older_than": db.count_events_older_than_days(target),
    }


@app.put("/api/retention")
def admin_update_retention(request: Request, data: SmallAdminJson) -> Any:
    """Admin-only update of the GUI retention window, persisted in app_settings.

    Body (JSON): {"retention_days": <int >= 0>}

    Zero disables age-based purging. When automatic retention is enabled,
    the worker applies a positive window on its next pass.
    """
    raw = data.get("retention_days")
    if raw is None:
        return json_error(400, "retention_days is required")
    if isinstance(raw, (bool, float)):
        return json_error(400, "retention_days must be an integer")
    try:
        days = int(raw)
    except (TypeError, ValueError):
        return json_error(400, "retention_days must be an integer")
    if days < 0:
        return json_error(400, "retention_days must be >= 0")
    if days > 9999:
        return json_error(400, "retention_days must be <= 9999")

    db.set_retention_days(days)
    db.record_admin_action(_actor(request), "retention_changed", f"{days} days")
    return {
        "retention_days": days,
        "enabled": days > 0,
        "older_than": db.count_events_older_than_days(days),
    }


@app.put("/api/admin/password-min-length")
def admin_update_password_min_length(request: Request, data: SmallAdminJson) -> Any:
    """Admin-only update of the admin password minimum length, saved in app_settings.

    Body (JSON): {"password_min_length": <int 8-128>}
    """
    raw = data.get("password_min_length")
    if raw is None:
        return json_error(400, "password_min_length is required")
    if isinstance(raw, (bool, float)):
        return json_error(400, "password_min_length must be an integer")
    try:
        length = int(raw)
    except (TypeError, ValueError):
        return json_error(400, "password_min_length must be an integer")
    if length < db.PASSWORD_MIN_LENGTH_FLOOR or length > db.PASSWORD_MIN_LENGTH_CEILING:
        return json_error(400, "password_min_length must be between 8 and 128")
    saved = db.set_password_min_length(length)
    db.record_admin_action(_actor(request), "password_policy_changed", f"min_length={saved}")
    return {"password_min_length": saved}


@app.post("/api/admin/password")
def admin_change_password(request: Request, data: SmallAdminJson) -> Any:
    """Change the stored admin password after re-checking the current one.

    Every dashboard session is revoked afterwards, so a leaked cookie stops
    working as soon as the password rotates.
    """
    credentials = _admin_credentials()
    if not credentials or credentials[2] is None:
        return json_error(409, "this install signs in with WEB_ADMIN_USER/WEB_ADMIN_PASS")

    current = data.get("current_password")
    new_password = data.get("new_password")
    if not isinstance(current, str) or not isinstance(new_password, str):
        return json_error(400, "current_password and new_password are required")
    # A copied session cookie must not allow unlimited guesses at the password.
    throttle_key = _throttle_key("password:" + _client_ip(request))
    _check_throttle(throttle_key, reserve=True)
    verified = False
    try:
        verified = _verify_admin_credentials(credentials[0], current, credentials)
    finally:
        _finish_auth_attempt(throttle_key, verified)
    if not verified:
        return json_error(403, "current password is not correct")
    min_length = db.password_min_length()
    if len(new_password) < min_length:
        return json_error(400, f"new_password must be at least {min_length} characters")
    if len(new_password) > 1024:
        return json_error(400, "new_password must be 1024 characters or fewer")

    salt = secrets.token_bytes(16)
    password_hash = _password_hash(new_password, salt)
    revoked = db.update_admin_password(salt.hex(), password_hash, expected_salt=credentials[2])
    if revoked is None:
        return json_error(409, "admin credentials changed during update")
    db.record_admin_action(credentials[0], "password_changed", f"{revoked} sessions revoked")
    log.info("admin password changed; %d sessions revoked", revoked)
    response = JSONResponse({"changed": True, "sessions_revoked": revoked})
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    response.headers["Cache-Control"] = "no-store"
    return response


@app.post("/api/admin/sign-out-all")
def admin_sign_out_all(request: Request) -> Any:
    """Revoke every dashboard session, including the one making the request."""
    denied = _admin_guard(request)
    if denied:
        return denied
    actor = _actor(request)
    revoked = db.delete_all_admin_sessions()
    db.record_admin_action(actor, "signed_out_all", f"{revoked} sessions revoked")
    response = JSONResponse({"revoked": revoked})
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    response.headers["Cache-Control"] = "no-store"
    return response


@app.delete("/api/events/all")
def admin_delete_all_events(request: Request) -> Any:
    """Admin-only deletion of the entire event history."""
    denied = _admin_guard(request)
    if denied:
        return denied
    deleted = db.delete_all_events()
    db.record_admin_action(_actor(request), "deleted_all_events", f"{deleted} events")
    return {"ok": True, "deleted": deleted}


@app.delete("/api/events/{event_id:int}")
def admin_delete_event(request: Request, event_id: int) -> Any:
    """Admin-only delete of a single event by id."""
    denied = _admin_guard(request)
    if denied:
        return denied
    ok = event_id < 2**63 and db.delete_event(event_id)
    if not ok:
        return json_error(404, "event not found")
    return {"deleted": event_id, "ok": True}


@app.get("/export.csv")
def export_csv(request: Request) -> Any:
    if setup_required():
        return setup_response()
    if page_requires_auth(request):
        return login_redirect(request)
    credentials_only = request.query_params.get("credentials") == "1"
    filters, _values, _errors = _event_filters(
        request, credentials_only=credentials_only
    )
    filename = (
        "daygle-ssh-honeypot-credentials.csv"
        if credentials_only
        else "daygle-ssh-honeypot-events.csv"
    )
    return StreamingResponse(
        db.iter_events_csv(filters=filters, credentials_only=credentials_only),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/readyz")
def readyz() -> Response:
    """Readiness probe: the database must answer; the decoy is reported separately."""
    db_ok = db.ping()
    return JSONResponse(
        {
            "status": "ok" if db_ok else "unavailable",
            "database": db_ok,
            "honeypot": honeypot.listening(),
            "pending_writes": db.pending_events(),
        },
        status_code=200 if db_ok else 503,
    )


@app.get("/status.json")
def status_summary() -> Response:
    """Small public status summary for uptime checks and alerting tools."""
    db_ok = db.ping()
    counts = db.get_status_counts() if db_ok else {
        "events_total": 0, "auth_total": 0, "unique_ips": 0, "last_seen": None
    }
    return JSONResponse(
        {
            "status": "ok" if db_ok else "unavailable",
            "uptime_seconds": round(time.monotonic() - _STARTED_MONOTONIC, 1),
            "database": db_ok,
            "honeypot": honeypot.listening(),
            "pending_writes": db.pending_events(),
            "events_total": counts["events_total"],
            "unique_ips": counts["unique_ips"],
            "last_seen": counts["last_seen"],
        },
        status_code=200 if db_ok else 503,
    )


@app.get("/metrics")
def prometheus_metrics() -> Response:
    """Prometheus scrape endpoint; exposes aggregates only, never event rows."""
    db_ok = db.ping()
    metrics.set_gauge("active_connections", honeypot.active_connections())
    metrics.set_gauge("event_writes_pending", db.pending_events())
    metrics.set_gauge("database_size_bytes", db.database_size_bytes())
    metrics.set_gauge("disk_free_bytes", db.disk_free_bytes())
    metrics.set_gauge("database_up", 1 if db_ok else 0)
    metrics.set_gauge("uptime_seconds", round(time.monotonic() - _STARTED_MONOTONIC, 1))
    if db_ok:
        counts = db.get_status_counts()
        metrics.set_gauge("events_total", counts["events_total"])
        metrics.set_gauge("auth_attempts_total", counts["auth_total"])
        metrics.set_gauge("unique_ips_total", counts["unique_ips"])
    return Response(metrics.render(), media_type="text/plain; version=0.0.4; charset=utf-8")
