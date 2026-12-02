"""Dashboard + API served alongside the honeypot."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import secrets
import threading
import time
from collections import defaultdict
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from fastapi import FastAPI, Query, Request, Response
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

log = logging.getLogger("daygle.web")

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


def setup_required() -> bool:
    """Fresh databases with no environment-provided admin require initial setup."""
    if config.WEB_ADMIN_USER and config.WEB_ADMIN_PASS:
        return False
    return db.admin_setup_required()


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


class AuthThrottled(Exception):
    """Raised when a source IP has exceeded the failed-auth allowance."""


_AUTH_CACHE: dict[str, tuple[float, bool]] = {}
_AUTH_FAILURES: dict[str, list[float]] = defaultdict(list)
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


def _auth_cache_key(request: Request) -> str:
    raw = request.headers.get("Authorization", "").encode("utf-8", "replace")
    return hashlib.sha256(raw).hexdigest()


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


def _check_throttle(key: str) -> None:
    now = time.monotonic()
    with _AUTH_LOCK:
        bucket = [t for t in _AUTH_FAILURES.get(key, []) if now - t < config.AUTH_FAILURE_WINDOW_SECONDS]
        if bucket:
            _AUTH_FAILURES[key] = bucket
        else:
            _AUTH_FAILURES.pop(key, None)
        if len(bucket) >= config.AUTH_FAILURE_LIMIT:
            raise AuthThrottled


def _trim_auth_failures() -> None:
    """Evict least-recently-active keys. Caller must hold _AUTH_LOCK."""
    overflow = len(_AUTH_FAILURES) - _AUTH_FAILURES_MAX
    if overflow <= 0:
        return
    oldest = sorted(_AUTH_FAILURES, key=lambda k: _AUTH_FAILURES[k][-1])[:overflow]
    for key in oldest:
        _AUTH_FAILURES.pop(key, None)


def _record_auth_failure(key: str) -> None:
    now = time.monotonic()
    with _AUTH_LOCK:
        bucket = [t for t in _AUTH_FAILURES.get(key, []) if now - t < config.AUTH_FAILURE_WINDOW_SECONDS]
        bucket.append(now)
        _AUTH_FAILURES[key] = bucket
        _trim_auth_failures()
        metrics.inc("auth_failures_total")


def _clear_auth_failures(key: str) -> None:
    with _AUTH_LOCK:
        _AUTH_FAILURES.pop(key, None)


def admin_auth(request: Request) -> bool:
    """Return True when the request presents valid admin basic-auth credentials.

    Successful Basic-auth headers are cached briefly so dashboard polling does
    not run PBKDF2 on every request. Failed attempts are throttled per source IP.
    """
    credentials = _admin_credentials()
    if not credentials:
        return False
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Basic "):
        return False
    cache_key = _auth_cache_key(request)
    cached = _auth_cache_get(cache_key)
    if cached is not None:
        return cached
    ip = _client_ip(request)
    _check_throttle(_throttle_key(ip))
    try:
        decoded = base64.b64decode(auth.split(" ", 1)[1], validate=True).decode("utf-8")
        user, _sep, password = decoded.partition(":")
    except (IndexError, ValueError):
        _record_auth_failure(_throttle_key(ip))
        return False
    expected_user, expected_password, salt = credentials
    user_ok = secrets.compare_digest(user.encode("utf-8"), expected_user.encode("utf-8"))
    if not user_ok:
        _record_auth_failure(_throttle_key(ip))
        return False
    if salt is None:
        pass_ok = secrets.compare_digest(password.encode("utf-8"), expected_password.encode("utf-8"))
    else:
        candidate = _password_hash(password, bytes.fromhex(salt))
        pass_ok = hmac.compare_digest(candidate, expected_password)
    if not pass_ok:
        _record_auth_failure(_throttle_key(ip))
        return False
    _clear_auth_failures(_throttle_key(ip))
    _auth_cache_put(cache_key, True)
    return True


def dashboard_auth_error() -> HTMLResponse:
    """Challenge the browser for configured dashboard credentials."""
    return HTMLResponse(
        "<h1>Authentication required</h1><p>Sign in with your dashboard admin account.</p>",
        status_code=401,
        headers={"WWW-Authenticate": 'Basic realm="Daygle Dashboard", charset="UTF-8"'},
    )


def json_error(
    status_code: int,
    detail: str,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"detail": detail}, headers=headers)


def api_auth_error() -> Response:
    return json_error(
        401,
        "dashboard authentication required",
        {"WWW-Authenticate": 'Basic realm="Daygle Dashboard", charset="UTF-8"'},
    )


def _admin_guard(request: Request) -> JSONResponse | None:
    """Gate admin-only endpoints: 404 when disabled, 401 without valid auth."""
    if not admin_enabled():
        return json_error(404, "admin endpoints disabled")
    if not admin_auth(request):
        return json_error(401, "admin auth required")
    return None


def dashboard_requires_auth(request: Request) -> bool:
    """Configured deployments protect dashboard data; empty legacy installs remain public."""
    return admin_enabled() and not admin_auth(request)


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
    "form-action 'none'; "
    "frame-ancestors 'none'"
)


def _enforce_storage_limits() -> dict[str, int]:
    """Apply age retention and the last-resort disk guard.

    Runs in a worker thread; it is safe to call from tests and the scheduler.
    A window of 0 means no automatic deletion at all, including the disk guard:
    upgraded databases stay at 0 until an admin opts in.
    """
    days = db.retention_days()
    if days <= 0:
        return {"removed": 0}

    removed = db.delete_events_older_than(days * 24)
    max_bytes = config.DB_MAX_MB * 1024 * 1024
    min_free = config.MIN_FREE_MB * 1024 * 1024
    while True:
        too_big = bool(max_bytes and db.database_size_bytes() > max_bytes)
        too_little_free = bool(min_free and db.disk_free_bytes() < min_free)
        if not (too_big or too_little_free):
            break
        deleted = db.delete_oldest_events(1000)
        if not deleted:
            break
        removed += deleted
        if removed >= 100_000:
            break
    if removed:
        metrics.inc("retention_deleted_total", removed)
        log.info("retention removed %d events", removed)
    return {"removed": removed}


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
    if setup_required():
        log.warning(
            "Initial admin setup required. Read the one-time token from %s "
            "(mode 0600) and open /setup?key=... from a trusted network. "
            "The token expires after %d minutes.",
            db.setup_token_path(),
            config.SETUP_TOKEN_TTL_MINUTES,
        )
    acceptor = None
    retention_task: asyncio.Task[None] | None = None
    try:
        acceptor = await honeypot.start()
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
        await honeypot.stop(acceptor)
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


@app.middleware("http")
async def security_headers(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    request_id = request.headers.get("X-Request-ID") or secrets.token_hex(8)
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
            request.url.path,
            response.status_code,
            (time.monotonic() - started) * 1000,
        )
    return response


def valid_setup_token(request: Request) -> bool:
    return db.validate_setup_token(request.query_params.get("key", ""))


@app.get("/setup", response_class=HTMLResponse)
def setup_page(request: Request) -> Any:
    _check_throttle(_throttle_key("setup:" + _client_ip(request)))
    if not setup_required():
        return RedirectResponse("/", status_code=303)
    if not valid_setup_token(request):
        headers = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
        return HTMLResponse("This installation requires its first-run setup link.", status_code=404, headers=headers)
    return HTMLResponse(
        templates.get_template("setup.html").render(error=None, setup_key=db.setup_token()),
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"},
    )


@app.post("/setup", response_class=HTMLResponse)
async def setup_admin(request: Request) -> Any:
    _check_throttle(_throttle_key("setup:" + _client_ip(request)))
    if not setup_required():
        return HTMLResponse("Setup has already been completed.", status_code=409, headers={"Cache-Control": "no-store"})
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        return HTMLResponse("Invalid setup form.", status_code=415, headers={"Cache-Control": "no-store"})
    body = await request.body()
    if len(body) > 4096:
        return HTMLResponse("Setup form is too large.", status_code=413, headers={"Cache-Control": "no-store"})
    values = parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
    submitted_token = values.get("setup_key", [""])[0]
    if not db.validate_setup_token(submitted_token):
        _record_auth_failure(_throttle_key("setup:" + _client_ip(request)))
        return HTMLResponse("This setup link is invalid or has expired.", status_code=404, headers={"Cache-Control": "no-store"})
    username = values.get("username", [""])[0].strip()
    password = values.get("password", [""])[0]
    confirmation = values.get("password_confirm", [""])[0]
    error = None
    if not username or len(username) > 64 or ":" in username or any(ord(char) < 32 for char in username):
        error = "Choose a username between 1 and 64 characters."
    elif len(password) < 12:
        error = "Choose a password with at least 12 characters."
    elif len(password) > 1024:
        error = "Password must be 1024 characters or fewer."
    elif password != confirmation:
        error = "The password confirmation does not match."
    if error:
        return HTMLResponse(
            templates.get_template("setup.html").render(error=error, setup_key=submitted_token),
            status_code=400,
            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"},
        )

    salt = secrets.token_bytes(16)
    password_hash = _password_hash(password, salt)
    if not db.complete_admin_setup(username, salt.hex(), password_hash, submitted_token):
        return HTMLResponse("Setup has already been completed.", status_code=409, headers={"Cache-Control": "no-store"})
    return RedirectResponse("/", status_code=303, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request) -> Any:
    if setup_required():
        return setup_response()
    if dashboard_requires_auth(request):
        return dashboard_auth_error()
    nonce = secrets.token_urlsafe(16)
    stats = db.get_summary()
    admin = admin_enabled()
    days = db.retention_days()
    retention = {
        "enabled": days > 0,
        "days": days,
        "older_than": db.count_events_older_than_days(days),
        "admin_enabled": admin,
    }
    html = templates.get_template("dashboard.html").render(
        stats=stats,
        honeypot_port=config.HONEYPOT_PORT,
        csp_nonce=nonce,
        date_format=config.DATE_FORMAT,
        relative_format=config.RELATIVE_FORMAT,
        retention=retention,
    )
    return HTMLResponse(html, headers={"Content-Security-Policy": CSP_TEMPLATE.format(nonce=nonce)})


@app.get("/api/stats")
def api_stats(request: Request) -> Any:
    if setup_required():
        return setup_response()
    if dashboard_requires_auth(request):
        return api_auth_error()
    return db.get_summary()


@app.get("/api/ips")
def api_ips(
    request: Request,
    limit: int = Query(default=config.API_IP_LIMIT, ge=1, le=config.API_IP_LIMIT),
    offset: int = Query(default=0, ge=0),
) -> Any:
    if setup_required():
        return setup_response()
    if dashboard_requires_auth(request):
        return api_auth_error()
    return db.get_ip_rows(limit=limit, offset=offset)


@app.get("/ssh-blocklist.txt")
def blocklist(
    request: Request,
    min_events: int = Query(default=0, ge=0, le=100_000),
    window_hours: int = Query(default=0, ge=0, le=87_600),
    limit: int = Query(default=config.BLOCKLIST_MAX_IPS, ge=1, le=config.BLOCKLIST_MAX_IPS),
) -> Any:
    """Raw IP feed, or a filtered one for firewall consumption.

    The default (no ``min_events``) returns every address ever seen, which is
    useful for eyeballing but far too broad to block. Firewalls should pass
    ``min_events`` (and optionally ``window_hours``) to receive only repeated
    sources, with non-routable addresses removed by the same validation the
    maintenance CLI uses.
    """
    if setup_required():
        return setup_response()
    if dashboard_requires_auth(request):
        return api_auth_error()
    if min_events <= 0:
        return PlainTextResponse(db.blocklist_text())
    rows = db.blocklist_rows(min_events=min_events, window_hours=window_hours, limit=limit)
    return PlainTextResponse(blocklist_feed.render_plain(blocklist_feed.select(rows)))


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

    ips_raw = request.query_params.get("ips", "")
    ips = [ip.strip() for ip in ips_raw.split(",") if ip.strip()] if ips_raw else []

    removed_older = db.delete_events_older_than(older_hours) if older_hours else 0
    removed_ips = db.delete_events_for_ips(ips) if ips else 0

    return {
        "removed_older_than_hours": removed_older,
        "older_than_hours": older_hours,
        "removed_ips": removed_ips,
        "ips": ips,
        "total_removed": removed_older + removed_ips,
    }


@app.get("/api/retention")
def api_retention(request: Request) -> Any:
    """Current server-side retention window, persisted in app_settings.

    Returns the active retention_days (0 when not yet configured) and how many
    events would be removed by a purge to that window. Public only when no admin
    has been configured; otherwise admin auth is required.
    """
    if setup_required():
        return setup_response()
    if dashboard_requires_auth(request):
        return api_auth_error()
    days = db.retention_days()
    return {
        "retention_days": days,
        "enabled": days > 0,
        "older_than": db.count_events_older_than_days(days),
    }


@app.put("/api/retention")
async def admin_update_retention(request: Request) -> Any:
    """Admin-only update of the GUI retention window, persisted in app_settings.

    Body (JSON): {"retention_days": <int >= 0>}

    retention_days = 0 disables age-based purging. retention_days >= 1 sets the
    GUI retention window; it does not purge automatically (use /api/events with
    older_than_hours, or the Purge now button, to remove old events).
    """
    denied = _admin_guard(request)
    if denied:
        return denied

    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        return json_error(415, "content-type must be application/json")

    body = await request.body()
    if len(body) > 4096:
        return json_error(413, "request body is too large")
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
    except ValueError:
        return json_error(400, "invalid json")

    raw = data.get("retention_days") if isinstance(data, dict) else None
    if raw is None:
        return json_error(400, "retention_days is required")
    try:
        days = int(raw)
    except (TypeError, ValueError):
        return json_error(400, "retention_days must be an integer")
    if days < 0:
        return json_error(400, "retention_days must be >= 0")
    if days > 9999:
        return json_error(400, "retention_days must be <= 9999")

    db.set_retention_days(days)
    return {
        "retention_days": days,
        "enabled": days > 0,
        "older_than": db.count_events_older_than_days(days),
    }


@app.delete("/api/events/all")
def admin_delete_all_events(request: Request) -> Any:
    """Admin-only deletion of the entire event history."""
    denied = _admin_guard(request)
    if denied:
        return denied
    return {"ok": True, "deleted": db.delete_all_events()}


@app.delete("/api/events/{event_id:int}")
def admin_delete_event(request: Request, event_id: int) -> Any:
    """Admin-only delete of a single event by id."""
    denied = _admin_guard(request)
    if denied:
        return denied
    ok = db.delete_event(event_id)
    if not ok:
        return json_error(404, "event not found")
    return {"deleted": event_id, "ok": True}


@app.get("/export.csv")
def export_csv(request: Request) -> Any:
    if setup_required():
        return setup_response()
    if dashboard_requires_auth(request):
        return api_auth_error()
    return StreamingResponse(
        db.iter_events_csv(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="daygle-ssh-honeypot-events.csv"'},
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


@app.get("/metrics")
def prometheus_metrics() -> Response:
    """Prometheus scrape endpoint; exposes aggregates only, never event rows."""
    metrics.set_gauge("active_connections", honeypot.active_connections())
    metrics.set_gauge("event_writes_pending", db.pending_events())
    metrics.set_gauge("database_size_bytes", db.database_size_bytes())
    metrics.set_gauge("disk_free_bytes", db.disk_free_bytes())
    return Response(metrics.render(), media_type="text/plain; version=0.0.4; charset=utf-8")
