"""SQLite storage for honeypot connection events.

Every row is one observed event (a TCP connection, or a credential attempt).
Aggregations used by the dashboard are derived at query time, so there is no
cron job and nothing to truncate/reinsert.
"""

from __future__ import annotations

import base64
import contextlib
import csv
import io
import ipaddress
import json
import logging
import os
import secrets
import shutil
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import config, metrics

log = logging.getLogger("daygle.db")

# Schema versioning ----------------------------------------------------------
# PRAGMA user_version records which migrations a database has applied. Version
# 0 means the file predates versioning (or is brand new); both are upgraded by
# running every migration in order. To change the schema, append a migration and
# bump SCHEMA_VERSION - never edit a released migration, because databases that
# already applied it will not run it again.
SCHEMA_VERSION = 7


def _schema_v1(conn: sqlite3.Connection) -> None:
    """Baseline schema: event log, settings table and query indexes."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            ip TEXT NOT NULL,
            ip_port INTEGER,
            event TEXT NOT NULL,
            username TEXT,
            detail TEXT,
            client_version TEXT
        )
        """
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
    )
    # Superseded by the covering indexes below.
    conn.execute("DROP INDEX IF EXISTS idx_events_ip")
    # Covers age-based retention and "older than" counts.
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts)")
    # Covers the per-IP aggregates without touching the table.
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ip_event_ts ON events (ip, event, ts)")
    # Covers the hourly connection histogram.
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_event_ts ON events (event, ts)")


def _schema_v2(conn: sqlite3.Connection) -> None:
    """Dashboard sessions and the admin audit log."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS admin_sessions (
            token_hash TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            created TEXT NOT NULL,
            expires TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS admin_actions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT
        )
        """
    )


def _invalid_ip_values(conn: sqlite3.Connection) -> list[str]:
    """Distinct stored `ip` values that are not valid IPv4 or IPv6 addresses."""
    values = [row["ip"] for row in conn.execute("SELECT DISTINCT ip FROM events")]
    invalid: list[str] = []
    for value in values:
        text = str(value).strip()
        try:
            ipaddress.ip_address(text.split("%", 1)[0])
        except ValueError:
            invalid.append(value)
    return invalid


def _schema_v3(conn: sqlite3.Connection) -> None:
    """Drop event rows whose `ip` is not an IP address.

    Older honeypot builds stored connections without a usable peer address as
    ``unknown``; older or imported data may hold other placeholders such as an
    empty string or malformed text. Those rows are not addresses and must not
    reach IP lists. Real IPv4 and IPv6 addresses are kept. The pre-migration
    backup keeps the original file if removed rows are ever needed.
    """
    for value in _invalid_ip_values(conn):
        conn.execute("DELETE FROM events WHERE ip = ?", (value,))


def _schema_v4(conn: sqlite3.Connection) -> None:
    """Manually blocked addresses kept in the blocklist after their events go."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS manual_blocks (
            ip TEXT PRIMARY KEY,
            created_at TEXT NOT NULL
        )
        """
    )


def _schema_v5(conn: sqlite3.Connection) -> None:
    """Indexes for keyset paging and sorting on time, IP and event type."""
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts_id ON events (ts, id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ip_id ON events (ip, id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_event_id ON events (event, id)")


def _schema_v6(conn: sqlite3.Connection) -> None:
    """Subnet blocks, allowlist entries and saved dashboard filters."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS subnet_blocks (
            cidr TEXT PRIMARY KEY,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS allowlist (
            value TEXT PRIMARY KEY,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS saved_filters (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            path TEXT NOT NULL,
            query TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )


def _schema_v7(conn: sqlite3.Connection) -> None:
    """An index that holds everything the credential summary reads.

    ``idx_events_ts_id`` goes: every index already ends in the row id, so it
    repeated ``idx_events_ts``. That frees more space than the new one takes.
    """
    conn.execute("DROP INDEX IF EXISTS idx_events_ts_id")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_events_credentials ON events (detail, username) "
        "WHERE event IN ('password', 'pubkey')"
    )


# (version, description, apply) in ascending order. Versions are never reused,
# reordered or skipped: the runner stops at SCHEMA_VERSION.
MIGRATIONS: tuple[tuple[int, str, Callable[[sqlite3.Connection], None]], ...] = (
    (1, "baseline events and settings schema", _schema_v1),
    (2, "dashboard sessions and admin audit log", _schema_v2),
    (3, "remove events recorded with the unknown placeholder IP", _schema_v3),
    (4, "manual blocklist entries", _schema_v4),
    (5, "keyset paging indexes on time, IP and event type", _schema_v5),
    (6, "subnet blocks, allowlist and saved filters", _schema_v6),
    (7, "credential summary index", _schema_v7),
)


def schema_version(conn: sqlite3.Connection | None = None) -> int:
    """Schema version recorded in the database (0 for unversioned files)."""
    return int((conn or _connect()).execute("PRAGMA user_version").fetchone()[0])


def migrate(conn: sqlite3.Connection | None = None) -> int:
    """Apply pending migrations and return how many ran.

    Each migration commits together with its version bump, so an interrupted or
    failing upgrade leaves the database at its previous version rather than a
    half-applied schema. A database written by a newer build is refused instead
    of being opened under assumptions its schema may no longer satisfy.
    """
    target = conn or _connect()
    current = schema_version(target)
    if current > SCHEMA_VERSION:
        raise RuntimeError(
            f"database schema version {current} is newer than this build supports "
            f"({SCHEMA_VERSION}); upgrade the app or restore a matching backup"
        )
    applied = 0
    for version, description, apply in MIGRATIONS:
        if version <= current:
            continue
        log.info("applying schema migration %s: %s", version, description)
        if target.in_transaction:
            # Migrations need their own transaction so a failure can roll back
            # without discarding unrelated pending work.
            target.commit()
        try:
            target.execute("BEGIN IMMEDIATE")
            apply(target)
            target.execute(f"PRAGMA user_version = {int(version)}")
            target.commit()
        except Exception:
            target.rollback()
            raise
        applied += 1
    if applied:
        # Building an index writes it to the log first, which keeps that size.
        _truncate_log(target, 5)
    return applied


def pending_migrations(conn: sqlite3.Connection | None = None) -> list[int]:
    """Migration versions this build still has to apply to the database."""
    current = schema_version(conn)
    return [version for version, _, _ in MIGRATIONS if version > current]


def _backup_before_migration(conn: sqlite3.Connection) -> Path | None:
    """Copy a database that already holds data before its first migration runs.

    Rolling back across a schema change is a restore, not a rebuild: an older
    build refuses a file stamped by a newer one, so the copy taken here is the
    only way back. SQLite's backup API gives a consistent snapshot under WAL
    without pausing writers, and the file is rotated with `BACKUP_KEEP` like any
    other auto-named backup. A brand-new database has nothing to preserve.
    """
    if not pending_migrations(conn):
        return None
    tables = {
        row["name"]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    }
    if "events" not in tables:
        return None
    version = schema_version(conn)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
    dest = config.DATA_DIR / "backups" / f"honeypot-pre-v{version}-{stamp}.db"
    try:
        backup_to(dest)
        prune_backups(dest.parent, config.BACKUP_KEEP)
    except (OSError, sqlite3.Error):
        # Starting is more useful than refusing, but the upgrade now has no way
        # back, so say so loudly rather than migrating quietly.
        log.exception("could not back up the database before migrating it")
        return None
    log.info("upgrading schema from v%s; pre-migration backup at %s", version, dest)
    return dest


TS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

# Attacker-controlled strings are capped so a single client cannot bloat the
# database (or the dashboard) with megabyte-sized usernames or banners.
MAX_FIELD_LEN = 512
# A cursor key holds one clipped field (at most MAX_FIELD_LEN code points).
# UTF-8 JSON plus base64 stays under 4 KB for that worst case.
MAX_CURSOR_LEN = 4096

# Default event-retention window for a brand-new database, in days. Databases
# that already existed before retention was configured stay at 0 (opt-in) so an
# upgrade never deletes history on its own.
DEFAULT_RETENTION_DAYS = 30

# How many admin actions are kept in `admin_actions`. The table is append-only
# from the dashboard's side, but it must not grow without bound, so the hourly
# retention check drops everything older than the newest rows kept here. A few
# hundred entries cover months of routine changes and purges.
ADMIN_ACTIONS_KEEP = 500

# Timestamp for the one-time setup token. Older installs have the token value
# but no timestamp; init_db backfills it without invalidating the link.
SETUP_TOKEN_CREATED_KEY = "setup_token_created"  # noqa: S105 - settings key, not a secret

CSV_HEADER = ("timestamp_utc", "ip", "ip_port", "event", "username", "detail", "client_version")

# Spreadsheet apps evaluate cells starting with these as formulas.
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

_IP_AGGREGATE_SQL = """
    SELECT ip,
           SUM(event = 'connect') AS connections,
           SUM(event IN ('password', 'pubkey')) AS auth_attempts,
           MIN(ts) AS first_seen,
           MAX(ts) AS last_seen
    FROM events
    GROUP BY ip
    ORDER BY last_seen DESC
"""

_IP_KEYS = ("ip", "connections", "auth_attempts", "first_seen", "last_seen")

# The overview figures that need every event, from one pass over the table.
# Reading it once per figure made the page several times slower.
_SUMMARY_SQL = """
    WITH per_ip AS (
        SELECT ip,
               SUM(event = 'connect') AS connections,
               SUM(event IN ('password', 'pubkey')) AS auth_attempts,
               COUNT(*) AS events,
               MIN(ts) AS first_seen,
               MAX(ts) AS last_seen
        FROM events
        GROUP BY ip
    )
    SELECT 'totals' AS part, NULL AS ip, SUM(connections) AS connections,
           SUM(auth_attempts) AS auth_attempts, SUM(events) AS events,
           MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen,
           COUNT(*) AS ips, SUM(last_seen >= :cutoff) AS ips_24h
    FROM per_ip
    UNION ALL
    SELECT * FROM (
        SELECT 'top', *, NULL, NULL FROM per_ip
        ORDER BY connections DESC, last_seen DESC LIMIT :top
    )
    UNION ALL
    SELECT * FROM (
        SELECT 'ips', *, NULL, NULL FROM per_ip
        ORDER BY last_seen DESC LIMIT :ips
    )
"""

# Large deletions run in batches that aim for this many seconds each, with a
# pause in between. SQLite retries a locked write every 0.1 s, so the pause is
# long enough for waiting event writes and sign-ins to get their turn.
_BATCH_SECONDS = 0.5
_BATCH_PAUSE = 0.12
_BATCH_MIN = 500
_BATCH_MAX = 20_000

_local = threading.local()

# Bumped whenever the database file is replaced underneath the process (a
# restore). Threads cache their connection, and a cached handle keeps writing to
# the unlinked file after the swap, so every thread reopens on its next use.
_generation = 0


def _create_private(path: Path) -> None:
    """Create an empty owner-only file, so its content is never briefly readable.

    Raises FileExistsError when something is already there.
    """
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))


def _open() -> sqlite3.Connection:
    config.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    # The database holds the setup token, the password hash and captured
    # credentials. SQLite gives the -wal and -shm files the same mode.
    with contextlib.suppress(FileExistsError):
        _create_private(config.DB_PATH)
    conn = sqlite3.connect(config.DB_PATH, timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def _connect() -> sqlite3.Connection:
    """Return this thread's cached connection, opening it on first use.

    Use as ``with _connect() as conn:`` - the block commits on success and
    rolls back on error; the connection itself stays open for reuse.
    """
    conn = getattr(_local, "conn", None)
    if conn is None or getattr(_local, "generation", None) != _generation:
        if conn is not None:
            with contextlib.suppress(sqlite3.Error):
                conn.close()
        conn = _local.conn = _open()
        _local.generation = _generation
    return conn


# Event writer --------------------------------------------------------------
# SQLite writes are serialized behind one worker thread. Network callbacks
# submit work and return immediately, so a slow checkpoint cannot stall the
# asyncio event loop. The bounded semaphore prevents an attacker from growing
# the queue without limit; excess events are dropped and counted.

_writer = ThreadPoolExecutor(max_workers=1, thread_name_prefix="daygle-event-writer")
_pending_writes = threading.BoundedSemaphore(config.EVENT_QUEUE_SIZE)
_pending_lock = threading.Lock()
_pending_count = 0
_pending_zero = threading.Event()
_pending_zero.set()
_stopping = threading.Event()


def _wait_for_lock(fn: Callable[..., Any], *args: Any) -> Any:
    """Run a queued write, retrying for as long as the database is locked.

    A vacuum or another process can hold the lock for longer than one attempt
    waits. Newer events stay in the bounded queue meanwhile.
    """
    while True:
        try:
            return fn(*args)
        except sqlite3.OperationalError as exc:
            if exc.sqlite_errorcode & 0xFF != sqlite3.SQLITE_BUSY or _stopping.is_set():
                raise
            log.warning("database is locked; %d event writes are waiting", pending_events())


def _finish_write() -> None:
    """Mark one queued write complete and wake wait_for_pending at zero."""
    global _pending_count
    with _pending_lock:
        _pending_count -= 1
        if _pending_count <= 0:
            _pending_zero.set()
    _pending_writes.release()


def _submit_tracked(fn: Callable[..., Any], *args: Any) -> Future[Any] | None:
    """Queue a write, or return None when the bounded queue is full."""
    global _pending_count
    if not _pending_writes.acquire(blocking=False):
        metrics.inc("events_dropped_total")
        return None
    with _pending_lock:
        _pending_count += 1
        _pending_zero.clear()
    try:
        return _writer.submit(fn, *args)
    except Exception:
        _finish_write()
        raise


def _run_event_write(
    event: str,
    ip: str,
    ip_port: int | None,
    username: str | None,
    detail: str | None,
    client_version: str | None,
) -> int:
    try:
        return _wait_for_lock(record_event, event, ip, ip_port, username, detail, client_version)
    except Exception:
        log.exception("event write failed")
        raise
    finally:
        _finish_write()


def submit_event(
    event: str,
    ip: str,
    ip_port: int | None = None,
    username: str | None = None,
    detail: str | None = None,
    client_version: str | None = None,
) -> Future[int] | None:
    """Queue an event write and return its future, or None when the queue is full."""
    future = _submit_tracked(
        _run_event_write, event, ip, ip_port, username, detail, client_version
    )
    if future is None:
        log.warning("event queue full; dropping %s event", event)
    return future


def _run_client_version_update(event_id: int, version: str) -> None:
    try:
        _wait_for_lock(set_client_version, event_id, version)
    except Exception:
        log.exception("client banner update failed")
    finally:
        _finish_write()


def submit_set_client_version(event_id: int | None, version: str | None) -> None:
    """Queue a banner update without blocking the connection callback."""
    if event_id is None or not version:
        return
    try:
        _submit_tracked(_run_client_version_update, event_id, version)
    except Exception:
        log.exception("could not queue client banner update")


def wait_for_pending(timeout: float = 10.0) -> bool:
    """Wait until queued writes have drained. Returns False on timeout."""
    return _pending_zero.wait(timeout)


def pending_events() -> int:
    """Number of event writes still queued (for /readyz and metrics)."""
    with _pending_lock:
        return _pending_count


def shutdown_writer() -> None:
    """Drain and stop the event writer (process shutdown/tests)."""
    _stopping.set()
    _writer.shutdown(wait=True)


# Setup-token file ----------------------------------------------------------

def setup_token_path() -> Path:
    return config.DATA_DIR / "setup_token"


def _write_setup_token_file(token: str | None) -> None:
    """Write the token outside the database with owner-only permissions."""
    path = setup_token_path()
    try:
        if token:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.unlink(missing_ok=True)
            _create_private(path)
            path.write_text(token + "\n", encoding="utf-8")
        else:
            path.unlink(missing_ok=True)
    except OSError:
        log.exception("could not update setup token file %s", path)


def _setup_token_created() -> str | None:
    row = _connect().execute(
        "SELECT value FROM app_settings WHERE key = ?", (SETUP_TOKEN_CREATED_KEY,)
    ).fetchone()
    return row["value"] if row and row["value"] else None


def _setup_token_expired(created: str | None) -> bool:
    if not created:
        return False
    try:
        then = datetime.strptime(created, TS_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        return True
    return datetime.now(UTC) - then > timedelta(minutes=config.SETUP_TOKEN_TTL_MINUTES)


def validate_setup_token(token: str) -> bool:
    """Constant-time token check plus the configured age limit."""
    expected = setup_token()
    if not expected or not token:
        return False
    if not secrets.compare_digest(expected.encode("utf-8"), token.encode("utf-8")):
        return False
    return not _setup_token_expired(_setup_token_created())


def init_db() -> None:
    conn = _connect()
    tables = {row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    # An events table means this database predates this run (fresh files have no
    # tables yet). Used to keep automatic retention opt-in for upgrades.
    existing_install = "events" in tables
    legacy_install = existing_install and "app_settings" not in tables
    _backup_before_migration(conn)
    migrate(conn)
    token: str | None = None
    with conn:
        conn.execute("CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        conn.execute(
            "INSERT OR IGNORE INTO app_settings (key, value) VALUES ('admin_setup', ?)",
            ("complete" if legacy_install else "required",),
        )
        # The one-time setup link exists while the install has no dashboard
        # account at all: a fresh database, or a database upgraded from before
        # the setup feature that never had credentials. Environment-provided
        # credentials or a stored account mean setup is already done.
        env_credentials = bool(config.WEB_ADMIN_USER and config.WEB_ADMIN_PASS)
        if not env_credentials and not _stored_admin_credentials(conn):
            token = setup_token()
            created = _setup_token_created()
            if not token or _setup_token_expired(created):
                token = secrets.token_urlsafe(32)
                conn.execute(
                    "INSERT INTO app_settings (key, value) VALUES ('setup_token', ?)"
                    " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (token,),
                )
                conn.execute(
                    "INSERT INTO app_settings (key, value) VALUES (?, ?)"
                    " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (SETUP_TOKEN_CREATED_KEY, now_iso()),
                )
            elif not created:
                conn.execute(
                    "INSERT INTO app_settings (key, value) VALUES (?, ?)",
                    (SETUP_TOKEN_CREATED_KEY, now_iso()),
                )
        else:
            conn.execute("DELETE FROM app_settings WHERE key IN ('setup_token', ?)", (SETUP_TOKEN_CREATED_KEY,))
        retention = conn.execute(
            "SELECT value FROM app_settings WHERE key = 'retention_days'"
        ).fetchone()
        if not retention or not retention["value"]:
            # Brand-new databases get the 30-day default; upgraded databases
            # default to 0 so enabling deletion is an explicit choice.
            conn.execute(
                "INSERT INTO app_settings (key, value) VALUES ('retention_days', ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                ("0" if existing_install else str(DEFAULT_RETENTION_DAYS),),
            )
    purge_expired_admin_sessions()
    _write_setup_token_file(token)
    # Files created by older versions followed the umask, usually 0644.
    for suffix in ("", "-wal", "-shm"):
        with contextlib.suppress(OSError):
            os.chmod(str(config.DB_PATH) + suffix, 0o600)


def admin_setup_required() -> bool:
    row = _connect().execute("SELECT value FROM app_settings WHERE key = 'admin_setup'").fetchone()
    return bool(row and row["value"] == "required")


def _stored_admin_credentials(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT COUNT(*) AS found FROM app_settings "
        "WHERE key IN ('admin_username', 'admin_salt', 'admin_password_hash')"
    ).fetchone()
    return bool(row and row["found"] == 3)


def admin_credentials() -> dict[str, str] | None:
    rows = {
        row["key"]: row["value"]
        for row in _connect().execute(
            "SELECT key, value FROM app_settings "
            "WHERE key IN ('admin_username', 'admin_salt', 'admin_password_hash')"
        )
    }
    if not {"admin_username", "admin_salt", "admin_password_hash"} <= rows.keys():
        return None
    return {
        "username": rows["admin_username"],
        "salt": rows["admin_salt"],
        "password_hash": rows["admin_password_hash"],
    }


def setup_token() -> str | None:
    row = _connect().execute("SELECT value FROM app_settings WHERE key = 'setup_token'").fetchone()
    return row["value"] if row and row["value"] else None


def complete_admin_setup(
    username: str,
    salt: str,
    password_hash: str,
    token: str,
    *,
    require_token: bool = True,
) -> bool:
    """Store the initial admin account once; concurrent setup requests cannot replace it.

    ``require_token`` is False only when the caller already established that the
    request came from the local machine or a private network.
    """
    conn = _connect()
    conn.execute("BEGIN IMMEDIATE")
    try:
        state = conn.execute(
            "SELECT value FROM app_settings WHERE key = 'admin_setup'"
        ).fetchone()
        stored_token = conn.execute(
            "SELECT value FROM app_settings WHERE key = 'setup_token'"
        ).fetchone()
        created = conn.execute(
            "SELECT value FROM app_settings WHERE key = ?", (SETUP_TOKEN_CREATED_KEY,)
        ).fetchone()
        # Setup is open for a fresh install ("required") and for an upgraded
        # database that never had an account ("complete" with no credentials).
        setup_open = bool(state) and (
            state["value"] == "required"
            or (state["value"] == "complete" and not _stored_admin_credentials(conn))
        )
        token_ok = not require_token or bool(
            stored_token
            and secrets.compare_digest(
                stored_token["value"].encode("utf-8"), token.encode("utf-8")
            )
            and not _setup_token_expired(created["value"] if created else None)
        )
        if not setup_open or not token_ok:
            conn.rollback()
            return False
        conn.executemany(
            "INSERT INTO app_settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [
                ("admin_username", username),
                ("admin_salt", salt),
                ("admin_password_hash", password_hash),
                ("admin_setup", "complete"),
                ("setup_token", ""),
                (SETUP_TOKEN_CREATED_KEY, ""),
            ],
        )
        conn.commit()
        _write_setup_token_file(None)
        return True
    except Exception:
        conn.rollback()
        raise


# Dashboard sessions --------------------------------------------------------

def create_admin_session(
    token_hash: str, username: str, ttl_hours: int, *, expected_salt: str | None = None
) -> bool:
    """Record a signed-in session; only the hash of the cookie value is stored."""
    # Sign-in is the natural moment to drop sessions nobody can use any more,
    # so the table cannot grow for the lifetime of the deployment.
    now = datetime.now(UTC)
    expires = now + timedelta(hours=ttl_hours)
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if expected_salt is not None and not _salt_matches(conn, expected_salt):
            return False
        conn.execute("DELETE FROM admin_sessions WHERE expires <= ?", (_fmt(now),))
        conn.execute(
            "INSERT OR REPLACE INTO admin_sessions (token_hash, username, created, expires)"
            " VALUES (?, ?, ?, ?)",
            (token_hash, username, _fmt(now), _fmt(expires)),
        )
    return True


def admin_session_username(token_hash: str) -> str | None:
    """Username for a live session, or None when it is missing or expired."""
    row = _connect().execute(
        "SELECT username FROM admin_sessions WHERE token_hash = ? AND expires > ?",
        (token_hash, now_iso()),
    ).fetchone()
    return row["username"] if row else None


def delete_admin_session(token_hash: str) -> None:
    with _connect() as conn:
        conn.execute("DELETE FROM admin_sessions WHERE token_hash = ?", (token_hash,))


def purge_expired_admin_sessions() -> int:
    with _connect() as conn:
        return conn.execute(
            "DELETE FROM admin_sessions WHERE expires <= ?", (now_iso(),)
        ).rowcount


def delete_all_admin_sessions() -> int:
    """Revoke every dashboard session; returns how many rows were removed."""
    with _connect() as conn:
        return conn.execute("DELETE FROM admin_sessions").rowcount


def _salt_matches(conn: sqlite3.Connection, expected: str) -> bool:
    row = conn.execute("SELECT value FROM app_settings WHERE key = 'admin_salt'").fetchone()
    return row is not None and row[0] == expected


def update_admin_password(salt: str, password_hash: str, *, expected_salt: str) -> int | None:
    """Rotate credentials and revoke sessions atomically unless another update won."""
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not _salt_matches(conn, expected_salt):
            return None
        conn.executemany(
            "UPDATE app_settings SET value = ? WHERE key = ?",
            [(salt, "admin_salt"), (password_hash, "admin_password_hash")],
        )
        return conn.execute("DELETE FROM admin_sessions").rowcount


def _drop_old_admin_actions(conn: sqlite3.Connection, keep: int) -> int:
    """Delete every admin action outside the newest `keep` rows."""
    return conn.execute(
        "DELETE FROM admin_actions WHERE id NOT IN "
        "(SELECT id FROM admin_actions ORDER BY id DESC LIMIT ?)",
        (keep,),
    ).rowcount


def record_admin_action(actor: str, action: str, detail: str = "") -> None:
    """Append one admin action and keep the table at its newest rows.

    The cap is applied on every write, so the audit log stays bounded whether or
    not the retention worker is running. Admin actions are rare (a few a day), so
    the extra indexed delete costs nothing. Failing to log must not fail the
    request.
    """
    try:
        with _connect() as conn:
            conn.execute(
                "INSERT INTO admin_actions (ts, actor, action, detail) VALUES (?, ?, ?, ?)",
                (now_iso(), _clip(actor) or "admin", action, _clip(detail)),
            )
            _drop_old_admin_actions(conn, ADMIN_ACTIONS_KEEP)
    except sqlite3.Error:
        log.exception("could not record admin action %s", action)


def recent_admin_actions(limit: int = 5) -> list[dict[str, str]]:
    """Newest admin actions first, for the System audit log."""
    rows = _connect().execute(
        "SELECT ts, actor, action, detail FROM admin_actions ORDER BY id DESC LIMIT ?",
        (max(1, limit),),
    ).fetchall()
    return [dict(row) for row in rows]


def prune_admin_actions(keep: int = ADMIN_ACTIONS_KEEP) -> int:
    """Drop all but the newest `keep` admin actions; returns how many went.

    `record_admin_action` already applies the default cap on every write, so
    this is for trimming a table that grew some other way (a restored backup, an
    older database) or for applying a different cap.
    """
    if keep < 0:
        raise ValueError("keep must be >= 0")
    with _connect() as conn:
        return _drop_old_admin_actions(conn, keep)


def _fmt(dt: datetime) -> str:
    return dt.strftime(TS_FORMAT)


def now_iso() -> str:
    return _fmt(datetime.now(UTC))


def _clip(value: str | None) -> str | None:
    if value is None or len(value) <= MAX_FIELD_LEN:
        return value
    return value[:MAX_FIELD_LEN]


def _redact_detail(event: str, detail: str | None) -> str | None:
    """Apply the configured sensitive-data policy at the storage boundary."""
    if detail is not None and event in {"password", "pubkey"} and not config.STORE_CREDENTIALS:
        return "[redacted]"
    return detail


def record_event(
    event: str,
    ip: str,
    ip_port: int | None = None,
    username: str | None = None,
    detail: str | None = None,
    client_version: str | None = None,
) -> int:
    """Insert one event row and return its id."""
    with _connect() as conn:
        cur = conn.execute(
            "INSERT INTO events (ts, ip, ip_port, event, username, detail, client_version)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                now_iso(),
                ip,
                ip_port,
                event,
                _clip(username),
                _clip(_redact_detail(event, detail)),
                _clip(client_version),
            ),
        )
        event_id = int(cur.lastrowid)
    # Count only after the write commits.
    metrics.inc("events_recorded_total")
    return event_id


def set_client_version(event_id: int, client_version: str | None) -> None:
    """Fill in the client banner once the SSH version exchange has completed."""
    if not client_version:
        return
    with _connect() as conn:
        conn.execute(
            "UPDATE events SET client_version = ? WHERE id = ? AND client_version IS NULL",
            (_clip(client_version), event_id),
        )


def _ip_rows(conn: sqlite3.Connection, limit: int | None = None, offset: int = 0) -> list[dict[str, Any]]:
    sql = _IP_AGGREGATE_SQL
    params: tuple[Any, ...] = ()
    if limit is not None and limit > 0:
        sql += " LIMIT ? OFFSET ?"
        params = (limit, max(0, offset))
    return [dict(r) for r in conn.execute(sql, params)]


def get_ip_rows(limit: int | None = None, offset: int = 0) -> list[dict[str, Any]]:
    """Per-IP aggregates, newest first, optionally paginated."""
    return _ip_rows(_connect(), limit=limit, offset=offset)


def _hourly(conn: sqlite3.Connection, hours: int) -> list[dict[str, Any]]:
    now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
    start = now - timedelta(hours=hours - 1)
    rows = conn.execute(
        """
        SELECT substr(ts, 1, 13) AS bucket, COUNT(*) AS count
        FROM events
        WHERE event = 'connect' AND ts >= ?
        GROUP BY bucket
        """,
        (_fmt(start),),
    ).fetchall()
    counts = {r["bucket"]: r["count"] for r in rows}
    out: list[dict[str, Any]] = []
    for i in range(hours):
        t = start + timedelta(hours=i)
        out.append({"label": t.strftime("%H:00"), "count": counts.get(t.strftime("%Y-%m-%dT%H"), 0)})
    return out


def _recent_events(conn: sqlite3.Connection, limit: int) -> list[dict[str, Any]]:
    return [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))]


def get_recent(limit: int = 25) -> dict[str, Any]:
    """Newest events and the event count, for the live Activity table."""
    conn = _connect()
    total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    return {"recent": _recent_events(conn, limit), "events_total": total}


def get_summary(
    recent_limit: int = 25,
    top_limit: int = 8,
    ip_limit: int | None = None,
) -> dict[str, Any]:
    """Everything the dashboard needs, in one bounded call.

    ``ip_limit`` defaults to DASHBOARD_IP_LIMIT; pass 0 for no limit. The
    response always reports ``ips_total`` so the UI can say when it is truncated.
    """
    limit = config.DASHBOARD_IP_LIMIT if ip_limit is None else ip_limit
    limit = limit if limit > 0 else None
    cutoff = _fmt(datetime.now(UTC) - timedelta(hours=24))
    conn = _connect()
    totals: dict[str, Any] = {}
    top_ips: list[dict[str, Any]] = []
    ips: list[dict[str, Any]] = []
    for row in conn.execute(_SUMMARY_SQL, {"cutoff": cutoff, "top": top_limit, "ips": limit or -1}):
        if row["part"] == "totals":
            totals = dict(row)
        else:
            (top_ips if row["part"] == "top" else ips).append({key: row[key] for key in _IP_KEYS})
    connections_24h, auth_24h = (
        conn.execute(
            f"SELECT COUNT(*) FROM events WHERE event IN ({events}) AND ts >= ?", (cutoff,)  # nosec B608  # noqa: S608
        ).fetchone()[0]
        for events in ("'connect'", "'password', 'pubkey'")
    )
    recent = _recent_events(conn, recent_limit)
    hourly = _hourly(conn, 24)
    counts = {
        "connections_total": totals["connections"] or 0,
        "connections_24h": connections_24h,
        "auth_total": totals["auth_attempts"] or 0,
        "auth_24h": auth_24h,
        "events_total": totals["events"] or 0,
        "unique_ips": totals["ips"],
        "unique_ips_24h": totals["ips_24h"] or 0,
    }
    return {
        "generated_at": now_iso(),
        **counts,
        "last_seen": totals["last_seen"],
        "last_event": recent[0] if recent else None,
        "top_ips": top_ips,
        "recent": recent,
        "hourly": hourly,
        "ips": ips,
        "ips_total": counts["unique_ips"],
        "ips_truncated": bool(limit and len(ips) < counts["unique_ips"]),
        "ips_limit": limit,
    }


def get_credential_summary(limit: int = 5) -> dict[str, list[dict[str, Any]]]:
    """Most tried usernames, passwords/keys, and username/password pairs.

    Only password and public-key attempts with a non-empty value are counted.
    Each list is ordered by count descending, then value ascending, and holds
    at most ``limit`` rows.
    """
    conn = _connect()

    def top(columns: str) -> list[dict[str, Any]]:
        # SQLite would otherwise pick an index on the event type and look up
        # every attempt in the table. The WHERE clause must repeat the index's.
        # Usernames take a little longer than a second index would, but that one
        # would slow down every large purge.
        sql = f"""
            SELECT {columns}, COUNT(*) AS count
            FROM events INDEXED BY idx_events_credentials
            WHERE event IN ('password', 'pubkey')
              AND {" AND ".join(f"{column} != ''" for column in columns.split(", "))}
            GROUP BY {columns}
            ORDER BY count DESC, {columns}
            LIMIT ?
        """  # nosec B608  # noqa: S608
        return [dict(row) for row in conn.execute(sql, (max(1, limit),))]

    return {
        "usernames": [
            {"value": row["username"], "count": row["count"]}
            for row in top("username")
        ],
        "passwords": [
            {"value": row["detail"], "count": row["count"]}
            for row in top("detail")
        ],
        "pairs": top("username, detail"),
    }


def _allowlist_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parsed allowlist entries; invalid stored text is ignored."""
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for row in _connect().execute("SELECT value FROM allowlist"):
        raw = str(row["value"]).strip()
        try:
            if "/" in raw:
                networks.append(ipaddress.ip_network(raw, strict=False))
            else:
                address = ipaddress.ip_address(raw)
                networks.append(ipaddress.ip_network(address))
        except ValueError:
            continue
    return networks


def _covered_by_allowlist(
    value: str,
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] | None = None,
) -> bool:
    """True when an address or network is covered by (or overlaps) the allowlist."""
    networks = _allowlist_networks() if networks is None else networks
    text = str(value).strip()
    if not text or not networks:
        return False
    try:
        if "/" in text:
            net = ipaddress.ip_network(text, strict=False)
            return any(net.version == item.version and net.overlaps(item) for item in networks)
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    return any(item.version == address.version and address in item for item in networks)


def normalise_allowlist_entry(raw: str) -> str | None:
    """Return a canonical IP or CIDR for the allowlist, or None when invalid."""
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        if "/" in text:
            return str(ipaddress.ip_network(text, strict=False))
        address = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return None
    return str(address)


def allowlist_entries() -> list[dict[str, str]]:
    """Trusted scanner addresses or ranges, newest first."""
    rows = _connect().execute(
        "SELECT value, created_at FROM allowlist ORDER BY created_at DESC, value ASC"
    ).fetchall()
    return [dict(row) for row in rows]


def add_allowlist_entry(value: str) -> bool:
    with _connect() as conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO allowlist (value, created_at) VALUES (?, ?)",
            (value, now_iso()),
        )
        return bool(cur.rowcount)


def remove_allowlist_entry(value: str) -> bool:
    with _connect() as conn:
        cur = conn.execute("DELETE FROM allowlist WHERE value = ?", (value,))
        return bool(cur.rowcount)


def is_allowlisted(ip: str) -> bool:
    return _covered_by_allowlist(ip)


def without_allowlisted(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rows whose ``ip`` is not allowlisted, reading the allowlist only once."""
    networks = _allowlist_networks()
    return [row for row in rows if not _covered_by_allowlist(row["ip"], networks)]


def subnet_blocks() -> list[dict[str, str]]:
    rows = _connect().execute(
        "SELECT cidr, created_at FROM subnet_blocks ORDER BY created_at DESC, cidr ASC"
    ).fetchall()
    return [dict(row) for row in rows]


def add_subnet_block(cidr: str) -> bool:
    with _connect() as conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO subnet_blocks (cidr, created_at) VALUES (?, ?)",
            (cidr, now_iso()),
        )
        return bool(cur.rowcount)


def remove_subnet_block(cidr: str) -> bool:
    with _connect() as conn:
        cur = conn.execute("DELETE FROM subnet_blocks WHERE cidr = ?", (cidr,))
        return bool(cur.rowcount)


def is_subnet_blocked(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for row in subnet_blocks():
        try:
            if address in ipaddress.ip_network(row["cidr"], strict=False):
                return True
        except ValueError:
            continue
    return False


def list_saved_filters() -> list[dict[str, Any]]:
    rows = _connect().execute(
        "SELECT id, name, path, query, created_at FROM saved_filters ORDER BY id DESC LIMIT 100"
    ).fetchall()
    return [dict(row) for row in rows]


def add_saved_filter(name: str, path: str, query: str) -> int | None:
    clean_name = _clip(str(name or "").strip())
    if not clean_name:
        return None
    clean_query = str(query or "").lstrip("?")
    if len(clean_query) > 2000:
        clean_query = clean_query[:2000]
    with _connect() as conn:
        cur = conn.execute(
            "INSERT INTO saved_filters (name, path, query, created_at) VALUES (?, ?, ?, ?)",
            (clean_name, path, clean_query, now_iso()),
        )
        conn.execute(
            "DELETE FROM saved_filters WHERE id NOT IN "
            "(SELECT id FROM saved_filters ORDER BY id DESC LIMIT 100)"
        )
        return int(cur.lastrowid)


def delete_saved_filter(filter_id: int) -> bool:
    with _connect() as conn:
        cur = conn.execute("DELETE FROM saved_filters WHERE id = ?", (filter_id,))
        return bool(cur.rowcount)


def blocklist_text() -> str:
    """Unique source IPs plus manual and subnet blocks, minus allowlisted ones."""
    conn = _connect()
    allow = _allowlist_networks()
    entries: dict[str, str] = {}
    for row in conn.execute(
        "SELECT ip, MAX(ts) AS seen FROM events GROUP BY ip"
    ):
        entries[row["ip"]] = row["seen"] or ""
    for row in conn.execute("SELECT ip, created_at FROM manual_blocks"):
        value = row["ip"]
        if row["created_at"] > entries.get(value, ""):
            entries[value] = row["created_at"]
    for row in conn.execute("SELECT cidr, created_at FROM subnet_blocks"):
        value = row["cidr"]
        if row["created_at"] > entries.get(value, ""):
            entries[value] = row["created_at"]
    # Sort by seen timestamp descending, then address ascending.
    ordered = sorted(entries.items(), key=lambda item: item[0])
    ordered.sort(key=lambda item: item[1], reverse=True)
    return "".join(
        f"{ip}\n" for ip, _seen in ordered if not _covered_by_allowlist(ip, allow)
    )


def list_manual_blocks() -> list[str]:
    return [row["ip"] for row in _connect().execute("SELECT ip FROM manual_blocks ORDER BY created_at DESC")]


def is_manual_block(ip: str) -> bool:
    row = _connect().execute("SELECT 1 FROM manual_blocks WHERE ip = ?", (ip,)).fetchone()
    return row is not None


def add_manual_block(ip: str) -> bool:
    """Add an address to the manual blocklist. Returns True if it was new."""
    with _connect() as conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO manual_blocks (ip, created_at) VALUES (?, ?)",
            (ip, now_iso()),
        )
        return bool(cur.rowcount)


def add_manual_blocks(ips: list[str]) -> int:
    """Add addresses to the manual blocklist together; returns how many were new."""
    now = now_iso()
    with _connect() as conn:
        return conn.executemany(
            "INSERT OR IGNORE INTO manual_blocks (ip, created_at) VALUES (?, ?)",
            [(ip, now) for ip in ips],
        ).rowcount


def remove_manual_block(ip: str) -> bool:
    """Remove an address from the manual blocklist. Returns True if removed."""
    with _connect() as conn:
        cur = conn.execute("DELETE FROM manual_blocks WHERE ip = ?", (ip,))
        return bool(cur.rowcount)


def get_ip_summary(ip: str) -> dict[str, Any]:
    """Totals and first/last seen times for one source address."""
    row = _connect().execute(
        """
        SELECT COUNT(*) AS total,
               COALESCE(SUM(event = 'connect'), 0) AS connections,
               COALESCE(SUM(event IN ('password', 'pubkey')), 0) AS auth_attempts,
               MIN(ts) AS first_seen,
               MAX(ts) AS last_seen
        FROM events
        WHERE ip = ?
        """,
        (ip,),
    ).fetchone()
    return dict(row) if row else {
        "total": 0, "connections": 0, "auth_attempts": 0, "first_seen": None, "last_seen": None,
    }


def get_ip_events_page(
    ip: str,
    limit: int = 25,
    cursor_id: int | None = None,
    backward: bool = False,
) -> tuple[list[dict[str, Any]], bool]:
    """One address's events, newest row id first, plus a more flag.

    Pages are keyed by the row id instead of an OFFSET. ``backward`` asks for
    the page before ``cursor_id``; rows still come back newest first. The
    boolean is true when another page exists in the query direction.
    """
    params: list[Any] = [ip]
    clause = ""
    reverse = bool(backward and cursor_id is not None)
    if cursor_id is not None:
        op = ">" if reverse else "<"
        clause = f" AND id {op} ?"  # nosec B608
        params.append(cursor_id)
    order = "ASC" if reverse else "DESC"
    fetch_limit = max(1, limit)
    select_sql = f"SELECT id, ts, ip, ip_port, event, username, detail, client_version FROM events WHERE ip = ?{clause} ORDER BY id {order} LIMIT ?"  # nosec B608  # noqa: S608
    rows = _connect().execute(select_sql, [*params, fetch_limit + 1]).fetchall()
    has_more = len(rows) > fetch_limit
    result = [dict(row) for row in rows[:fetch_limit]]
    if reverse:
        result.reverse()
    return result, has_more


def count_ip_variety(ip: str) -> dict[str, int]:
    """How many distinct credentials and client banners one address sent."""
    conn = _connect()
    credentials = conn.execute(
        """
        SELECT COUNT(*) AS c FROM (
            SELECT DISTINCT event, username, detail FROM events
            WHERE ip = ? AND event IN ('password', 'pubkey')
        )
        """,
        (ip,),
    ).fetchone()
    banners = conn.execute(
        "SELECT COUNT(DISTINCT client_version) AS c FROM events WHERE ip = ? AND client_version != ''",
        (ip,),
    ).fetchone()
    return {"credentials": int(credentials["c"]), "banners": int(banners["c"])}


def get_ip_credentials(ip: str, limit: int) -> list[dict[str, Any]]:
    """Distinct credentials one address tried, most tried first."""
    rows = _connect().execute(
        """
        SELECT event, username, detail, COUNT(*) AS attempts,
               MIN(ts) AS first_seen, MAX(ts) AS last_seen
        FROM events
        WHERE ip = ? AND event IN ('password', 'pubkey')
        GROUP BY event, username, detail
        ORDER BY attempts DESC, last_seen DESC
        LIMIT ?
        """,
        (ip, max(1, limit)),
    ).fetchall()
    return [dict(row) for row in rows]


def get_ip_banners(ip: str, limit: int) -> list[dict[str, Any]]:
    """Client banners one address sent, most seen first."""
    rows = _connect().execute(
        """
        SELECT client_version AS banner, COUNT(*) AS events,
               MIN(ts) AS first_seen, MAX(ts) AS last_seen
        FROM events
        WHERE ip = ? AND client_version IS NOT NULL AND client_version != ''
        GROUP BY client_version
        ORDER BY events DESC, last_seen DESC
        LIMIT ?
        """,
        (ip, max(1, limit)),
    ).fetchall()
    return [dict(row) for row in rows]


def blocklist_rows(
    min_events: int = 1,
    window_hours: int = 0,
    limit: int = 10_000,
) -> list[dict[str, Any]]:
    """Per-IP evidence for firewall enforcement, most active first.

    Only automatic offenders with at least ``min_events`` events inside
    ``window_hours`` are returned, and ``limit`` caps only those automatic
    entries; ``window_hours <= 0`` considers all recorded history. Manual
    blocks are always returned, independent of ``min_events`` and ``limit``.
    The caller is responsible for validating the addresses before using them
    in firewall rules - see ``app/blocklist.py``.
    """
    cutoff = (
        _fmt(datetime.now(UTC) - timedelta(hours=window_hours))
        if window_hours > 0
        else "1970-01-01T00:00:00Z"
    )
    conn = _connect()
    allow = _allowlist_networks()
    rows = conn.execute(
        """
        SELECT ip,
               COUNT(*) AS events,
               SUM(event IN ('password', 'pubkey')) AS auth_attempts,
               MAX(ts) AS last_seen
        FROM events
        WHERE ts >= ?
          AND ip NOT IN (SELECT ip FROM manual_blocks)
          AND ip NOT IN (SELECT value FROM allowlist)
        GROUP BY ip
        HAVING COUNT(*) >= ?
        ORDER BY events DESC, last_seen DESC
        """,
        (cutoff, max(1, min_events)),
    )
    # Filter allowlisted CIDR ranges before the automatic-entry cap so trusted
    # scanners cannot use up the limit and hide real offenders.
    merged: dict[str, dict[str, Any]] = {}
    auto_limit = max(1, limit)
    for row in rows:
        if _covered_by_allowlist(row["ip"], allow):
            continue
        merged[row["ip"]] = dict(row)
        if len(merged) >= auto_limit:
            break
    manual_stats = {
        row["ip"]: dict(row)
        for row in conn.execute(
            """
            SELECT ip,
                   COUNT(*) AS events,
                   SUM(event IN ('password', 'pubkey')) AS auth_attempts,
                   MAX(ts) AS last_seen
            FROM events
            WHERE ts >= ? AND ip IN (SELECT ip FROM manual_blocks)
            GROUP BY ip
            """,
            (cutoff,),
        )
    }
    for manual in conn.execute("SELECT ip, created_at FROM manual_blocks"):
        stats = manual_stats.get(manual["ip"])
        if stats is None:
            merged[manual["ip"]] = {
                "ip": manual["ip"],
                "events": 0,
                "auth_attempts": 0,
                "last_seen": manual["created_at"],
                "manual": True,
            }
        else:
            stats["manual"] = True
            merged[manual["ip"]] = stats
    for subnet in conn.execute("SELECT cidr, created_at FROM subnet_blocks"):
        merged[subnet["cidr"]] = {
            "ip": subnet["cidr"],
            "events": 0,
            "auth_attempts": 0,
            "last_seen": subnet["created_at"],
            "manual": True,
            "subnet": True,
        }
    merged = {
        ip: row for ip, row in merged.items() if not _covered_by_allowlist(ip, allow)
    }
    ordered = sorted(
        merged.values(),
        key=lambda row: (row["events"], row["last_seen"] or ""),
        reverse=True,
    )
    return ordered


def _like_pattern(value: str) -> str:
    """Case-insensitive substring pattern with LIKE wildcards escaped."""
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _event_where(
    filters: dict[str, str] | None,
    credentials_only: bool = False,
) -> tuple[str, list[Any]]:
    """Build a parameterised WHERE clause for event filters.

    Recognised keys: ip, username, credential, method, after, before. Text
    fields match any substring; after/before are inclusive ISO-UTC bounds.
    """
    filters = filters or {}
    clauses: list[str] = []
    params: list[Any] = []
    if credentials_only:
        clauses.append("event IN ('password', 'pubkey')")
    method = (filters.get("method") or "").strip()
    if method:
        clauses.append("event = ?")
        params.append(method)
    for column in ("ip", "username", "credential"):
        value = (filters.get(column) or "").strip()
        if not value:
            continue
        target = "detail" if column == "credential" else column
        clauses.append(f"{target} LIKE ? ESCAPE '\\'")
        params.append(_like_pattern(value))
    after = (filters.get("after") or "").strip()
    if after:
        clauses.append("ts >= ?")
        params.append(after)
    before = (filters.get("before") or "").strip()
    if before:
        clauses.append("ts <= ?")
        params.append(before)
    if not clauses:
        return "", params
    return " WHERE " + " AND ".join(clauses), params


EVENT_SORT_COLUMNS: dict[str, str] = {
    "time": "ts",
    "ip": "ip",
    "username": "COALESCE(username, '')",
}


def _cursor_key(sort: str, row: dict[str, Any]) -> str:
    if sort == "time":
        return str(row.get("ts") or "")
    if sort == "username":
        return str(row.get("username") or "")
    return str(row.get("ip") or "")


def _encode_cursor(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_cursor(token: str, max_len: int) -> dict[str, Any] | None:
    """Decode a cursor holding a row id SQLite can bind, or return None."""
    token = (token or "").strip()
    if not token or len(token) > max_len:
        return None
    try:
        padded = token + "=" * (-len(token) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    if not isinstance(payload, dict):
        return None
    row_id = payload.get("i")
    if not isinstance(row_id, int) or isinstance(row_id, bool) or not 0 <= row_id < 2**63:
        return None
    return payload


def encode_event_cursor(sort: str, direction: str, row: dict[str, Any]) -> str:
    """Opaque cursor pointing at one row for the given sort order."""
    return _encode_cursor({"s": sort, "d": direction, "k": _cursor_key(sort, row), "i": int(row["id"])})


def decode_event_cursor(token: str, sort: str, direction: str) -> dict[str, Any] | None:
    """Decode a cursor, or return None when it is malformed or for another sort."""
    payload = _decode_cursor(token, MAX_CURSOR_LEN)
    if payload is None or payload.get("s") != sort or payload.get("d") != direction:
        return None
    key = payload.get("k")
    if not isinstance(key, str):
        return None
    try:
        # An escaped unpaired surrogate decodes as JSON but cannot be bound.
        key.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return {"key": key, "id": payload["i"]}


def encode_id_cursor(row_id: int) -> str:
    """Opaque row-id cursor for the IP timeline."""
    return _encode_cursor({"i": int(row_id)})


def decode_id_cursor(token: str) -> int | None:
    payload = _decode_cursor(token, 128)
    return payload["i"] if payload else None


def query_events_page(
    filters: dict[str, str] | None = None,
    limit: int = 25,
    credentials_only: bool = False,
    sort: str = "time",
    direction: str = "desc",
    cursor: dict[str, Any] | None = None,
    backward: bool = False,
) -> tuple[list[dict[str, Any]], int, bool]:
    """Filtered events in the requested order, plus total and more flag.

    Pages are keyed by (sort value, id) instead of an OFFSET. ``cursor`` is a
    boundary row from ``decode_event_cursor``. Set ``backward`` to fetch the
    page before that boundary; rows come back in the normal sort order. The
    boolean is true when another page exists in the query direction.
    """
    if sort not in EVENT_SORT_COLUMNS:
        sort = "time"
    direction = "asc" if direction == "asc" else "desc"
    where, params = _event_where(filters, credentials_only=credentials_only)
    conn = _connect()
    # For credentials SQLite prefers an index on the event type alone, which means
    # looking up and sorting every attempt. Name the ones that avoid that.
    active = {key for key, value in (filters or {}).items() if value.strip()}
    count_index = list_index = ""
    if credentials_only and active and active <= {"username", "credential"}:
        count_index = " INDEXED BY idx_events_credentials"
    if credentials_only and sort == "time":
        list_index = " INDEXED BY idx_events_event_ts"
    count_sql = f"SELECT COUNT(*) AS c FROM events{count_index}{where}"  # nosec B608  # noqa: S608
    total = int(conn.execute(count_sql, params).fetchone()["c"])
    if not total:
        return [], 0, False
    column = EVENT_SORT_COLUMNS[sort]
    clauses = where
    query_params: list[Any] = list(params)
    reverse = bool(backward and cursor is not None)
    if cursor is not None:
        op = "<" if direction == "desc" else ">"
        if reverse:
            op = ">" if op == "<" else "<"
        cursor_clause = f"({column} {op} ? OR ({column} = ? AND id {op} ?))"  # nosec B608
        clauses += (" AND " if clauses else " WHERE ") + cursor_clause
        query_params.extend([cursor["key"], cursor["key"], cursor["id"]])
    order_dir = direction.upper()
    if reverse:
        order_dir = "ASC" if order_dir == "DESC" else "DESC"
    fetch_limit = max(1, limit)
    select_sql = f"SELECT id, ts, ip, ip_port, event, username, detail, client_version FROM events{list_index}{clauses} ORDER BY {column} {order_dir}, id {order_dir} LIMIT ?"  # nosec B608  # noqa: S608
    rows = conn.execute(select_sql, [*query_params, fetch_limit + 1]).fetchall()
    has_more = len(rows) > fetch_limit
    result = [dict(row) for row in rows[:fetch_limit]]
    if reverse:
        result.reverse()
    return result, total, has_more


def _csv_safe(value: Any) -> Any:
    """Neutralise spreadsheet formula injection in attacker-supplied text."""
    if isinstance(value, str) and value.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + value
    return value


def iter_events_csv(
    batch_size: int = 1000,
    filters: dict[str, str] | None = None,
    credentials_only: bool = False,
) -> Iterator[str]:
    """Yield the event log (or filtered rows) as CSV, one chunk per batch.

    Uses a dedicated connection because a streaming response may resume the
    generator on a different worker thread each time.
    """
    where, params = _event_where(filters, credentials_only=credentials_only)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(CSV_HEADER)
    conn = _open()
    try:
        csv_sql = f"SELECT ts, ip, ip_port, event, username, detail, client_version FROM events{where} ORDER BY id ASC"  # nosec B608  # noqa: S608
        cur = conn.execute(csv_sql, params)
        while True:
            rows = cur.fetchmany(batch_size)
            if not rows:
                break
            writer.writerows([_csv_safe(v) for v in row] for row in rows)
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate()
    finally:
        conn.close()
    if buf.tell():
        yield buf.getvalue()


# Deletion helpers -----------------------------------------------------------

def _truncate_log(conn: sqlite3.Connection, seconds: float = 0) -> bool:
    """Empty the write-ahead log file, which otherwise keeps its largest size.

    This fails while another connection is checkpointing or still reading older
    rows, so it is retried for up to ``seconds``.
    """
    deadline = time.monotonic() + seconds
    timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
    # Waiting for a reader blocks writers, so keep each attempt short.
    conn.execute("PRAGMA busy_timeout = 250")
    try:
        while conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
            if time.monotonic() >= deadline:
                return False
            time.sleep(_BATCH_PAUSE)
        return True
    finally:
        conn.execute(f"PRAGMA busy_timeout = {int(timeout)}")


def _delete_in_batches(where: str, params: Sequence[Any]) -> int:
    """Delete matching events without holding the write lock for long.

    Each batch is its own transaction, so an interrupted run keeps its progress.
    Emptying the log between batches stops it from outgrowing the database.
    """
    sql = f"DELETE FROM events WHERE id IN (SELECT id FROM events WHERE {where} LIMIT ?)"  # nosec B608  # noqa: S608
    conn = _connect()
    removed = 0
    size = _BATCH_MIN
    while True:
        started = time.monotonic()
        with conn:
            deleted = conn.execute(sql, (*params, size)).rowcount
        removed += deleted
        if deleted < size:
            if removed > _BATCH_MIN:
                _truncate_log(conn, 5)
            return removed
        _truncate_log(conn)
        took = time.monotonic() - started
        if took < _BATCH_SECONDS / 2:
            size = min(size * 2, _BATCH_MAX)
        elif took > _BATCH_SECONDS:
            size = max(size // 2, _BATCH_MIN)
        time.sleep(_BATCH_PAUSE)


def delete_event(event_id: int) -> bool:
    """Delete a single event by id. Returns True if a row was removed."""
    with _connect() as conn:
        cur = conn.execute("DELETE FROM events WHERE id = ?", (event_id,))
        return bool(cur.rowcount)


def delete_events_by_ids(ids: list[int]) -> int:
    """Delete selected event ids in chunks; returns how many rows were removed."""
    clean = sorted({int(i) for i in ids if isinstance(i, int) and not isinstance(i, bool)})
    if not clean:
        return 0
    removed = 0
    with _connect() as conn:
        for start in range(0, len(clean), 500):
            chunk = clean[start:start + 500]
            placeholders = ", ".join("?" * len(chunk))
            cur = conn.execute(
                f"DELETE FROM events WHERE id IN ({placeholders})",  # nosec B608  # noqa: S608
                chunk,
            )
            removed += int(cur.rowcount)
    return removed


def delete_events_for_ips(ips: list[str]) -> int:
    """Delete all events whose source IP is in `ips`. Returns rows removed."""
    if not ips:
        return 0
    return _delete_in_batches(f"ip IN ({', '.join('?' * len(ips))})", ips)


def delete_all_events() -> int:
    """Delete the complete event history. Returns rows removed.

    Without a WHERE clause SQLite drops whole pages, which is far quicker than
    batches. New events wait in the queue until it is done.
    """
    conn = _connect()
    with conn:
        removed = int(conn.execute("DELETE FROM events").rowcount)
    if removed > _BATCH_MIN:
        _truncate_log(conn, 5)
    return removed


def delete_invalid_ip_events() -> int:
    """Delete event rows whose `ip` is not a valid IPv4 or IPv6 address.

    Covers ``unknown`` and any other placeholder or malformed value. Returns how
    many rows were removed. Used by the maintenance cleanup command for
    databases that predate migration 3 or had rows re-imported afterwards.
    """
    return sum(_delete_in_batches("ip = ?", (value,)) for value in _invalid_ip_values(_connect()))


def delete_events_older_than(hours: int) -> int:
    """Delete events older than `hours` hours. Returns rows removed."""
    if hours <= 0:
        return 0
    cutoff = (datetime.now(UTC) - timedelta(hours=hours)).strftime(TS_FORMAT)
    return _delete_in_batches("ts < ?", (cutoff,))


def count_events_older_than(hours: int) -> int:
    """How many events are older than `hours` hours (for retention UI)."""
    if hours <= 0:
        return 0
    conn = _connect()
    cutoff = (datetime.now(UTC) - timedelta(hours=hours)).strftime(TS_FORMAT)
    row = conn.execute("SELECT COUNT(*) AS c FROM events WHERE ts < ?", (cutoff,)).fetchone()
    return int(row["c"]) if row else 0


def retention_days() -> int:
    """Active retention window in days, persisted in app_settings.

    Returns 0 when no GUI retention policy has been configured yet (legacy or
    unconfigured installs). 0 disables server-side age-based purging.
    """
    row = _connect().execute(
        "SELECT value FROM app_settings WHERE key = 'retention_days'"
    ).fetchone()
    if not row or not row["value"]:
        return 0
    try:
        return int(row["value"])
    except ValueError:
        return 0





def set_retention_days(days: int) -> None:
    """Persist the GUI retention window in days. 0 disables it."""
    with _connect() as conn:
        conn.execute(
            "INSERT INTO app_settings (key, value) VALUES ('retention_days', ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(int(days)),),
        )


PASSWORD_MIN_LENGTH_FLOOR = 8
PASSWORD_MIN_LENGTH_CEILING = 128


def password_min_length() -> int:
    """Admin password minimum length, persisted in app_settings.

    Falls back to config.PASSWORD_MIN_LENGTH when no value is stored, so the
    environment variable acts as the default and the dashboard can override it.
    """
    row = _connect().execute(
        "SELECT value FROM app_settings WHERE key = 'password_min_length'"
    ).fetchone()
    if not row or not row["value"]:
        return config.PASSWORD_MIN_LENGTH
    try:
        value = int(row["value"])
    except ValueError:
        return config.PASSWORD_MIN_LENGTH
    return min(PASSWORD_MIN_LENGTH_CEILING, max(PASSWORD_MIN_LENGTH_FLOOR, value))


def set_password_min_length(length: int) -> int:
    """Persist the admin password minimum length; returns the clamped value."""
    value = min(PASSWORD_MIN_LENGTH_CEILING, max(PASSWORD_MIN_LENGTH_FLOOR, int(length)))
    with _connect() as conn:
        conn.execute(
            "INSERT INTO app_settings (key, value) VALUES ('password_min_length', ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(value),),
        )
    return value


def count_events_older_than_days(days: int) -> int:
    """How many events are older than `days` days (for retention UI)."""
    if days <= 0:
        return 0
    return count_events_older_than(days * 24)


def delete_oldest_events(limit: int) -> int:
    """Delete the oldest `limit` events. Returns rows removed."""
    if limit <= 0:
        return 0
    with _connect() as conn:
        cur = conn.execute(
            "DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id ASC LIMIT ?)",
            (limit,),
        )
        return int(cur.rowcount)


# Maintenance ---------------------------------------------------------------

def ping() -> bool:
    """Return True when the database answers a trivial query."""
    try:
        row = _connect().execute("SELECT 1 AS ok").fetchone()
        return bool(row and row["ok"] == 1)
    except sqlite3.Error:
        return False


def database_size_bytes() -> int:
    """Approximate on-disk size of the database, including WAL/SHM files."""
    total = 0
    for suffix in ("", "-wal", "-shm"):
        path = Path(str(config.DB_PATH) + suffix)
        with contextlib.suppress(OSError):
            total += path.stat().st_size
    return total


def page_usage_bytes() -> tuple[int, int]:
    """Bytes holding data, and bytes SQLite will reuse before growing the file.

    Deleting rows only moves their pages from the first figure to the second;
    the file itself never shrinks without VACUUM.
    """
    conn = _connect()
    page_size, pages, free = (
        int(conn.execute(f"PRAGMA {name}").fetchone()[0])
        for name in ("page_size", "page_count", "freelist_count")
    )
    return (pages - free) * page_size, free * page_size


def disk_free_bytes() -> int:
    try:
        return shutil.disk_usage(config.DB_PATH.parent).free
    except OSError:
        return 0


def backup_to(destination: Path | str) -> Path:
    """Create a consistent online backup using SQLite's backup API.

    The destination is written to a temporary file and atomically replaced, so a
    failed backup never leaves a partial file in place.
    """
    dest = Path(destination)
    dest.parent.mkdir(parents=True, exist_ok=True)
    _copy_database(config.DB_PATH, dest, dest.with_name(dest.name + ".tmp"))
    return dest


def _copy_database(source: Path, dest: Path, tmp: Path) -> None:
    """Copy a database, including its write-ahead log, over ``dest`` in one step.

    ``tmp`` must be on the same filesystem as ``dest``; it is always removed.
    """
    tmp.unlink(missing_ok=True)
    try:
        _create_private(tmp)
        with (
            contextlib.closing(sqlite3.connect(source)) as src,
            contextlib.closing(sqlite3.connect(tmp)) as target,
        ):
            src.backup(target)
        os.replace(tmp, dest)
    finally:
        tmp.unlink(missing_ok=True)


def _validate_backup(path: Path) -> None:
    """Refuse a file that is not an intact honeypot database.

    Restoring copies over the only history the deployment has, so the source is
    checked read-only before anything is replaced: it must open as SQLite, pass
    ``integrity_check`` and contain the events table.
    """
    if not path.is_file():
        raise FileNotFoundError(path)
    try:
        conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    except sqlite3.Error as exc:
        raise ValueError(f"{path} is not a readable SQLite database") from exc
    try:
        result = conn.execute("PRAGMA integrity_check").fetchone()
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
    except sqlite3.DatabaseError as exc:
        raise ValueError(f"{path} is not a valid SQLite database") from exc
    finally:
        conn.close()
    if not result or result[0] != "ok":
        raise ValueError(f"{path} failed SQLite integrity_check")
    if "events" not in tables:
        raise ValueError(f"{path} does not contain honeypot tables")


def restore_from(source: Path | str) -> None:
    """Replace the live database from a validated backup. Stop the app first."""
    global _generation
    src = Path(source)
    if not src.exists():
        raise FileNotFoundError(src)
    if src.resolve() == config.DB_PATH.resolve():
        raise ValueError("source and destination are the same file")
    _validate_backup(src)
    # Build the replacement beside the live file first: until that copy is
    # complete, a full disk or an interrupted run must leave the live database
    # and its write-ahead log exactly as they were.
    replacement = Path(str(config.DB_PATH) + ".restore")
    _copy_database(src, replacement, Path(str(replacement) + ".tmp"))
    try:
        current = _local.__dict__.pop("conn", None)
        if current is not None:
            current.close()
        for suffix in ("-wal", "-shm"):
            Path(str(config.DB_PATH) + suffix).unlink(missing_ok=True)
        os.replace(replacement, config.DB_PATH)
        # Any other thread's cached handle still points at the replaced file.
        _generation += 1
    finally:
        replacement.unlink(missing_ok=True)


def prune_backups(directory: Path | str, keep: int, prefix: str = "honeypot-") -> list[Path]:
    """Delete all but the newest ``keep`` backups in ``directory``.

    Only files named with ``prefix`` are considered, so unrelated databases in
    the same directory are left alone. ``keep <= 0`` disables pruning. Returns
    the removed paths.
    """
    if keep <= 0:
        return []
    folder = Path(directory)
    if not folder.is_dir():
        return []
    candidates: list[tuple[float, str, Path]] = []
    for path in folder.glob(f"{prefix}*.db"):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            candidates.append((path.stat().st_mtime, path.name, path))
        except OSError:
            continue
    candidates.sort(reverse=True)
    removed: list[Path] = []
    for _, _, path in candidates[keep:]:
        try:
            path.unlink()
            removed.append(path)
        except OSError:
            log.warning("could not remove old backup %s", path, exc_info=True)
    return removed


def vacuum() -> None:
    """Rebuild the database file, reclaiming free pages."""
    conn = _open()
    try:
        conn.execute("VACUUM")
        # The rebuilt database went through the write-ahead log.
        if not _truncate_log(conn, 60):
            log.warning("the write-ahead log is in use and could not be shrunk after the vacuum")
    finally:
        conn.close()


def integrity_check() -> str:
    """Run SQLite's integrity check; 'ok' means the file is healthy."""
    row = _connect().execute("PRAGMA integrity_check").fetchone()
    return str(row[0]) if row else "unknown"


def get_status_counts() -> dict[str, Any]:
    """Small aggregate snapshot for status and Prometheus endpoints."""
    row = _connect().execute(
        """
        SELECT COUNT(*) AS events_total,
               COALESCE(SUM(event IN ('password', 'pubkey')), 0) AS auth_total,
               COUNT(DISTINCT ip) AS unique_ips,
               MAX(ts) AS last_seen
        FROM events
        """
    ).fetchone()
    return dict(row) if row else {
        "events_total": 0, "auth_total": 0, "unique_ips": 0, "last_seen": None
    }


# Runtime settings ----------------------------------------------------------

def _app_setting(key: str) -> str | None:
    row = _connect().execute(
        "SELECT value FROM app_settings WHERE key = ?", (key,)
    ).fetchone()
    return row["value"] if row and row["value"] else None


def _clamped_int_setting(key: str, default: int, low: int, high: int) -> int:
    raw = _app_setting(key)
    if raw is None:
        return min(high, max(low, int(default)))
    try:
        value = int(raw)
    except ValueError:
        value = int(default)
    return min(high, max(low, value))


def _clean_banner(value: str) -> str:
    """Collapse banner whitespace without changing the text on every read."""
    return " ".join(str(value or "").split())[:MAX_FIELD_LEN]


def honeypot_settings() -> dict[str, Any]:
    """Effective honeypot and blocklist rules, saved settings override env."""
    banner = _clean_banner(_app_setting("honeypot_banner") or config.HONEYPOT_BANNER)
    return {
        # Port 0 is allowed for an OS-assigned test listener; the settings API
        # still rejects 0 when saving a port.
        "port": _clamped_int_setting("honeypot_port", config.HONEYPOT_PORT, 0, 65535),
        "banner": banner,
        "min_events": _clamped_int_setting(
            "blocklist_min_events", config.BLOCKLIST_MIN_EVENTS, 1, 100_000
        ),
        "window_hours": _clamped_int_setting(
            "blocklist_window_hours", config.BLOCKLIST_WINDOW_HOURS, 0, 87_600
        ),
        "max_ips": _clamped_int_setting(
            "blocklist_max_ips", config.BLOCKLIST_MAX_IPS, 1, 100_000
        ),
    }


def set_honeypot_settings(
    *,
    port: int,
    banner: str,
    min_events: int,
    window_hours: int,
    max_ips: int,
    group: str = "all",
) -> dict[str, Any]:
    """Persist honeypot and blocklist rules; returns the clamped values."""
    clean_banner = _clean_banner(banner)
    values = {
        "honeypot_port": str(min(65535, max(1, int(port)))),
        "honeypot_banner": clean_banner or config.HONEYPOT_BANNER,
        "blocklist_min_events": str(min(100_000, max(1, int(min_events)))),
        "blocklist_window_hours": str(min(87_600, max(0, int(window_hours)))),
        "blocklist_max_ips": str(min(100_000, max(1, int(max_ips)))),
    }
    if group != "all":
        prefix = {"listener": "honeypot_", "blocklist": "blocklist_"}[group]
        values = {key: value for key, value in values.items() if key.startswith(prefix)}
    with _connect() as conn:
        conn.executemany(
            "INSERT INTO app_settings (key, value) VALUES (?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            values.items(),
        )
    return honeypot_settings()


# Trends --------------------------------------------------------------------

def _daily_counts(
    conn: sqlite3.Connection, start: str, end: str, auth_only: bool = False
) -> dict[str, int]:
    if auth_only:
        sql = (
            "SELECT substr(ts, 1, 10) AS day, COUNT(*) AS c FROM events "
            "WHERE ts >= ? AND ts < ? AND event IN ('password', 'pubkey') GROUP BY day"
        )
    else:
        sql = (
            "SELECT substr(ts, 1, 10) AS day, COUNT(*) AS c FROM events "
            "WHERE ts >= ? AND ts < ? GROUP BY day"
        )
    return {row["day"]: int(row["c"]) for row in conn.execute(sql, (start, end))}


def _new_ip_counts(conn: sqlite3.Connection, start: str, end: str) -> dict[str, int]:
    rows = conn.execute(
        """
        SELECT substr(first_ts, 1, 10) AS day, COUNT(*) AS c FROM (
            SELECT ip, MIN(ts) AS first_ts FROM events GROUP BY ip
        ) WHERE first_ts >= ? AND first_ts < ? GROUP BY day
        """,
        (start, end),
    )
    return {row["day"]: int(row["c"]) for row in rows}


def _change_pct(current: int, previous: int) -> int | None:
    if previous <= 0:
        return None
    return round((current - previous) * 100 / previous)


def get_trends(days: int = 7) -> dict[str, Any]:
    """Daily event, new-IP and credential counts with a prior-period compare."""
    days = days if days in (7, 30) else 7
    today = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    current_start_dt = today - timedelta(days=days - 1)
    current_end_dt = today + timedelta(days=1)
    previous_start_dt = current_start_dt - timedelta(days=days)
    current_end = _fmt(current_end_dt)
    previous_start = _fmt(previous_start_dt)
    conn = _connect()
    daily = {
        "events": _daily_counts(conn, previous_start, current_end),
        "new_ips": _new_ip_counts(conn, previous_start, current_end),
        "auth": _daily_counts(conn, previous_start, current_end, auth_only=True),
    }
    series: list[dict[str, Any]] = []
    for offset in range(days):
        day = current_start_dt + timedelta(days=offset)
        key = day.strftime("%Y-%m-%d")
        series.append(
            {
                "date": key,
                "label": day.strftime("%m-%d"),
                **{name: counts.get(key, 0) for name, counts in daily.items()},
            }
        )
    cur = {name: sum(row[name] for row in series) for name in daily}
    prev = {name: sum(counts.values()) - cur[name] for name, counts in daily.items()}
    return {
        "days": days,
        "series": series,
        "current": cur,
        "previous": prev,
        "changes": {key: _change_pct(cur[key], prev[key]) for key in cur},
    }


# Attack sessions -----------------------------------------------------------

def _parse_ts(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, TS_FORMAT).replace(tzinfo=UTC)
    except (TypeError, ValueError):
        return None


def _finish_session(acc: dict[str, Any]) -> dict[str, Any]:
    start, end = _parse_ts(acc["start"]), _parse_ts(acc["end"])
    seconds = int((end - start).total_seconds()) if start and end else 0
    auth = acc["auth"]
    usernames = sorted(acc["usernames"])
    if auth >= 5 and len(usernames) >= 3:
        kind = "Dictionary attack"
    elif auth >= 3:
        kind = "Repeated retries"
    elif acc["connections"] and auth:
        kind = "Multi-step probe"
    else:
        kind = "Probe"
    return {
        "ip": acc["ip"],
        "start": acc["start"],
        "duration": f"{seconds // 60}m {seconds % 60}s",
        "end": acc["end"],
        "events": acc["events"],
        "connections": acc["connections"],
        "auth_attempts": auth,
        "username_count": len(usernames),
        "usernames": usernames[:4],
        "credentials": sorted(acc["credentials"])[:3],
        "banners": sorted(acc["banners"])[:2],
        "kind": kind,
    }


def get_attack_sessions(
    limit: int = 15,
    gap_minutes: int = 10,
    max_events: int = 3000,
) -> list[dict[str, Any]]:
    """Group recent events into bursts per IP for quick pattern reading."""
    rows = _connect().execute(
        """
        SELECT id, ts, ip, event, username, detail, client_version
        FROM events ORDER BY id DESC LIMIT ?
        """,
        (max(100, max_events),),
    ).fetchall()
    events = [dict(row) for row in rows]
    events.sort(key=lambda row: (row["ip"], row["ts"], row["id"]))
    gap_seconds = max(60, gap_minutes * 60)
    sessions: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    current_dt: datetime | None = None
    for event in events:
        dt = _parse_ts(event["ts"])
        if dt is None:
            continue
        new_burst = (
            current is None
            or current["ip"] != event["ip"]
            or current_dt is None
            or (dt - current_dt).total_seconds() > gap_seconds
        )
        if new_burst:
            if current is not None:
                sessions.append(_finish_session(current))
            current = {
                "ip": event["ip"],
                "start": event["ts"],
                "end": event["ts"],
                "events": 0,
                "connections": 0,
                "auth": 0,
                "usernames": set(),
                "credentials": set(),
                "banners": set(),
            }
        if current is None:
            continue
        current["end"] = event["ts"]
        current["events"] += 1
        if event["event"] == "connect":
            current["connections"] += 1
        if event["event"] in ("password", "pubkey"):
            current["auth"] += 1
        if event["username"]:
            current["usernames"].add(event["username"])
        if event["detail"]:
            current["credentials"].add(event["detail"])
        if event["client_version"]:
            current["banners"].add(event["client_version"])
        current_dt = dt
    if current is not None:
        sessions.append(_finish_session(current))
    sessions.sort(key=lambda row: (row["end"], row["start"]), reverse=True)
    return sessions[: max(1, limit)]
