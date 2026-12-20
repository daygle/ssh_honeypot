"""Focused tests for the hardening changes."""

import base64
import json
import sqlite3
import threading
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from app import config, db, honeypot, maintenance, web


def _basic(user: str, password: str) -> dict[str, str]:
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": "Basic " + token}


def _persisted_retention() -> str | None:
    row = db._connect().execute(
        "SELECT value FROM app_settings WHERE key = 'retention_days'"
    ).fetchone()
    return row["value"] if row else None


@pytest.fixture()
def client():
    with TestClient(web.app) as c:
        yield c


def test_credentials_redacted_when_storage_disabled(monkeypatch):
    monkeypatch.setattr(config, "STORE_CREDENTIALS", False)
    db.record_event("password", "203.0.113.9", username="root", detail="hunter2")
    db.record_event("connect", "203.0.113.9", detail="metadata")

    recent = db.get_summary()["recent"]
    password = next(e for e in recent if e["event"] == "password")
    connect = next(e for e in recent if e["event"] == "connect")

    assert password["detail"] == "[redacted]"
    assert password["username"] == "root"
    assert connect["detail"] == "metadata"


def test_setup_token_file_is_private_and_expires(monkeypatch):
    token = "test-token-value"
    with db._connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO app_settings (key, value) VALUES ('setup_token', ?)",
            (token,),
        )
        conn.execute(
            "INSERT OR REPLACE INTO app_settings (key, value) VALUES (?, ?)",
            (db.SETUP_TOKEN_CREATED_KEY, db.now_iso()),
        )

    db._write_setup_token_file(token)
    path = db.setup_token_path()

    assert path.read_text(encoding="utf-8").strip() == token
    assert path.stat().st_mode & 0o777 == 0o600
    assert db.validate_setup_token(token)
    assert not db.validate_setup_token("wrong")

    with db._connect() as conn:
        conn.execute(
            "UPDATE app_settings SET value = ? WHERE key = ?",
            ("2020-01-01T00:00:00Z", db.SETUP_TOKEN_CREATED_KEY),
        )

    assert not db.validate_setup_token(token)


def test_complete_admin_setup_rejects_expired_token():
    with db._connect() as conn:
        conn.execute("DELETE FROM app_settings")
        conn.executemany(
            "INSERT INTO app_settings (key, value) VALUES (?, ?)",
            [
                ("admin_setup", "required"),
                ("setup_token", "old-token"),
                (db.SETUP_TOKEN_CREATED_KEY, "2020-01-01T00:00:00Z"),
            ],
        )

    assert not db.complete_admin_setup("owner", "00", "hash", "old-token")
    assert db.admin_setup_required()


def test_upgrade_does_not_enable_automatic_retention(monkeypatch):
    # Simulate a database created before retention settings existed: old events
    # are present but there is no retention_days row.
    db.record_event("connect", "203.0.113.9")
    with db._connect() as conn:
        conn.execute("UPDATE events SET ts = '2020-01-01T00:00:00Z'")
        conn.execute("DELETE FROM app_settings")

    db.init_db()

    assert _persisted_retention() == "0"
    assert db.retention_days() == 0
    assert db.count_events_older_than_days(30) == 1

    # Neither age retention nor the disk guard may delete on upgrade.
    monkeypatch.setattr(config, "DB_MAX_MB", 1)
    monkeypatch.setattr(db, "database_size_bytes", lambda: 2 * 1024 * 1024)
    assert web._enforce_storage_limits()["removed"] == 0
    assert [row["ip"] for row in db.get_ip_rows()] == ["203.0.113.9"]


def test_true_legacy_database_without_app_settings_is_preserved(tmp_path, monkeypatch):
    """A database from before app_settings existed upgrades without setup or deletion."""
    legacy_path = tmp_path / "legacy.db"
    raw = sqlite3.connect(legacy_path)
    try:
        raw.executescript(
            """
            CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                ip TEXT NOT NULL,
                ip_port INTEGER,
                event TEXT NOT NULL,
                username TEXT,
                detail TEXT,
                client_version TEXT
            );
            CREATE INDEX idx_events_ip ON events (ip);
            INSERT INTO events (ts, ip, event)
            VALUES ('2020-01-01T00:00:00Z', '203.0.113.9', 'connect');
            """
        )
        raw.commit()
    finally:
        raw.close()

    monkeypatch.setattr(config, "DB_PATH", legacy_path)
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    db._local.__dict__.pop("conn", None)
    try:
        db.init_db()

        tables = {
            row["name"]
            for row in db._connect().execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert "app_settings" in tables

        # An install predating app_settings is not pushed back through
        # first-run setup, but it is handed a one-time setup link so the
        # operator can create a dashboard account without environment edits.
        assert not db.admin_setup_required()
        token = db.setup_token()
        assert token
        assert db.validate_setup_token(token)
        assert db.setup_token_path().exists()

        # Retention stays opt-in and pre-existing history survives the upgrade.
        assert _persisted_retention() == "0"
        assert db.retention_days() == 0
        assert db.count_events_older_than_days(30) == 1

        monkeypatch.setattr(config, "DB_MAX_MB", 1)
        monkeypatch.setattr(db, "database_size_bytes", lambda: 2 * 1024 * 1024)
        assert web._enforce_storage_limits()["removed"] == 0
        assert [row["ip"] for row in db.get_ip_rows()] == ["203.0.113.9"]
    finally:
        conn = db._local.__dict__.pop("conn", None)
        if conn is not None:
            conn.close()


def test_admin_setup_does_not_reenable_retention_on_upgrade():
    # An upgrade that still has first-run setup pending must not switch on
    # deletion when the admin account is created.
    db.record_event("connect", "203.0.113.9")
    with db._connect() as conn:
        conn.execute("UPDATE events SET ts = '2020-01-01T00:00:00Z'")
        conn.execute("DELETE FROM app_settings")
        conn.executemany(
            "INSERT INTO app_settings (key, value) VALUES (?, ?)",
            [("admin_setup", "required"), ("setup_token", "setup-key")],
        )

    db.init_db()
    assert _persisted_retention() == "0"

    assert db.complete_admin_setup("owner", "00", "hash", "setup-key")
    assert _persisted_retention() == "0"
    assert db.retention_days() == 0
    assert web._enforce_storage_limits()["removed"] == 0
    assert len(db.get_summary()["recent"]) == 1


def test_fresh_database_defaults_to_30_days(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "fresh.db")
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    db._local.__dict__.pop("conn", None)
    try:
        db.init_db()
        assert _persisted_retention() == str(db.DEFAULT_RETENTION_DAYS)
        assert db.retention_days() == db.DEFAULT_RETENTION_DAYS
    finally:
        db._local.__dict__.pop("conn", None)


def test_age_retention_removes_only_old_events():
    db.set_retention_days(1)
    old_id = db.record_event("connect", "203.0.113.9")
    db.record_event("connect", "198.51.100.7")
    with db._connect() as conn:
        conn.execute(
            "UPDATE events SET ts = '2020-01-01T00:00:00Z' WHERE id = ?", (old_id,)
        )

    result = web._enforce_storage_limits()

    assert result["removed"] >= 1
    assert [row["ip"] for row in db.get_ip_rows()] == ["198.51.100.7"]


def _seed_admin_actions(count: int) -> None:
    """Insert actions straight into the table, past the cap writes apply."""
    with db._connect() as conn:
        conn.executemany(
            "INSERT INTO admin_actions (ts, actor, action, detail) VALUES (?, ?, ?, ?)",
            [
                (db.now_iso(), "admin", "retention_changed", f"{index} days")
                for index in range(count)
            ],
        )


def test_audit_log_is_capped_while_recording():
    """Every write trims the log, so no scheduler is needed to bound it."""
    total = db.ADMIN_ACTIONS_KEEP + 12
    for index in range(total):
        db.record_admin_action("admin", "retention_changed", f"{index} days")

    details = [
        row["detail"] for row in db.recent_admin_actions(db.ADMIN_ACTIONS_KEEP)
    ]
    assert len(details) == db.ADMIN_ACTIONS_KEEP
    assert details[0] == f"{total - 1} days"
    assert details[-1] == f"{total - db.ADMIN_ACTIONS_KEEP} days"
    assert db.prune_admin_actions() == 0


def test_retention_check_prunes_actions_that_grew_behind_the_cap():
    """A table filled some other way (a restored backup) is trimmed hourly."""
    db.set_retention_days(0)
    _seed_admin_actions(db.ADMIN_ACTIONS_KEEP + 12)

    result = web._enforce_storage_limits()

    assert result["pruned_actions"] == 12
    assert db.recent_admin_actions(1)[0]["detail"] == f"{db.ADMIN_ACTIONS_KEEP + 11} days"


def test_event_writer_records_and_drains():
    future = db.submit_event("connect", "203.0.113.9")
    assert future is not None
    assert db.wait_for_pending(5)

    event_id = future.result()
    db.submit_set_client_version(event_id, "SSH-2.0-test")
    assert db.wait_for_pending(5)

    row = next(e for e in db.get_summary()["recent"] if e["id"] == event_id)
    assert row["client_version"] == "SSH-2.0-test"


def test_readyz_and_metrics(client):
    db.record_event("connect", "203.0.113.9")

    ready = client.get("/readyz")
    assert ready.status_code == 200
    body = ready.json()
    assert body["database"] is True
    assert body["status"] == "ok"

    metrics = client.get("/metrics").text
    assert "daygle_events_recorded_total" in metrics
    assert "daygle_http_requests_total" in metrics
    assert "daygle_active_connections" in metrics
    assert metrics.startswith("# TYPE")


def test_api_ips_paginates(client, monkeypatch):
    monkeypatch.setattr(config, "ALLOW_LEGACY_PUBLIC_DASHBOARD", True)
    for ip in ("203.0.113.1", "203.0.113.2", "203.0.113.3"):
        db.record_event("connect", ip)

    page = client.get("/api/ips", params={"limit": 1, "offset": 1})

    assert page.status_code == 200
    assert len(page.json()) == 1


def test_failed_auth_is_throttled_per_ip(client, monkeypatch):
    monkeypatch.setattr(config, "WEB_ADMIN_USER", "admin")
    monkeypatch.setattr(config, "WEB_ADMIN_PASS", "secret")
    monkeypatch.setattr(config, "AUTH_FAILURE_LIMIT", 2)
    monkeypatch.setattr(config, "AUTH_CACHE_SECONDS", 0)
    web._AUTH_FAILURES.clear()
    web._AUTH_CACHE.clear()
    try:
        bad = _basic("admin", "nope")
        assert client.get("/api/stats", headers=bad).status_code == 401
        assert client.get("/api/stats", headers=bad).status_code == 401

        throttled = client.get("/api/stats", headers=bad)
        assert throttled.status_code == 429
        assert throttled.headers["retry-after"]
        # The throttle is per source IP, not per credential.
        assert client.get("/api/stats", headers=_basic("admin", "secret")).status_code == 429
    finally:
        web._AUTH_FAILURES.clear()
        web._AUTH_CACHE.clear()


def test_stale_cached_basic_credentials_cannot_lock_the_sign_in_form(client, monkeypatch):
    """A browser replaying old Basic credentials must still reach the form.

    The pre-hardening dashboard answered with a ``WWW-Authenticate`` challenge,
    so browsers cached those credentials and keep sending them on every
    navigation. Once they stop matching, the page loads tripped the throttle
    and both the dashboard and /login answered 429 - leaving no way back in.
    """
    monkeypatch.setattr(config, "WEB_ADMIN_USER", "admin")
    monkeypatch.setattr(config, "WEB_ADMIN_PASS", "secret")
    monkeypatch.setattr(config, "AUTH_FAILURE_LIMIT", 2)
    monkeypatch.setattr(config, "AUTH_CACHE_SECONDS", 0)
    web._AUTH_FAILURES.clear()
    web._AUTH_CACHE.clear()
    try:
        stale = _basic("admin", "password-from-before-the-upgrade")
        for _ in range(4):
            # Signed out, so protected routes redirect to the form, never a 429 JSON body.
            assert client.get("/", headers=stale, follow_redirects=False).status_code == 303
            assert (
                client.get("/export.csv", headers=stale, follow_redirects=False).status_code
                == 303
            )


        page = client.get("/login", headers=stale)
        assert page.status_code == 200
        assert "Sign in" in page.text

        # The form's own throttle is untouched, so the correct password works.
        signed_in = client.post(
            "/login",
            data={"username": "admin", "password": "secret", "next": "/"},
            follow_redirects=False,
        )
        assert signed_in.status_code == 303
        assert client.get("/").status_code == 200
    finally:
        web._AUTH_FAILURES.clear()
        web._AUTH_CACHE.clear()


def test_blocklist_is_public_without_a_session(client, monkeypatch):
    """The blocklist is a public feed: no cookie, Basic auth or sign-in needed."""
    monkeypatch.setattr(config, "WEB_ADMIN_USER", "admin")
    monkeypatch.setattr(config, "WEB_ADMIN_PASS", "secret")
    db.record_event("connect", "8.8.8.8")

    res = client.get("/ssh-blocklist.txt", follow_redirects=False)

    assert res.status_code == 200
    assert res.headers["content-type"].startswith("text/plain")
    assert res.text.splitlines() == ["8.8.8.8"]
    # The rest of the dashboard data still requires sign-in.
    assert client.get("/", follow_redirects=False).status_code == 303
    assert client.get("/export.csv", follow_redirects=False).status_code == 303


def _request(peer: str, forwarded: str | None = None) -> Request:
    headers = []
    if forwarded is not None:
        headers.append((b"x-forwarded-for", forwarded.encode()))
    return Request(
        {"type": "http", "client": (peer, 1234), "headers": headers, "method": "GET"}
    )


def test_forwarded_for_is_only_trusted_from_configured_proxies(monkeypatch):
    monkeypatch.setattr(config, "TRUSTED_PROXIES", ("testclient", "10.0.0.0/8"))
    # The proxy appends the real address; a client-supplied leading value is
    # ignored instead of becoming a fresh throttle key.
    assert web._client_ip(_request("testclient", "1.2.3.4, 203.0.113.5, 10.0.0.1")) == "203.0.113.5"
    assert web._client_ip(_request("198.51.100.7", "203.0.113.5")) == "198.51.100.7"

    monkeypatch.setattr(config, "TRUSTED_PROXIES", ("10.0.0.0/8",))
    assert web._client_ip(_request("10.1.2.3", "203.0.113.5, 10.2.3.4")) == "203.0.113.5"
    assert web._client_ip(_request("192.0.2.1", "203.0.113.5")) == "192.0.2.1"
    # If every hop is trusted, use the leftmost valid address.
    assert web._client_ip(_request("10.1.2.3", "10.9.9.9")) == "10.9.9.9"

    monkeypatch.setattr(config, "TRUSTED_PROXIES", ())
    assert web._client_ip(_request("testclient", "203.0.113.5")) == "testclient"
    # Malformed forwarded values fall back to the peer rather than crashing.
    monkeypatch.setattr(config, "TRUSTED_PROXIES", ("testclient",))
    assert web._client_ip(_request("testclient", "not-an-ip")) == "testclient"


def test_auth_failure_state_is_bounded(monkeypatch):
    monkeypatch.setattr(web, "_AUTH_FAILURES_MAX", 2)
    web._AUTH_FAILURES.clear()
    try:
        for i in range(5):
            web._record_auth_failure(f"auth:203.0.113.{i}")
        assert len(web._AUTH_FAILURES) <= 2
    finally:
        web._AUTH_FAILURES.clear()


def test_connection_caps(monkeypatch):
    monkeypatch.setattr(config, "HONEYPOT_MAX_CONNECTIONS", 1)
    monkeypatch.setattr(config, "HONEYPOT_MAX_PER_IP", 1)
    try:
        assert honeypot._reserve("203.0.113.1")
        assert not honeypot._reserve("203.0.113.2")

        honeypot._release("203.0.113.1")
        assert honeypot._reserve("203.0.113.2")
        assert not honeypot._reserve("203.0.113.2")
    finally:
        honeypot._release("203.0.113.1")
        honeypot._release("203.0.113.2")

    assert honeypot.active_connections() == 0


def test_maintenance_backup_and_stats(tmp_path, capsys):
    db.record_event("connect", "203.0.113.9")
    backup = tmp_path / "backup.db"

    assert maintenance.main(["backup", "--output", str(backup)]) == 0
    assert backup.exists()
    assert backup.stat().st_size > 0
    capsys.readouterr()  # drop the backup command's output

    assert maintenance.main(["stats"]) == 0
    stats = json.loads(capsys.readouterr().out)
    assert stats["events_total"] == 1
    assert stats["retention_days"] >= 0


def test_maintenance_prune_caps_the_audit_log(capsys):
    """The command trims a log that grew behind the per-write cap."""
    total = db.ADMIN_ACTIONS_KEEP + 7
    _seed_admin_actions(total)

    assert maintenance.main(["prune"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "keep": db.ADMIN_ACTIONS_KEEP,
        "pruned": 7,
    }
    newest = db.recent_admin_actions(1)[0]
    assert newest["action"] == "cli_pruned_actions"
    assert newest["actor"].startswith("cli:")
    assert newest["detail"] == f"keep={db.ADMIN_ACTIONS_KEEP} pruned=7"

    assert maintenance.main(["prune", "--keep", "10"]) == 0
    assert json.loads(capsys.readouterr().out)["pruned"] == db.ADMIN_ACTIONS_KEEP - 10
    # The trim is audited, so the log holds the 10 kept rows plus that record.
    assert len(db.recent_admin_actions(20)) == 11
    # A repeat run finds only the previous record to trim, and writes its own.
    assert maintenance.main(["prune", "--keep", "10"]) == 0
    assert json.loads(capsys.readouterr().out)["pruned"] == 1
    assert maintenance.main(["prune", "--keep", "-1"]) == 2


def test_maintenance_purge_requires_confirmation(capsys):
    assert maintenance.main(["purge", "--days", "30"]) == 2
    assert "re-run with --yes" in capsys.readouterr().err


def test_retention_sweep_audits_the_deletion_it_made():
    """An hourly deletion with no dashboard open must still be attributable."""
    db.set_retention_days(1)
    old_id = db.record_event("connect", "203.0.113.9")
    with db._connect() as conn:
        conn.execute("UPDATE events SET ts = '2020-01-01T00:00:00Z' WHERE id = ?", (old_id,))

    web._enforce_storage_limits()

    newest = db.recent_admin_actions(1)[0]
    assert (newest["action"], newest["actor"]) == ("retention_purged", "retention")
    assert newest["detail"] == "retention_days=1 removed=1"


def test_maintenance_purge_audits_the_deletion_it_made(capsys):
    old_id = db.record_event("connect", "203.0.113.9")
    with db._connect() as conn:
        conn.execute("UPDATE events SET ts = '2020-01-01T00:00:00Z' WHERE id = ?", (old_id,))

    assert maintenance.main(["purge", "--days", "1", "--yes"]) == 0
    assert json.loads(capsys.readouterr().out)["removed"] == 1

    newest = db.recent_admin_actions(1)[0]
    assert newest["action"] == "cli_purged_events"
    assert newest["actor"].startswith("cli:")
    assert newest["detail"] == "older_than_days=1 removed=1"


def test_maintenance_cleanup_removes_non_ip_events(capsys):
    db.record_event("connect", "unknown")
    db.record_event("connect", "")
    db.record_event("connect", "not-an-ip")
    db.record_event("connect", "8.8.8.8")
    db.record_event("connect", "2001:db8::1")

    assert maintenance.main(["cleanup"]) == 2
    assert "re-run with --yes" in capsys.readouterr().err
    assert len(db.get_ip_rows()) == 5

    assert maintenance.main(["cleanup", "--yes"]) == 0
    assert json.loads(capsys.readouterr().out) == {"removed": 3}
    assert sorted(row["ip"] for row in db.get_ip_rows()) == ["2001:db8::1", "8.8.8.8"]
    newest = db.recent_admin_actions(1)[0]
    assert newest["action"] == "cli_cleaned_events"
    assert newest["detail"] == "invalid_ip_removed=3"
    assert newest["actor"].startswith("cli:")


def test_maintenance_restore_audits_the_swap(tmp_path, capsys):
    """The restored file carries its own log, so the record goes in afterwards."""
    db.record_event("connect", "203.0.113.9")
    backup = tmp_path / "honeypot-20260101T000000.000000Z.db"
    db.backup_to(backup)
    db.delete_all_events()

    assert maintenance.main(["restore", "--input", str(backup), "--yes"]) == 0
    capsys.readouterr()

    assert db.get_summary()["connections_total"] == 1
    newest = db.recent_admin_actions(1)[0]
    assert newest["action"] == "cli_restored_backup"
    assert newest["detail"] == f"backup={backup.name} schema_version={db.SCHEMA_VERSION}"


@pytest.mark.parametrize("method", ["form", "basic"])
def test_pending_attempts_count_toward_auth_limit(client, monkeypatch, method):
    monkeypatch.setattr(config, "WEB_ADMIN_USER", "admin")
    monkeypatch.setattr(config, "WEB_ADMIN_PASS", "secret")
    monkeypatch.setattr(config, "AUTH_FAILURE_LIMIT", 2)
    monkeypatch.setattr(web, "_AUTH_CACHE", {})
    monkeypatch.setattr(web, "_AUTH_FAILURES", OrderedDict())
    monkeypatch.setattr(web, "_AUTH_PENDING", {})
    started = threading.Barrier(3, timeout=10)
    release = threading.Event()

    def verify(*args):
        started.wait()
        assert release.wait(timeout=10)
        return False

    def attempt():
        if method == "basic":
            return client.get("/api/stats", headers=_basic("admin", "wrong"))
        return client.post("/login", data={"username": "admin", "password": "wrong"})

    monkeypatch.setattr(web, "_verify_admin_credentials", verify)
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = [pool.submit(attempt) for _ in range(2)]
        try:
            started.wait()
            assert attempt().status_code == 429
        finally:
            release.set()
        assert [task.result().status_code for task in pending] == [401, 401]
    assert not web._AUTH_PENDING
    assert attempt().status_code == 429
