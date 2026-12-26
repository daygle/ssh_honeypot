"""Regression tests for storage, listener and input-handling defects."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import os
import re
import socket
import sqlite3
import stat
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from starlette.requests import ClientDisconnect

from app import blocklist, config, db, honeypot, maintenance, metrics, web

ADMIN = ("admin", "a-long-test-password")


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(config, "WEB_ADMIN_USER", ADMIN[0])
    monkeypatch.setattr(config, "WEB_ADMIN_PASS", ADMIN[1])
    monkeypatch.setattr(config, "HONEYPOT_ENABLED", False)
    with TestClient(web.app, raise_server_exceptions=False) as test_client:
        test_client.auth = ADMIN
        yield test_client


def _cursor(payload: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def _seed(count: int) -> None:
    with db._connect() as conn:
        conn.executemany(
            "INSERT INTO events (ts, ip, event, username, detail) VALUES (?, '8.8.8.8', 'password', ?, ?)",
            [(db.now_iso(), "u" * 200, "p" * 200)] * count,
        )


# Disk guard ------------------------------------------------------------------


def test_disk_guard_stops_once_the_data_fits(monkeypatch):
    """DELETE never shrinks the file, so watching its size deleted everything."""
    _seed(6000)
    db.set_retention_days(30)
    used, _ = db.page_usage_bytes()
    monkeypatch.setattr(config, "MIN_FREE_MB", 0)
    monkeypatch.setattr(config, "DB_MAX_MB", used // 2**20 - 1)

    removed = web._enforce_storage_limits()["removed"]

    assert 0 < removed < 5000
    assert db.page_usage_bytes()[0] <= config.DB_MAX_MB * 2**20
    assert web._enforce_storage_limits()["removed"] == 0


def test_disk_guard_counts_reusable_pages_as_free_space(monkeypatch):
    _seed(6000)
    db.set_retention_days(30)
    db.vacuum()
    monkeypatch.setattr(config, "DB_MAX_MB", 0)
    monkeypatch.setattr(config, "MIN_FREE_MB", 10)
    monkeypatch.setattr(db, "disk_free_bytes", lambda: 9 * 2**20)

    removed = web._enforce_storage_limits()["removed"]

    assert 0 < removed < 5000
    assert db.page_usage_bytes()[1] >= 2**20


def test_disk_guard_keeps_history_when_deleting_cannot_help(monkeypatch, caplog):
    _seed(100)
    db.set_retention_days(30)
    monkeypatch.setattr(config, "DB_MAX_MB", 0)
    monkeypatch.setattr(config, "MIN_FREE_MB", 1000)
    monkeypatch.setattr(db, "disk_free_bytes", lambda: 0)

    assert web._enforce_storage_limits()["removed"] == 0
    assert "MIN_FREE_MB" in caplog.text


# Files -----------------------------------------------------------------------


def test_secrets_are_never_created_readable_by_others(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "fresh.db")
    monkeypatch.setattr(db.os, "chmod", lambda *args, **kwargs: None)
    previous = os.umask(0o022)
    db._local.__dict__.pop("conn", None)
    try:
        db.init_db()
        db.backup_to(tmp_path / "copy.db")
        assert _mode(tmp_path / "fresh.db") == 0o600
        assert _mode(tmp_path / "copy.db") == 0o600
        assert _mode(tmp_path / "setup_token") == 0o600
    finally:
        os.umask(previous)
        db._local.__dict__.pop("conn").close()


def test_init_tightens_a_database_created_by_an_older_version():
    os.chmod(config.DB_PATH, 0o644)
    db.init_db()
    assert _mode(config.DB_PATH) == 0o600


def test_failed_backup_leaves_no_partial_file(tmp_path, monkeypatch):
    def fail(*_args):
        raise OSError("disk full")

    monkeypatch.setattr(db.os, "replace", fail)
    with pytest.raises(OSError, match="disk full"):
        db.backup_to(tmp_path / "copy.db")
    assert list(tmp_path.iterdir()) == []


def test_backup_download_leaves_no_copy_behind(client):
    response = client.get("/api/backup")
    assert response.status_code == 200
    assert int(response.headers["content-length"]) == len(response.content)
    assert not list(config.DB_PATH.parent.glob(".backup-download-*"))


def test_aborted_backup_download_closes_the_copy(tmp_path):
    path = tmp_path / "copy.db"
    path.write_bytes(b"x")
    copy = path.open("rb")

    async def disconnected(message):
        raise OSError("client disconnected")

    async def receive():
        return {"type": "http.disconnect"}

    async def scenario():
        with contextlib.suppress(ClientDisconnect):
            await web._OpenFileResponse(copy)(
                {"type": "http", "asgi": {"spec_version": "2.4"}}, receive, disconnected
            )

    asyncio.run(scenario())
    assert copy.closed


def test_backup_download_does_not_push_the_disk_guard_into_deleting(client, monkeypatch):
    used = sum(db.page_usage_bytes())
    monkeypatch.setattr(config, "MIN_FREE_MB", 1)
    monkeypatch.setattr(db, "disk_free_bytes", lambda: used + 2**20 - 1)
    db.set_retention_days(30)
    assert client.get("/api/backup").status_code == 507

    # Without a retention window the guard never deletes, so only the copy must fit.
    db.set_retention_days(0)
    assert client.get("/api/backup").status_code == 200


def test_simultaneous_backup_downloads_cannot_claim_the_same_space(client, monkeypatch):
    used = sum(db.page_usage_bytes())
    free = [int(used * 1.5)]
    first_copying, second_checked = threading.Event(), threading.Event()
    backup_to = db.backup_to

    def disk_free_bytes():
        if first_copying.is_set():
            second_checked.set()
        return free[0]

    def slow_backup(dest):
        first_copying.set()
        # Times out when the second request correctly waits for this one.
        second_checked.wait(1)
        free[0] -= used
        return backup_to(dest)

    monkeypatch.setattr(config, "MIN_FREE_MB", 0)
    monkeypatch.setattr(db, "disk_free_bytes", disk_free_bytes)
    monkeypatch.setattr(db, "backup_to", slow_backup)
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(client.get, "/api/backup")
        assert first_copying.wait(5)
        second = pool.submit(client.get, "/api/backup")
        assert [first.result().status_code, second.result().status_code] == [200, 507]


def test_disk_guard_waits_for_a_running_vacuum(client, monkeypatch):
    """Vacuum's temporary copy must not look like a full disk."""
    _seed(2000)
    free = [2**40]
    vacuuming = threading.Event()
    vacuum = db.vacuum

    def slow_vacuum():
        free[0] = 0
        vacuuming.set()
        time.sleep(0.5)
        vacuum()
        free[0] = 2**40

    monkeypatch.setattr(config, "MIN_FREE_MB", 1)
    monkeypatch.setattr(db, "disk_free_bytes", lambda: free[0])
    monkeypatch.setattr(db, "vacuum", slow_vacuum)
    with ThreadPoolExecutor(1) as pool:
        response = pool.submit(client.post, "/api/maintenance/vacuum")
        assert vacuuming.wait(5)
        assert web._enforce_disk_guard() == 0
        assert response.result().status_code == 200


def test_vacuum_does_not_leave_a_copy_in_the_write_ahead_log():
    _seed(2000)
    db.vacuum()
    assert config.DB_PATH.with_name(config.DB_PATH.name + "-wal").stat().st_size == 0


def test_startup_removes_an_interrupted_backup_download(monkeypatch):
    leftover = config.DB_PATH.parent / ".backup-download-abc.db.tmp"
    leftover.write_bytes(b"partial")
    monkeypatch.setattr(config, "HONEYPOT_ENABLED", False)
    with TestClient(web.app):
        assert not leftover.exists()


def test_failed_restore_leaves_the_live_write_ahead_log(tmp_path, monkeypatch):
    backup = db.backup_to(tmp_path / "copy.db")
    db.record_event("connect", "8.8.8.8")
    wal = str(config.DB_PATH) + "-wal"
    size = os.path.getsize(wal)
    assert size

    def fail(*_args):
        raise OSError("disk full")

    monkeypatch.setattr(db, "_copy_database", fail)
    with pytest.raises(OSError, match="disk full"):
        db.restore_from(backup)

    assert os.path.getsize(wal) == size
    assert db.get_status_counts()["events_total"] == 1


def test_restore_includes_rows_still_in_the_backup_log(tmp_path):
    source = tmp_path / "copied-with-wal.db"
    db.backup_to(source)
    writer = sqlite3.connect(source)
    try:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("INSERT INTO events (ts, ip, event) VALUES (?, '9.9.9.9', 'connect')", (db.now_iso(),))
        writer.commit()
        db.restore_from(source)
    finally:
        writer.close()
    assert [row["ip"] for row in db.get_ip_rows()] == ["9.9.9.9"]


def test_restore_does_not_revive_signed_out_sessions(tmp_path, capsys):
    db.create_admin_session("hash", "admin", 12)
    backup = db.backup_to(tmp_path / "copy.db")
    db.delete_admin_session("hash")

    assert maintenance.main(["restore", "--input", str(backup), "--yes"]) == 0
    capsys.readouterr()
    assert db.admin_session_username("hash") is None


# Listener --------------------------------------------------------------------


def test_stopping_the_listener_does_not_wait_for_idle_clients():
    async def scenario() -> float:
        acceptor = await honeypot.start({"port": 0, "banner": "Example"})
        _, writer = await asyncio.open_connection("127.0.0.1", acceptor.get_port())
        await asyncio.sleep(0.1)
        started = time.monotonic()
        await honeypot.stop()
        elapsed = time.monotonic() - started
        writer.close()
        await asyncio.sleep(0.1)
        return elapsed

    assert asyncio.run(scenario()) < 5


async def _read_banner(host: str, port: int) -> tuple[bytes, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection(host, port)
    return await asyncio.wait_for(reader.read(8), 10), writer


def test_a_busy_scan_is_recorded_in_full(monkeypatch):
    """asyncssh limits clients waiting to log in, which is everyone here."""
    clients = 150
    monkeypatch.setattr(config, "HONEYPOT_MAX_PER_IP", clients)
    monkeypatch.setattr(config, "HONEYPOT_MAX_CONNECTIONS", clients)

    async def scenario() -> list[bytes]:
        port = (await honeypot.start({"port": 0, "banner": "Example"})).get_port()
        try:
            opened = [await _read_banner("127.0.0.1", port) for _ in range(clients)]
            refused, writer = await _read_banner("127.0.0.1", port)
            for _, held in [*opened, (refused, writer)]:
                held.close()
            await asyncio.sleep(0.2)
            return [banner for banner, _ in opened]
        finally:
            await honeypot.stop()

    assert asyncio.run(scenario()) == [b"SSH-2.0-"] * clients
    assert db.wait_for_pending()
    with db._connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == clients
    # The next client is over our own limit, which is counted.
    assert "daygle_connections_rejected_total 1\n" in metrics.render()


def test_default_host_listens_on_ipv4_and_ipv6(monkeypatch):
    try:
        with socket.create_server(("::1", 0), family=socket.AF_INET6) as probe:
            port = probe.getsockname()[1]
    except OSError:
        pytest.skip("this host has no IPv6")
    monkeypatch.setattr(config, "HONEYPOT_HOST", "")

    async def scenario() -> list[bytes]:
        await honeypot.start({"port": port, "banner": "Example"})
        try:
            opened = [await _read_banner(host, port) for host in ("127.0.0.1", "::1")]
            for _, writer in opened:
                writer.close()
            await asyncio.sleep(0.2)
            return [banner for banner, _ in opened]
        finally:
            await honeypot.stop()

    assert asyncio.run(scenario()) == [b"SSH-2.0-"] * 2
    assert db.wait_for_pending()
    with db._connect() as conn:
        found = {row["ip"] for row in conn.execute("SELECT ip FROM events")}
    assert found == {"127.0.0.1", "::1"}


def test_connection_limit_counts_an_ipv6_network_once(monkeypatch):
    monkeypatch.setattr(config, "HONEYPOT_MAX_PER_IP", 1)
    assert honeypot._reserve("2001:db8::1")
    try:
        assert not honeypot._reserve("2001:db8::2")
        assert honeypot._reserve("2001:db8:0:1::1")
        honeypot._release("2001:db8:0:1::1")
    finally:
        honeypot._release("2001:db8::1")
    assert honeypot._active_per_ip == {}


def test_banner_must_be_printable_ascii(client):
    response = client.patch("/api/honeypot-settings", json={"port": 2222, "banner": "Ünicode"})
    assert response.status_code == 400
    assert response.json()["detail"] == "banner must be printable ASCII"


def test_failed_listener_change_is_not_saved(client, monkeypatch):
    calls = []

    async def restart(settings=None):
        calls.append(settings)
        if settings is not None:
            raise OSError("address in use")

    monkeypatch.setattr(config, "HONEYPOT_ENABLED", True)
    monkeypatch.setattr(honeypot, "restart", restart)
    response = client.patch("/api/honeypot-settings", json={"port": 2222, "banner": "Example"})

    assert response.status_code == 400
    assert calls == [{"port": 2222, "banner": "Example"}, None]
    # Nothing stored, so the environment defaults still apply.
    assert db._app_setting("honeypot_port") is None
    assert db._app_setting("honeypot_banner") is None


def test_overlapping_listener_changes_leave_the_saved_port_listening(client, monkeypatch):
    listening = []
    first_saving, second_saved = threading.Event(), threading.Event()
    save = db.set_honeypot_settings

    async def restart(settings=None):
        listening.append(settings["port"])

    def slow_first_save(**values):
        if values["port"] == 2201:
            first_saving.set()
            # Times out when the second request correctly waits for this one.
            second_saved.wait(1)
        saved = save(**values)
        if values["port"] == 2202:
            second_saved.set()
        return saved

    def change(port):
        return client.patch("/api/honeypot-settings", json={"port": port, "banner": "Example"})

    monkeypatch.setattr(config, "HONEYPOT_ENABLED", True)
    monkeypatch.setattr(honeypot, "restart", restart)
    monkeypatch.setattr(db, "set_honeypot_settings", slow_first_save)
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(change, 2201)
        assert first_saving.wait(5)
        second = pool.submit(change, 2202)
        assert [first.result().status_code, second.result().status_code] == [200, 200]

    assert listening == [2201, 2202]
    assert db.honeypot_settings()["port"] == 2202


# Input handling --------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "params"),
    [
        ("/activity", {"cursor": _cursor({"s": "time", "d": "desc", "k": "z", "i": 10**30})}),
        ("/activity", {"cursor": _cursor({"s": "time", "d": "desc", "k": "z", "i": -1})}),
        ("/activity", {"cursor": _cursor({"s": "time", "d": "desc", "k": "\ud800", "i": 1})}),
        ("/ip/8.8.8.8", {"cursor": _cursor({"i": 10**30})}),
        ("/activity", {"range": "custom", "after": "0001-01-01T00:00:00+14:00"}),
        ("/export.csv", {"range": "custom", "before": "9999-12-31T23:59:59-14:00"}),
    ],
)
def test_hostile_query_values_do_not_cause_server_errors(client, path, params):
    db.record_event("password", "8.8.8.8", 1, "root", "x")
    assert client.get(path, params=params).status_code == 200


@pytest.mark.parametrize("cidr", ["192.0.0.0/8", "172.0.0.0/11", "100.0.0.0/8", "169.0.0.0/8"])
def test_subnet_blocks_cannot_contain_local_ranges(client, cidr):
    assert client.post("/api/subnet-blocks", json={"cidr": cidr}).status_code == 400
    ip, prefix = cidr.split("/")
    assert client.post("/api/subnet-blocks", json={"ip": ip, "prefix": int(prefix)}).status_code == 400

    # One saved by an older version is left out of the feed and can be removed.
    db.add_subnet_block(cidr)
    assert client.get("/ssh-blocklist.txt").text == ""
    assert client.delete("/api/subnet-blocks/" + cidr).json()["removed"] is True


def test_public_networks_are_still_accepted():
    rows = [{"ip": "8.0.0.0/8"}, {"ip": "192.0.0.0/8"}]
    assert [row["ip"] for row in blocklist.select(rows)] == ["8.0.0.0/8"]


def test_request_log_fields_cannot_be_forged(client, caplog):
    with caplog.at_level(logging.INFO, logger="daygle.web"):
        response = client.get("/api/x status=200", headers={"X-Request-ID": "a status=200"})
        kept = client.get("/api/x", headers={"X-Request-ID": "trace-1"})
    assert re.fullmatch(r"[0-9a-f]{16}", response.headers["X-Request-ID"])
    assert kept.headers["X-Request-ID"] == "trace-1"
    first = next(message for message in caplog.messages if message.startswith("request_id="))
    assert first.count("status=") == 1
    assert "path=/api/x%20status%3D200 status=404" in first


def test_metrics_report_a_database_outage(client, monkeypatch):
    def fail():
        raise sqlite3.OperationalError("unavailable")

    monkeypatch.setattr(db, "ping", lambda: False)
    monkeypatch.setattr(db, "get_status_counts", fail)
    response = client.get("/metrics")
    assert response.status_code == 200
    assert "daygle_database_up 0" in response.text


# Accounts --------------------------------------------------------------------


def _create_account(password: str) -> None:
    salt = b"0" * 16
    with db._connect() as conn:
        conn.executemany(
            "INSERT OR REPLACE INTO app_settings (key, value) VALUES (?, ?)",
            [
                ("admin_username", "owner"),
                ("admin_salt", salt.hex()),
                ("admin_password_hash", web._password_hash(password, salt)),
            ],
        )


def test_longest_allowed_password_can_sign_in(client, monkeypatch):
    monkeypatch.setattr(config, "WEB_ADMIN_USER", "")
    password = "ж" * 1024
    _create_account(password)
    response = client.post(
        "/login", data={"username": "owner", "password": password}, auth=None, follow_redirects=False
    )
    assert response.status_code == 303


def test_password_change_throttles_wrong_current_passwords(client, monkeypatch):
    monkeypatch.setattr(config, "WEB_ADMIN_USER", "")
    monkeypatch.setattr(config, "AUTH_FAILURE_LIMIT", 2)
    monkeypatch.setattr(web, "_AUTH_FAILURES", OrderedDict())
    _create_account("correct-password")
    db.create_admin_session(web._hash_session_token("cookie"), "owner", 1)
    client.auth = None
    client.cookies.set(web.SESSION_COOKIE_NAME, "cookie")

    def attempt(current: str) -> int:
        body = {"current_password": current, "new_password": "another-password"}
        return client.post("/api/admin/password", json=body).status_code

    assert [attempt("wrong"), attempt("wrong"), attempt("correct-password")] == [403, 403, 429]


def test_restart_with_environment_credentials_ends_sessions(monkeypatch):
    monkeypatch.setattr(config, "WEB_ADMIN_USER", ADMIN[0])
    monkeypatch.setattr(config, "WEB_ADMIN_PASS", ADMIN[1])
    monkeypatch.setattr(config, "HONEYPOT_ENABLED", False)
    db.create_admin_session("hash", ADMIN[0], 12)
    with TestClient(web.app):
        assert db.admin_session_username("hash") is None


def test_blank_flag_does_not_disable_the_lan_filter(monkeypatch):
    monkeypatch.setenv("EXAMPLE_FLAG", "")
    assert config._flag("EXAMPLE_FLAG", True, blank=True) is True
    assert config._flag("EXAMPLE_FLAG", True) is False


# Large databases -------------------------------------------------------------


def _fill(rows) -> None:
    with db._connect() as conn:
        conn.executemany("INSERT INTO events (ts, ip, event) VALUES (?, ?, ?)", rows)


@pytest.mark.parametrize(
    "delete", [lambda: db.delete_events_older_than(24), lambda: db.delete_events_for_ips(["1.1.1.1", "2.2.2.2"])]
)
def test_large_deletions_let_other_writes_in(monkeypatch, delete):
    _fill([("2020-01-01T00:00:00Z", f"{1 + i % 2}.{1 + i % 2}.{1 + i % 2}.{1 + i % 2}", "connect") for i in range(95)])
    monkeypatch.setattr(db, "_BATCH_MIN", 10)
    monkeypatch.setattr(db, "_BATCH_MAX", 10)
    pauses = []
    other = sqlite3.connect(config.DB_PATH, timeout=0)

    def pause(seconds):
        pauses.append(seconds)
        other.execute(
            "INSERT INTO events (ts, ip, event) VALUES (?, '9.9.9.9', 'connect')", (db.now_iso(),)
        )
        other.commit()

    monkeypatch.setattr(db.time, "sleep", pause)
    try:
        assert delete() == 95
    finally:
        other.close()
    assert len(pauses) == 9
    assert [row["ip"] for row in db.get_ip_rows()] == ["9.9.9.9"]
    assert db.get_summary()["events_total"] == 9
    assert os.path.getsize(f"{config.DB_PATH}-wal") == 0


def test_event_waits_for_a_long_lock_instead_of_being_lost():
    db._writer.submit(lambda: db._connect().execute("PRAGMA busy_timeout = 20")).result()
    locker = sqlite3.connect(config.DB_PATH)
    try:
        locker.execute("BEGIN IMMEDIATE")
        future = db.submit_event("connect", "8.8.8.8", 1)
        time.sleep(0.2)
        assert not future.done()
        locker.rollback()
        assert future.result(5) > 0
    finally:
        locker.close()
        db._writer.submit(lambda: db._connect().execute("PRAGMA busy_timeout = 15000")).result()
    assert db.wait_for_pending()


def test_log_is_emptied_once_another_checkpoint_or_reader_is_done():
    _fill([("2020-01-01T00:00:00Z", "1.1.1.1", "connect")])
    reader = sqlite3.connect(config.DB_PATH, check_same_thread=False, isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM events").fetchone()
    _fill([("2020-01-01T00:00:00Z", "1.1.1.1", "connect")] * 100)
    assert db._truncate_log(db._connect()) is False
    release = threading.Timer(0.6, lambda: reader.execute("COMMIT"))
    release.start()
    try:
        assert db._truncate_log(db._connect(), 10) is True
    finally:
        release.join()
        reader.close()
    assert os.path.getsize(f"{config.DB_PATH}-wal") == 0
    assert db._connect().execute("PRAGMA busy_timeout").fetchone()[0] == 15000


def test_overview_figures_match_the_events():
    now = datetime.now(UTC)
    rows = []
    for i in range(400):
        ts = (now - timedelta(hours=i * 3 + 1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows.append((ts, f"8.8.{i % 7}.{i % 13}", ("connect", "password", "pubkey", "connect")[i % 4]))
    _fill(rows)
    cutoff = (now - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ips = {ip for _, ip, _ in rows}
    connects = {ip: sum(r[1] == ip and r[2] == "connect" for r in rows) for ip in ips}
    last = {ip: max(r[0] for r in rows if r[1] == ip) for ip in ips}

    summary = db.get_summary(ip_limit=10)

    assert summary["events_total"] == 400
    assert summary["connections_total"] == 200
    assert summary["auth_total"] == 200
    assert summary["connections_24h"] == sum(r[0] >= cutoff and r[2] == "connect" for r in rows)
    assert summary["auth_24h"] == sum(r[0] >= cutoff and r[2] != "connect" for r in rows)
    assert summary["unique_ips"] == summary["ips_total"] == len(ips)
    assert summary["unique_ips_24h"] == len({r[1] for r in rows if r[0] >= cutoff})
    assert summary["last_seen"] == rows[0][0]
    assert summary["ips_truncated"] is True
    assert [r["ip"] for r in summary["ips"]] == sorted(ips, key=last.get, reverse=True)[:10]
    assert [r["ip"] for r in summary["top_ips"]] == sorted(ips, key=lambda ip: (connects[ip], last[ip]), reverse=True)[:8]
    assert set(summary["ips"][0]) == {"ip", "connections", "auth_attempts", "first_seen", "last_seen"}
    assert len(db.get_summary(ip_limit=0)["ips"]) == len(ips)


def test_recent_events_need_a_login(client):
    db.record_event("connect", "8.8.8.8", 1)
    body = client.get("/api/recent").json()
    assert body["events_total"] == 1
    assert [row["ip"] for row in body["recent"]] == ["8.8.8.8"]
    client.auth = None
    assert client.get("/api/recent").status_code == 401


# Rendering -------------------------------------------------------------------


def test_ip_page_limits_rows_but_reports_the_full_count(client, monkeypatch):
    monkeypatch.setattr(web, "IP_DETAIL_ROWS", 3)
    for index in range(5):
        db.record_event("password", "8.8.8.8", 1, "root", f"guess-{index}", client_version=f"client-{index}")
    text = client.get("/ip/8.8.8.8").text
    assert "5 banners · 5 credentials" in text
    assert text.count("Showing the 3 most frequent of 5.") == 2


def test_bulk_block_counts_only_new_addresses(client):
    db.add_manual_block("8.8.8.8")
    body = {"ips": ["8.8.8.8", "9.9.9.9", "9.9.9.9", "10.0.0.1"]}
    result = client.post("/api/blocklist-bulk", json=body).json()
    assert result["added"] == 1
    assert result["skipped"] == ["10.0.0.1"]
    assert sorted(db.list_manual_blocks()) == ["8.8.8.8", "9.9.9.9"]
