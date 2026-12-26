"""Schema versioning: baseline upgrades, ordering, rollback and downgrade guard."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from app import config, db


@contextmanager
def _database(path: Path, data_dir: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Point the app at a throwaway database and close its thread-local handle."""
    monkeypatch.setattr(config, "DB_PATH", path)
    monkeypatch.setattr(config, "DATA_DIR", data_dir)
    db._local.__dict__.pop("conn", None)
    try:
        yield
    finally:
        conn = db._local.__dict__.pop("conn", None)
        if conn is not None:
            conn.close()


def _tables() -> set[str]:
    return {
        row["name"]
        for row in db._connect().execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    }


def test_migrations_are_sequential_and_match_schema_version():
    versions = [version for version, _, _ in db.MIGRATIONS]

    assert versions == list(range(1, len(versions) + 1))
    assert versions[-1] == db.SCHEMA_VERSION


def test_fresh_database_is_stamped_with_schema_version(tmp_path, monkeypatch):
    with _database(tmp_path / "fresh.db", tmp_path, monkeypatch):
        db.init_db()

        assert db.schema_version() == db.SCHEMA_VERSION
        assert {"events", "app_settings"} <= _tables()


def test_unversioned_database_is_upgraded_in_place(tmp_path, monkeypatch):
    path = tmp_path / "legacy.db"
    raw = sqlite3.connect(path)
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
            INSERT INTO events (ts, ip, event) VALUES ('2020-01-01T00:00:00Z', '203.0.113.9', 'connect');
            """
        )
        raw.commit()
    finally:
        raw.close()

    with _database(path, tmp_path, monkeypatch):
        assert db.schema_version() == 0

        db.init_db()

        assert db.schema_version() == db.SCHEMA_VERSION
        assert "app_settings" in _tables()
        assert db.get_summary()["connections_total"] == 1


def test_version_1_database_gains_the_admin_tables_through_migration_2(tmp_path, monkeypatch):
    """A release-1 file (events and settings only) is upgraded, not rebuilt."""
    path = tmp_path / "release-1.db"
    raw = sqlite3.connect(path)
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
            CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO app_settings (key, value) VALUES ('retention_days', '7');
            INSERT INTO events (ts, ip, event) VALUES ('2020-01-01T00:00:00Z', '203.0.113.9', 'connect');
            PRAGMA user_version = 1;
            """
        )
        raw.commit()
    finally:
        raw.close()

    with _database(path, tmp_path, monkeypatch):
        assert db.schema_version() == 1
        assert "admin_sessions" not in _tables()
        assert "admin_actions" not in _tables()

        db.init_db()

        assert db.schema_version() == db.SCHEMA_VERSION
        assert {"admin_sessions", "admin_actions"} <= _tables()
        # The upgrade keeps the history and settings it already had...
        assert db.get_summary()["connections_total"] == 1
        assert db.retention_days() == 7
        # ...and the new tables are usable, which init_db's session purge and
        # the dashboard's audit trail both depend on.
        db.record_admin_action("admin", "test.upgrade", "after the upgrade")
        assert db.recent_admin_actions(1)[0]["action"] == "test.upgrade"
        db.create_admin_session("a" * 64, "admin", ttl_hours=1)
        assert db.admin_session_username("a" * 64) == "admin"


def test_migration_7_swaps_an_index_and_leaves_no_large_log(tmp_path, monkeypatch):
    path = tmp_path / "release-6.db"
    raw = sqlite3.connect(path)
    try:
        for version, _, apply in db.MIGRATIONS[:6]:
            apply(raw)
            raw.execute(f"PRAGMA user_version = {version}")
        raw.executemany(
            "INSERT INTO events (ts, ip, event, username, detail) VALUES ('2020-01-01T00:00:00Z', '8.8.8.8', ?, ?, ?)",
            [("password", "root", f"pw{i % 50}") for i in range(2000)] + [("connect", None, None)] * 10,
        )
        raw.commit()
    finally:
        raw.close()

    with _database(path, tmp_path, monkeypatch):
        db.init_db()

        indexes = {row["name"] for row in db._connect().execute("PRAGMA index_list(events)")}
        assert "idx_events_ts_id" not in indexes
        assert "idx_events_credentials" in indexes
        assert db.get_credential_summary(1)["pairs"] == [{"username": "root", "detail": "pw0", "count": 40}]
        assert db.get_summary()["events_total"] == 2010
        # The index went through the log; only later small writes remain in it.
        assert (tmp_path / "release-6.db-wal").stat().st_size < 100_000


def test_migration_3_removes_unknown_ip_events(tmp_path, monkeypatch):
    path = tmp_path / "release-2.db"
    raw = sqlite3.connect(path)
    try:
        db._schema_v1(raw)
        db._schema_v2(raw)
        raw.execute("PRAGMA user_version = 2")
        raw.executemany(
            "INSERT INTO events (ts, ip, event) VALUES (?, ?, ?)",
            [
                ("2020-01-01T00:00:00Z", "unknown", "connect"),
                ("2020-01-01T00:00:01Z", "unknown", "password"),
                ("2020-01-01T00:00:02Z", "", "connect"),
                ("2020-01-01T00:00:03Z", "not-an-ip", "connect"),
                ("2020-01-01T00:00:04Z", "   ", "connect"),
                ("2020-01-01T00:00:05Z", "8.8.8.8", "connect"),
                ("2020-01-01T00:00:06Z", "2001:db8::1", "connect"),
            ],
        )
        raw.commit()
    finally:
        raw.close()

    with _database(path, tmp_path, monkeypatch):
        db.init_db()

        assert db.schema_version() == db.SCHEMA_VERSION
        assert sorted(row["ip"] for row in db.get_ip_rows()) == ["2001:db8::1", "8.8.8.8"]
        # The pre-migration backup keeps the rows that were removed.
        snapshots = sorted((tmp_path / "backups").glob("honeypot-pre-v2-*.db"))
        assert len(snapshots) == 1
        snapshot = sqlite3.connect(snapshots[0])
        try:
            assert snapshot.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 7
        finally:
            snapshot.close()


def test_upgrade_snapshots_the_database_before_migrating(tmp_path, monkeypatch):
    """Going back across a migration is a restore, so the file is copied first."""
    path = tmp_path / "release-1.db"
    raw = sqlite3.connect(path)
    try:
        db._schema_v1(raw)
        raw.execute("PRAGMA user_version = 1")
        raw.execute(
            "INSERT INTO events (ts, ip, event) VALUES ('2020-01-01T00:00:00Z', '203.0.113.9', 'connect')"
        )
        raw.commit()
    finally:
        raw.close()

    with _database(path, tmp_path, monkeypatch):
        db.init_db()

        snapshots = sorted((tmp_path / "backups").glob("honeypot-pre-v1-*.db"))
        assert len(snapshots) == 1
        snapshot = sqlite3.connect(snapshots[0])
        try:
            # The copy is the pre-upgrade file: version 1, with the event and
            # without the tables the migration is about to add.
            assert snapshot.execute("PRAGMA user_version").fetchone()[0] == 1
            assert snapshot.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
            tables = {
                row[0]
                for row in snapshot.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
            assert "admin_sessions" not in tables
        finally:
            snapshot.close()

        # The next start has nothing left to migrate, so it copies nothing.
        db.init_db()
        assert len(list((tmp_path / "backups").glob("honeypot-pre-v*.db"))) == 1


def test_fresh_database_is_not_snapshotted_before_migrating(tmp_path, monkeypatch):
    with _database(tmp_path / "fresh.db", tmp_path, monkeypatch):
        db.init_db()

        assert not (tmp_path / "backups").exists()


def test_pending_migrations_run_in_order(tmp_path, monkeypatch):
    def _add_marker(conn: sqlite3.Connection) -> None:
        conn.execute("CREATE TABLE migration_marker (id INTEGER)")

    # Relative to the shipped schema, so adding a migration does not rewrite this.
    next_version = db.SCHEMA_VERSION + 1
    monkeypatch.setattr(db, "SCHEMA_VERSION", next_version)
    monkeypatch.setattr(
        db,
        "MIGRATIONS",
        (*db.MIGRATIONS, (next_version, "add a marker table", _add_marker)),
    )

    with _database(tmp_path / "upgrade.db", tmp_path, monkeypatch):
        db.init_db()

        assert db.schema_version() == next_version
        assert "migration_marker" in _tables()


def test_failed_migration_rolls_back_and_keeps_previous_version(tmp_path, monkeypatch):
    def _boom(conn: sqlite3.Connection) -> None:
        conn.execute("CREATE TABLE half_applied (id INTEGER)")
        raise RuntimeError("migration exploded")

    next_version = db.SCHEMA_VERSION + 1
    monkeypatch.setattr(db, "SCHEMA_VERSION", next_version)
    monkeypatch.setattr(
        db, "MIGRATIONS", (*db.MIGRATIONS, (next_version, "fails midway", _boom))
    )

    with _database(tmp_path / "broken.db", tmp_path, monkeypatch):
        with pytest.raises(RuntimeError, match="migration exploded"):
            db.init_db()

        # The migrations before it had already committed; the failing step and
        # its version bump rolled back together.
        assert db.schema_version() == next_version - 1
        assert "half_applied" not in _tables()


def test_database_from_a_newer_build_is_refused(tmp_path, monkeypatch):
    with _database(tmp_path / "future.db", tmp_path, monkeypatch):
        db.init_db()
        db._connect().execute(f"PRAGMA user_version = {db.SCHEMA_VERSION + 1}")

        with pytest.raises(RuntimeError, match="newer than this build supports"):
            db.init_db()
