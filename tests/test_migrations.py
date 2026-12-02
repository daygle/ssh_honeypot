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
