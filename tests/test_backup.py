"""Backup rotation and restore validation."""

from __future__ import annotations

import json
import os
import sqlite3

import pytest

from app import config, db, maintenance


def _touch(path, mtime: float, content: bytes = b"x") -> None:
    path.write_bytes(content)
    os.utime(path, (mtime, mtime))


def test_backup_round_trip_restores_events_and_settings(tmp_path):
    db.record_event("connect", "203.0.113.9", 2222, client_version="SSH-2.0-test")
    db.set_retention_days(7)
    backup = tmp_path / "honeypot-20260101T000000.000000Z.db"

    db.backup_to(backup)
    db.delete_all_events()
    assert db.get_summary()["recent"] == []

    db.restore_from(backup)

    summary = db.get_summary()
    assert summary["connections_total"] == 1
    assert summary["recent"][0]["client_version"] == "SSH-2.0-test"
    assert db.retention_days() == 7


def test_restore_rejects_non_sqlite_file_without_touching_live_database(tmp_path):
    db.record_event("connect", "203.0.113.9")
    bad = tmp_path / "notes.db"
    bad.write_text("this is not a database", encoding="utf-8")

    with pytest.raises(ValueError, match="not a valid SQLite database"):
        db.restore_from(bad)

    assert db.get_summary()["connections_total"] == 1


def test_restore_rejects_sqlite_without_honeypot_tables(tmp_path):
    other = tmp_path / "other.db"
    raw = sqlite3.connect(other)
    try:
        raw.execute("CREATE TABLE unrelated (id INTEGER)")
        raw.commit()
    finally:
        raw.close()

    with pytest.raises(ValueError, match="honeypot tables"):
        db.restore_from(other)

    assert db.get_summary()["connections_total"] == 0


def test_restore_refuses_the_live_database():
    with pytest.raises(ValueError, match="same file"):
        db.restore_from(config.DB_PATH)


def test_prune_backups_keeps_newest_and_leaves_other_files(tmp_path):
    backups = []
    for i in range(4):
        path = tmp_path / f"honeypot-2026010{i + 1}T000000.{i:06d}Z.db"
        _touch(path, 1_700_000_000 + i * 60)
        backups.append(path)
    unrelated = tmp_path / "keep-me.db"
    _touch(unrelated, 1_600_000_000)

    removed = db.prune_backups(tmp_path, keep=2)

    assert set(removed) == {backups[0], backups[1]}
    assert backups[2].exists() and backups[3].exists()
    assert unrelated.exists()


def test_prune_backups_with_zero_keep_removes_nothing(tmp_path):
    path = tmp_path / "honeypot-old.db"
    _touch(path, 1_600_000_000)

    assert db.prune_backups(tmp_path, keep=0) == []
    assert path.exists()


def test_backup_command_rotates_and_reports_pruned(tmp_path, capsys):
    old = tmp_path / "honeypot-20260101T000000.000000Z.db"
    _touch(old, 1_600_000_000)
    db.record_event("connect", "203.0.113.9")
    dest = tmp_path / "honeypot-20260202T000000.000000Z.db"

    assert maintenance.main(["backup", "--output", str(dest), "--keep", "1"]) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["backup"] == str(dest)
    assert payload["pruned"] == [str(old)]
    assert payload["bytes"] > 0
    assert dest.exists() and not old.exists()


def test_restore_command_reports_bad_input(tmp_path, capsys):
    bad = tmp_path / "bad.db"
    bad.write_text("nope", encoding="utf-8")

    assert maintenance.main(["restore", "--input", str(bad), "--yes"]) == 2

    assert "cannot restore" in capsys.readouterr().err
    assert db.ping()


def test_restore_command_requires_confirmation(capsys):
    assert maintenance.main(["restore", "--input", "whatever.db"]) == 2
    assert "--yes" in capsys.readouterr().err


def test_restore_command_round_trip(tmp_path, capsys):
    db.record_event("connect", "198.51.100.7")
    backup = tmp_path / "honeypot-20260303T000000.000000Z.db"
    db.backup_to(backup)
    db.delete_all_events()
    capsys.readouterr()

    assert maintenance.main(["restore", "--input", str(backup), "--yes"]) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["restored"] == str(backup)
    assert payload["schema_version"] == db.SCHEMA_VERSION
    assert db.get_summary()["connections_total"] == 1
