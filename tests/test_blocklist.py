"""Firewall feed: thresholding, address validation and rendering."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from app import blocklist, db, maintenance, web


def _many(ip: str, count: int, event: str = "connect") -> None:
    for _ in range(count):
        db.record_event(event, ip)


def test_blocklist_rows_thresholds_and_orders_by_volume():
    _many("8.8.8.8", 3)
    _many("1.1.1.1", 5, event="password")
    _many("9.9.9.9", 1)

    rows = db.blocklist_rows(min_events=3, window_hours=0)

    assert [row["ip"] for row in rows] == ["1.1.1.1", "8.8.8.8"]
    assert rows[0]["events"] == 5
    assert rows[0]["auth_attempts"] == 5
    assert rows[1]["auth_attempts"] == 0


def test_blocklist_rows_window_excludes_old_events():
    _many("8.8.8.8", 5)
    with db._connect() as conn:
        conn.execute("UPDATE events SET ts = '2020-01-01T00:00:00Z'")

    assert db.blocklist_rows(min_events=1, window_hours=24) == []
    assert len(db.blocklist_rows(min_events=1, window_hours=0)) == 1


def test_blocklist_rows_respects_limit():
    for octet in range(4):
        _many(f"8.8.{octet}.1", 2)

    assert len(db.blocklist_rows(min_events=1, limit=2)) == 2


def test_manual_blocks_are_not_cut_off_by_automatic_limit():
    _many("8.8.8.8", 5)
    _many("1.1.1.1", 3)
    assert db.add_manual_block("9.9.9.9") is True

    rows = db.blocklist_rows(min_events=1, window_hours=0, limit=1)

    automatic = [row["ip"] for row in rows if row["ip"] != "9.9.9.9"]
    assert automatic == ["8.8.8.8"]
    manual = next(row for row in rows if row["ip"] == "9.9.9.9")
    assert manual["events"] == 0
    assert manual["manual"] is True


def test_select_drops_invalid_ipv6_and_reserved_addresses():
    rows = [
        {"ip": "8.8.8.8", "events": 5},
        {"ip": "203.0.113.9", "events": 5},
        {"ip": "2001:db8::1", "events": 5},
        {"ip": "not-an-ip", "events": 5},
        {"ip": "127.0.0.1", "events": 5},
    ]

    assert [row["ip"] for row in blocklist.select(rows)] == ["8.8.8.8"]
    # include_reserved keeps private/loopback/documentation IPv4 but still
    # drops invalid text and IPv6, which the nftables set cannot hold.
    assert [row["ip"] for row in blocklist.select(rows, include_reserved=True)] == [
        "8.8.8.8",
        "203.0.113.9",
        "127.0.0.1",
    ]


def test_cli_plain_output_respects_reserved_filter(capsys):
    _many("8.8.8.8", 5)
    _many("203.0.113.9", 5)

    assert maintenance.main(["blocklist", "--min-events", "5", "--window-hours", "0"]) == 0
    assert capsys.readouterr().out == "8.8.8.8\n"

    assert (
        maintenance.main(
            ["blocklist", "--min-events", "5", "--window-hours", "0", "--include-reserved"]
        )
        == 0
    )
    assert set(capsys.readouterr().out.splitlines()) == {"8.8.8.8", "203.0.113.9"}


def test_cli_json_output_reports_counts(capsys):
    _many("8.8.8.8", 5)
    _many("203.0.113.9", 5)
    _many("not-an-ip", 5)

    assert maintenance.main(["blocklist", "--min-events", "5", "--window-hours", "0", "--format", "json"]) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert payload["skipped"] == 2
    assert payload["min_events"] == 5
    assert payload["ips"][0]["ip"] == "8.8.8.8"
    assert payload["ips"][0]["events"] == 5
    assert payload["ips"][0]["auth_attempts"] == 0


def test_cli_writes_output_file_atomically(tmp_path, capsys):
    _many("8.8.8.8", 5)
    out = tmp_path / "blocked.txt"

    assert (
        maintenance.main(
            ["blocklist", "--min-events", "5", "--window-hours", "0", "--output", str(out)]
        )
        == 0
    )

    assert out.read_text(encoding="utf-8") == "8.8.8.8\n"
    assert not (tmp_path / "blocked.txt.tmp").exists()
    assert capsys.readouterr().out == ""


def test_endpoint_filters_only_when_a_threshold_is_given():
    _many("8.8.8.8", 3)
    _many("1.1.1.1", 1)

    with TestClient(web.app) as client:
        raw = client.get("/ssh-blocklist.txt")
        assert set(raw.text.splitlines()) == {"8.8.8.8", "1.1.1.1"}

        filtered = client.get("/ssh-blocklist.txt", params={"min_events": 3})
        assert filtered.text == "8.8.8.8\n"

        wide = client.get("/ssh-blocklist.txt", params={"min_events": 1, "window_hours": 1})
        assert set(wide.text.splitlines()) == {"8.8.8.8", "1.1.1.1"}


def test_endpoint_default_response_filters_private_and_reserved_addresses():
    _many("8.8.8.8", 1)
    _many("192.168.1.50", 1)
    _many("127.0.0.1", 1)
    _many("203.0.113.9", 1)
    _many("not-an-ip", 1)

    with TestClient(web.app) as client:
        raw = client.get("/ssh-blocklist.txt")
        assert raw.text == "8.8.8.8\n"


def test_endpoint_rejects_negative_threshold():
    with TestClient(web.app) as client:
        assert client.get("/ssh-blocklist.txt", params={"min_events": -1}).status_code == 422


def test_manual_block_with_recent_activity_retains_manual_label():
    assert db.add_manual_block("1.1.1.1")
    db.record_event("connect", "1.1.1.1")
    (row,) = db.blocklist_rows(min_events=5, window_hours=24)
    assert row["events"] == 1
    assert row["manual"] is True


def test_manual_blocks_stay_in_both_blocklist_forms():
    db.record_event("connect", "8.8.8.8")
    assert db.add_manual_block("1.1.1.1") is True
    assert db.add_manual_block("1.1.1.1") is False
    assert db.is_manual_block("1.1.1.1")

    # The manual entry has no events and is below any event threshold, but it
    # must still reach both the raw text feed and the thresholded CLI rows.
    assert "1.1.1.1" in db.blocklist_text().splitlines()
    rows = db.blocklist_rows(min_events=5, window_hours=24)
    assert [row["ip"] for row in rows] == ["1.1.1.1"]
    assert rows[0]["events"] == 0
    assert rows[0]["manual"] is True

    assert db.remove_manual_block("1.1.1.1") is True
    assert db.remove_manual_block("1.1.1.1") is False
    assert "1.1.1.1" not in db.blocklist_text()
