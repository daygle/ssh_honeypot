import re
from collections import Counter

import pytest

from app import db


def test_records_events_and_summarizes():
    db.record_event("connect", "203.0.113.9", 51234, client_version="SSH-2.0-libssh2_1.10")
    db.record_event(
        "password", "203.0.113.9", 51234,
        username="root", detail="hunter2", client_version="SSH-2.0-libssh2_1.10",
    )
    db.record_event("connect", "198.51.100.7", 40000)

    summary = db.get_summary()

    assert summary["connections_total"] == 2
    assert summary["connections_24h"] == 2
    assert summary["auth_total"] == 1
    assert summary["auth_24h"] == 1
    assert summary["unique_ips"] == 2
    assert summary["unique_ips_24h"] == 2
    assert summary["last_seen"] is not None
    assert summary["last_event"]["ip"] == "198.51.100.7"

    assert len(summary["recent"]) == 3
    assert sum(b["count"] for b in summary["hourly"]) == 2
    assert len(summary["hourly"]) == 24


def test_ip_aggregates_order_and_counts():
    db.record_event("connect", "203.0.113.9")
    db.record_event("connect", "203.0.113.9")
    db.record_event("pubkey", "203.0.113.9", username="admin", detail="SHA256:abc")
    db.record_event("connect", "198.51.100.7")

    rows = db.get_ip_rows()
    ips = [r["ip"] for r in rows]

    assert set(ips) == {"203.0.113.9", "198.51.100.7"}
    top = next(r for r in rows if r["ip"] == "203.0.113.9")
    assert top["connections"] == 2
    assert top["auth_attempts"] == 1
    assert top["first_seen"] is not None


def test_blocklist_text_lists_unique_ips_one_per_line():
    db.record_event("connect", "203.0.113.9")
    db.record_event("connect", "203.0.113.9")
    db.record_event("connect", "198.51.100.7")

    text = db.blocklist_text()

    assert text.splitlines() == ["198.51.100.7", "203.0.113.9"]
    assert text.endswith("\n")


def test_events_csv_export():
    db.record_event("connect", "203.0.113.9", 2222, client_version="SSH-2.0-test")

    csv_text = "".join(db.iter_events_csv())
    lines = csv_text.strip().splitlines()

    assert lines[0] == "timestamp_utc,ip,ip_port,event,username,detail,client_version"
    assert len(lines) == 2
    assert "203.0.113.9" in lines[1]


def test_set_client_version_fills_missing_banner():
    event_id = db.record_event("connect", "203.0.113.9")

    db.set_client_version(event_id, "SSH-2.0-OpenSSH_9.6")
    db.set_client_version(event_id, "SSH-2.0-should-not-overwrite")

    row = db.get_summary()["recent"][0]
    assert row["client_version"] == "SSH-2.0-OpenSSH_9.6"


def test_events_csv_neutralises_formula_injection():
    db.record_event("password", "203.0.113.9", username="=HYPERLINK(\"http://x\")", detail="+1-2", client_version="@SUM")
    db.record_event("password", "203.0.113.9", username="root", detail="-")

    lines = "".join(db.iter_events_csv()).splitlines()

    assert "'=HYPERLINK" in lines[1]
    assert ",'+1-2," in lines[1]
    assert lines[1].endswith(",'@SUM")
    assert ",root,'-," in lines[2]


def test_delete_events_for_ips_reports_only_deleted_rows():
    # Prior writes on this thread's connection must not inflate the count.
    for _ in range(3):
        db.record_event("connect", "203.0.113.9")
    db.record_event("connect", "198.51.100.7")

    assert db.delete_events_for_ips(["203.0.113.9"]) == 3
    assert db.blocklist_text().splitlines() == ["198.51.100.7"]


def test_events_csv_streams_in_batches():
    for i in range(5):
        db.record_event("connect", f"203.0.113.{i}")

    chunks = list(db.iter_events_csv(batch_size=2))

    assert len(chunks) == 3
    assert "".join(chunks).count("\n") == 6


def test_attacker_controlled_fields_are_capped():
    huge = "A" * 100_000
    event_id = db.record_event("password", "203.0.113.9", username=huge, detail=huge)
    db.set_client_version(event_id, huge)

    row = db.get_summary()["recent"][0]
    assert len(row["username"]) == db.MAX_FIELD_LEN
    assert len(row["detail"]) == db.MAX_FIELD_LEN
    assert len(row["client_version"]) == db.MAX_FIELD_LEN


def test_top_ips_ranked_by_connections():
    for _ in range(3):
        db.record_event("connect", "203.0.113.9")
    db.record_event("connect", "198.51.100.7")

    top = db.get_summary(top_limit=1)["top_ips"]

    assert [r["ip"] for r in top] == ["203.0.113.9"]
    assert top[0]["connections"] == 3


def test_query_events_pages_with_row_id_cursors_instead_of_offsets():
    ids = [
        db.record_event("password", f"10.0.0.{i}", username=f"user{i}", detail=f"pw{i}")
        for i in range(5)
    ]

    first, total, _more = db.query_events_page(limit=2)
    assert total == 5
    assert [row["id"] for row in first] == [ids[4], ids[3]]

    cursor = db.decode_event_cursor(
        db.encode_event_cursor("time", "desc", first[-1]), "time", "desc"
    )
    second, _, _more = db.query_events_page(limit=2, cursor=cursor)
    assert [row["id"] for row in second] == [ids[2], ids[1]]

    prev = db.decode_event_cursor(
        db.encode_event_cursor("time", "desc", second[0]), "time", "desc"
    )
    back, _, _more = db.query_events_page(limit=2, cursor=prev, backward=True)
    assert [row["id"] for row in back] == [ids[4], ids[3]]

    assert db.decode_event_cursor("not-a-cursor", "time", "desc") is None
    wrong_sort = db.encode_event_cursor("time", "desc", first[0])
    assert db.decode_event_cursor(wrong_sort, "ip", "asc") is None


def test_query_events_sorts_by_ip_and_username_with_cursors():
    db.record_event("password", "10.0.0.3", username="zed", detail="a")
    db.record_event("password", "10.0.0.1", username="amy", detail="b")
    db.record_event("password", "10.0.0.2", username=None, detail="c")

    by_ip, _, _more = db.query_events_page(sort="ip", direction="asc")
    assert [row["ip"] for row in by_ip] == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]

    by_user, _, _more = db.query_events_page(sort="username", direction="desc")
    assert [row["username"] for row in by_user] == ["zed", "amy", None]

    # A cursor on the last non-NULL username still reaches the NULL row.
    first, _, _more = db.query_events_page(sort="username", direction="asc", limit=2)
    assert [row["username"] for row in first] == [None, "amy"]
    cursor = db.decode_event_cursor(
        db.encode_event_cursor("username", "asc", first[-1]), "username", "asc"
    )
    second, _, _more = db.query_events_page(
        sort="username", direction="asc", limit=2, cursor=cursor
    )
    assert [row["username"] for row in second] == ["zed"]


def test_query_events_page_reports_more_from_rows_beyond_cursor():
    ids = [
        db.record_event("password", f"10.0.0.{i}", username=f"user{i}", detail=f"pw{i}")
        for i in range(5)
    ]

    first, total, has_more = db.query_events_page(limit=2)
    assert [row["id"] for row in first] == [ids[4], ids[3]]
    assert total == 5 and has_more is True

    cursor = db.decode_event_cursor(
        db.encode_event_cursor("time", "desc", first[-1]), "time", "desc"
    )
    second, _, has_more = db.query_events_page(limit=2, cursor=cursor)
    assert [row["id"] for row in second] == [ids[2], ids[1]]
    assert has_more is True

    last_cursor = db.decode_event_cursor(
        db.encode_event_cursor("time", "desc", second[-1]), "time", "desc"
    )
    last, _, has_more = db.query_events_page(limit=2, cursor=last_cursor)
    assert [row["id"] for row in last] == [ids[0]]
    assert has_more is False


def test_event_cursor_accepts_long_unicode_username():
    long_name = "\U0001f600" * db.MAX_FIELD_LEN
    db.record_event("password", "10.0.0.1", username="aaa", detail="a")
    db.record_event("password", "10.0.0.2", username=long_name, detail="b")

    first, _, has_more = db.query_events_page(sort="username", direction="desc", limit=1)
    assert first[0]["username"] == long_name and has_more is True
    token = db.encode_event_cursor("username", "desc", first[-1])
    assert len(token) > 2048  # the old bound rejected this valid cursor
    decoded = db.decode_event_cursor(token, "username", "desc")
    assert decoded == {"key": long_name, "id": first[-1]["id"]}

    second, _, has_more = db.query_events_page(
        sort="username", direction="desc", limit=1, cursor=decoded
    )
    assert second[0]["username"] == "aaa"
    assert has_more is False


def test_keyset_paging_indexes_exist_and_serve_ip_order():
    db.init_db()
    conn = db._connect()
    names = {
        row["name"]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'")
    }
    assert {"idx_events_ts", "idx_events_ip_id", "idx_events_event_id"} <= names
    # Every index ends in the row id, so this one would repeat idx_events_ts.
    assert "idx_events_ts_id" not in names

    plan = conn.execute(
        "EXPLAIN QUERY PLAN SELECT * FROM events WHERE ts < 'b' OR (ts = 'b' AND id < 5) "
        "ORDER BY ts DESC, id DESC LIMIT 25"
    ).fetchall()
    assert [row["detail"] for row in plan] == ["SEARCH events USING INDEX idx_events_ts (ts<?)"]

    plan = conn.execute(
        "EXPLAIN QUERY PLAN SELECT id FROM events WHERE ip = ? ORDER BY ip ASC, id ASC LIMIT 25",
        ("10.0.0.1",),
    ).fetchall()
    assert any("idx_events_ip_id" in str(row["detail"]) for row in plan)


def test_credential_summary_counts_top_usernames_passwords_and_pairs():
    db.record_event("connect", "203.0.113.9")
    db.record_event("password", "203.0.113.9", username="root", detail="123456")
    db.record_event("password", "203.0.113.10", username="root", detail="123456")
    db.record_event("password", "203.0.113.10", username="root", detail="toor")
    db.record_event("pubkey", "203.0.113.11", username="admin", detail="ssh-ed25519 AAA")
    db.record_event("password", "203.0.113.11", username="", detail="")

    summary = db.get_credential_summary(limit=2)

    assert summary["usernames"] == [
        {"value": "root", "count": 3},
        {"value": "admin", "count": 1},
    ]
    assert summary["passwords"] == [
        {"value": "123456", "count": 2},
        {"value": "ssh-ed25519 AAA", "count": 1},
    ]
    assert summary["pairs"] == [
        {"username": "root", "detail": "123456", "count": 2},
        {"username": "admin", "detail": "ssh-ed25519 AAA", "count": 1},
    ]


def test_credential_summary_reads_only_its_index_and_matches_the_events():
    names = [None, "", "root", "admin", "test", "Root"]
    details = ["123456", "", None, "admin", "toor", "pass", "qwerty"]
    rows = [
        (("password", "pubkey", "connect")[i % 3 if i % 4 else 0], names[i * 7 % 6], details[i * i % 7])
        for i in range(300)
    ]
    conn = db._connect()
    with conn:
        conn.executemany(
            "INSERT INTO events (ts, ip, event, username, detail) VALUES ('2026-01-01T00:00:00Z', '8.8.8.8', ?, ?, ?)",
            rows,
        )
    tried = [(username, detail) for event, username, detail in rows if event != "connect"]

    def expected(values):
        return sorted(Counter(values).items(), key=lambda item: (-item[1], item[0]))[:5]

    statements: list[str] = []
    conn.set_trace_callback(statements.append)
    try:
        summary = db.get_credential_summary()
    finally:
        conn.set_trace_callback(None)

    assert [(r["value"], r["count"]) for r in summary["usernames"]] == expected(u for u, _ in tried if u)
    assert [(r["value"], r["count"]) for r in summary["passwords"]] == expected(d for _, d in tried if d)
    assert [((r["username"], r["detail"]), r["count"]) for r in summary["pairs"]] == expected(
        (u, d) for u, d in tried if u and d
    )
    assert len(statements) == 3
    for sql in statements:
        plan = [row["detail"] for row in conn.execute("EXPLAIN QUERY PLAN " + sql)]
        # Older SQLite does not call it a covering index, but reads nothing else either.
        assert re.search("USING (COVERING )?INDEX idx_events_credentials", plan[0])


@pytest.mark.parametrize("sort", ["time", "ip", "username"])
@pytest.mark.parametrize("direction", ["asc", "desc"])
@pytest.mark.parametrize(
    "filters",
    [
        {},
        {"username": "o"},
        {"credential": "1"},
        {"username": "root", "credential": "p1"},
        {"username": " ", "credential": ""},
        {"username": "root", "method": "pubkey"},
        {"ip": "8.8.8", "after": "2026-01-01T00:00:20Z"},
        {"username": "nobody"},
    ],
)
def test_credential_pages_match_the_events(filters, sort, direction):
    rows = []
    for i in range(120):
        event = ("connect", "password", "password", "pubkey")[i * 7 % 4]
        username = None if event == "connect" else ("root", "admin", "oracle", None)[i % 4]
        rows.append((f"2026-01-01T00:00:{i * 13 % 40:02}Z", f"8.8.{i % 3 * 4}.8", event, username, f"p{i % 9}"))
    conn = db._connect()
    with conn:
        conn.executemany(
            "INSERT INTO events (id, ts, ip, event, username, detail) VALUES (?, ?, ?, ?, ?, ?)",
            [(i, *row) for i, row in enumerate(rows, 1)],
        )
    wanted = {key: value.strip() for key, value in filters.items() if value.strip()}
    expected = [
        {"id": i, "ts": ts, "ip": ip, "username": username or ""}
        for i, (ts, ip, event, username, detail) in enumerate(rows, 1)
        if event != "connect"
        and wanted.get("username", "") in (username or "")
        and ("username" not in wanted or username)
        and wanted.get("credential", "") in detail
        and wanted.get("ip", "") in ip
        and wanted.get("method", event) == event
        and ts >= wanted.get("after", "")
    ]
    key = {"time": "ts"}.get(sort, sort)
    expected.sort(key=lambda row: (row[key], row["id"]), reverse=direction == "desc")

    seen, cursor = [], None
    while True:
        page, total, more = db.query_events_page(
            filters, limit=25, credentials_only=True, sort=sort, direction=direction, cursor=cursor
        )
        assert total == len(expected)
        seen += [row["id"] for row in page]
        if not more:
            break
        cursor = db.decode_event_cursor(db.encode_event_cursor(sort, direction, page[-1]), sort, direction)
    assert seen == [row["id"] for row in expected]


@pytest.mark.parametrize(
    ("filters", "count_index"),
    [
        ({}, "idx_events_event_"),
        ({"username": "root"}, "idx_events_credentials"),
        ({"username": "root", "method": "password"}, "idx_events_event_"),
    ],
)
def test_newest_credentials_are_read_in_order_from_an_index(filters, count_index):
    db.record_event("password", "8.8.8.8", username="root", detail="pw")
    conn = db._connect()
    statements: list[str] = []
    conn.set_trace_callback(statements.append)
    try:
        db.query_events_page(filters, credentials_only=True)
    finally:
        conn.set_trace_callback(None)
    count, listing = (
        conn.execute("EXPLAIN QUERY PLAN " + sql).fetchone()["detail"] for sql in statements
    )
    assert count_index in count
    assert "INDEX idx_events_event_ts (event=?" in listing


def test_empty_database_summary():
    summary = db.get_summary()

    assert summary["connections_total"] == 0
    assert summary["last_seen"] is None
    assert summary["last_event"] is None
    assert db.blocklist_text() == ""
    assert "".join(db.iter_events_csv()).strip() == "timestamp_utc,ip,ip_port,event,username,detail,client_version"


def test_init_db_marks_existing_events_database_as_legacy_setup_complete():
    db.init_db()
    # An upgraded database is not pushed back through first-run setup, but it
    # does get a one-time link so an admin account can be created on demand.
    assert not db.admin_setup_required()
    assert db.setup_token()
    db.record_event("connect", "203.0.113.9")
    db.init_db()
    assert len(db.get_summary()["recent"]) == 1
    assert not db.admin_setup_required()


def test_init_db_migrates_legacy_indexes():
    # An unversioned database predates the covering indexes and may still carry
    # the single-column one, so the baseline migration has to clean it up.
    db._connect().execute("PRAGMA user_version = 0")
    with db._connect() as conn:
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ip ON events (ip)")

    db.init_db()

    names = {r["name"] for r in db._connect().execute("SELECT name FROM sqlite_master WHERE type = 'index'")}
    assert "idx_events_ip" not in names
    assert {"idx_events_ip_event_ts", "idx_events_event_ts"} <= names
