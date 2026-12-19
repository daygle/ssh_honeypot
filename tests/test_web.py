import pytest
from fastapi.testclient import TestClient

from app import db
from app.web import app


@pytest.fixture()
def client():
    with TestClient(app) as c:
        yield c


def _seed():
    db.record_event("connect", "203.0.113.9", 51234, client_version="SSH-2.0-libssh2_1.10")
    db.record_event(
        "password", "203.0.113.9", 51234,
        username="root", detail="123456", client_version="SSH-2.0-libssh2_1.10",
    )
    db.record_event("connect", "198.51.100.7", 40000)


def test_dashboard_renders_ip_list(client):
    _seed()

    res = client.get("/activity")

    assert res.status_code == 200
    html = res.text
    assert "Daygle SSH Honeypot" in html
    assert "203.0.113.9" in html
    assert "198.51.100.7" in html
    assert "root" in html
    assert "123456" in html


def test_dashboard_shows_empty_state(client):
    res = client.get("/activity")

    assert res.status_code == 200
    assert "No attempts recorded yet" in res.text


def test_each_section_has_its_own_page(client):
    _seed()

    root = client.get("/")
    assert root.status_code == 200
    for href in (
        'href="/"', 'href="/activity"', 'href="/credentials"', 'href="/feed"', 'href="/settings"'
    ):
        assert href in root.text
    assert 'aria-current="page">Overview' in root.text
    assert "Top Offenders" in root.text
    assert 'id="recent-body"' not in root.text
    assert 'id="feed-list"' not in root.text
    assert 'id="settings-panel"' not in root.text

    activity = client.get("/activity")
    assert activity.status_code == 200
    assert 'aria-current="page">Activity' in activity.text
    assert 'id="recent-body"' in activity.text
    assert "203.0.113.9" in activity.text
    assert "Top Offenders" not in activity.text
    assert 'id="feed-list"' not in activity.text

    credentials = client.get("/credentials")
    assert credentials.status_code == 200
    assert 'aria-current="page">Credentials' in credentials.text
    assert 'id="credential-body"' in credentials.text
    assert "root" in credentials.text
    assert "123456" in credentials.text
    assert 'id="recent-body"' not in credentials.text
    assert 'id="feed-list"' not in credentials.text

    feed = client.get("/feed")
    assert feed.status_code == 200
    assert 'aria-current="page">SSH Blocklist Feed' in feed.text
    assert 'id="feed-list"' in feed.text
    assert "203.0.113.9" in feed.text
    assert "Top Offenders" not in feed.text
    assert 'id="recent-body"' not in feed.text

    settings = client.get("/settings")
    assert settings.status_code == 200
    assert 'aria-current="page">Settings' in settings.text
    assert "Preferences" in settings.text
    assert ">Dashboard<" not in settings.text
    assert "timezone-select" in settings.text
    assert 'id="settings-panel"' in settings.text
    assert 'id="settings-open"' not in settings.text
    assert 'id="feed-list"' not in settings.text


def test_api_stats(client):
    _seed()

    stats = client.get("/api/stats").json()

    assert stats["connections_total"] == 2
    assert stats["unique_ips"] == 2
    assert stats["auth_total"] == 1
    assert len(stats["hourly"]) == 24
    assert stats["top_ips"][0]["ip"] in {"203.0.113.9", "198.51.100.7"}
    assert len(stats["recent"]) == 3


def test_api_ips(client):
    _seed()

    rows = client.get("/api/ips").json()

    assert {r["ip"] for r in rows} == {"203.0.113.9", "198.51.100.7"}


def test_blocklist_txt(client):
    _seed()
    db.record_event("connect", "8.8.8.8", 1234)
    # Private and loopback clients are recorded but never offered as firewall feed entries.
    db.record_event("connect", "192.168.1.50", 1235)
    db.record_event("connect", "127.0.0.1", 1236)

    res = client.get("/ssh-blocklist.txt")

    assert res.status_code == 200
    assert res.headers["content-type"].startswith("text/plain")
    assert res.text.splitlines() == ["8.8.8.8"]

    # The endpoint was renamed; the old path must be gone.
    assert client.get("/blocklist.txt").status_code == 404


def test_export_csv(client):
    _seed()

    res = client.get("/export.csv")

    assert res.status_code == 200
    assert res.headers["content-type"].startswith("text/csv")
    assert "attachment" in res.headers["content-disposition"]
    lines = res.text.strip().splitlines()
    assert lines[0].startswith("timestamp_utc,ip,ip_port,event")
    assert len(lines) == 4


def test_healthz(client):
    res = client.get("/healthz")

    assert res.status_code == 200
    assert res.json() == {"status": "ok"}


def test_security_headers_and_csp_nonce(client):
    res = client.get("/")

    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["cache-control"] == "no-store"
    csp = res.headers["content-security-policy"]
    nonce = csp.split("'nonce-", 1)[1].split("'", 1)[0]
    assert f'<script nonce="{nonce}">' in res.text
    assert client.get("/healthz").headers["x-content-type-options"] == "nosniff"


def test_dashboard_escapes_attacker_strings(client):
    db.record_event("password", "203.0.113.9", username="<script>alert(1)</script>", detail="x")

    res = client.get("/activity")

    html = res.text
    # Raw markup must never appear unescaped.
    assert "<script>alert(1)</script>" not in html
    # Username is escaped (the point of this test).
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    # Event pill is title-cased in the UI.
    assert "<span class=\"badge ev-password\">Password</span>" in html


def test_credentials_page_lists_password_and_pubkey_attempts(client):
    db.record_event("connect", "203.0.113.9", 51234)
    db.record_event("password", "203.0.113.9", username="admin", detail="hunter2")
    db.record_event("pubkey", "203.0.113.9", username="git", detail="SHA256:abc123")

    res = client.get("/credentials")

    assert res.status_code == 200
    html = res.text
    assert "2 attempts recorded" in html
    assert "admin" in html
    assert "hunter2" in html
    assert "SHA256:abc123" in html
    # Connection rows belong on Activity, not the credentials page.
    assert "No credential attempts recorded yet." not in html


def test_credentials_page_paginates_all_attempts(client):
    with db._connect() as conn:
        conn.executemany(
            "INSERT INTO events (ts, ip, event, username, detail) VALUES (?, ?, ?, ?, ?)",
            [
                ("2026-01-01T00:00:00Z", "203.0.113.9", "password", f"user{i}", f"pass{i}")
                for i in range(26)
            ],
        )

    first = client.get("/credentials")
    second = client.get("/credentials", params={"page": 2})

    assert "26 attempts recorded" in first.text
    assert "Page 1 of 2" in first.text
    assert "pass25" in first.text
    assert "pass0<" not in first.text
    assert "Page 2 of 2" in second.text
    assert "pass0<" in second.text
    assert "pass25" not in second.text
    # A malformed or out-of-range page falls back to a valid page.
    assert "Page 1 of 2" in client.get("/credentials", params={"page": "x"}).text
    assert "Page 2 of 2" in client.get("/credentials", params={"page": 99}).text


def test_api_docs_disabled(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404
