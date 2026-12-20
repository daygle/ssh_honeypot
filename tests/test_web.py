import html as html_lib
import re

import pytest
from fastapi.testclient import TestClient

from app import config, db
from app.web import app


def _link_with(markup: str, needle: str) -> str:
    for href in re.findall(r'href="([^"]+)"', markup):
        if needle in href:
            return html_lib.unescape(href)
    raise AssertionError(f"no link containing {needle!r}")


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(config, "ALLOW_LEGACY_PUBLIC_DASHBOARD", True)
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
        'href="/"', 'href="/sessions"', 'href="/system"', 'href="/activity"', 'href="/credentials"', 'href="/feed"', 'href="/settings"'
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
    assert 'aria-current="page">Blocklist' in feed.text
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


def test_credentials_page_shows_credential_summary(client):
    _seed()
    for _ in range(2):
        db.record_event("password", "203.0.113.10", username="admin", detail="hunter2")
    db.record_event("pubkey", "203.0.113.11", username="git", detail="ssh-ed25519 AAAA")

    html = client.get("/credentials?tab=summary").text

    assert 'id="credential-summary"' in html
    assert "Most Tried" in html
    assert '<span class="value" title="admin">admin</span><span class="count">2</span>' in html
    assert '<span class="value" title="root">root</span><span class="count">1</span>' in html
    assert 'title="admin / hunter2">admin / hunter2</span><span class="count">2</span>' in html
    assert 'title="root / 123456">root / 123456</span><span class="count">1</span>' in html
    assert 'title="git / ssh-ed25519 AAAA">git / ssh-ed25519 AAAA</span><span class="count">1</span>' in html


def test_credentials_page_summary_empty_state(client):
    html = client.get("/credentials?tab=summary").text

    assert "No usernames recorded yet." in html
    assert "No passwords or keys recorded yet." in html
    assert "No username/password pairs recorded yet." in html


def _tbody(markup: str, element_id: str) -> str:
    start = markup.index(f'id="{element_id}"')
    return markup[start:markup.index("</tbody>", start)]


def _credential_body(html: str) -> str:
    return _tbody(html, "credential-body")


def _recent_body(html: str) -> str:
    return _tbody(html, "recent-body")


def test_activity_sort_options_and_page_size(client):
    db.record_event("password", "10.0.0.3", username="zed", detail="p3")
    db.record_event("password", "10.0.0.1", username="amy", detail="p1")
    db.record_event("password", "10.0.0.2", username="bob", detail="p2")

    by_ip = client.get("/activity", params={"sort": "ip"}).text
    body = _recent_body(by_ip)
    assert body.index("10.0.0.1") < body.index("10.0.0.2") < body.index("10.0.0.3")
    assert "IP A-Z" in by_ip
    assert 'sort=ip&amp;dir=desc' in by_ip

    by_user = client.get("/activity", params={"sort": "username", "dir": "desc"}).text
    body = _recent_body(by_user)
    assert body.index("zed") < body.index("bob") < body.index("amy")
    assert "Username Z-A" in by_user

    oldest = client.get("/activity", params={"dir": "asc"}).text
    body = _recent_body(oldest)
    assert body.index("p3") < body.index("p1") < body.index("p2")
    assert "Oldest First" in oldest

    fallback = client.get(
        "/activity", params={"sort": "bogus", "dir": "up", "per_page": "999"}
    ).text
    assert "Newest First" in fallback
    assert 'id="activity-per-page"' in fallback


def test_page_size_choices_and_sort_persist_across_pages(client):
    for i in range(30):
        db.record_event("password", f"10.0.1.{i}", username=f"u{i:02d}", detail=f"pw{i}")

    full = client.get("/activity", params={"per_page": 50}).text
    assert _recent_body(full).count('data-label="IP"') == 30
    assert "Page 1 of 1" in full

    paged = client.get(
        "/activity", params={"sort": "ip", "dir": "desc"}
    ).text
    assert "Page 1 of 2" in paged
    assert "IP Z-A" in paged
    assert 'name="per_page"' in paged
    assert 'id="activity-sort" name="sort"' in paged
    assert '<option value="ip" selected>' in paged
    assert '<option value="desc" selected>' in paged
    next_url = _link_with(paged, "page=2")
    assert "sort=ip" in next_url and "dir=desc" in next_url and "cursor=" in next_url

    second = client.get(next_url).text
    body = _recent_body(second)
    assert "10.0.1.0" in body
    assert "10.0.1.29" not in body
    prev_url = _link_with(second, "page=1")
    assert "back=1" in prev_url
    assert "10.0.1.29" in _recent_body(client.get(prev_url).text)


def test_next_link_uses_rows_beyond_cursor_when_new_events_arrive(client):
    for i in range(50):
        db.record_event("password", f"10.0.2.{i}", username=f"u{i:02d}", detail=f"pw{i}")

    activity_next = _link_with(client.get("/activity").text, "page=2")
    cred_next = _link_with(client.get("/credentials").text, "page=2")
    # One new event raises the total page count while both saved links stay
    # pointed at the same row boundary.
    db.record_event("password", "10.0.2.99", username="new", detail="newpw")

    for next_url in (activity_next, cred_next):
        second = client.get(next_url).text
        assert "Page 2 of 3" in second
        assert "page=3" not in second
        prev_url = _link_with(second, "page=1")
        assert "back=1" in prev_url
        first = client.get(prev_url).text
        assert "Page 1 of 3" in first
        assert "page=2" in first


def test_ip_timeline_next_link_uses_rows_beyond_cursor(client):
    for i in range(50):
        db.record_event("password", "10.0.2.200", username=f"ipu{i:02d}", detail=f"ippw{i}")

    first = client.get("/ip/10.0.2.200").text
    assert "Page 1 of 2" in first
    next_url = _link_with(first, "page=2")
    db.record_event("password", "10.0.2.200", username="ipnew", detail="ipnewpw")

    second = client.get(next_url).text
    assert "Page 2 of 3" in second
    assert "page=3" not in second
    prev_url = _link_with(second, "page=1")
    assert "back=1" in prev_url
    assert "ipnew" not in _tbody(second, "ip-timeline-body")


def test_credentials_page_sorts_by_username_with_page_size(client):
    for ip, user in (("10.0.0.3", "zed"), ("10.0.0.1", "amy"), ("10.0.0.2", "bob")):
        db.record_event("password", ip, username=user, detail=user)

    html = client.get("/credentials", params={"sort": "username"}).text
    body = _credential_body(html)
    assert body.index("amy") < body.index("bob") < body.index("zed")
    assert "Username A-Z" in html
    assert 'id="credentials-per-page"' in html
    assert 'id="credentials-sort" name="sort"' in html
    assert '<option value="username" selected>' in html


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
    second_url = _link_with(first.text, "page=2")
    second = client.get(second_url)

    assert "26 attempts recorded" in first.text
    assert "Page 1 of 2" in first.text
    assert "cursor=" in second_url
    assert "pass25" in _credential_body(first.text)
    assert "pass0<" not in _credential_body(first.text)
    assert "Page 2 of 2" in second.text
    assert "pass0<" in _credential_body(second.text)
    assert "pass25" not in _credential_body(second.text)
    # A malformed page falls back to the first page; an out-of-range page label
    # is clamped while the cursor still selects the same rows.
    assert "Page 1 of 2" in client.get("/credentials", params={"page": "x"}).text
    out_of_range = second_url.replace("page=2", "page=99")
    assert "Page 2 of 2" in client.get(out_of_range).text


def test_api_docs_disabled(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_activity_filters_by_ip_username_credential_and_method(client):
    _seed()
    db.record_event("pubkey", "198.51.100.7", 40001, username="admin", detail="ssh-ed25519 AAAA")

    html = client.get(
        "/activity",
        params={"ip": "203.0.113", "username": "roo", "credential": "123", "method": "password"},
    ).text
    assert "203.0.113.9" in html
    assert "123456" in html
    assert "198.51.100.7" not in html
    assert "1 event matched" in html
    assert "Live updates paused" in html

    connects = client.get("/activity", params={"method": "connect"}).text
    assert "libssh2" in connects
    assert "123456" not in connects

    # Wildcard characters in a filter are matched literally.
    wild = client.get("/activity", params={"username": "%"}).text
    assert "No events match these filters." in wild


def test_credentials_page_filters_password_and_key_attempts(client):
    _seed()
    db.record_event("pubkey", "198.51.100.7", 40001, username="admin", detail="ssh-ed25519 AAAA")
    db.record_event("password", "198.51.100.7", 40002, username="admin", detail="secret")

    keys = client.get("/credentials", params={"method": "pubkey"}).text
    assert "ssh-ed25519 AAAA" in _credential_body(keys)
    assert "123456" not in _credential_body(keys)
    assert "secret" not in _credential_body(keys)

    by_cred = client.get("/credentials", params={"credential": "secr"}).text
    assert "secret" in _credential_body(by_cred)
    assert "123456" not in _credential_body(by_cred)
    assert "1 attempt matched" in by_cred

    bad = client.get("/credentials", params={"method": "connect"})
    assert bad.status_code == 200
    assert "Unknown method filter." in bad.text
    assert "123456" in _credential_body(bad.text)


def test_filtered_csv_export(client):
    _seed()
    db.record_event("pubkey", "198.51.100.7", 40001, username="admin", detail="ssh-ed25519 AAAA")

    res = client.get("/export.csv", params={"ip": "203.0.113.9", "method": "password"})
    assert res.status_code == 200
    lines = res.text.strip().splitlines()
    assert len(lines) == 2
    assert "123456" in lines[1]
    assert "198.51.100.7" not in res.text
    assert "connect" not in lines[1]

    creds = client.get("/export.csv", params={"credentials": "1", "username": "admin"})
    lines = creds.text.strip().splitlines()
    assert len(lines) == 2
    assert "ssh-ed25519 AAAA" in lines[1]
    assert "connect" not in creds.text


def test_activity_time_range_filters(client):
    _seed()
    old_id = db.record_event("password", "192.0.2.55", 50000, username="old", detail="hunter2")
    with db._connect() as conn:
        conn.execute("UPDATE events SET ts = '2020-01-01T00:00:00Z' WHERE id = ?", (old_id,))

    last_day = client.get("/activity", params={"range": "24h"}).text
    assert "203.0.113.9" in last_day
    assert "192.0.2.55" not in last_day

    custom = client.get(
        "/activity",
        params={"range": "custom", "after": "2020-01-01T00:00", "before": "2020-01-02T00:00"},
    ).text
    assert "192.0.2.55" in custom
    assert "203.0.113.9" not in custom

    inverted = client.get(
        "/activity",
        params={"range": "custom", "after": "2026-01-02T00:00", "before": "2026-01-01T00:00"},
    )
    assert inverted.status_code == 200
    assert "The start time must be before the end time." in inverted.text

    invalid = client.get("/activity", params={"range": "custom", "after": "not-a-date"})
    assert invalid.status_code == 200
    assert "The start time is not a valid date and time." in invalid.text


def test_credentials_pagination_keeps_filters(client):
    for i in range(26):
        db.record_event("password", "10.0.0.1", 40000 + i, username="root", detail=f"pw{i}")
    db.record_event("password", "10.0.0.2", 41000, username="root", detail="UNIQUEOTHER")

    first = client.get("/credentials", params={"ip": "10.0.0.1"}).text
    assert "Page 1 of 2" in first
    assert "ip=10.0.0.1&amp;page=2" in first
    assert "UNIQUEOTHER" not in _credential_body(first)

    second = client.get(_link_with(first, "page=2")).text
    assert "Page 2 of 2" in second
    assert "pw0" in _credential_body(second)
    assert "UNIQUEOTHER" not in _credential_body(second)
    assert "credentials=1" in second


def test_stats_api_reports_total_event_count(client):
    _seed()

    res = client.get("/api/stats")

    assert res.status_code == 200
    assert res.json()["events_total"] == 3


def test_ip_detail_page_shows_summary_banners_credentials_and_timeline(client):
    db.record_event("connect", "8.8.8.8", 51000, client_version="SSH-2.0-BotBanner")
    db.record_event(
        "password", "8.8.8.8", 51000, username="root", detail="123456",
        client_version="SSH-2.0-BotBanner",
    )
    db.record_event(
        "password", "8.8.8.8", 51000, username="root", detail="123456",
        client_version="SSH-2.0-BotBanner",
    )
    db.record_event(
        "pubkey", "8.8.8.8", 51001, username="admin", detail="ssh-ed25519 AAAA",
        client_version="SSH-2.0-OtherBanner",
    )
    db.record_event("connect", "1.1.1.1", 40000)

    res = client.get("/ip/8.8.8.8")

    assert res.status_code == 200
    html = res.text
    assert "IP Summary" in html
    assert "4 events · 2 banners · 2 credentials" in html
    assert "First Seen" in html and "Last Seen" in html
    assert "SSH-2.0-BotBanner" in html and "SSH-2.0-OtherBanner" in html
    assert "ssh-ed25519 AAAA" in html
    assert "123456" in html
    assert "admin" in html
    assert "In blocklist feed" in html
    assert "1.1.1.1" not in html
    assert 'aria-current="page">Activity' in html
    assert 'href="/activity?ip=8.8.8.8"' in html

    # IP links from the other pages lead to the detail page.
    assert 'href="/ip/8.8.8.8"' in client.get("/activity").text
    assert 'href="/ip/8.8.8.8"' in client.get("/credentials").text
    assert 'href="/ip/8.8.8.8"' in client.get("/feed").text
    assert 'href="/ip/8.8.8.8"' in client.get("/").text


def test_ip_detail_page_paginates_timeline(client):
    for i in range(26):
        db.record_event("password", "8.8.8.4", 40000 + i, username="root", detail=f"pw{i}")

    first = client.get("/ip/8.8.8.4").text
    assert "Page 1 of 2" in first
    assert "/ip/8.8.8.4?page=2" in first

    second_url = _link_with(first, "page=2")
    second = client.get(second_url).text
    assert "Page 2 of 2" in second
    assert "pw0" in _tbody(second, "ip-timeline-body")
    assert "/ip/8.8.8.4?page=1" in second

    prev_url = _link_with(second, "page=1")
    assert "Page 2 of 2" in client.get(prev_url.replace("page=1", "page=99")).text
    assert "Page 1 of 2" in client.get("/ip/8.8.8.4", params={"page": "x"}).text


def test_ip_detail_page_handles_invalid_unknown_and_private_addresses(client):
    assert client.get("/ip/not-an-ip").status_code == 404

    empty = client.get("/ip/8.8.8.8")
    assert empty.status_code == 200
    assert "No events recorded for this IP." in empty.text
    assert "Not in blocklist" in empty.text

    db.record_event("connect", "192.168.1.5")
    private = client.get("/ip/192.168.1.5").text
    assert "Only public IPv4 addresses can go in the firewall blocklist." in private
    assert 'id="ip-block-btn"' not in private

    db.record_event("connect", "2001:db8::1")
    v6 = client.get("/ip/2001:db8::1")
    assert v6.status_code == 200
    assert "2001:db8::1" in v6.text
    assert 'id="ip-block-btn"' not in v6.text


def test_ip_detail_page_hides_admin_buttons_without_admin(client):
    db.record_event("connect", "8.8.8.8")

    html = client.get("/ip/8.8.8.8").text

    assert 'id="ip-block-btn"' not in html
    assert 'id="ip-delete-btn"' not in html
    assert "View In Activity" in html
