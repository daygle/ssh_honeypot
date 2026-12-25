"""Tests for bulk actions, trends, formats, sessions, filters, settings, backups."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from app import config, db, maintenance
from app.web import app

USER = "admin"
PASSWORD = "secret"


def _basic(user: str = USER, password: str = PASSWORD) -> dict[str, str]:
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": "Basic " + token}


@pytest.fixture()
def admin_client():
    real_user, real_pass = config.WEB_ADMIN_USER, config.WEB_ADMIN_PASS
    config.WEB_ADMIN_USER, config.WEB_ADMIN_PASS = USER, PASSWORD
    try:
        with TestClient(app) as client:
            client.headers.update(_basic())
            yield client
    finally:
        config.WEB_ADMIN_USER, config.WEB_ADMIN_PASS = real_user, real_pass


def _event_at(event: str, ip: str, ts: str, **kwargs) -> int:
    event_id = db.record_event(event, ip, **kwargs)
    with db._connect() as conn:
        conn.execute("UPDATE events SET ts = ? WHERE id = ?", (ts, event_id))
    return event_id


def test_allowlist_excludes_feed_and_can_be_managed(admin_client):
    db.record_event("connect", "8.8.8.8")
    db.record_event("connect", "1.1.1.1")
    with TestClient(app) as anon:
        assert anon.post("/api/allowlist", json={"value": "8.8.8.8"}).status_code == 401

    added = admin_client.post(
        "/api/allowlist", json={"value": "8.8.8.0/24"}, headers=_basic()
    )
    assert added.status_code == 200 and added.json()["added"] is True
    assert db.is_allowlisted("8.8.8.8") is True
    assert "8.8.8.8" not in db.blocklist_text()
    assert "8.8.8.8" not in [row["ip"] for row in db.blocklist_rows(min_events=1)]
    assert "8.8.8.8" not in admin_client.get("/ssh-blocklist.txt").text
    feed = admin_client.get("/feed").text
    assert "8.8.8.8" not in feed.split('id="feed-list"', 1)[1].split("</ul>", 1)[0]
    assert "8.8.8.0/24" in admin_client.get("/feed?tab=rules").text
    stats = admin_client.get("/api/stats").json()
    assert [row["ip"] for row in stats["feed_ips"]] == ["1.1.1.1"]
    assert "8.8.8.8" in [row["ip"] for row in stats["ips"]]

    bad = admin_client.post("/api/allowlist", json={"value": "not-an-ip"}, headers=_basic())
    assert bad.status_code == 400
    removed = admin_client.delete("/api/allowlist/8.8.8.0%2F24", headers=_basic())
    assert removed.status_code == 200 and removed.json()["removed"] is True
    assert "8.8.8.8" in admin_client.get("/ssh-blocklist.txt").text


def test_blocklist_limit_ignores_allowlisted_cidr_sources(admin_client):
    for _ in range(2):
        db.record_event("connect", "8.8.8.8")
    db.record_event("connect", "1.1.1.1")
    db.add_allowlist_entry("8.8.8.0/24")
    rows = db.blocklist_rows(min_events=1, limit=1)
    assert [row["ip"] for row in rows] == ["1.1.1.1"]


def test_honeypot_banner_whitespace_is_stable(admin_client, monkeypatch):
    monkeypatch.setattr(config, "HONEYPOT_ENABLED", False)
    saved = db.set_honeypot_settings(
        port=2222,
        banner="OpenSSH  9.9p1\tUbuntu",
        min_events=5,
        window_hours=24,
        max_ips=100,
    )
    assert saved["banner"] == "OpenSSH 9.9p1 Ubuntu"
    assert db.honeypot_settings()["banner"] == "OpenSSH 9.9p1 Ubuntu"
    body = {
        "port": 2222,
        "banner": saved["banner"],
        "min_events": 5,
        "window_hours": 24,
        "max_ips": 100,
    }
    first = admin_client.put("/api/honeypot-settings", json=body, headers=_basic())
    assert first.status_code == 200
    assert first.json()["banner"] == "OpenSSH 9.9p1 Ubuntu"
    second = admin_client.put("/api/honeypot-settings", json=body, headers=_basic())
    assert second.status_code == 200
    assert second.json()["banner"] == "OpenSSH 9.9p1 Ubuntu"


def test_bulk_delete_bulk_block_and_subnet_block(admin_client):
    keep = db.record_event("connect", "9.9.9.9")
    drop1 = db.record_event("password", "8.8.4.4", username="root", detail="pw")
    drop2 = db.record_event("connect", "8.8.4.4")
    removed = admin_client.post(
        "/api/events/bulk-delete", json={"ids": [drop1, drop2]}, headers=_basic()
    )
    assert removed.status_code == 200 and removed.json()["deleted"] == 2
    assert db.get_status_counts()["events_total"] == 1 and keep

    blocked = admin_client.post(
        "/api/blocklist-bulk",
        json={"ips": ["8.8.4.4", "bad-ip"]},
        headers=_basic(),
    )
    assert blocked.status_code == 200
    assert blocked.json()["blocked"] == ["8.8.4.4"]
    assert blocked.json()["skipped"] == ["bad-ip"]
    assert db.is_manual_block("8.8.4.4")

    subnet = admin_client.post(
        "/api/subnet-blocks", json={"ip": "1.2.3.4", "prefix": 24}, headers=_basic()
    )
    assert subnet.status_code == 200 and subnet.json()["cidr"] == "1.2.3.0/24"
    assert db.is_subnet_blocked("1.2.3.99") is True
    assert "1.2.3.0/24" in db.blocklist_text()
    page = admin_client.get("/ip/1.2.3.99").text
    assert "Blocked by subnet" in page
    removed = admin_client.delete("/api/subnet-blocks/1.2.3.0%2F24", headers=_basic())
    assert removed.status_code == 200 and removed.json()["removed"] is True
    assert db.is_subnet_blocked("1.2.3.99") is False


def test_blocklist_formats_endpoint_and_cli(admin_client, capsys):
    db.record_event("connect", "8.8.8.8")
    db.record_event("connect", "8.8.8.9")
    db.record_event("connect", "1.1.1.1")

    fail2ban = admin_client.get("/ssh-blocklist.txt", params={"format": "fail2ban"})
    assert fail2ban.status_code == 200
    assert fail2ban.text == "1.1.1.1/32\n8.8.8.8/31\n"
    iptables = admin_client.get("/ssh-blocklist.txt", params={"format": "iptables"}).text
    assert "iptables -A INPUT -s 8.8.8.8/31 -j DROP" in iptables
    nftables = admin_client.get("/ssh-blocklist.txt", params={"format": "nftables"}).text
    assert "add element inet filter ssh_blocklist { 1.1.1.1/32 }" in nftables
    payload = json.loads(
        admin_client.get("/ssh-blocklist.txt", params={"format": "json"}).text
    )
    assert payload["count"] == 3
    assert admin_client.get("/ssh-blocklist.txt", params={"format": "bad"}).status_code == 400

    assert maintenance.main(["blocklist", "--format", "iptables", "--min-events", "1", "--window-hours", "0"]) == 0
    assert "iptables -A INPUT -s 8.8.8.8/31 -j DROP" in capsys.readouterr().out


def test_cli_blocklist_uses_saved_threshold_and_limit(admin_client, capsys):
    db.set_honeypot_settings(
        port=2222, banner="SSH-2.0-Test", min_events=2, window_hours=0, max_ips=10
    )
    db.record_event("connect", "8.8.8.8")
    assert maintenance.main(["blocklist"]) == 0
    assert capsys.readouterr().out == ""
    db.record_event("connect", "8.8.8.8")
    assert maintenance.main(["blocklist"]) == 0
    assert capsys.readouterr().out == "8.8.8.8\n"
    assert admin_client.get("/feed/export").text == "8.8.8.8\n"


def test_trends_db_and_overview_page(admin_client):
    today = datetime.now(UTC).replace(hour=12, minute=0, second=0, microsecond=0)
    current = today.strftime("%Y-%m-%dT%H:%M:%SZ")
    yesterday = (today - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    prior = (today - timedelta(days=9)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _event_at("connect", "8.8.8.8", current)
    _event_at("password", "8.8.8.8", current, username="root", detail="pw")
    _event_at("connect", "9.9.9.9", yesterday)
    _event_at("connect", "1.1.1.1", prior)

    trends = db.get_trends(7)
    assert trends["days"] == 7 and len(trends["series"]) == 7
    assert trends["current"]["events"] == 3
    assert trends["current"]["auth"] == 1
    assert trends["current"]["new_ips"] == 2
    assert trends["previous"]["events"] == 1
    assert trends["changes"]["events"] == 200
    assert len(db.get_trends(30)["series"]) == 30
    assert db.get_trends(5)["days"] == 7

    week = admin_client.get("/?trend=7").text
    assert "Attack Trends" in week and "Last 7 Days" in week and "Prior 7 days" in week
    month = admin_client.get("/?trend=30").text
    assert "Last 30 Days" in month


def test_attack_sessions_group_bursts_on_dedicated_page(admin_client):
    for i in range(3):
        _event_at("connect", "8.8.8.8", f"2026-03-01T10:0{i}:00Z")
    for i, user in enumerate(("root", "admin", "ubuntu", "test", "oracle")):
        _event_at(
            "password", "8.8.8.8", f"2026-03-01T10:1{i}:00Z", username=user, detail=f"pw{i}"
        )
    _event_at("connect", "8.8.8.8", "2026-03-01T11:00:00Z")

    sessions = db.get_attack_sessions()
    assert len(sessions) == 2
    newest = sessions[0]
    assert newest["ip"] == "8.8.8.8" and newest["events"] == 1
    burst = sessions[1]
    assert burst["auth_attempts"] == 5 and burst["connections"] == 3
    assert burst["kind"] == "Dictionary attack"
    assert "root" in burst["usernames"]

    assert 'id="sessions"' not in admin_client.get("/activity").text
    page = admin_client.get("/sessions").text
    assert burst["duration"] == "14m 0s"
    assert burst["duration"] in page
    assert "Recent Attack Sessions" in page and "Dictionary attack" in page


def test_saved_filters_and_credential_drilldowns(admin_client):
    db.record_event("password", "8.8.8.8", username="root", detail="123456")
    db.record_event("password", "8.8.8.8", username="admin", detail="letmein")

    credentials = admin_client.get("/credentials?tab=summary").text
    assert 'href="/credentials?username=root"' in credentials
    assert 'href="/credentials?credential=123456"' in credentials
    filtered = admin_client.get("/credentials", params={"username": "root"}).text
    body = filtered.split('id="credential-body"', 1)[1].split("</tbody>", 1)[0]
    assert "123456" in body and "letmein" not in body

    saved = admin_client.post(
        "/api/saved-filters",
        json={"name": "Root only", "path": "/credentials", "query": "username=root"},
        headers=_basic(),
    )
    assert saved.status_code == 200 and saved.json()["ok"] is True
    page = admin_client.get("/credentials").text
    assert "Root only" in page and 'href="/credentials?username=root"' in page
    bad = admin_client.post(
        "/api/saved-filters", json={"name": "x", "path": "/", "query": ""}, headers=_basic()
    )
    assert bad.status_code == 400
    listed = admin_client.get("/api/saved-filters").json()["filters"]
    assert [row["name"] for row in listed] == ["Root only"]
    removed = admin_client.delete(f"/api/saved-filters/{saved.json()['id']}", headers=_basic())
    assert removed.status_code == 200 and removed.json()["removed"] is True
    assert "Root only" not in admin_client.get("/credentials").text


def test_honeypot_settings_backup_and_maintenance(admin_client, monkeypatch):
    monkeypatch.setattr(config, "HONEYPOT_ENABLED", False)
    defaults = admin_client.get("/api/honeypot-settings").json()
    assert defaults["port"] == 0 and defaults["enabled"] is False

    saved = admin_client.put(
        "/api/honeypot-settings",
        json={
            "port": 2222,
            "banner": "SSH-2.0-NewBanner",
            "min_events": 7,
            "window_hours": 12,
            "max_ips": 50,
        },
        headers=_basic(),
    )
    assert saved.status_code == 200 and saved.json()["port"] == 2222
    assert db.honeypot_settings()["banner"] == "SSH-2.0-NewBanner"
    assert any(
        row["action"] == "honeypot_settings_changed" for row in db.recent_admin_actions(10)
    )
    for bad_body in (
        {"port": 0, "banner": "x", "min_events": 1, "window_hours": 0, "max_ips": 1},
        {"port": 22, "banner": "", "min_events": 1, "window_hours": 0, "max_ips": 1},
        {"port": 22, "banner": "x", "min_events": 0, "window_hours": 0, "max_ips": 1},
    ):
        assert admin_client.put("/api/honeypot-settings", json=bad_body, headers=_basic()).status_code == 400

    settings_page = admin_client.get("/settings").text
    assert "Honeypot" in settings_page and "Backup &amp; Maintenance" not in settings_page
    system = admin_client.get("/system").text
    assert "Download database" in system and "maintenance restore" in system

    integrity = admin_client.get("/api/maintenance/integrity", headers=_basic())
    assert integrity.status_code == 200 and integrity.json()["ok"] is True
    vacuum = admin_client.post("/api/maintenance/vacuum", headers=_basic())
    assert vacuum.status_code == 200 and vacuum.json()["ok"] is True
    backup = admin_client.get("/api/backup", headers=_basic())
    assert backup.status_code == 200
    assert "attachment" in backup.headers["content-disposition"]
    assert backup.content.startswith(b"SQLite format 3")


def test_status_summary_and_metrics_endpoint(admin_client):
    db.record_event("connect", "8.8.8.8")
    db.record_event("password", "8.8.8.8", username="root", detail="pw")
    status = admin_client.get("/status.json")
    assert status.status_code == 200
    body = status.json()
    assert body["status"] == "ok" and body["database"] is True
    assert body["events_total"] == 2 and body["unique_ips"] == 1
    assert body["uptime_seconds"] >= 0
    metrics_text = admin_client.get("/metrics").text
    for name in (
        "daygle_events_total 2",
        "daygle_auth_attempts_total 1",
        "daygle_unique_ips_total 1",
        "daygle_database_up 1",
        "daygle_uptime_seconds",
    ):
        assert name in metrics_text


def test_ip_incident_report(admin_client):
    db.record_event("connect", "8.8.4.4", 40000, client_version="SSH-2.0-ReportBanner")
    db.record_event(
        "password", "8.8.4.4", 40000, username="root", detail="hunter2",
        client_version="SSH-2.0-ReportBanner",
    )
    db.record_event("connect", "9.9.9.9")
    page = admin_client.get("/ip/8.8.4.4").text
    assert 'href="/ip/8.8.4.4/report"' in page

    report = admin_client.get("/ip/8.8.4.4/report")
    assert report.status_code == 200
    assert "attachment" in report.headers["content-disposition"]
    text = report.text
    assert "# Incident report: 8.8.4.4" in text
    assert "Credential attempts: 1" in text
    assert "hunter2" in text
    assert "SSH-2.0-ReportBanner" in text
    assert "iptables -A INPUT -s 8.8.4.4 -j DROP" in text
    assert "9.9.9.9" not in text
    assert admin_client.get("/ip/not-an-ip/report").status_code == 404
    non_global = admin_client.get("/ip/127.0.0.1/report").text
    assert "not applicable" in non_global


def test_incident_report_escapes_captured_markup(admin_client):
    db.record_event("password", "8.8.4.4", 40000, username="<img>", detail="![link](url)")
    report = admin_client.get("/ip/8.8.4.4/report")
    assert "&lt;img&gt;" in report.text
    assert r"!\[link\](url)" in report.text
    assert admin_client.get("/ip/fe80::1%25eth0/report").status_code == 404

def test_dashboard_configuration_groups_save_independently(admin_client, monkeypatch):
    monkeypatch.setattr(config, "HONEYPOT_ENABLED", False)
    url = "/api/honeypot-settings"
    listener = {"port": 2224, "banner": "Example"}
    thresholds = {"min_events": 7, "window_hours": 48, "max_ips": 20}
    for values in (listener, thresholds, listener):
        assert admin_client.patch(url, json=values, headers=_basic()).status_code == 200
    assert db.honeypot_settings() == {**listener, **thresholds}
    assert admin_client.patch(url, json={"port": 25}, headers=_basic()).status_code == 400
    assert db.honeypot_settings() == {**listener, **thresholds}
