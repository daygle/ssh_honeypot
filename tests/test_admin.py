import pytest
from fastapi.testclient import TestClient

from app import config, db, web
from app.web import app


@pytest.fixture()
def fresh_setup():
    with db._connect() as conn:
        conn.execute("DELETE FROM app_settings")
        conn.executemany(
            "INSERT INTO app_settings (key, value) VALUES (?, ?)",
            [("admin_setup", "required"), ("setup_token", "test-setup-key")],
        )
    yield
    with db._connect() as conn:
        conn.execute("DELETE FROM app_settings")
        conn.execute("INSERT INTO app_settings (key, value) VALUES ('admin_setup', 'complete')")


@pytest.fixture()
def admin_client():
    # Enable admin creds for the duration of this fixture.
    admin_user = "admin"
    admin_pass = "secret"
    real_user = config.WEB_ADMIN_USER
    real_pass = config.WEB_ADMIN_PASS
    config.WEB_ADMIN_USER = admin_user
    config.WEB_ADMIN_PASS = admin_pass
    try:
        with TestClient(app) as c:
            yield c, admin_user, admin_pass
    finally:
        config.WEB_ADMIN_USER = real_user
        config.WEB_ADMIN_PASS = real_pass


@pytest.fixture()
def stored_admin_client(fresh_setup):
    """A server whose admin account lives in the database, like a real install."""
    real_user, real_pass = config.WEB_ADMIN_USER, config.WEB_ADMIN_PASS
    config.WEB_ADMIN_USER = ""
    config.WEB_ADMIN_PASS = ""
    try:
        with TestClient(app) as c:
            created = c.post(
                "/setup",
                data={
                    "setup_key": "test-setup-key",
                    "username": "owner",
                    "password": "stored-password-123",
                    "password_confirm": "stored-password-123",
                },
                follow_redirects=False,
            )
            assert created.status_code == 303
            signed_in = c.post(
                "/login",
                data={"username": "owner", "password": "stored-password-123"},
                follow_redirects=False,
            )
            assert signed_in.status_code == 303
            yield c
    finally:
        config.WEB_ADMIN_USER = real_user
        config.WEB_ADMIN_PASS = real_pass


@pytest.fixture()
def seed_two_ips():
    db.record_event("connect", "203.0.113.9", 51234, client_version="SSH-2.0-libssh2_1.10")
    db.record_event(
        "password", "203.0.113.9", 51234,
        username="root", detail="123456", client_version="SSH-2.0-libssh2_1.10",
    )
    db.record_event("connect", "198.51.100.7", 40000)
    # One older event for retention tests: tamper its ts backwards.
    with db._connect() as conn:
        conn.execute(
            "UPDATE events SET ts = ? WHERE ip = '203.0.113.9' AND event = 'connect' AND ip_port = 51234",
            ("2020-01-01T00:00:00Z",),
        )
    return db.get_summary()


def _basic_auth(user, pass_):
    import base64
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{pass_}".encode()).decode()}


class TestFirstRunAdminSetup:
    def test_fresh_install_routes_to_setup_and_creates_persisted_admin(self, fresh_setup):
        config.WEB_ADMIN_USER = ""
        config.WEB_ADMIN_PASS = ""
        with TestClient(app) as c:
            setup = c.get("/", follow_redirects=False)
            assert setup.status_code == 303
            # The token is delivered out of band, never in the redirect.
            assert setup.headers["location"] == "/setup"
            no_link = c.get("/setup")
            assert no_link.status_code == 200
            assert no_link.headers["cache-control"] == "no-store"
            assert "docker compose exec daygle-ssh-honeypot cat" in no_link.text
            assert 'name="setup_key"' in no_link.text
            assert "test-setup-key" not in no_link.text
            assert "Create admin account" not in c.get("/setup?key=test-setup-key").text
            assert 'href="/login"' in no_link.text
            page = c.post("/setup", data={"setup_key": "test-setup-key"})
            assert page.status_code == 200
            assert page.headers["cache-control"] == "no-store"
            assert "Create admin account" in page.text
            missing_key = c.post("/setup", data={
                "username": "owner",
                "password": "a-long-first-run-password",
                "password_confirm": "a-long-first-run-password",
            })
            assert missing_key.status_code == 403
            assert db.admin_setup_required()

            invalid = c.post("/setup", data={
                "username": "owner",
                "password": "short",
                "password_confirm": "short",
                "setup_key": "test-setup-key",
            })
            assert invalid.status_code == 400
            assert "at least 12 characters" in invalid.text
            assert db.admin_setup_required()

            password = "a-long-first-run-password"
            created = c.post("/setup", data={
                "username": "owner",
                "password": password,
                "password_confirm": password,
                "setup_key": "test-setup-key",
            }, follow_redirects=False)
            assert created.status_code == 303
            assert created.headers["location"] == "/"
            assert not db.admin_setup_required()
            stored = db.admin_credentials()
            assert stored["username"] == "owner"
            assert stored["password_hash"] != password
            assert password not in str(stored)

            assert c.get("/", follow_redirects=False).status_code == 303
            assert c.get("/", follow_redirects=False).headers["location"].startswith("/login")
            assert c.get("/api/stats").status_code == 401
            assert c.get("/api/stats", auth=("owner", password)).status_code == 200
            assert c.get("/", auth=("owner", password)).status_code == 200
            event_id = db.record_event("connect", "203.0.113.10")
            deleted = c.delete(f"/api/events/{event_id}", auth=("owner", password))
            assert deleted.status_code == 200
            assert db.get_summary()["recent"] == []
            assert c.get("/setup?key=test-setup-key", follow_redirects=False).status_code == 303
            assert c.post("/setup", data={
                "username": "attacker",
                "password": password,
                "password_confirm": password,
                "setup_key": "test-setup-key",
            }).status_code == 409
            assert db.admin_credentials()["username"] == "owner"

    def test_non_ascii_setup_key_is_rejected_without_a_server_error(self, fresh_setup):
        with TestClient(app) as c:
            assert c.get("/setup?key=caf%C3%A9").status_code == 200
            response = c.post("/setup", data={
                "username": "owner",
                "password": "a-long-first-run-password",
                "password_confirm": "a-long-first-run-password",
                "setup_key": "caf\u00e9",
            })
            assert response.status_code == 403
            assert db.admin_setup_required()

    def test_setup_password_confirmation_required(self, fresh_setup):
        with TestClient(app) as c:
            response = c.post("/setup", data={
                "username": "owner",
                "password": "a-long-first-run-password",
                "password_confirm": "a-different-long-password",
                "setup_key": "test-setup-key",
            })
            assert response.status_code == 400
            assert "confirmation does not match" in response.text
            assert db.admin_setup_required()


class TestSetupNetworkExposure:
    def test_private_client_creates_the_account_without_a_token(self, fresh_setup, monkeypatch):
        monkeypatch.setattr(config, "SETUP_TRUST_LOCAL_NETWORK", True)
        monkeypatch.setattr(config, "WEB_ADMIN_USER", "")
        monkeypatch.setattr(config, "WEB_ADMIN_PASS", "")
        password = "a-long-private-network-password"
        with TestClient(app, client=("192.168.1.40", 50000)) as c:
            assert c.get("/", follow_redirects=False).status_code == 303
            form = c.get("/setup")
            assert form.status_code == 200
            assert 'action="/setup"' in form.text
            created = c.post(
                "/setup",
                data={
                    "username": "owner",
                    "password": password,
                    "password_confirm": password,
                },
                follow_redirects=False,
            )
            assert created.status_code == 303
        stored = db.admin_credentials()
        assert stored["username"] == "owner"
        assert stored["password_hash"] != password
        assert db.setup_token() is None
        assert not db.setup_token_path().exists()

    def test_public_client_still_needs_the_token(self, fresh_setup, monkeypatch):
        monkeypatch.setattr(config, "SETUP_TRUST_LOCAL_NETWORK", True)
        monkeypatch.setattr(config, "WEB_ADMIN_USER", "")
        monkeypatch.setattr(config, "WEB_ADMIN_PASS", "")
        with TestClient(app, client=("93.184.216.34", 50000)) as c:
            assert 'id="setup_key"' in c.get("/setup").text
            blocked = c.post(
                "/setup",
                data={
                    "username": "attacker",
                    "password": "an-attacker-password",
                    "password_confirm": "an-attacker-password",
                },
            )
            assert blocked.status_code == 403
        assert db.admin_credentials() is None

    def test_forwarded_request_from_an_unlisted_proxy_is_not_local(
        self, fresh_setup, monkeypatch
    ):
        monkeypatch.setattr(config, "WEB_ADMIN_USER", "")
        monkeypatch.setattr(config, "WEB_ADMIN_PASS", "")
        monkeypatch.setattr(config, "TRUSTED_PROXIES", ())
        monkeypatch.setattr(config, "SETUP_TRUST_LOCAL_NETWORK", True)
        forwarded = {"X-Forwarded-For": "192.168.1.40"}
        # The peer is private, but the header shows the request was proxied by
        # an address we do not trust, so the form must not open.
        with TestClient(app, client=("192.168.1.40", 50000)) as c:
            assert 'id="setup_key"' in c.get("/setup", headers=forwarded).text
            blocked = c.post(
                "/setup",
                data={
                    "username": "attacker",
                    "password": "an-attacker-password",
                    "password_confirm": "an-attacker-password",
                },
                headers=forwarded,
            )
            assert blocked.status_code == 403
        assert db.admin_credentials() is None

    def test_listed_proxy_resolves_the_forwarded_client(self, fresh_setup, monkeypatch):
        monkeypatch.setattr(config, "SETUP_TRUST_LOCAL_NETWORK", True)
        monkeypatch.setattr(config, "WEB_ADMIN_USER", "")
        monkeypatch.setattr(config, "WEB_ADMIN_PASS", "")
        monkeypatch.setattr(config, "TRUSTED_PROXIES", ("10.1.2.3",))
        with TestClient(app, client=("10.1.2.3", 50000)) as c:
            remote = c.get("/setup", headers={"X-Forwarded-For": "93.184.216.34"})
            assert 'id="setup_key"' in remote.text
            local = c.get("/setup", headers={"X-Forwarded-For": "192.168.1.9"})
            assert "Create admin account" in local.text

    def test_the_server_does_not_resolve_forwarded_headers_by_itself(self, monkeypatch):
        # uvicorn's default proxy handling trusts X-Forwarded-For from loopback
        # and rewrites request.client before the app runs, which would bypass
        # TRUSTED_PROXIES. The app resolves the header itself, so it stays off.
        import runpy

        import uvicorn

        seen: dict[str, object] = {}
        monkeypatch.setattr(uvicorn, "run", lambda *args, **kwargs: seen.update(kwargs))
        monkeypatch.setattr(db, "shutdown_writer", lambda: None)
        runpy.run_module("app", run_name="__main__")
        assert seen.get("proxy_headers") is False

    def test_local_setup_requires_token_by_default(self, fresh_setup, monkeypatch):
        monkeypatch.setattr(config, "WEB_ADMIN_USER", "")
        monkeypatch.setattr(config, "WEB_ADMIN_PASS", "")
        with TestClient(app, client=("10.0.0.5", 50000)) as c:
            assert 'id="setup_key"' in c.get("/setup").text


class TestAdminAuthGate:
    def test_dashboard_redirects_to_sign_in_and_protects_data_routes(self, admin_client):
        c, user, password = admin_client
        page = c.get("/", follow_redirects=False)
        assert page.status_code == 303
        assert page.headers["location"].startswith("/login")

        login = c.get("/login")
        assert login.status_code == 200
        assert 'action="/login"' in login.text
        assert 'name="username"' in login.text
        assert 'name="password"' in login.text
        assert "no dashboard account yet" not in login.text.lower()

        assert c.get("/api/stats").status_code == 401
        assert c.get("/api/ips").status_code == 401
        # The blocklist is a public feed: no sign-in needed.
        blocklist = c.get("/ssh-blocklist.txt", follow_redirects=False)
        assert blocklist.status_code == 200
        assert blocklist.headers["content-type"].startswith("text/plain")
        assert c.get("/export.csv", follow_redirects=False).status_code == 303
        assert c.request("DELETE", "/api/events/all").status_code == 401

        authenticated = c.get("/settings", headers=_basic_auth(user, password))
        assert authenticated.status_code == 200
        assert "timezone-select" in authenticated.text
        assert "format-select" in authenticated.text
        assert password not in authenticated.text

    @pytest.mark.parametrize("path", ["/", "/activity", "/sessions", "/credentials", "/feed", "/system", "/settings"])
    def test_section_pages_require_sign_in(self, admin_client, path):
        c, *_ = admin_client
        res = c.get(path, follow_redirects=False)
        assert res.status_code == 303
        assert res.headers["location"].startswith("/login?next=")
        assert path.replace("/", "%2F") in res.headers["location"]

    def test_purge_without_auth_returns_401(self):
        with TestClient(app) as c:
            config.WEB_ADMIN_USER = "u"
            config.WEB_ADMIN_PASS = "p"
            try:
                res = c.request("DELETE", "/api/events")
                assert res.status_code == 401
                assert res.json()["detail"] == "admin auth required"
            finally:
                config.WEB_ADMIN_USER = ""
                config.WEB_ADMIN_PASS = ""

    def test_purge_disabled_when_no_creds(self):
        config.WEB_ADMIN_USER = ""
        config.WEB_ADMIN_PASS = ""
        try:
            with TestClient(app) as c:
                res = c.request("DELETE", "/api/events")
                assert res.status_code == 404
        finally:
            config.WEB_ADMIN_USER = ""
            config.WEB_ADMIN_PASS = ""

    def test_delete_event_without_auth_returns_401(self):
        with TestClient(app) as c:
            config.WEB_ADMIN_USER = "u"
            config.WEB_ADMIN_PASS = "p"
            try:
                res = c.request("DELETE", "/api/events/1")
                assert res.status_code == 401
                assert res.json()["detail"] == "admin auth required"
            finally:
                config.WEB_ADMIN_USER = ""
                config.WEB_ADMIN_PASS = ""

    def test_delete_event_disabled_when_no_creds(self):
        config.WEB_ADMIN_USER = ""
        config.WEB_ADMIN_PASS = ""
        try:
            with TestClient(app) as c:
                res = c.request("DELETE", "/api/events/1")
                assert res.status_code == 404
        finally:
            config.WEB_ADMIN_USER = ""
            config.WEB_ADMIN_PASS = ""


class TestLoginSessions:
    def test_sign_in_sets_a_session_cookie_and_sign_out_ends_it(self, admin_client):
        c, user, password = admin_client
        signed_in = c.post(
            "/login",
            data={"username": user, "password": password},
            follow_redirects=False,
        )
        assert signed_in.status_code == 303
        assert signed_in.headers["location"] == "/"
        cookie = signed_in.headers["set-cookie"]
        assert cookie.startswith(web.SESSION_COOKIE_NAME + "=")
        assert "HttpOnly" in cookie
        assert "samesite=lax" in cookie.lower()

        dashboard = c.get("/")
        assert dashboard.status_code == 200
        assert "Sign out" in dashboard.text
        assert c.get("/api/stats").status_code == 200

        signed_out = c.post("/logout", follow_redirects=False)
        assert signed_out.status_code == 303
        assert signed_out.headers["location"] == "/login"
        assert c.get("/", follow_redirects=False).status_code == 303
        assert c.get("/api/stats").status_code == 401

    def test_wrong_password_is_rejected_without_a_session(self, admin_client):
        c, *_ = admin_client
        res = c.post(
            "/login",
            data={"username": "admin", "password": "wrong"},
            follow_redirects=False,
        )
        assert res.status_code == 401
        assert "not correct" in res.text
        assert "set-cookie" not in res.headers
        assert c.get("/", follow_redirects=False).status_code == 303

    @pytest.mark.parametrize(
        ("requested", "expected"),
        [
            ("//evil.example/x", "/"),
            ("///evil.example", "/"),
            ("/\\evil.example", "/"),
            ("/\t/evil.example", "/"),
            ("https://evil.example/", "/"),
            ("javascript:alert(1)", "/"),
            ("", "/"),
            ("/activity?x=1", "/activity?x=1"),
            ("/ssh-blocklist.txt?min_events=5", "/ssh-blocklist.txt?min_events=5"),
        ],
    )
    def test_next_path_cannot_leave_the_site(self, admin_client, requested, expected):
        c, user, password = admin_client
        res = c.post(
            "/login",
            data={"username": user, "password": password, "next": requested},
            follow_redirects=False,
        )
        assert res.status_code == 303
        assert res.headers["location"] == expected

    def test_sign_in_form_does_not_carry_a_remote_next_path(self, admin_client):
        c, *_ = admin_client
        page = c.get("/login", params={"next": "//evil.example/x"})
        assert page.status_code == 200
        assert 'name="next" value="/"' in page.text
        assert "evil.example" not in page.text

    def test_expired_session_is_rejected(self, admin_client):
        c, user, password = admin_client
        assert c.post(
            "/login",
            data={"username": user, "password": password},
            follow_redirects=False,
        ).status_code == 303
        with db._connect() as conn:
            conn.execute("UPDATE admin_sessions SET expires = '2020-01-01T00:00:00Z'")
        assert c.get("/", follow_redirects=False).status_code == 303
        assert c.get("/api/stats").status_code == 401

    def test_cross_site_requests_cannot_use_a_session(self, admin_client):
        c, user, password = admin_client
        assert c.post(
            "/login",
            data={"username": user, "password": password},
            follow_redirects=False,
        ).status_code == 303
        assert c.get("/", follow_redirects=False).status_code == 200

        # Another site cannot end the session or drive an admin endpoint.
        cross_site = {"Sec-Fetch-Site": "cross-site"}
        assert c.post("/logout", headers=cross_site, follow_redirects=False).status_code == 403
        assert c.get("/", follow_redirects=False).status_code == 200
        purge = c.request("DELETE", "/api/events/all", headers=cross_site)
        assert purge.status_code == 401

        # The same requests from this site still work.
        same_origin = {"Sec-Fetch-Site": "same-origin"}
        assert c.request("DELETE", "/api/events/all", headers=same_origin).status_code == 200

    def test_cross_site_sign_in_is_refused(self, admin_client):
        c, user, password = admin_client
        res = c.post(
            "/login",
            data={"username": user, "password": password},
            headers={"Sec-Fetch-Site": "cross-site"},
            follow_redirects=False,
        )
        assert res.status_code == 403
        assert "set-cookie" not in res.headers
        assert c.get("/", follow_redirects=False).status_code == 303

    def test_malformed_stored_salt_is_rejected_without_a_server_error(self, monkeypatch):
        monkeypatch.setattr(config, "WEB_ADMIN_USER", "")
        monkeypatch.setattr(config, "WEB_ADMIN_PASS", "")
        with db._connect() as conn:
            conn.executemany(
                "INSERT INTO app_settings (key, value) VALUES (?, ?)",
                [
                    ("admin_username", "owner"),
                    ("admin_salt", "not-hex"),
                    ("admin_password_hash", "0" * 64),
                ],
            )
        with TestClient(app) as c:
            res = c.post(
                "/login",
                data={"username": "owner", "password": "whatever-it-is"},
                follow_redirects=False,
            )
            assert res.status_code == 401
            assert c.get("/", follow_redirects=False).status_code == 303

    def test_sign_in_requires_a_configured_account(self, monkeypatch):
        monkeypatch.setattr(config, "ALLOW_LEGACY_PUBLIC_DASHBOARD", True)
        config.WEB_ADMIN_USER = ""
        config.WEB_ADMIN_PASS = ""
        try:
            with TestClient(app) as c:
                page = c.get("/login")
                assert page.status_code == 200
                assert "no dashboard account yet" in page.text.lower()
                blocked = c.post("/login", data={"username": "x", "password": "y"})
                assert blocked.status_code == 409
                assert "No dashboard account exists yet" in blocked.text
        finally:
            config.WEB_ADMIN_USER = ""
            config.WEB_ADMIN_PASS = ""


class TestExistingInstallSetup:
    def test_database_without_an_account_gets_a_setup_link(self, monkeypatch):
        monkeypatch.setattr(config, "WEB_ADMIN_USER", "")
        monkeypatch.setattr(config, "WEB_ADMIN_PASS", "")
        with db._connect() as conn:
            conn.execute("DELETE FROM app_settings")
            conn.execute("INSERT INTO app_settings (key, value) VALUES ('admin_setup', 'complete')")
        db.init_db()

        token = db.setup_token()
        assert token
        assert db.setup_token_path().read_text(encoding="utf-8").strip() == token
        assert db.validate_setup_token(token)
        # The old schema marker remains unchanged, but access now requires enrollment.
        assert not db.admin_setup_required()

        password = "a-long-existing-install-password"
        with TestClient(app) as c:
            for path in ("/", "/api/stats", "/credentials", "/export.csv"):
                assert c.get(path, follow_redirects=False).headers["location"] == "/setup"

            form = c.post("/setup", data={"setup_key": token})
            assert form.status_code == 200
            assert "Create admin account" in form.text

            created = c.post(
                "/setup",
                data={
                    "username": "owner",
                    "password": password,
                    "password_confirm": password,
                    "setup_key": token,
                },
                follow_redirects=False,
            )
            assert created.status_code == 303
            assert db.admin_credentials()["username"] == "owner"

            # The dashboard now requires signing in, and the new account works.
            assert c.get("/", follow_redirects=False).status_code == 303
            assert c.post(
                "/login",
                data={"username": "owner", "password": password},
                follow_redirects=False,
            ).status_code == 303
            assert c.get("/").status_code == 200

        assert db.setup_token() is None
        assert not db.setup_token_path().exists()


class TestAdminDeleteEvent:
    def test_delete_all_events(self, admin_client, seed_two_ips):
        c, user, password = admin_client
        response = c.request("DELETE", "/api/events/all", headers=_basic_auth(user, password))
        assert response.status_code == 200
        assert response.json() == {"ok": True, "deleted": 3}
        assert db.get_summary()["recent"] == []

    def test_delete_event_by_id(self, admin_client, seed_two_ips):
        c, user, pass_ = admin_client
        rows_before = db.get_summary()["recent"]
        target = rows_before[0]["id"]

        res = c.request(
            "DELETE",
            f"/api/events/{target}",
            headers=_basic_auth(user, pass_),
        )
        assert res.status_code == 200
        assert res.json()["deleted"] == target
        assert res.json()["ok"] is True

        # The event is gone from the DB.
        remaining = [e for e in db.get_summary()["recent"] if e["id"] == target]
        assert remaining == []

    def test_delete_nonexistent_event_returns_404(self, admin_client):
        c, user, pass_ = admin_client
        res = c.request(
            "DELETE",
            "/api/events/999999",
            headers=_basic_auth(user, pass_),
        )
        assert res.status_code == 404
        assert res.json()["detail"] == "event not found"


class TestAdminPurge:
    def test_purge_by_ips(self, admin_client, seed_two_ips):
        c, user, pass_ = admin_client
        res = c.request(
            "DELETE",
            "/api/events",
            headers=_basic_auth(user, pass_),
            params={"ips": "203.0.113.9"},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["ips"] == ["203.0.113.9"]
        assert body["removed_ips"] >= 1  # at least the two 203 rows
        assert body["removed_older_than_hours"] == 0

        # Only 198.51.100.7 remains.
        ips = {r["ip"] for r in db.get_ip_rows()}
        assert ips == {"198.51.100.7"}

    def test_purge_by_age(self, admin_client, seed_two_ips):
        c, user, pass_ = admin_client
        # The seed puts one row back in 2020; purge anything older than 1 hour.
        res = c.request(
            "DELETE",
            "/api/events",
            headers=_basic_auth(user, pass_),
            params={"older_than_hours": 1},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["older_than_hours"] == 1
        assert body["removed_older_than_hours"] >= 1
        assert body["removed_ips"] == 0

        # All remaining rows are recent.
        recent = db.get_summary()["recent"]
        for e in recent:
            assert e["ts"] >= "2020-02-01T00:00:00Z"  # not the 2020 row

    def test_purge_combined(self, admin_client, seed_two_ips):
        c, user, pass_ = admin_client
        res = c.request(
            "DELETE",
            "/api/events",
            headers=_basic_auth(user, pass_),
            params={"ips": "198.51.100.7", "older_than_hours": 1},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["total_removed"] == body["removed_ips"] + body["removed_older_than_hours"]
        # Only 203.0.113.9 recent rows should remain.
        ips = {r["ip"] for r in db.get_ip_rows()}
        assert ips == {"203.0.113.9"}

    @pytest.mark.parametrize(
        "value, detail",
        [
            ("not-a-number", "older_than_hours must be an integer"),
            (0, "older_than_hours must be >= 1"),
        ],
    )
    def test_purge_rejects_invalid_older_than_hours(
        self, admin_client, seed_two_ips, value, detail
    ):
        c, user, pass_ = admin_client
        res = c.request(
            "DELETE",
            "/api/events",
            headers=_basic_auth(user, pass_),
            params={"older_than_hours": value},
        )
        assert res.status_code == 400
        assert res.json()["detail"] == detail


class TestRetentionUpdate:
    def test_rejects_invalid_payloads_with_4xx(self, admin_client):
        c, user, pass_ = admin_client
        auth = _basic_auth(user, pass_)

        wrong_type = c.request(
            "PUT",
            "/api/retention",
            headers={**auth, "content-type": "text/plain"},
            content=b"retention_days=5",
        )
        assert wrong_type.status_code == 415

        invalid_json = c.request(
            "PUT",
            "/api/retention",
            headers={**auth, "content-type": "application/json"},
            content=b"{",
        )
        assert invalid_json.status_code == 400

        for payload in ({"retention_days": -1}, {"retention_days": 10000}, {"retention_days": "x"}):
            res = c.request(
                "PUT",
                "/api/retention",
                headers=auth,
                json=payload,
            )
            assert res.status_code == 400

    def test_persists_valid_window(self, admin_client):
        c, user, pass_ = admin_client
        res = c.request(
            "PUT",
            "/api/retention",
            headers=_basic_auth(user, pass_),
            json={"retention_days": 0},
        )
        assert res.status_code == 200
        assert res.json()["retention_days"] == 0
        assert db.retention_days() == 0


class TestRetentionCount:
    def test_count_events_older_than(self, admin_client, seed_two_ips):
        older = db.count_events_older_than(1)
        # The seed has one row dated 2020-01-01, which is older than 1h.
        assert older >= 1


class TestRetentionPreview:
    def test_counts_events_for_an_unsaved_window(self, admin_client, seed_two_ips):
        c, user, pass_ = admin_client
        auth = _basic_auth(user, pass_)
        active = c.get("/api/retention", headers=auth).json()

        preview = c.get("/api/retention", headers=auth, params={"days": 1}).json()
        # The seed keeps one 2020 event, so a one-day window would purge it.
        assert preview["older_than"] >= 1
        assert preview["days"] == 1
        # Previewing reads only: it must not save the window it counted for.
        assert preview["retention_days"] == active["retention_days"] == db.retention_days()

        wide = c.get("/api/retention", headers=auth, params={"days": 9999}).json()
        assert wide["older_than"] == 0

    def test_rejects_out_of_range_preview_days(self, admin_client):
        c, user, pass_ = admin_client
        auth = _basic_auth(user, pass_)
        for bad in (10000, -1):
            res = c.get("/api/retention", headers=auth, params={"days": bad})
            assert res.status_code == 400
            assert res.json()["detail"] == "days must be between 0 and 9999"


class TestPasswordMinLengthSetting:
    def test_defaults_to_config_and_stored_value_clamps(self):
        assert db.password_min_length() == config.PASSWORD_MIN_LENGTH
        assert db.set_password_min_length(4) == db.PASSWORD_MIN_LENGTH_FLOOR
        assert db.password_min_length() == db.PASSWORD_MIN_LENGTH_FLOOR
        assert db.set_password_min_length(500) == db.PASSWORD_MIN_LENGTH_CEILING
        assert db.password_min_length() == db.PASSWORD_MIN_LENGTH_CEILING
        # A corrupt stored value falls back to the configured default.
        with db._connect() as conn:
            conn.execute(
                "UPDATE app_settings SET value = 'not-a-number' WHERE key = 'password_min_length'"
            )
        assert db.password_min_length() == config.PASSWORD_MIN_LENGTH

    def test_rejects_unauth_and_invalid_payloads(self, admin_client):
        c, user, pass_ = admin_client
        auth = _basic_auth(user, pass_)

        assert c.put("/api/admin/password-min-length", json={"password_min_length": 8}).status_code == 401
        wrong_type = c.put(
            "/api/admin/password-min-length",
            headers={**auth, "content-type": "text/plain"},
            content=b"{}",
        )
        assert wrong_type.status_code == 415
        for payload in (
            {"password_min_length": 7},
            {"password_min_length": 129},
            {"password_min_length": "x"},
            {"password_min_length": True},
            {},
        ):
            res = c.put("/api/admin/password-min-length", headers=auth, json=payload)
            assert res.status_code == 400
            assert not db._connect().execute(
                "SELECT 1 FROM app_settings WHERE key = 'password_min_length'"
            ).fetchone()

        with TestClient(app) as anon:
            config.WEB_ADMIN_USER, config.WEB_ADMIN_PASS = "", ""
            try:
                assert anon.put("/api/admin/password-min-length", json={"password_min_length": 8}).status_code == 404
            finally:
                config.WEB_ADMIN_USER, config.WEB_ADMIN_PASS = user, pass_

    def test_persists_value_and_audits_it(self, admin_client):
        c, user, pass_ = admin_client
        auth = _basic_auth(user, pass_)
        res = c.put("/api/admin/password-min-length", headers=auth, json={"password_min_length": 8})
        assert res.status_code == 200
        assert res.json() == {"password_min_length": 8}
        assert db.password_min_length() == 8
        assert db.recent_admin_actions(1)[0]["action"] == "password_policy_changed"
        assert db.recent_admin_actions(1)[0]["detail"] == "min_length=8"

        html = c.get("/settings", headers=auth).text
        assert 'id="password-min-length-input"' in html
        assert 'value="8"' in html

    def test_saved_length_governs_password_change(self, stored_admin_client):
        c = stored_admin_client
        saved = c.put("/api/admin/password-min-length", json={"password_min_length": 8})
        assert saved.status_code == 200
        assert db.password_min_length() == 8
        html = c.get("/settings").text
        assert 'minlength="8"' in html

        too_short = c.post(
            "/api/admin/password",
            json={"current_password": "stored-password-123", "new_password": "1234567"},
        )
        assert too_short.status_code == 400
        assert "at least 8" in too_short.json()["detail"]

        accepted = c.post(
            "/api/admin/password",
            json={"current_password": "stored-password-123", "new_password": "12345678"},
        )
        assert accepted.status_code == 200
        assert accepted.json()["changed"] is True

    def test_saved_length_governs_first_run_setup(self, fresh_setup):
        config.WEB_ADMIN_USER, config.WEB_ADMIN_PASS = "", ""
        db.set_password_min_length(20)
        with TestClient(app) as c:
            page = c.post("/setup", data={"setup_key": "test-setup-key"})
            assert page.status_code == 200
            assert 'minlength="20"' in page.text
            assert "at least 20 characters" in page.text

            rejected = c.post(
                "/setup",
                data={
                    "username": "owner",
                    "password": "twelve-chars",
                    "password_confirm": "twelve-chars",
                    "setup_key": "test-setup-key",
                },
            )
            assert rejected.status_code == 400
            assert "at least 20 characters" in rejected.text
            assert db.admin_setup_required()

            created = c.post(
                "/setup",
                data={
                    "username": "owner",
                    "password": "twenty-char-password",
                    "password_confirm": "twenty-char-password",
                    "setup_key": "test-setup-key",
                },
                follow_redirects=False,
            )
            assert created.status_code == 303
            assert not db.admin_setup_required()


class TestPasswordChange:
    def test_wrong_current_password_is_rejected(self, stored_admin_client):
        c = stored_admin_client
        res = c.post(
            "/api/admin/password",
            json={"current_password": "not-the-password", "new_password": "another-long-password"},
        )
        assert res.status_code == 403
        assert res.json()["detail"] == "current password is not correct"
        # A failed attempt leaves the account and the session alone.
        assert c.get("/api/stats").status_code == 200

    def test_changes_the_password_and_revokes_sessions(self, stored_admin_client):
        c = stored_admin_client
        db.create_admin_session("second-session-hash", "owner", config.SESSION_TTL_HOURS)

        res = c.post(
            "/api/admin/password",
            json={"current_password": "stored-password-123", "new_password": "brand-new-password-456"},
        )
        assert res.status_code == 200
        payload = res.json()
        assert payload["changed"] is True
        assert payload["sessions_revoked"] >= 2
        # The response ends this session, and the other one died with the change.
        assert "set-cookie" in res.headers
        assert db.admin_session_username("second-session-hash") is None
        assert c.get("/api/stats").status_code == 401

        # Only the new password signs in now.
        assert c.post(
            "/login", data={"username": "owner", "password": "stored-password-123"}
        ).status_code == 401
        assert c.post(
            "/login",
            data={"username": "owner", "password": "brand-new-password-456"},
            follow_redirects=False,
        ).status_code == 303
        assert db.recent_admin_actions(1)[0]["action"] == "password_changed"
        assert db.recent_admin_actions(1)[0]["actor"] == "owner"

    def test_rejects_a_short_new_password(self, stored_admin_client):
        c = stored_admin_client
        res = c.post(
            "/api/admin/password",
            json={"current_password": "stored-password-123", "new_password": "short"},
        )
        assert res.status_code == 400
        assert "at least 12" in res.json()["detail"]

    def test_requires_json_and_both_fields(self, stored_admin_client):
        c = stored_admin_client
        assert c.post("/api/admin/password", json={"current_password": "x"}).status_code == 400
        assert c.post(
            "/api/admin/password",
            headers={"content-type": "text/plain"},
            content=b"{}",
        ).status_code == 415

    def test_env_credentials_install_reports_where_to_change_it(self, admin_client):
        c, user, pass_ = admin_client
        res = c.post(
            "/api/admin/password",
            headers=_basic_auth(user, pass_),
            json={"current_password": "x", "new_password": "y" * 12},
        )
        assert res.status_code == 409
        assert "WEB_ADMIN_PASS" in res.json()["detail"]


class TestSignOutEverywhere:
    def test_revokes_every_session_including_this_one(self, admin_client):
        c, user, password = admin_client
        assert c.post(
            "/login", data={"username": user, "password": password}, follow_redirects=False
        ).status_code == 303
        db.create_admin_session("another-session-hash", user, config.SESSION_TTL_HOURS)

        res = c.post("/api/admin/sign-out-all")
        assert res.status_code == 200
        assert res.json()["revoked"] >= 2
        assert "set-cookie" in res.headers
        assert db.admin_session_username("another-session-hash") is None
        assert c.get("/api/stats").status_code == 401
        assert db.recent_admin_actions(1)[0]["action"] == "signed_out_all"


class TestAdminAuditTrail:
    def test_retention_purge_and_delete_all_are_recorded(self, admin_client, seed_two_ips):
        c, user, pass_ = admin_client
        auth = _basic_auth(user, pass_)
        c.request("PUT", "/api/retention", headers=auth, json={"retention_days": 5})
        c.request("DELETE", "/api/events", headers=auth, params={"older_than_hours": 24})
        c.request("DELETE", "/api/events/all", headers=auth)

        actions = [row["action"] for row in db.recent_admin_actions(5)]
        assert actions[:3] == ["deleted_all_events", "purged_events", "retention_changed"]
        assert db.recent_admin_actions(1)[0]["actor"] == user

    def test_dashboard_shows_server_facts_and_recent_actions(self, admin_client):
        c, user, pass_ = admin_client
        auth = _basic_auth(user, pass_)
        c.request("PUT", "/api/retention", headers=auth, json={"retention_days": 5})
        html = c.get("/system", headers=auth).text
        for label in ("Honeypot", "Database", "Runtime", "Trusted proxies", "Auto-purge"):
            assert label in html
        assert "recent admin actions" in html.lower()
        assert "retention_changed" in html


class TestDashboardAfterDeletion:
    def test_dashboard_no_longer_shows_deleted_event(self, admin_client, seed_two_ips):
        c, user, pass_ = admin_client
        target = db.get_summary()["recent"][0]["id"]
        c.request(
            "DELETE",
            f"/api/events/{target}",
            headers=_basic_auth(user, pass_),
        )
        res = c.get("/activity", headers=_basic_auth(user, pass_))
        assert res.status_code == 200
        html = res.text
        # The deleted event's id shouldn't appear in a data-id attribute.
        assert f'data-id="{target}"' not in html


def test_block_and_unblock_ip_from_detail_page(admin_client):
    c, user, password = admin_client
    headers = _basic_auth(user, password)
    db.record_event("connect", "8.8.8.8", client_version="SSH-2.0-BlockTest")

    page = c.get("/ip/8.8.8.8", headers=headers)
    assert page.status_code == 200
    assert 'id="ip-block-btn"' in page.text
    assert 'id="ip-delete-btn"' in page.text
    assert "In blocklist feed" in page.text

    assert c.post("/api/blocklist/8.8.8.8").status_code == 401
    res = c.post("/api/blocklist/8.8.8.8", headers=headers)
    assert res.status_code == 200
    assert res.json()["blocked"] is True
    assert db.is_manual_block("8.8.8.8")
    assert "8.8.8.8" in c.get("/ssh-blocklist.txt").text.splitlines()

    page = c.get("/ip/8.8.8.8", headers=headers).text
    assert "Unblock IP" in page
    assert "Manually blocked" in page

    # Deleting the events removes the rows but the manual block remains.
    deleted = c.delete("/api/events", params={"ips": "8.8.8.8"}, headers=headers)
    assert deleted.status_code == 200
    assert deleted.json()["removed_ips"] == 1
    assert "8.8.8.8" in c.get("/ssh-blocklist.txt").text.splitlines()

    unblocked = c.delete("/api/blocklist/8.8.8.8", headers=headers)
    assert unblocked.status_code == 200
    assert unblocked.json()["blocked"] is False
    assert not db.is_manual_block("8.8.8.8")
    assert "8.8.8.8" not in c.get("/ssh-blocklist.txt").text.splitlines()

    actions = [row["action"] for row in db.recent_admin_actions(10)]
    assert "blocked_ip" in actions
    assert "unblocked_ip" in actions


def test_block_api_rejects_private_and_non_ipv4(admin_client):
    c, user, password = admin_client
    headers = _basic_auth(user, password)

    for bad in ("192.168.1.1", "10.0.0.1", "2001:4860:4860::8888", "not-an-ip"):
        res = c.post(f"/api/blocklist/{bad}", headers=headers)
        assert res.status_code == 400
        assert "only public IPv4 addresses" in res.json()["detail"]


def test_rotation_invalidates_cached_basic_and_pending_logins(stored_admin_client):
    c = stored_admin_client
    old = db.admin_credentials()
    c.cookies.clear()
    auth = ("owner", "stored-password-123")
    assert c.get("/api/stats", auth=auth).status_code == 200
    response = c.post(
        "/api/admin/password", auth=auth,
        json={"current_password": auth[1], "new_password": "new-password-123"},
    )
    assert response.status_code == 200
    assert c.get("/api/stats", auth=auth).status_code == 401
    assert not db.create_admin_session("late", "owner", 1, expected_salt=old["salt"])
    assert db.update_admin_password("stale", "stale", expected_salt=old["salt"]) is None
    assert c.get("/api/stats", auth=("owner", "new-password-123")).status_code == 200


def test_basic_auth_cross_site_write_refused(admin_client):
    c, user, password = admin_client
    response = c.delete("/api/events/all", auth=(user, password), headers={"Sec-Fetch-Site": "cross-site"})
    assert response.status_code == 401


def test_invalid_json_and_numeric_limits(admin_client):
    c, user, password = admin_client
    c.auth = user, password
    for raw in (1.5, 2**63, True):
        assert c.post("/api/events/bulk-delete", json={"ids": [raw]}).status_code == 400
    for raw in (True, 1.5):
        assert c.put("/api/retention", json={"retention_days": raw}).status_code == 400
    headers = {"Content-Type": "application/json"}
    for body in (b"[" * 1500, b'{"x":1e999}', br'{"x":"\ud800"}'):
        assert c.put("/api/retention", content=body, headers=headers).status_code == 400
    assert c.put("/api/retention", content=b" " * 4097, headers=headers).status_code == 413


@pytest.mark.parametrize("peer", ["192.168.1.12", "10.2.0.2", "172.16.0.5", "fd00::1", "::ffff:192.168.0.7"])
def test_lan_dashboard_still_requires_login(monkeypatch, peer):
    monkeypatch.setattr(config, "WEB_LAN_ONLY", True)
    monkeypatch.setattr(config, "WEB_ADMIN_USER", "owner")
    monkeypatch.setattr(config, "WEB_ADMIN_PASS", "test-password")
    with TestClient(app, client=(peer, 50000)) as c:
        assert c.get("/api/stats").status_code == 401
        assert c.get("/api/stats", auth=("owner", "test-password")).status_code == 200


def test_lan_filter_applies_before_setup_and_public_routes(monkeypatch):
    monkeypatch.setattr(config, "WEB_LAN_ONLY", True)
    monkeypatch.setattr(config, "TRUSTED_PROXIES", ("172.16.0.2",))
    with TestClient(app, client=("203.0.113.7", 50000)) as c:
        for path in ("/setup", "/login", "/api/stats", "/ssh-blocklist.txt", "/metrics"):
            assert c.get(path).status_code == 403
    with TestClient(app, client=("172.16.0.2", 50000)) as c:
        assert c.get("/healthz").status_code == 403
        assert c.get("/healthz", headers={"X-Forwarded-For": "192.168.1.2, invalid"}).status_code == 403
        assert c.get("/healthz", headers={"X-Forwarded-For": "203.0.113.7"}).status_code == 403
        assert c.get("/healthz", headers={"X-Forwarded-For": "192.168.1.12"}).status_code == 200
