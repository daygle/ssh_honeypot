"""Browser smoke test for dashboard settings initialization.

Runs only when ``RUN_BROWSER_SMOKE=1`` so the normal suite stays lightweight.
To run it locally::

    pip install -r requirements-browser.txt
    python -m playwright install chromium
    RUN_BROWSER_SMOKE=1 python -m pytest tests/test_dashboard_settings_smoke.py
"""

from __future__ import annotations

import base64
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
USER = "smoke"
PASSWORD = "smoke-pass-12345"

SMOKE_DB_PATH = ""

pytestmark = pytest.mark.skipif(
    os.environ.get("RUN_BROWSER_SMOKE") != "1",
    reason="set RUN_BROWSER_SMOKE=1 to run the browser smoke test",
)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture(scope="module")
def dashboard(tmp_path_factory):
    global SMOKE_DB_PATH
    port = _free_port()
    work = tmp_path_factory.mktemp("dashboard-browser")
    log_path = work / "app.log"
    SMOKE_DB_PATH = str(work / "honeypot.db")
    env = os.environ.copy()
    env.update(
        {
            "HONEYPOT_ENABLED": "0",
            "WEB_HOST": "127.0.0.1",
            "WEB_PORT": str(port),
            "DB_PATH": str(work / "honeypot.db"),
            "DATA_DIR": str(work),
        }
    )
    # No environment credentials: the account is created through the real
    # first-run form below, so the page's password controls are the stored
    # account variant every normal install sees.
    env.pop("WEB_ADMIN_USER", None)
    env.pop("WEB_ADMIN_PASS", None)

    with log_path.open("w") as log:
        proc = subprocess.Popen(
            [sys.executable, "-m", "app"],
            cwd=ROOT,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        base = f"http://127.0.0.1:{port}"
        ready = False
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                # base is a loopback http URL built from a free port.
                with urllib.request.urlopen(base + "/healthz", timeout=0.5) as res:  # noqa: S310
                    if res.status == 200:
                        ready = True
                        break
            except OSError:
                pass
            time.sleep(0.2)

        if not ready:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            log.flush()
            raise AssertionError(f"dashboard did not start:\n{log_path.read_text()}")

        try:
            from playwright.sync_api import sync_playwright

            with sync_playwright() as playwright:
                browser = playwright.chromium.launch()
                page = browser.new_page()
                page.goto(base + "/setup")
                page.fill("#setup_key", (work / "setup_token").read_text().strip())
                page.click("button[type=submit]")
                page.fill("#username", USER)
                assert page.url == base + "/setup"
                page.fill("#password", PASSWORD)
                page.fill("#password_confirm", PASSWORD)
                page.click("button[type=submit]")
                page.wait_for_url(re.compile(r"/login(?:\?|$)"))
                browser.close()
            yield base
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def _sign_in(page, base: str, errors: list[str] | None = None) -> None:
    """Sign in and wait until the dashboard's script has wired up settings."""
    page.goto(base + "/login", wait_until="load")
    page.fill("#username", USER)
    page.fill("#password", PASSWORD)
    page.click("button[type=submit]")
    page.wait_for_url(base + "/")
    try:
        # The clock is rendered by the page script, so a UTC stamp means the
        # script finished. A locator wait rather than a string predicate because
        # the nonce-only script-src makes Chromium reject the latter as eval.
        page.wait_for_selector("#utc-clock:has-text('UTC')", state="attached", timeout=5000)
    except Exception as exc:
        detail = f"; JS errors: {errors}" if errors else ""
        raise AssertionError(f"settings did not initialize{detail}") from exc


def _change_password_via_api(base: str, current: str, new: str) -> bool:
    """Rotate the admin password without a session, using Basic auth."""
    token = base64.b64encode(f"{USER}:{current}".encode()).decode()
    request = urllib.request.Request(  # noqa: S310 - loopback http URL
        base + "/api/admin/password",
        data=json.dumps({"current_password": current, "new_password": new}).encode(),
        headers={"content-type": "application/json", "Authorization": "Basic " + token},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as res:  # noqa: S310
            return res.status == 200
    except OSError:
        return False


def _open_settings(page) -> None:
    """Go to the Settings page through the top nav unless it is already open."""
    if page.url.rstrip("/").endswith("/settings"):
        return
    link = page.locator('.topnav a[href="/settings"]')
    assert link.is_visible(), "Settings link missing from the top nav"
    link.click()
    page.wait_for_url(re.compile(r"/settings$"))


def _open_system(page):
    if not page.url.endswith("/system"):
        page.locator('.topnav a[href="/system"]').click()
        page.wait_for_url(re.compile(r"/system$"))


def test_settings_initialize_without_js_errors(dashboard):
    from playwright.sync_api import sync_playwright

    errors: list[str] = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(timezone_id="UTC")
        try:
            page = context.new_page()
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            _sign_in(page, dashboard, errors)

            _open_settings(page)
            assert page.locator("#settings-panel").is_visible()
            assert page.locator("#timezone-select option").count() > 1
            assert page.locator("form.signout button").is_visible()
            assert page.evaluate("location.pathname") == "/settings"
            # The read-only Server group reports the deployed configuration.
            _open_system(page)
            panel_text = page.locator("#system-panel").inner_text()
            for label in ("Honeypot", "Database", "Runtime", "Trusted proxies", "Auto-purge"):
                assert label in panel_text, f"{label} missing from the Server group"

            clock = page.locator("#utc-clock").inner_text().strip()
            assert re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC", clock), (
                f"clock not formatted: {clock!r}; JS errors: {errors}"
            )
            assert errors == []

            _open_settings(page)
            # Signing out returns to the sign-in page and ends the session.
            page.click("form.signout button")
            page.wait_for_url(dashboard + "/login")
            assert page.locator("h1").inner_text().strip() == "Sign in"
            page.goto(dashboard + "/", wait_until="load")
            page.wait_for_url(dashboard + "/login?next=%2F")
        finally:
            context.close()
            browser.close()


def test_top_nav_moves_between_section_pages(dashboard):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            _sign_in(page, dashboard)
            for href, heading in (
                ("/activity", "Recent Activity"),
                ("/credentials", "Credentials"),
                ("/feed", "Blocklist"),
                ("/system", "System"),
                ("/sessions", "Recent Attack Sessions"),
                ("/settings", "Settings"),
                ("/", "Top Offenders"),
            ):
                link = page.locator(f'.topnav a[href="{href}"]')
                assert link.is_visible()
                link.click()
                page.wait_for_url(re.compile(re.escape(href) + r"$"))
                assert page.locator("h1").first.inner_text().strip() == heading or heading in page.locator("main").inner_text()
                assert link.get_attribute("aria-current") == "page"
        finally:
            context.close()
            browser.close()


def test_nav_links_stay_reachable_on_a_phone(dashboard):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        # Narrow enough that the old layout hid the nav links.
        context = browser.new_context(viewport={"width": 390, "height": 844}, timezone_id="UTC")
        try:
            page = context.new_page()
            _sign_in(page, dashboard)
            assert page.locator(".topnav").is_hidden()
            page.click(".menu-toggle")
            assert page.locator(".menu-toggle").get_attribute("aria-expanded") == "true"
            for href in ("/", "/activity", "/sessions", "/credentials", "/feed", "/system", "/settings"):
                assert page.locator(f'.topnav a[href="{href}"]').is_visible()
            page.locator('.topnav a[href="/settings"]').click()
            page.wait_for_url(re.compile(r"/settings$"))
            assert page.locator("#settings-panel").is_visible()
        finally:
            context.close()
            browser.close()


def test_display_preferences_apply_on_other_pages(dashboard):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            _sign_in(page, dashboard)
            _open_settings(page)
            page.select_option("#format-select", "%d/%m/%Y %H:%M:%S %Z")
            page.select_option("#relative-select", "verbose")
            page.locator('.topnav a[href="/activity"]').click()
            page.wait_for_url(re.compile(r"/activity$"))
            page.wait_for_selector("#utc-clock:has-text('/')")
            clock = page.locator("#utc-clock").inner_text().strip()
            assert re.match(r"\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2} ", clock), clock
            assert page.evaluate("activeDateFormat") == "%d/%m/%Y %H:%M:%S %Z"
            assert page.evaluate("activeRelativeFormat") == "verbose"
        finally:
            context.close()
            browser.close()


def test_credentials_timestamps_use_saved_display_preferences(dashboard):
    from playwright.sync_api import sync_playwright

    with sqlite3.connect(SMOKE_DB_PATH) as conn:
        conn.execute(
            "INSERT INTO events (ts, ip, event, username, detail) VALUES (?, ?, ?, ?, ?)",
            ("2026-02-15T14:03:22Z", "203.0.113.9", "password", "root", "guess"),
        )

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            _sign_in(page, dashboard)
            _open_settings(page)
            page.select_option("#format-select", "%d/%m/%Y %H:%M:%S %Z")
            page.locator('.topnav a[href="/credentials"]').click()
            page.wait_for_url(re.compile(r"/credentials$"))
            cell = page.locator('#credential-body [data-ts="2026-02-15T14:03:22Z"]')
            cell.wait_for()
            assert cell.inner_text().strip() == "15/02/2026 14:03:22 UTC"
        finally:
            context.close()
            browser.close()


def test_retention_window_saved_from_system_survives_a_reload(dashboard):
    from playwright.sync_api import sync_playwright

    new_days = 7
    original: str | None = None
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            # Shortening the window now asks for confirmation.
            page.on("dialog", lambda dialog: dialog.accept())
            _sign_in(page, dashboard)

            # Waits use locators rather than wait_for_function: the dashboard's
            # nonce-only script-src makes Chromium reject Playwright's string
            # predicates as eval.
            _open_system(page)
            assert page.locator("#system-panel").is_visible()
            days_input = page.locator("#retention-days-input")
            status = page.locator("#retention-status-msg")
            days_input.wait_for()
            original = days_input.input_value()
            assert original != str(new_days)

            days_input.fill(str(new_days))
            page.click("#retention-save")
            page.wait_for_selector("#retention-status-msg.ok")
            assert f"{new_days} days" in status.inner_text()

            page.reload(wait_until="load")
            assert page.locator("#retention-days-input").input_value() == str(new_days)
            # The page's status line is loaded from /api/retention, so it also has
            # to show the persisted window, not the rendered default.
            page.wait_for_selector(
                f"#retention-status-msg:has-text('Keeping events for {new_days} days')"
            )
        finally:
            # The smoke server is shared by every test in this module, so put the
            # window back even when an assertion failed part way through rather
            # than leaving the rest of the run on this test's value.
            try:
                if original is not None and not page.is_closed():
                    _open_system(page)
                    days = page.locator("#retention-days-input")
                    days.fill(original)
                    page.click("#retention-save")
                    page.wait_for_selector("#retention-status-msg.ok")
                    assert days.input_value() == original
                    page.reload(wait_until="load")
                    assert days.input_value() == original
            finally:
                context.close()
                browser.close()


def test_password_min_length_saved_from_settings_survives_a_reload(dashboard):
    from playwright.sync_api import sync_playwright

    original: str | None = None
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            _sign_in(page, dashboard)
            _open_settings(page)
            length_input = page.locator("#password-min-length-input")
            status = page.locator("#password-min-length-status")
            length_input.wait_for()
            original = length_input.input_value()
            new_length = "10" if original == "8" else "8"

            length_input.fill(new_length)
            page.click("#password-min-length-save")
            page.wait_for_selector("#password-min-length-status.ok")
            assert f"at least {new_length} characters" in status.inner_text()
            # The change-password fields pick up the new limit without a reload.
            assert page.locator("#password-new").get_attribute("minlength") == new_length
            assert page.locator("#password-confirm").get_attribute("minlength") == new_length

            page.reload(wait_until="load")
            _open_settings(page)
            length_input.wait_for()
            # Rendered by the server from app_settings, so it proves the save persisted.
            assert length_input.input_value() == new_length
            assert page.locator("#password-new").get_attribute("minlength") == new_length
        finally:
            # The smoke server is shared by every test in this module, so put the
            # setting back even when an assertion failed part way through.
            try:
                if original is not None and not page.is_closed():
                    _open_settings(page)
                    length_input = page.locator("#password-min-length-input")
                    length_input.wait_for()
                    length_input.fill(original)
                    page.click("#password-min-length-save")
                    page.wait_for_selector(
                        f"#password-min-length-status:has-text('at least {original} characters')"
                    )
                    assert length_input.input_value() == original
                    page.reload(wait_until="load")
                    _open_settings(page)
                    assert page.locator("#password-min-length-input").input_value() == original
            finally:
                context.close()
                browser.close()


def test_retention_switches_off_and_controls_return_enabled(dashboard):
    from playwright.sync_api import sync_playwright

    original: str | None = None
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            # Restoring the window turns retention back on, which also confirms.
            page.on("dialog", lambda dialog: dialog.accept())
            _sign_in(page, dashboard)
            _open_system(page)
            days = page.locator("#retention-days-input")
            days.wait_for()
            off = page.locator("#retention-off")
            save = page.locator("#retention-save")
            status = page.locator("#retention-status-msg")

            assert off.is_checked() is False
            assert days.is_disabled() is False
            original = days.input_value()

            # Ticking the switch parks the window and disables the number field.
            off.check()
            assert days.is_disabled() is True
            assert days.input_value() == original

            # Slow the request down so the in-flight state is observable: the
            # buttons must be disabled attributes, not just CSS dimming.
            page.route("**/api/retention", lambda route: (time.sleep(0.3), route.continue_()))
            purge = page.locator("#retention-purge")
            save.click()
            assert save.is_disabled() is True
            assert purge.is_disabled() is True
            page.wait_for_selector("#retention-status-msg.ok")
            assert "Retention is off" in status.inner_text()
            # Both buttons come back usable once the request finishes.
            assert save.is_enabled() is True
            assert purge.is_enabled() is True
            assert days.is_disabled()
            page.reload(wait_until="load")
            _open_system(page)
            days.wait_for()
            assert off.is_checked() is True
            assert days.is_disabled() is True
            assert "Retention is off" in status.inner_text()
        finally:
            # Restore the window even if an assertion above failed.
            try:
                if original is not None and not page.is_closed():
                    _open_system(page)
                    page.locator("#retention-off").uncheck()
                    days = page.locator("#retention-days-input")
                    days.fill(original)
                    page.click("#retention-save")
                    page.wait_for_selector("#retention-status-msg.ok")
                    assert days.input_value() == original
                    assert days.is_enabled()
                    assert f"Keeping events for {original} days" in status.inner_text()
            finally:
                context.close()
                browser.close()


def test_purge_keeps_its_button_and_reenables_the_controls(dashboard):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            page.on("dialog", lambda dialog: dialog.accept())
            _sign_in(page, dashboard)
            _open_system(page)
            save = page.locator("#retention-save")
            purge = page.locator("#retention-purge")
            status = page.locator("#retention-status-msg")
            purge.wait_for()
            assert purge.inner_text().strip() == "Purge now"
            assert purge.is_enabled() is True

            # Delay the DELETE so the in-flight state is observable.
            page.route(
                re.compile(r".*/api/events\?older_than_hours=\d+"),
                lambda route: (time.sleep(1), route.continue_()),
            )
            purge.click()
            page.wait_for_selector("#retention-purge:disabled", timeout=5000)
            assert save.is_disabled() is True

            page.wait_for_selector("#retention-status-msg.ok", timeout=10000)
            assert "Purged" in status.inner_text()
            # The button survives the request: still there, still labelled, enabled.
            assert purge.count() == 1
            assert purge.is_visible() is True
            assert purge.inner_text().strip() == "Purge now"
            assert purge.is_enabled() is True
            assert save.is_enabled() is True
        finally:
            context.close()
            browser.close()


def test_shorter_window_warns_before_saving(dashboard):
    from playwright.sync_api import sync_playwright

    original: str | None = None
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            _sign_in(page, dashboard)
            _open_system(page)
            days = page.locator("#retention-days-input")
            days.wait_for()
            original = days.input_value()
            status = page.locator("#retention-status-msg")

            days.fill("5.5")
            page.click("#retention-save")
            page.wait_for_selector("#retention-status-msg.err")
            assert "whole number" in status.inner_text()

            # Resolve the modal during the click so Chromium can finish the action.
            days.fill("5")
            page.once("dialog", lambda dialog: dialog.dismiss())
            with page.expect_event("dialog") as info:
                page.click("#retention-save")
            assert f"from {original} days to 5 days" in info.value.message
            assert "purge" in info.value.message

            # Dismissing leaves the saved window alone.
            page.reload(wait_until="load")
            _open_system(page)
            days.wait_for()
            assert days.input_value() == original

            # Accepting applies the shorter window.
            days.fill("5")
            page.once("dialog", lambda dialog: dialog.accept())
            page.click("#retention-save")
            page.wait_for_selector("#retention-status-msg.ok")
            assert "5 days" in status.inner_text()
        finally:
            # Lengthening the window again does not ask for confirmation.
            try:
                if original is not None and not page.is_closed():
                    _open_system(page)
                    page.locator("#retention-off").uncheck()
                    days = page.locator("#retention-days-input")
                    days.fill(original)
                    page.click("#retention-save")
                    page.wait_for_selector("#retention-status-msg.ok")
                    assert days.input_value() == original
            finally:
                context.close()
                browser.close()


def test_old_settings_deep_link_redirects_to_settings_page(dashboard):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            _sign_in(page, dashboard)
            page.goto(dashboard + "/#settings", wait_until="load")
            page.wait_for_url(re.compile(r"/settings$"))
            assert page.locator("#settings-panel").is_visible()
        finally:
            context.close()
            browser.close()


def test_sign_out_everywhere_ends_the_session(dashboard):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            page.on("dialog", lambda dialog: dialog.accept())
            _sign_in(page, dashboard)
            _open_settings(page)
            sign_out_all = page.locator("#sign-out-all")
            sign_out_all.wait_for()
            sign_out_all.click()

            page.wait_for_url(dashboard + "/login")
            assert page.locator("h1").inner_text().strip() == "Sign in"
            # Every session is gone, so the dashboard asks again.
            page.goto(dashboard + "/", wait_until="load")
            page.wait_for_url(dashboard + "/login?next=%2F")
        finally:
            context.close()
            browser.close()


def test_password_can_be_changed_from_settings(dashboard):
    from playwright.sync_api import sync_playwright

    new_password = "rotated-smoke-pass-67890"
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            _sign_in(page, dashboard)
            _open_settings(page)

            page.click("#settings-panel summary")
            page.fill("#password-current", PASSWORD)
            page.fill("#password-new", new_password)
            page.fill("#password-confirm", new_password)
            page.click("#password-save")
            # The change revokes every session, this one included.
            page.wait_for_url(dashboard + "/login")

            page.fill("#username", USER)
            page.fill("#password", PASSWORD)
            page.click("button[type=submit]")
            assert "not correct" in page.locator(".error").inner_text()

            page.fill("#username", USER)
            page.fill("#password", new_password)
            page.click("button[type=submit]")
            page.wait_for_url(dashboard + "/")
        finally:
            # Leave the shared server on the password the other tests use. Whichever
            # password is current succeeds; the other is a rejected no-op.
            for candidate in (new_password, PASSWORD):
                if _change_password_via_api(dashboard, candidate, PASSWORD):
                    break
            context.close()
            browser.close()


def test_sign_in_page_reports_a_wrong_password(dashboard):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context()
        try:
            page = context.new_page()
            page.goto(dashboard + "/login", wait_until="load")
            assert page.locator("h1").inner_text().strip() == "Sign in"
            assert page.locator("#username").is_visible()
            assert page.locator("#password").is_visible()
            assert page.locator("#password").get_attribute("type") == "password"

            page.fill("#username", USER)
            page.fill("#password", "definitely-not-the-password")
            page.click("button[type=submit]")
            page.wait_for_selector(".error")
            assert "not correct" in page.locator(".error").inner_text()
            assert [cookie["name"] for cookie in context.cookies()] == []

            # The username is kept so the reader only retypes the password.
            assert page.input_value("#username") == USER
            assert page.input_value("#password") == ""
        finally:
            context.close()
            browser.close()


def _insert_event(ts: str, ip: str, event: str, username=None, detail=None, banner=None) -> None:
    with sqlite3.connect(SMOKE_DB_PATH) as conn:
        conn.execute(
            "INSERT INTO events (ts, ip, ip_port, event, username, detail, client_version) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (ts, ip, 40000, event, username, detail, banner),
        )


def test_event_filters_and_filtered_csv_export(dashboard):
    from playwright.sync_api import sync_playwright

    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    _insert_event(now, "192.0.2.77", "password", "filtroot", "smokefilterpw", "SSH-2.0-FilterBanner")
    _insert_event(now, "192.0.2.78", "connect", banner="SSH-2.0-OtherBanner")
    _insert_event("2020-01-01T00:00:00Z", "192.0.2.79", "password", "filtroot", "oldfilterpw")

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            errors: list[str] = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            _sign_in(page, dashboard, errors)

            page.goto(dashboard + "/activity", wait_until="load")
            page.fill("#activity-ip", "192.0.2.77")
            page.select_option("#activity-method", "password")
            page.select_option("#activity-range", "custom")
            assert page.locator("#activity-after").is_visible()
            page.fill("#activity-after", "2025-01-01T00:00")
            page.fill("#activity-before", "2030-01-01T00:00")
            page.click("#activity button[type=submit]")
            page.wait_for_url(re.compile(r"/activity\?.*ip=192\.0\.2\.77"))
            body = page.locator("#recent-body")
            assert "192.0.2.77" in body.inner_text()
            assert "192.0.2.78" not in body.inner_text()
            assert "192.0.2.79" not in body.inner_text()
            hint = page.locator("#activity .panel-head .hint").inner_text()
            assert "1 event matched" in hint
            assert "Live updates paused" in hint

            export_href = page.locator('#activity a:has-text("Export filtered CSV")').get_attribute("href")
            assert export_href.startswith("/export.csv?")
            assert "ip=192.0.2.77" in export_href
            assert "credentials=1" not in export_href
            csv_text = page.evaluate(
                "async (url) => (await fetch(url)).text()", export_href
            )
            lines = csv_text.strip().splitlines()
            assert len(lines) == 2
            assert "smokefilterpw" in lines[1]
            assert "oldfilterpw" not in csv_text
            assert "OtherBanner" not in csv_text

            # A custom start in the future matches nothing and pauses live updates.
            page.fill("#activity-after", "2035-01-01T00:00")
            page.fill("#activity-before", "2036-01-01T00:00")
            page.click("#activity button[type=submit]")
            page.wait_for_url(re.compile(r"after=2035-01-01T00%3A00"))
            assert "No events match these filters." in page.locator("#recent-body").inner_text()
            assert "No attempts recorded yet" not in page.locator("#recent-body").inner_text()

            page.goto(dashboard + "/credentials", wait_until="load")
            page.fill("#credentials-credential", "smokefilterpw")
            page.select_option("#credentials-method", "password")
            page.click("#credentials button[type=submit]")
            page.wait_for_url(re.compile(r"/credentials\?.*credential=smokefilterpw"))
            cred_body = page.locator("#credential-body")
            assert "smokefilterpw" in cred_body.inner_text()
            assert "OtherBanner" not in cred_body.inner_text()
            assert "oldfilterpw" not in cred_body.inner_text()
            assert "1 attempt matched" in page.locator("#credentials .panel-head .hint").inner_text()
            cred_export = page.locator('#credentials a:has-text("Export filtered CSV")').get_attribute("href")
            assert "credentials=1" in cred_export
            assert "credential=smokefilterpw" in cred_export
            cred_csv = page.evaluate("async (url) => (await fetch(url)).text()", cred_export)
            cred_lines = cred_csv.strip().splitlines()
            assert len(cred_lines) == 2
            assert "smokefilterpw" in cred_lines[1]
            assert "OtherBanner" not in cred_csv
            assert errors == []
        finally:
            context.close()
            browser.close()


def test_filtered_activity_timestamps_use_saved_display_preferences(dashboard):
    from playwright.sync_api import sync_playwright

    _insert_event("2026-02-15T14:03:22Z", "192.0.2.88", "password", "prefuser", "prefpw")

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            _sign_in(page, dashboard)
            _open_settings(page)
            page.select_option("#format-select", "%d/%m/%Y %H:%M:%S %Z")
            page.goto(dashboard + "/activity?ip=192.0.2.88", wait_until="load")
            cell = page.locator('#recent-body [data-ts="2026-02-15T14:03:22Z"]')
            cell.wait_for()
            assert cell.inner_text().strip() == "15/02/2026 14:03:22 UTC"
        finally:
            context.close()
            browser.close()


def test_filter_form_fits_on_a_phone(dashboard):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 390, "height": 844}, timezone_id="UTC")
        try:
            page = context.new_page()
            _sign_in(page, dashboard)
            for path in ("/activity", "/credentials"):
                page.goto(dashboard + path, wait_until="load")
                assert page.locator(".filter-form").is_visible()
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
                assert page.locator(".filter-actions .chip").count() == 3
                for index in range(3):
                    chip = page.locator(".filter-actions .chip").nth(index)
                    box = chip.bounding_box()
                    assert box is not None and box["x"] >= 0 and box["x"] + box["width"] <= 390
            page.goto(dashboard + "/activity", wait_until="load")
            page.select_option("#activity-range", "custom")
            assert page.locator("#activity-after").is_visible()
            assert page.locator("#activity-before").is_visible()
            width = page.locator("#activity-after").bounding_box()["width"]
            assert width > 200, f"date field too narrow on phone: {width}"
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
        finally:
            context.close()
            browser.close()


def test_live_refresh_updates_activity_pager_when_total_grows(dashboard):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            _sign_in(page, dashboard)

            # The database holds fewer than 25 events, so the server renders no
            # pager. Pretend the 26th event arrives by bumping events_total in
            # the live stats response; refresh() must show the Older link.
            def bump_stats(route):
                resp = route.fetch()
                data = resp.json()
                data["events_total"] = 26
                route.fulfill(response=resp, body=json.dumps(data))

            page.route("**/api/recent", bump_stats)
            page.goto(dashboard + "/activity", wait_until="load")
            pager = page.locator("#activity-pager")
            pager.locator('a:has-text("Older")').wait_for(timeout=5000)
            assert pager.is_visible()
            assert "Page 1 of 2" in pager.inner_text()
            older_href = pager.locator('a:has-text("Older")').get_attribute("href")
            assert older_href.startswith("/activity?page=2&cursor=")
            hint = page.locator("#activity-hint").inner_text()
            assert "26 events" in hint
            assert "Live updates paused" not in hint

            # When the total drops back to one page, the pager hides again.
            def shrink_stats(route):
                resp = route.fetch()
                route.fulfill(response=resp, body=json.dumps({**resp.json(), "events_total": 3}))

            page.unroute("**/api/recent", bump_stats)
            page.route("**/api/recent", shrink_stats)
            page.reload(wait_until="load")
            page.wait_for_selector("#activity-pager", state="hidden")
            assert "3 events" in page.locator("#activity-hint").inner_text()
        finally:
            context.close()
            browser.close()


def test_ip_detail_page_links_block_unblock_and_delete(dashboard):
    from playwright.sync_api import sync_playwright

    _insert_event(
        "2026-02-15T10:00:00Z", "8.8.4.4", "password", "iproot", "ipdetailpw", "SSH-2.0-IPBanner"
    )
    _insert_event("2026-02-15T10:00:05Z", "8.8.4.4", "connect", banner="SSH-2.0-IPBanner")
    _insert_event("2026-02-15T10:01:00Z", "8.8.4.5", "connect", banner="SSH-2.0-DeleteBanner")

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 900}, timezone_id="UTC")
        try:
            page = context.new_page()
            errors: list[str] = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.on("dialog", lambda dialog: dialog.accept())
            _sign_in(page, dashboard, errors)

            # IP links on the Activity page lead to the detail page.
            page.goto(dashboard + "/activity?ip=8.8.4.4", wait_until="load")
            page.locator('#recent-body a.ip-link[href="/ip/8.8.4.4"]').first.click()
            page.wait_for_url(re.compile(r"/ip/8\.8\.4\.4$"))
            detail = page.locator("#ip-detail")
            assert "2 events · 1 banner · 1 credential" in detail.inner_text()
            assert "ipdetailpw" in detail.inner_text()
            assert "SSH-2.0-IPBanner" in detail.inner_text()
            assert "In blocklist feed" in page.locator("#ip-block-status").inner_text()

            block = page.locator("#ip-block-btn")
            assert block.inner_text().strip() == "Block IP"
            block.click()
            page.wait_for_selector('#ip-block-btn:has-text("Unblock IP")')
            assert "Manually blocked" in page.locator("#ip-block-status").inner_text()
            blocklist = page.evaluate("async () => (await fetch('/ssh-blocklist.txt')).text()")
            assert "8.8.4.4" in blocklist.splitlines()

            page.locator("#ip-block-btn").click()
            page.wait_for_selector('#ip-block-status:has-text("In blocklist feed")')
            assert page.locator("#ip-block-btn").inner_text().strip() == "Block IP"

            # Delete from another IP's page removes its events and returns to Activity.
            page.goto(dashboard + "/ip/8.8.4.5", wait_until="load")
            page.locator("#ip-delete-btn").click()
            page.wait_for_url(re.compile(r"/activity$"))
            with sqlite3.connect(SMOKE_DB_PATH) as conn:
                remaining = conn.execute(
                    "SELECT COUNT(*) FROM events WHERE ip = '8.8.4.5'"
                ).fetchone()[0]
            assert remaining == 0
            page.goto(dashboard + "/ip/8.8.4.5", wait_until="load")
            assert "No events recorded for this IP." in page.locator("#ip-detail").inner_text()
            assert errors == []
        finally:
            context.close()
            browser.close()


def test_ip_detail_page_fits_on_a_phone(dashboard):
    from playwright.sync_api import sync_playwright

    _insert_event("2026-02-15T11:00:00Z", "8.8.4.6", "connect", banner="SSH-2.0-PhoneBanner")
    _insert_event(
        "2026-02-15T11:00:01Z", "8.8.4.6", "pubkey", "phoneuser",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPhoneKey", "SSH-2.0-PhoneBanner",
    )

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 390, "height": 844}, timezone_id="UTC")
        try:
            page = context.new_page()
            errors: list[str] = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            _sign_in(page, dashboard, errors)
            page.goto(dashboard + "/ip/8.8.4.6", wait_until="load")
            assert page.locator("#ip-detail").is_visible()
            assert page.locator("#ip-block-btn").is_visible()
            assert page.locator("#ip-delete-btn").is_visible()
            for selector in ("#ip-banners-body", "#ip-credentials-body", "#ip-timeline-body"):
                assert page.locator(selector).is_visible()
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
            for selector in ("#ip-block-btn", "#ip-delete-btn", '.head-actions a[href^="/activity"]'):
                box = page.locator(selector).bounding_box()
                assert box is not None and box["x"] >= 0 and box["x"] + box["width"] <= 390
            assert errors == []
        finally:
            context.close()
            browser.close()


def _credential_rows(page, body: str = "#credential-body") -> list[list[str]]:
    rows: list[list[str]] = []
    for tr in page.locator(f"{body} tr:not(.empty-row)").all():
        rows.append([tr.locator("td").nth(i).inner_text().strip() for i in range(4)])
    return rows


def test_credential_summary_layout_on_desktop_and_phone(dashboard):
    from playwright.sync_api import sync_playwright

    for _ in range(7):
        _insert_event("2026-03-02T09:00:00Z", "198.51.100.201", "password", "sumuser", "sumpw")

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            desktop = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
            page = desktop.new_page()
            errors: list[str] = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            _sign_in(page, dashboard, errors)
            page.goto(dashboard + "/credentials", wait_until="load")
            page.click('.tabs a[href="/credentials?tab=summary"]')
            summary = page.locator("#credential-summary")
            assert summary.is_visible()
            assert "Most Tried" in summary.inner_text()
            assert "sumuser" in page.locator("#top-usernames").inner_text()
            assert "sumpw" in page.locator("#top-passwords").inner_text()
            assert "sumuser / sumpw" in page.locator("#top-pairs").inner_text()
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
            # The phone sort controls are hidden when the headers are visible.
            page.click('.tabs a[href="/credentials"]')
            assert page.locator("#credentials-sort").is_hidden()
            assert errors == []
            desktop.close()

            phone = browser.new_context(viewport={"width": 390, "height": 844}, timezone_id="UTC")
            page = phone.new_page()
            errors = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            _sign_in(page, dashboard, errors)
            _insert_event(
                "2026-03-02T09:05:00Z", "198.51.100.202", "password", "longuser",
                "a-very-long-password-that-must-truncate-on-a-phone-screen",
            )
            page.goto(dashboard + "/credentials", wait_until="load")
            page.click('.tabs a[href="/credentials?tab=summary"]')
            summary = page.locator("#credential-summary")
            assert summary.is_visible()
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
            # The three summary columns stack in one column on a phone.
            tops = []
            for selector in ("#top-usernames", "#top-passwords", "#top-pairs"):
                box = page.locator(selector).bounding_box()
                assert box is not None and box["x"] >= 0 and box["x"] + box["width"] <= 390
                tops.append(box["y"])
            assert tops == sorted(tops) and len(set(tops)) == 3
            page.click('.tabs a[href="/credentials"]')
            for selector in ("#credentials-sort", "#credentials-dir", "#credentials-per-page"):
                assert page.locator(selector).is_visible()
            assert errors == []
            phone.close()
        finally:
            browser.close()


def test_sort_headers_and_page_size_on_desktop(dashboard):
    from playwright.sync_api import sync_playwright

    for ip, user in (
        ("198.51.100.211", "zed"), ("198.51.100.212", "amy"), ("198.51.100.213", "bob")
    ):
        _insert_event("2026-03-02T10:00:00Z", ip, "password", user, "dsktsortpw")

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            errors: list[str] = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            _sign_in(page, dashboard, errors)
            page.goto(dashboard + "/credentials?credential=dsktsortpw", wait_until="load")

            page.locator('#credentials thead a:has-text("Source IP")').click()
            page.wait_for_url(re.compile(r"sort=ip"))
            ips = [row[1] for row in _credential_rows(page)]
            assert ips == ["198.51.100.211", "198.51.100.212", "198.51.100.213"]
            assert "IP A-Z" in page.locator("#credentials .panel-head .hint").inner_text()

            page.locator('#credentials thead a:has-text("Source IP")').click()
            page.wait_for_url(re.compile(r"dir=desc"))
            ips = [row[1] for row in _credential_rows(page)]
            assert ips == ["198.51.100.213", "198.51.100.212", "198.51.100.211"]
            assert "IP Z-A" in page.locator("#credentials .panel-head .hint").inner_text()

            page.locator('#credentials thead a:has-text("Username")').click()
            page.wait_for_url(re.compile(r"sort=username"))
            users = [row[3] for row in _credential_rows(page)]
            assert users == ["amy", "bob", "zed"]
            active = page.locator("#credentials thead a.sort-link.active")
            assert active.inner_text().strip().startswith("Username")

            page.select_option("#credentials-per-page", "50")
            page.click("#credentials button[type=submit]")
            page.wait_for_url(re.compile(r"per_page=50"))
            assert "sort=username" in page.url
            assert len(_credential_rows(page)) == 3
            assert page.locator("#credentials-per-page").input_value() == "50"
            assert errors == []
        finally:
            context.close()
            browser.close()


def test_cursor_pager_on_activity_and_credentials_desktop(dashboard):
    from playwright.sync_api import sync_playwright

    start = datetime(2026, 3, 3, 12, 0, 0, tzinfo=UTC)
    for i in range(28):
        ts = (start + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        _insert_event(ts, "198.51.100.220", "password", f"pguser{i:02d}", f"pgpw{i:02d}")

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            errors: list[str] = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            _sign_in(page, dashboard, errors)

            page.goto(dashboard + "/activity?ip=198.51.100.220", wait_until="load")
            pager = page.locator("#activity-pager")
            assert pager.is_visible() and "Page 1 of 2" in pager.inner_text()
            assert page.locator("#recent-body tr:not(.empty-row)").count() == 25
            pager.locator('a:has-text("Older")').click()
            page.wait_for_url(re.compile(r"page=2&cursor="))
            assert "Page 2 of 2" in pager.inner_text()
            assert page.locator("#recent-body tr:not(.empty-row)").count() == 3
            assert "pguser00" in page.locator("#recent-body").inner_text()
            pager.locator('a:has-text("Newer")').click()
            page.wait_for_url(re.compile(r"page=1&cursor=.*back=1"))
            assert "Page 1 of 2" in pager.inner_text()
            assert page.locator("#recent-body tr:not(.empty-row)").count() == 25
            assert "pguser00" not in page.locator("#recent-body").inner_text()

            page.goto(dashboard + "/credentials?ip=198.51.100.220", wait_until="load")
            pager = page.locator("#credentials .pager")
            assert pager.is_visible() and "Page 1 of 2" in pager.inner_text()
            assert len(_credential_rows(page)) == 25
            pager.locator('a:has-text("Older")').click()
            page.wait_for_url(re.compile(r"page=2&cursor="))
            assert "Page 2 of 2" in pager.inner_text()
            assert len(_credential_rows(page)) == 3
            pager.locator('a:has-text("Newer")').click()
            page.wait_for_url(re.compile(r"page=1&cursor=.*back=1"))
            assert len(_credential_rows(page)) == 25
            assert errors == []
        finally:
            context.close()
            browser.close()


def test_sort_controls_pager_and_summary_on_a_phone(dashboard):
    from playwright.sync_api import sync_playwright

    for ip, user in (
        ("198.51.100.231", "zed"), ("198.51.100.232", "amy"), ("198.51.100.233", "bob")
    ):
        _insert_event("2026-03-02T11:00:00Z", ip, "password", user, "phonesortpw")
    start = datetime(2026, 3, 4, 12, 0, 0, tzinfo=UTC)
    for i in range(28):
        ts = (start + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        _insert_event(ts, "198.51.100.240", "password", f"phuser{i:02d}", f"phpw{i:02d}")

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 390, "height": 844}, timezone_id="UTC")
        try:
            page = context.new_page()
            errors: list[str] = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            _sign_in(page, dashboard, errors)

            page.goto(dashboard + "/credentials?credential=phonesortpw", wait_until="load")
            assert page.locator("#credentials-sort").is_visible()
            assert page.locator("#credentials-dir").is_visible()
            assert page.locator("#credentials-per-page").is_visible()
            page.select_option("#credentials-sort", "username")
            page.select_option("#credentials-dir", "desc")
            page.select_option("#credentials-per-page", "50")
            page.click("#credentials button[type=submit]")
            page.wait_for_url(re.compile(r"per_page=50"))
            assert "sort=username" in page.url and "dir=desc" in page.url
            users = [row[3] for row in _credential_rows(page)]
            assert users == ["zed", "bob", "amy"]
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")

            page.goto(dashboard + "/activity?ip=198.51.100.240", wait_until="load")
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
            pager = page.locator("#activity-pager")
            assert pager.is_visible() and "Page 1 of 2" in pager.inner_text()
            assert page.locator("#recent-body tr:not(.empty-row)").count() == 25
            pager.locator('a:has-text("Older")').click()
            page.wait_for_url(re.compile(r"page=2&cursor="))
            assert page.locator("#recent-body tr:not(.empty-row)").count() == 3
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
            pager.locator('a:has-text("Newer")').click()
            page.wait_for_url(re.compile(r"page=1&cursor=.*back=1"))
            assert page.locator("#recent-body tr:not(.empty-row)").count() == 25

            page.goto(dashboard + "/credentials?ip=198.51.100.240", wait_until="load")
            pager = page.locator("#credentials .pager")
            assert pager.is_visible() and "Page 1 of 2" in pager.inner_text()
            pager.locator('a:has-text("Older")').click()
            page.wait_for_url(re.compile(r"page=2&cursor="))
            assert len(_credential_rows(page)) == 3
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
            pager.locator('a:has-text("Newer")').click()
            page.wait_for_url(re.compile(r"page=1&cursor=.*back=1"))
            assert len(_credential_rows(page)) == 25
            assert errors == []
        finally:
            context.close()
            browser.close()


def test_new_dashboard_controls_work_in_browser(dashboard):
    from playwright.sync_api import sync_playwright

    for _ in range(8):
        _insert_event(
            "2026-03-05T12:00:00Z", "8.8.4.70", "password", "drilluser", "drillpw"
        )
    _insert_event("2026-03-05T12:01:00Z", "8.8.4.70", "connect")

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(
            viewport={"width": 1280, "height": 900}, timezone_id="UTC", accept_downloads=True
        )
        try:
            page = context.new_page()
            errors: list[str] = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.on("dialog", lambda dialog: dialog.accept())
            _sign_in(page, dashboard, errors)

            # Trends toggle on the overview.
            page.goto(dashboard + "/", wait_until="load")
            trends = page.locator("#trends")
            assert trends.is_visible()
            assert trends.locator(".trend-card").count() == 3
            assert trends.locator(".trend-card").first.locator(".bar").count() == 7
            trends.locator('a:has-text("30 days")').click()
            page.wait_for_url(re.compile(r"trend=30"))
            assert page.locator("#trends .trend-card").first.locator(".bar").count() == 30

            # Credential summary drill-down link filters the table.
            page.goto(dashboard + "/credentials", wait_until="load")
            page.click('.tabs a[href="/credentials?tab=summary"]')
            page.locator('#top-usernames a.cred-drill:has-text("drilluser")').first.click()
            page.wait_for_url(re.compile(r"/credentials\?username=drilluser"))
            assert "drillpw" in page.locator("#credential-body").inner_text()
            assert "8 attempts matched" in page.locator("#credentials .panel-head .hint").inner_text()

            # Save and delete a filter.
            page.fill("#credentials-save-filter-name", "Drill filter")
            with page.expect_navigation(wait_until="load"):
                page.click('button[data-save-filter="credentials"]')
            chip = page.locator('#credentials-saved-filters .saved-chip:has-text("Drill filter")')
            assert chip.is_visible()
            assert "username=drilluser" in chip.locator("a").get_attribute("href")
            chip.locator(".saved-del").click()
            chip.wait_for(state="detached")

            # Bulk select, block and delete on Activity.
            page.goto(dashboard + "/activity?ip=8.8.4.70", wait_until="load")
            assert page.locator("#recent-body tr:not(.empty-row)").count() == 9
            page.locator(".bulk-check").first.check()
            assert page.locator("#bulk-bar").is_visible()
            assert "1 selected" in page.locator("#bulk-count").inner_text()
            with page.expect_navigation(wait_until="load"):
                page.click("#bulk-block")
            page.goto(dashboard + "/ip/8.8.4.70", wait_until="load")
            assert "Manually blocked" in page.locator("#ip-block-status").inner_text()

            page.goto(dashboard + "/activity?ip=8.8.4.70", wait_until="load")
            page.check("#bulk-all")
            with page.expect_navigation(wait_until="load"):
                page.click("#bulk-delete")
            assert page.locator("#recent-body .empty-row").count() == 1

            # Allowlist and subnet block controls on the IP page and feed.
            page.goto(dashboard + "/ip/8.8.4.70", wait_until="load")
            with page.expect_navigation(wait_until="load"):
                page.click("#ip-allow-btn")
            assert "Allowlisted" in page.locator("#ip-block-status").inner_text()
            with page.expect_navigation(wait_until="load"):
                page.click("#ip-allow-btn")
            with page.expect_navigation(wait_until="load"):
                page.click("#ip-block-btn")
            with page.expect_navigation(wait_until="load"):
                page.click("#ip-subnet-btn")
            assert "Blocked by subnet" in page.locator("#ip-block-status").inner_text()
            page.goto(dashboard + "/feed", wait_until="load")
            page.click('.tabs a[href="/feed?tab=rules"]')
            assert "8.8.4.0/24" in page.locator("#subnet-block-list").inner_text()
            with page.expect_navigation(wait_until="load"):
                page.locator('.subnet-remove[data-cidr="8.8.4.0/24"]').click()
            assert "8.8.4.0/24" not in page.locator("#subnet-block-list").inner_text()

            # Incident report downloads as a Markdown attachment.
            page.goto(dashboard + "/ip/8.8.4.70", wait_until="load")
            with page.expect_download() as report_download:
                page.locator('a[href$="/report"]').click()
            report = Path(report_download.value.path()).read_text()
            assert report.startswith("# Incident report: 8.8.4.70")

            # Honeypot settings save from the Settings page.
            page.goto(dashboard + "/settings", wait_until="load")
            page.fill("#honeypot-port-input", "2223")
            page.click("#honeypot-save")
            page.wait_for_selector("#honeypot-status.ok")
            assert "port 2223" in page.locator("#honeypot-status").inner_text()
            page.fill("#honeypot-port-input", "22")
            page.click("#honeypot-save")
            page.wait_for_selector("#honeypot-status.ok")

            page.goto(dashboard + "/feed?tab=rules")
            page.fill('#manual-add input', "8.8.4.81")
            with page.expect_navigation():
                page.click("#manual-add button")
            with page.expect_navigation():
                page.click('[data-unblock="8.8.4.81"]')
            assert page.locator('[data-unblock="8.8.4.81"]').count() == 0
            page.click('.tabs a[href="/feed?tab=configuration"]')
            page.fill("#blocklist-min-events-input", "8")
            page.click("#blocklist-save")
            page.wait_for_selector("#blocklist-status.ok")
            page.reload()
            assert page.input_value("#blocklist-min-events-input") == "8"
            _open_system(page)
            # Backup downloads a SQLite file; integrity and vacuum report status.
            with page.expect_download() as backup_download:
                page.click("#backup-download")
            backup = Path(backup_download.value.path()).read_bytes()
            assert backup.startswith(b"SQLite format 3")
            page.click("#integrity-check")
            page.wait_for_selector("#maintenance-status.ok")
            assert "ok" in page.locator("#maintenance-status").inner_text().lower()
            page.click("#vacuum-db")
            page.wait_for_selector("#maintenance-status:has-text('Vacuum finished')")
            assert errors == []
        finally:
            context.close()
            browser.close()


def test_new_dashboard_controls_fit_on_a_phone(dashboard):
    from playwright.sync_api import sync_playwright

    for _ in range(3):
        _insert_event(
            "2026-03-05T13:00:00Z", "8.8.4.72", "password", "phoneuser", "phonepw"
        )

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(
            viewport={"width": 390, "height": 844}, timezone_id="UTC", accept_downloads=True
        )
        try:
            page = context.new_page()
            errors: list[str] = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            _sign_in(page, dashboard, errors)

            # New panels stay inside the phone viewport on every page.
            for path in (
                "/?trend=30",
                "/activity?ip=8.8.4.72",
                "/credentials",
                "/feed",
                "/ip/8.8.4.72",
                "/sessions",
                "/system",
                "/feed?tab=rules",
                "/feed?tab=configuration",
                "/settings",
            ):
                page.goto(dashboard + path, wait_until="load")
                assert page.evaluate(
                    "document.documentElement.scrollWidth <= window.innerWidth + 1"
                ), path

            # The table header is hidden on phones, so Select all lives in the panel head.
            page.goto(dashboard + "/activity?ip=8.8.4.72", wait_until="load")
            select_all = page.locator("#bulk-select-all")
            assert select_all.is_visible()
            select_all.click()
            assert page.locator("#bulk-count").inner_text().strip() == "3 selected"
            assert select_all.inner_text().strip() == "Clear selection"
            assert page.locator(".bulk-check:checked").count() == 3
            select_all.click()
            assert page.locator("#bulk-bar").is_hidden()
            assert select_all.inner_text().strip() == "Select all"

            page.goto(dashboard + "/feed?tab=configuration", wait_until="load")
            rows = page.evaluate(
                """() => [...document.querySelectorAll(
                    '.settings-group[aria-labelledby="settings-blocklist"] .settings-inline'
                )].map((row) => {
                    const label = row.querySelector('label').getBoundingClientRect();
                    const controls = row.querySelector('.settings-inline-controls').getBoundingClientRect();
                    return label.bottom <= controls.top + 1;
                })"""
            )
            assert len(rows) == 3 and all(rows)
            assert errors == []
        finally:
            context.close()
            browser.close()


def test_dashboard_card_spacing(dashboard):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page()
            _sign_in(page, dashboard)
            for path, upper, lower in (
                ("/", "#trends", ".grid-two"),
                ("/system", "#status", "#retention"),
                ("/system", "#retention", "#maintenance"),
                ("/system", "#maintenance", "#audit"),
                ("/feed", "#blocklist-preview", "#feed"),
                ("/feed?tab=rules", "#manual-blocks", "#feed-rules"),
            ):
                page.goto(dashboard + path)
                for width in (1280, 390):
                    page.set_viewport_size({"width": width, "height": 844})
                    top = page.locator(upper).bounding_box()
                    bottom = page.locator(lower).bounding_box()
                    gap = bottom["y"] - top["y"] - top["height"]
                    assert gap == pytest.approx(16, abs=0.5), (path, width, gap)
        finally:
            browser.close()


def test_live_table_survives_failed_and_repeated_refreshes(dashboard):
    from playwright.sync_api import sync_playwright

    _insert_event("2026-03-06T12:00:00Z", "8.8.4.80", "password", "liveuser", "livepw")

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 900}, timezone_id="UTC")
        try:
            page = context.new_page()
            page.on("dialog", lambda dialog: dialog.accept())
            _sign_in(page, dashboard)
            rows = page.locator("#recent-body .bulk-check")

            # A failing stats request must leave the server-rendered rows alone.
            for path, marker, url in (
                ("/activity", "#recent-body", "**/api/recent"),
                ("/feed", "#feed-list", "**/api/stats"),
            ):
                page.route(url, lambda route: route.fulfill(status=500, body="{}"))
                page.goto(dashboard + path, wait_until="load")
                page.wait_for_selector("#pill.stale")
                assert "8.8.4.80" in page.locator(marker).inner_text()
                page.unroute(url)

            # A refresh keeps the ticked row.
            with page.expect_response("**/api/recent"):
                page.goto(dashboard + "/activity", wait_until="load")
            page.wait_for_selector("#pill:not(.stale)")
            rows.first.check()
            ticked = rows.first.get_attribute("value")
            with page.expect_response("**/api/recent"):
                page.evaluate("refresh()")
            page.wait_for_selector("#bulk-bar:not([hidden])")
            assert page.locator(f'#recent-body .bulk-check[value="{ticked}"]').is_checked()

            # A saved filter keeps the filter but not the page position.
            page.goto(dashboard + "/activity?username=liveuser&page=2&cursor=stale&back=1", wait_until="load")
            page.fill("#activity-save-filter-name", "Live filter")
            page.click('[data-save-filter="activity"]')
            link = page.locator('#activity-saved-filters a:has-text("Live filter")')
            link.wait_for()
            assert link.get_attribute("href") == "/activity?username=liveuser"
            page.locator("#activity-saved-filters .saved-del").first.click()

            # Deleting everything leaves the button usable for the next batch.
            page.goto(dashboard + "/activity", wait_until="load")
            page.click("#purge-all")
            page.wait_for_selector("#recent-body .empty-row")
            page.wait_for_selector("#purge-all:not([disabled])")
        finally:
            context.close()
            browser.close()


def test_only_pages_with_figures_request_them_and_never_twice_at_once(dashboard):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page()
            _sign_in(page, dashboard)
            page.wait_for_load_state("networkidle")
            for path, url in (
                ("/", "/api/stats"),
                ("/feed", "/api/stats"),
                ("/activity", "/api/recent"),
                ("/activity?username=root", "/api/honeypot-settings"),
                ("/settings", "/api/honeypot-settings"),
            ):
                seen: list[str] = []

                def record(request, seen=seen):
                    if "/api/" in request.url:
                        seen.append(request.url.removeprefix(dashboard))

                page.on("request", record)
                page.goto(dashboard + path, wait_until="networkidle")
                page.remove_listener("request", record)
                assert seen == [url], path

            page.goto(dashboard + "/", wait_until="networkidle")
            most = page.evaluate(
                """async () => {
                    const real = window.fetch;
                    let open = 0, most = 0, calls = 0;
                    window.fetch = async (...args) => {
                        calls += 1; open += 1; most = Math.max(most, open);
                        await new Promise((done) => setTimeout(done, 50));
                        try { return await real(...args); } finally { open -= 1; }
                    };
                    const running = refresh();
                    poll();
                    await Promise.all([running, refresh(), refresh()]);
                    window.fetch = real;
                    return [most, calls];
                }"""
            )
            # The poll was skipped; the two later refreshes waited for their turn.
            assert most == [1, 3]
        finally:
            browser.close()
