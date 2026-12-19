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
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
USER = "smoke"
PASSWORD = "smoke-pass-12345"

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
    port = _free_port()
    work = tmp_path_factory.mktemp("dashboard-browser")
    log_path = work / "app.log"
    env = os.environ.copy()
    env.update(
        {
            "HONEYPOT_ENABLED": "0",
            "WEB_HOST": "127.0.0.1",
            "WEB_PORT": str(port),
            "DB_PATH": str(work / "honeypot.db"),
        }
    )
    # No environment credentials: the account is created through the real
    # first-run form below, so the drawer's password controls are the stored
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

        # First-run setup from loopback needs no token, which is the documented
        # path for a fresh install on the LAN.
        setup_body = urllib.parse.urlencode(
            {"username": USER, "password": PASSWORD, "password_confirm": PASSWORD}
        ).encode()
        setup_request = urllib.request.Request(  # noqa: S310 - loopback http URL
            base + "/setup",
            data=setup_body,
            headers={"content-type": "application/x-www-form-urlencoded"},
        )
        with urllib.request.urlopen(setup_request, timeout=5) as res:  # noqa: S310
            if res.status != 200:
                raise AssertionError(f"first-run setup failed with {res.status}")

        try:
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
        # initializePreferences() fills these options, so a second one means the
        # settings script finished. Attached rather than visible because the
        # drawer starts hidden, and a locator wait rather than a string predicate
        # because the nonce-only script-src makes Chromium reject the latter as
        # eval.
        page.wait_for_selector(
            "#timezone-select option:nth-child(2)", state="attached", timeout=5000
        )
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
    """Open the drawer unless a reload already restored it from the #settings hash."""
    panel = page.locator("#settings-panel")
    if panel.count() and panel.is_visible():
        return
    opener = page.locator("#settings-open")
    if opener.count() and opener.is_visible():
        opener.click()
        panel.wait_for()
        return
    raise AssertionError("no visible settings opener")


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

            page.click("#settings-open")
            assert page.locator("#settings-panel").is_visible()
            assert page.locator("#timezone-select option").count() > 1
            assert page.locator("form.signout button").is_visible()
            # The page behind the modal drawer leaves the tab order and a11y tree.
            assert page.locator("main").evaluate("el => el.inert") is True
            assert page.evaluate("location.hash") == "#settings"
            # The read-only Server group reports the deployed configuration.
            panel_text = page.locator("#settings-panel").inner_text()
            for label in ("Honeypot", "Database", "Runtime", "Trusted proxies", "Auto-purge"):
                assert label in panel_text, f"{label} missing from the Server group"

            clock = page.locator("#utc-clock").inner_text().strip()
            assert re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC", clock), (
                f"clock not formatted: {clock!r}; JS errors: {errors}"
            )
            assert errors == []

            # Signing out returns to the sign-in page and ends the session.
            page.click("form.signout button")
            page.wait_for_url(dashboard + "/login")
            assert page.locator("h1").inner_text().strip() == "Sign in"
            page.goto(dashboard + "/", wait_until="load")
            page.wait_for_url(dashboard + "/login?next=%2F")
        finally:
            context.close()
            browser.close()


def test_settings_drawer_traps_focus_and_escape_restores_it(dashboard):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            _sign_in(page, dashboard)

            opener = page.locator("#settings-open")
            opener.click()
            assert page.locator("#settings-panel").is_visible()
            assert opener.get_attribute("aria-expanded") == "true"
            # Opening the drawer moves focus into it.
            assert page.evaluate("document.activeElement.id") == "settings-close"

            # Shift+Tab from the first control wraps to the last control ...
            page.keyboard.press("Shift+Tab")
            assert page.evaluate(
                "document.activeElement === document.querySelector('#settings-panel form.signout button')"
            ) is True
            # ... and Tab from the last control wraps back to the first, so focus
            # never reaches the page behind the modal drawer.
            page.keyboard.press("Tab")
            assert page.evaluate("document.activeElement.id") == "settings-close"

            page.keyboard.press("Escape")
            assert page.locator("#settings-panel").is_hidden()
            assert page.locator("#settings-backdrop").is_hidden()
            assert opener.get_attribute("aria-expanded") == "false"
            # Focus returns to the control that opened the drawer.
            assert page.evaluate("document.activeElement.id") == "settings-open"
            # Closing restores the page and drops the deep link.
            assert page.locator("main").evaluate("el => el.inert") is False
            assert page.evaluate("location.hash") == ""
        finally:
            context.close()
            browser.close()


def test_settings_nav_item_opens_the_drawer_on_a_phone_and_escape_returns_focus(dashboard):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        # Narrow enough that the nav links are hidden: the Settings item has to
        # survive that breakpoint, since it is now the only drawer opener.
        context = browser.new_context(viewport={"width": 390, "height": 844}, timezone_id="UTC")
        try:
            page = context.new_page()
            _sign_in(page, dashboard)

            opener = page.locator("#settings-open")
            assert opener.is_visible()
            opener.click()
            assert page.locator("#settings-panel").is_visible()
            assert opener.get_attribute("aria-expanded") == "true"
            assert page.evaluate("document.activeElement.id") == "settings-close"

            page.keyboard.press("Escape")
            assert page.locator("#settings-panel").is_hidden()
            assert page.locator("#settings-backdrop").is_hidden()
            assert opener.get_attribute("aria-expanded") == "false"
            assert page.evaluate("document.activeElement.id") == "settings-open"
        finally:
            context.close()
            browser.close()


def test_retention_window_saved_from_drawer_survives_a_reload(dashboard):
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
            _open_settings(page)
            assert page.locator("#settings-panel").is_visible()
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
            # The retention card is rendered from the server, so it proves the save
            # reached app_settings rather than just updating the drawer's input.
            hint = page.locator("#retention .hint")
            hint.wait_for()
            assert f"older than {new_days} day" in hint.inner_text().lower()

            _open_settings(page)
            assert page.locator("#retention-days-input").input_value() == str(new_days)
            # The drawer's status line is loaded from /api/retention, so it also has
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
                    _open_settings(page)
                    days = page.locator("#retention-days-input")
                    days.fill(original)
                    page.click("#retention-save")
                    page.wait_for_selector("#retention-status-msg.ok")
                    assert days.input_value() == original
                    # Confirm the restore reached app_settings, not just the input.
                    page.reload(wait_until="load")
                    hint = page.locator("#retention .hint")
                    hint.wait_for()
                    assert f"older than {original} day" in hint.inner_text().lower()
            finally:
                context.close()
                browser.close()


def test_password_min_length_saved_from_drawer_survives_a_reload(dashboard):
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
            _open_settings(page)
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
            # The count link into the retention card stops advertising a window
            # that no longer applies.
            link = page.locator("#settings-retention-link")
            assert link.count() == 1
            assert link.is_hidden() is True

            page.reload(wait_until="load")
            _open_settings(page)
            days.wait_for()
            assert off.is_checked() is True
            assert days.is_disabled() is True
            assert "Retention is off" in status.inner_text()
            assert page.locator("#settings-retention-link").is_hidden() is True
        finally:
            # Restore the window even if an assertion above failed.
            try:
                if original is not None and not page.is_closed():
                    _open_settings(page)
                    page.locator("#retention-off").uncheck()
                    days = page.locator("#retention-days-input")
                    days.fill(original)
                    page.click("#retention-save")
                    page.wait_for_selector("#retention-status-msg.ok")
                    assert days.input_value() == original
                    # Turning retention back on brings the count link back too.
                    assert page.locator("#settings-retention-link").is_hidden() is False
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
            _open_settings(page)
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
            _open_settings(page)
            days = page.locator("#retention-days-input")
            days.wait_for()
            original = days.input_value()
            status = page.locator("#retention-status-msg")

            days.fill("5")
            with page.expect_event("dialog") as info:
                page.click("#retention-save")
            warning = info.value
            try:
                assert f"from {original} days to 5 days" in warning.message
                # The smoke database is empty, so the warning reports no candidates.
                assert "purge" in warning.message
            finally:
                warning.dismiss()

            # Dismissing leaves the saved window alone.
            page.reload(wait_until="load")
            _open_settings(page)
            days.wait_for()
            assert days.input_value() == original

            # Accepting applies the shorter window.
            days.fill("5")
            with page.expect_event("dialog") as info:
                page.click("#retention-save")
            info.value.accept()
            page.wait_for_selector("#retention-status-msg.ok")
            assert "5 days" in status.inner_text()
        finally:
            # Lengthening the window again does not ask for confirmation.
            try:
                if original is not None and not page.is_closed():
                    _open_settings(page)
                    page.locator("#retention-off").uncheck()
                    days = page.locator("#retention-days-input")
                    days.fill(original)
                    page.click("#retention-save")
                    page.wait_for_selector("#retention-status-msg.ok")
                    assert days.input_value() == original
            finally:
                context.close()
                browser.close()


def test_settings_deep_link_opens_the_drawer(dashboard):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(viewport={"width": 1280, "height": 860}, timezone_id="UTC")
        try:
            page = context.new_page()
            _sign_in(page, dashboard)
            page.goto(dashboard + "/#settings", wait_until="load")
            page.wait_for_selector("#settings-panel")
            assert page.locator("#settings-panel").is_visible()
            assert page.locator("main").evaluate("el => el.inert") is True

            page.keyboard.press("Escape")
            assert page.locator("#settings-panel").is_hidden()
            assert page.evaluate("location.hash") == ""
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


def test_password_can_be_changed_from_the_drawer(dashboard):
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
