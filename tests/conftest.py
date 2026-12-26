import os
import tempfile

# Configure before any app module is imported: isolated DB, ephemeral honeypot port.
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="daygle-test-"))
os.environ.setdefault("HONEYPOT_PORT", "0")
# Port 0 would pick a different port for each address family.
os.environ.setdefault("HONEYPOT_HOST", "127.0.0.1")
# Background retention runs on startup and can race with test fixtures that seed
# old events and then change the retention window. Tests call the retention
# helper directly when they need it.
os.environ["RETENTION_AUTO_PURGE"] = "0"

import pytest

from app import config, db, metrics


@pytest.fixture(autouse=True)
def fresh_db(monkeypatch):
    # TestClient uses a synthetic peer name. Network-policy tests supply real IPs.
    monkeypatch.setattr(config, "WEB_LAN_ONLY", False)
    metrics.reset()
    db.init_db()
    with db._connect() as conn:
        conn.execute("DELETE FROM events")
        conn.execute("DELETE FROM admin_actions")
        conn.execute("DELETE FROM manual_blocks")
        conn.execute("DELETE FROM subnet_blocks")
        conn.execute("DELETE FROM allowlist")
        conn.execute("DELETE FROM saved_filters")
        conn.execute("DELETE FROM app_settings")
        conn.execute("INSERT INTO app_settings (key, value) VALUES ('admin_setup', 'complete')")
    yield
