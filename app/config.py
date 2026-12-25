"""Runtime configuration, read once from environment variables."""

from __future__ import annotations

import os
from pathlib import Path


def _flag(name: str, default: bool, *, blank: bool = False) -> bool:
    """Read an on/off variable; ``blank`` is the meaning of an empty value."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    if not raw.strip():
        return blank
    return raw.strip().lower() not in {"0", "false", "no", "off"}


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from None


# Storage -------------------------------------------------------------------

DATA_DIR = Path(os.environ.get("DATA_DIR", "data")).expanduser()
DB_PATH = Path(os.environ.get("DB_PATH", str(DATA_DIR / "honeypot.db")))
HOST_KEY_PATH = Path(os.environ.get("HOST_KEY_PATH", str(DATA_DIR / "host_key")))

# Honeypot (decoy SSH listener) ---------------------------------------------

HONEYPOT_ENABLED = _flag("HONEYPOT_ENABLED", True)
HONEYPOT_HOST = os.environ.get("HONEYPOT_HOST", "0.0.0.0")  # nosec B104  # noqa: S104 - decoy accepts internet traffic
HONEYPOT_PORT = _int("HONEYPOT_PORT", 22)
# Advertised SSH banner. Many scanners fingerprint the server first; a
# plausibly boring banner keeps them talking. Exclude the "SSH-2.0-" protocol
# prefix: asyncssh adds it when composing the wire banner, so including it here
# would emit a doubled "SSH-2.0-SSH-2.0-..." that gives the decoy away.
HONEYPOT_BANNER = os.environ.get("HONEYPOT_BANNER", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")

# Dashboard -----------------------------------------------------------------

WEB_HOST = os.environ.get("WEB_HOST", "0.0.0.0")  # nosec B104  # noqa: S104 - LAN access
# An empty value (`WEB_LAN_ONLY=` in .env) must not switch the filter off.
WEB_LAN_ONLY = _flag("WEB_LAN_ONLY", True, blank=True)
# Some hosting platforms inject PORT; standalone runs use WEB_PORT.
WEB_PORT = _int("WEB_PORT", _int("PORT", 8080))

# Admin / deletion ----------------------------------------------------------
# Optional environment credentials. Normally the dashboard account is created
# through the one-time setup form; when both of these are set they take
# precedence and setup is skipped. Basic auth with these credentials (or the
# stored account) remains available for API clients.
WEB_ADMIN_USER = os.environ.get("WEB_ADMIN_USER", "").strip()
WEB_ADMIN_PASS = os.environ.get("WEB_ADMIN_PASS", "").strip()
# Failed sign-ins are counted per source IP inside this window. Once the limit
# is reached requests get 429 instead of another PBKDF2 evaluation.
AUTH_FAILURE_LIMIT = max(1, _int("AUTH_FAILURE_LIMIT", 10))
AUTH_FAILURE_WINDOW_SECONDS = max(30, _int("AUTH_FAILURE_WINDOW_SECONDS", 300))
# Successful Basic-auth headers are cached briefly so API clients do not pay for
# PBKDF2 on every request. Revocation still takes effect within this window.
AUTH_CACHE_SECONDS = max(0, _int("AUTH_CACHE_SECONDS", 60))
# Signed-in dashboard sessions are stored server-side and referenced by an
# HttpOnly cookie. Sessions expire after this many hours; signing out or expiry
# deletes the row, so a copied cookie stops working.
SESSION_TTL_HOURS = max(1, _int("SESSION_TTL_HOURS", 12))
# Minimum length for the dashboard admin password at setup and on change.
# Clamped to 8-128 so the setting cannot make an empty or trivial password.
PASSWORD_MIN_LENGTH = min(128, max(8, _int("PASSWORD_MIN_LENGTH", 12)))

# First-run setup -----------------------------------------------------------
# The one-time setup token expires after this many minutes. The token is also
# written to DATA_DIR/setup_token (mode 0600) so it is not printed in logs.
SETUP_TOKEN_TTL_MINUTES = max(1, _int("SETUP_TOKEN_TTL_MINUTES", 1440))
# Private IPs may belong to proxies or other tenants.
SETUP_TRUST_LOCAL_NETWORK = _flag("SETUP_TRUST_LOCAL_NETWORK", False)
ALLOW_LEGACY_PUBLIC_DASHBOARD = _flag("ALLOW_LEGACY_PUBLIC_DASHBOARD", False)

# Storage growth ------------------------------------------------------------
# Automatic retention enforcement and a last-resort disk guard. Age retention
# uses the dashboard's retention_days setting (new databases default to 30 days;
# upgraded ones to 0, so enabling deletion is explicit). While a window is set,
# the disk guard deletes the oldest events in batches when the database or
# filesystem crosses these thresholds (0 disables a threshold).
RETENTION_AUTO_PURGE = _flag("RETENTION_AUTO_PURGE", True)
RETENTION_CHECK_MINUTES = max(1, _int("RETENTION_CHECK_MINUTES", 60))
DB_MAX_MB = max(0, _int("DB_MAX_MB", 1024))
MIN_FREE_MB = max(0, _int("MIN_FREE_MB", 256))
# Cap on queued database writes. When full, new event rows are dropped and a
# metric is incremented rather than letting the process grow without bound.
EVENT_QUEUE_SIZE = max(100, _int("EVENT_QUEUE_SIZE", 10_000))

# Connection limits ---------------------------------------------------------
HONEYPOT_MAX_CONNECTIONS = max(1, _int("HONEYPOT_MAX_CONNECTIONS", 256))
HONEYPOT_MAX_PER_IP = max(1, _int("HONEYPOT_MAX_PER_IP", 20))

# Payload limits ------------------------------------------------------------
# The dashboard renders at most this many per-IP rows per refresh; the API can
# request up to API_IP_LIMIT rows. Totals still report the full unique count.
DASHBOARD_IP_LIMIT = max(1, _int("DASHBOARD_IP_LIMIT", 200))
API_IP_LIMIT = max(1, _int("API_IP_LIMIT", 5000))

# Whether captured passwords and public-key fingerprints are stored. Disable
# on shared or regulated hosts; usernames and connection metadata are kept.
STORE_CREDENTIALS = _flag("STORE_CREDENTIALS", True)

# Backups -------------------------------------------------------------------
# How many auto-named backups `maintenance.py backup` keeps in the destination
# directory. 0 keeps everything, so rotation is opt-in like retention.
BACKUP_KEEP = max(0, _int("BACKUP_KEEP", 0))

# Blocklist enforcement ------------------------------------------------------
# Thresholds for the firewall feed (`python -m app.maintenance blocklist` and
# `/ssh-blocklist.txt?min_events=...`). An address needs at least this many
# recorded events inside the window before it is treated as worth blocking, so
# a single probe from a legitimate host is not blocked.
BLOCKLIST_MIN_EVENTS = max(1, _int("BLOCKLIST_MIN_EVENTS", 5))
# 0 means "all recorded history".
BLOCKLIST_WINDOW_HOURS = max(0, _int("BLOCKLIST_WINDOW_HOURS", 24))
BLOCKLIST_MAX_IPS = max(1, _int("BLOCKLIST_MAX_IPS", 10_000))

# Reverse proxy / TLS -------------------------------------------------------
# Comma-separated peer IPs or CIDRs whose X-Forwarded-For header is trusted for
# client-IP attribution (auth throttling and request logs). Leave empty when
# the dashboard is reached directly. The bundled deploy/Caddyfile terminates
# TLS and forwards to the dashboard; set this to the proxy network there.
TRUSTED_PROXIES = tuple(
    part.strip()
    for part in os.environ.get("TRUSTED_PROXIES", "").split(",")
    if part.strip()
)


# Dashboard display preferences ----------------------------------------------
# strftime date/time format used for event timestamps, feed timestamps and the
# generated-at footer line. Defaults to the existing UTC space-separated form.
DATE_FORMAT = os.environ.get("DATE_FORMAT", "%Y-%m-%d %H:%M:%S %Z")
# Relative-time style used for "last seen" / hero hints. One of:
#   "compact"  -> 2h ago / 3d ago
#   "verbose"  -> 2 hours ago / 3 days ago
RELATIVE_FORMAT = os.environ.get("RELATIVE_FORMAT", "compact")
