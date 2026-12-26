"""Decoy SSH service that records every connection attempt.

This is a logger, not an emulator: it never authenticates anyone and never
opens a shell. Each TCP connection is recorded the moment it arrives (so even
non-SSH garbage probes are captured), credential guesses are stored with the
attempted username, and the client banner is filled in once the SSH version
exchange completes.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import os
import threading
from typing import Any

import asyncssh

from . import config, db, metrics

log = logging.getLogger("daygle.honeypot")

# Connection accounting. Callbacks run on the event loop, so a lock is only
# needed to keep the read-only /metrics endpoint consistent.
_conn_lock = threading.Lock()
_active_connections = 0
_active_per_ip: dict[str, int] = {}
_acceptor: Any = None
# How long to wait for open connections once the socket is closed.
_CLOSE_TIMEOUT_SECONDS = 1.0


def _normalize_ip(raw: str) -> str:
    """Collapse IPv4-mapped IPv6 (``::ffff:1.2.3.4``) to plain IPv4.

    Dual-stack listeners report IPv4 clients in mapped form; without this the
    same attacker would appear under two addresses and the blocklist would
    contain entries firewalls such as ufw/iptables reject.
    """
    try:
        addr = ipaddress.ip_address(raw.split("%", 1)[0])
    except ValueError:
        return raw
    mapped = getattr(addr, "ipv4_mapped", None)
    return str(mapped or addr)


def _peer(conn: Any) -> tuple[str, int | None]:
    peer = conn.get_extra_info("peername")
    if isinstance(peer, tuple) and len(peer) >= 2:
        host = _normalize_ip(str(peer[0]))
        try:
            ipaddress.ip_address(host)
        except ValueError:
            # A peer that is not an IP address must never become an event row:
            # the blocklist and the dashboard expect addresses only.
            return "unknown", None
        return host, int(peer[1])
    return "unknown", None


def _client_version(conn: Any) -> str | None:
    raw = conn.get_extra_info("client_version")
    if isinstance(raw, bytes):
        return raw.decode("utf-8", "replace")
    return str(raw) if raw else None


def _limit_key(ip: str) -> str:
    """What HONEYPOT_MAX_PER_IP counts: an IPv4 address, or an IPv6 /64.

    A single IPv6 host usually has a whole /64, so counting addresses would let
    it take every slot.
    """
    if ":" not in ip:
        return ip
    return str(ipaddress.ip_network((ip, 64), strict=False))


def _reserve(ip: str) -> bool:
    """Reserve a connection slot, or return False when a cap is exceeded."""
    global _active_connections
    key = _limit_key(ip)
    with _conn_lock:
        if _active_connections >= config.HONEYPOT_MAX_CONNECTIONS:
            return False
        if _active_per_ip.get(key, 0) >= config.HONEYPOT_MAX_PER_IP:
            return False
        _active_connections += 1
        _active_per_ip[key] = _active_per_ip.get(key, 0) + 1
        return True


def _release(ip: str) -> None:
    global _active_connections
    key = _limit_key(ip)
    with _conn_lock:
        _active_connections = max(0, _active_connections - 1)
        remaining = _active_per_ip.get(key, 0) - 1
        if remaining > 0:
            _active_per_ip[key] = remaining
        else:
            _active_per_ip.pop(key, None)


def active_connections() -> int:
    with _conn_lock:
        return _active_connections


def listening() -> bool:
    """True when the listener is disabled or its acceptor is still serving.

    ``SSHAcceptor`` proxies to ``asyncio.Server``. ``is_closed()`` only exists
    on newer Python versions, so prefer ``is_serving()`` and fall back to the
    acceptor's existence when it is unavailable.
    """
    if not config.HONEYPOT_ENABLED:
        return True
    acceptor = _acceptor
    if acceptor is None:
        return False
    is_serving = getattr(acceptor, "is_serving", None)
    if is_serving is None:
        return True
    return bool(is_serving())


class DaygleSSHServer(asyncssh.SSHServer):
    """Records connection metadata and credential guesses; grants nothing."""

    def __init__(self) -> None:
        self._conn: Any = None
        self._ip = "unknown"
        self._port: int | None = None
        self._event_id: int | None = None
        self._connect_future: Any = None
        self._counted = False

    def connection_made(self, conn: Any) -> None:
        self._conn = conn
        self._ip, self._port = _peer(conn)
        if self._ip == "unknown":
            # No usable peer address: drop the connection without recording it,
            # so "unknown" can never appear in the IP lists or the blocklist.
            log.warning("connection without a valid peer address; closing")
            conn.close()
            return
        self._counted = _reserve(self._ip)
        if not self._counted:
            metrics.inc("connections_rejected_total")
            log.warning("connection limit reached for %s; closing", self._ip)
            conn.close()
            return
        try:
            self._connect_future = db.submit_event("connect", self._ip, self._port)
            if self._connect_future is not None:
                # The banner arrives after this callback; remember the row id so
                # connection_lost can fill it in.
                self._connect_future.add_done_callback(self._remember_event_id)
        except Exception:
            self._connect_future = None
            log.exception("failed to queue connect event")

    def connection_lost(self, exc: Exception | None) -> None:
        if self._counted:
            _release(self._ip)
            self._counted = False
        version = _client_version(self._conn)
        if not version:
            return
        try:
            if self._event_id is not None:
                db.submit_set_client_version(self._event_id, version)
            elif self._connect_future is not None:
                # The connect insert may still be queued; wait for its id before
                # scheduling the banner update.
                def _later(future: Any, version: str = version) -> None:
                    try:
                        db.submit_set_client_version(future.result(), version)
                    except Exception:
                        log.exception("failed to queue client banner update")

                self._connect_future.add_done_callback(_later)
        except Exception:
            log.exception("failed to queue client banner update")

    def begin_auth(self, username: str) -> bool:
        # Always require authentication so the session is always refused.
        return True

    def auth_completed(self) -> None:
        """Fail closed even if an authentication method unexpectedly succeeds."""
        self._conn.abort()
        log.error("unexpected SSH authentication success, connection aborted")

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self._record("password", username, password)
        return False

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: Any) -> bool:
        fingerprint = "unknown"
        try:
            fingerprint = key.get_fingerprint()
        except Exception:
            log.debug("could not read public key fingerprint", exc_info=True)
        self._record("pubkey", username, fingerprint)
        return False

    def _record(self, event: str, username: str, detail: str) -> None:
        if self._ip == "unknown":
            return
        try:
            db.submit_event(
                event,
                self._ip,
                self._port,
                username=username,
                detail=detail,
                client_version=_client_version(self._conn),
            )
        except Exception:
            log.exception("failed to queue %s event", event)

    def _remember_event_id(self, future: Any) -> None:
        try:
            self._event_id = future.result()
        except Exception:
            log.debug("connect event write failed", exc_info=True)


def _load_or_create_host_key() -> Any:
    path = config.HOST_KEY_PATH
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        key = asyncssh.generate_private_key("ssh-ed25519")
        # Create the file 0600 from the start so the private key is never
        # briefly readable under a permissive umask.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(key.export_private_key())
        log.info("generated new host key at %s", path)
        return key
    return asyncssh.read_private_key(str(path))


async def start(settings: dict[str, Any] | None = None) -> Any:
    """Start the decoy SSH listener; returns the acceptor.

    ``settings`` overrides the saved port and banner, so a change can be tried
    before it is stored.
    """
    global _acceptor
    if not config.HONEYPOT_ENABLED:
        log.info("honeypot disabled via HONEYPOT_ENABLED")
        return None
    if settings is None:
        settings = db.honeypot_settings()
    acceptor = await asyncssh.listen(
        config.HONEYPOT_HOST,
        settings["port"],
        server_factory=DaygleSSHServer,
        config=None,
        authorized_client_keys=None,
        host_based_auth=False,
        gss_auth=False,
        gss_kex=False,
        kbdint_auth=False,
        agent_forwarding=False,
        x11_forwarding=False,
        login_timeout=30,
        # asyncssh refuses clients at random once 10 are waiting to log in, and
        # never reports them. Here nobody ever logs in, so that would hide most
        # of a busy scan. _reserve() applies our own limits and counts refusals.
        max_startups=None,
        per_source_max_startups=None,
        server_host_keys=[_load_or_create_host_key()],
        server_version=settings["banner"],
    )
    _acceptor = acceptor
    log.info("honeypot listening on %s:%d", config.HONEYPOT_HOST or "*", settings["port"])
    return acceptor


async def _close(acceptor: Any) -> None:
    """Close the listening socket without waiting out connected clients.

    From Python 3.12, ``wait_closed()`` also waits for open connections, so one
    idle scanner could hold up a restart or shutdown until its login timeout.
    """
    acceptor.close()
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(acceptor.wait_closed(), _CLOSE_TIMEOUT_SECONDS)


async def restart(settings: dict[str, Any] | None = None) -> Any:
    """Rebind the listener with ``settings``, or with the saved ones.

    Overlapping calls would both try to bind the port, so callers serialize them.
    """
    await stop()
    return await start(settings)


async def stop() -> None:
    """Stop the current listener, if there is one."""
    global _acceptor
    acceptor, _acceptor = _acceptor, None
    if acceptor is not None:
        await _close(acceptor)
