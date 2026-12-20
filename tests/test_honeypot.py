import asyncio

import asyncssh
import pytest

from app import db, honeypot


def test_records_probes_and_credential_guesses():
    asyncio.run(_scenario())


async def _scenario():
    acceptor = await honeypot.start()
    port = acceptor.get_port()
    try:
        # 1. Bare TCP probe that never speaks SSH (still captured).
        _reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET / HTTP/1.0\r\n\r\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()
        await asyncio.sleep(0.2)

        # 2. Real SSH client guessing a password (always refused).
        with pytest.raises(asyncssh.Error):
            await asyncssh.connect(
                "127.0.0.1",
                port,
                username="root",
                password="hunter2",
                known_hosts=None,
                login_timeout=10,
            )
        await asyncio.sleep(0.2)
    finally:
        await honeypot.stop(acceptor)

    assert db.wait_for_pending(5), "queued event writes did not drain"
    summary = db.get_summary()
    assert summary["connections_total"] >= 2
    assert summary["auth_total"] >= 1

    guesses = [e for e in summary["recent"] if e["event"] == "password"]
    assert guesses, "password attempt was not recorded"
    assert guesses[0]["username"] == "root"
    assert guesses[0]["detail"] == "hunter2"
    assert guesses[0]["ip"] == "127.0.0.1"

    connects = [e for e in summary["recent"] if e["event"] == "connect"]
    assert connects, "TCP connections were not recorded"
    # The SSH client's banner is stored on the original connect row.
    assert any(e["client_version"] for e in connects), "connect banner was not filled in"


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("::ffff:203.0.113.9", "203.0.113.9"),
        ("203.0.113.9", "203.0.113.9"),
        ("2001:db8::1", "2001:db8::1"),
        ("fe80::1%eth0", "fe80::1"),
        ("not-an-ip", "not-an-ip"),
    ],
)
def test_normalize_ip(raw, expected):
    assert honeypot._normalize_ip(raw) == expected


def test_connections_without_a_valid_peer_are_not_recorded():
    class _Conn:
        def __init__(self, peername):
            self.peername = peername
            self.closed = False

        def get_extra_info(self, name):
            return self.peername if name == "peername" else None

        def close(self):
            self.closed = True

    for peername in (None, "not-an-ip", ("not-an-ip", 1234), ("", 1234)):
        server = honeypot.DaygleSSHServer()
        conn = _Conn(peername)
        server.connection_made(conn)
        server._record("password", "root", "hunter2")
        assert conn.closed is True
        assert server._ip == "unknown"

    assert db.wait_for_pending(5)
    assert db.get_ip_rows() == []


def test_listening_reports_acceptor_state(monkeypatch):
    class _Acceptor:
        def __init__(self, serving):
            self._serving = serving

        def is_serving(self):
            return self._serving

    monkeypatch.setattr(honeypot.config, "HONEYPOT_ENABLED", False)
    assert honeypot.listening()

    monkeypatch.setattr(honeypot.config, "HONEYPOT_ENABLED", True)
    monkeypatch.setattr(honeypot, "_acceptor", None)
    assert not honeypot.listening()
    monkeypatch.setattr(honeypot, "_acceptor", _Acceptor(True))
    assert honeypot.listening()
    monkeypatch.setattr(honeypot, "_acceptor", _Acceptor(False))
    assert not honeypot.listening()


def test_host_key_created_private(tmp_path, monkeypatch):
    path = tmp_path / "keys" / "host_key"
    monkeypatch.setattr(honeypot.config, "HOST_KEY_PATH", path)

    key = honeypot._load_or_create_host_key()

    assert path.stat().st_mode & 0o777 == 0o600
    reloaded = honeypot._load_or_create_host_key()
    assert reloaded.get_fingerprint() == key.get_fingerprint()


def test_unexpected_authentication_aborts_before_opening_a_session():
    from unittest.mock import Mock

    server = honeypot.DaygleSSHServer()
    server._conn = Mock()
    server.auth_completed()
    server._conn.abort.assert_called_once_with()
    assert server.session_requested() is False
    assert server.connection_requested("localhost", 80, "localhost", 1000) is False
    assert server.server_requested("localhost", 80) is False
