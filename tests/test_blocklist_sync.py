"""deploy/blocklist-sync.sh, driven against stubbed docker and nft binaries.

The script is the only part of the blocklist feature that runs as root on the
host, and it cannot be executed for real in CI (no nftables, no compose stack).
These tests put a stub `docker` in front of the feed and a stub `nft` in front
of the firewall so the script's own logic is what gets exercised: the threshold
arguments it forwards, how it treats the set as already present or missing, the
single transaction it pipes into `nft -f -`, and its refusal to pass anything
that is not a plain IPv4 address to the firewall parser.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SYNC_SCRIPT = REPO_ROOT / "deploy" / "blocklist-sync.sh"
SERVICE_UNIT = REPO_ROOT / "deploy" / "daygle-blocklist.service"
TIMER_UNIT = REPO_ROOT / "deploy" / "daygle-blocklist.timer"

# Records every invocation, answers the two existence probes from the
# environment, and captures the scripted transaction written to its stdin.
NFT_STUB = r"""#!/bin/sh
printf '%s\n' "$*" >> "$NFT_LOG"
if [ "$1" = "-f" ]; then
  cat > "$NFT_STDIN"
  exit 0
fi
case "$1 $2" in
  "list table") exit "${NFT_TABLE_STATUS:-0}" ;;
  "list set") exit "${NFT_SET_STATUS:-0}" ;;
esac
exit 0
"""

# Stands in for `docker compose exec` reading the maintenance CLI's output.
DOCKER_STUB = r"""#!/bin/sh
printf '%s\n' "$*" >> "$DOCKER_LOG"
cat "$DOCKER_OUTPUT"
exit "${DOCKER_STATUS:-0}"
"""


def _write_stub(bin_dir: Path, name: str, body: str) -> None:
    bin_dir.mkdir(exist_ok=True)
    path = bin_dir / name
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def _run(
    tmp_path: Path,
    addresses: list[str],
    *,
    table_exists: bool = True,
    set_exists: bool = True,
    docker_status: int = 0,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    _write_stub(bin_dir, "nft", NFT_STUB)
    _write_stub(bin_dir, "docker", DOCKER_STUB)

    feed = tmp_path / "feed.txt"
    feed.write_text("".join(f"{address}\n" for address in addresses), encoding="utf-8")

    env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
        "HOME": str(tmp_path),
        "COMPOSE_DIR": str(tmp_path),
        "NFT_LOG": str(tmp_path / "nft.log"),
        "NFT_STDIN": str(tmp_path / "nft-transaction.txt"),
        "NFT_TABLE_STATUS": "0" if table_exists else "1",
        "NFT_SET_STATUS": "0" if set_exists else "1",
        "DOCKER_LOG": str(tmp_path / "docker.log"),
        "DOCKER_OUTPUT": str(feed),
        "DOCKER_STATUS": str(docker_status),
    }
    env.update(extra_env or {})

    return subprocess.run(  # noqa: S603 - fixed repo path, not untrusted input
        ["/bin/sh", str(SYNC_SCRIPT)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.exists() else ""


def _nft_calls(tmp_path: Path) -> list[str]:
    return _text(tmp_path / "nft.log").splitlines()


def _transaction(tmp_path: Path) -> list[str]:
    """The lines the script piped into `nft -f -`."""
    return _text(tmp_path / "nft-transaction.txt").splitlines()


def _docker_call(tmp_path: Path) -> str:
    return _text(tmp_path / "docker.log")


def test_creates_missing_table_and_set_then_fills_it_in_one_transaction(tmp_path):
    proc = _run(tmp_path, ["8.8.8.8", "4.4.4.4"], table_exists=False, set_exists=False)

    assert proc.returncode == 0, proc.stderr
    calls = _nft_calls(tmp_path)
    assert "add table inet filter" in calls
    assert "add set inet filter daygle_blocklist { type ipv4_addr; }" in calls
    assert _transaction(tmp_path) == [
        "flush set inet filter daygle_blocklist",
        "add element inet filter daygle_blocklist { 8.8.8.8 }",
        "add element inet filter daygle_blocklist { 4.4.4.4 }",
    ]


def test_reuses_existing_table_and_set(tmp_path):
    proc = _run(tmp_path, ["8.8.8.8"])

    assert proc.returncode == 0, proc.stderr
    calls = _nft_calls(tmp_path)
    assert "list table inet filter" in calls
    assert "list set inet filter daygle_blocklist" in calls
    assert [call for call in calls if call.startswith("add table")] == []
    assert [call for call in calls if call.startswith("add set")] == []


def test_refuses_entries_that_are_not_plain_ipv4(tmp_path):
    proc = _run(tmp_path, ["8.8.8.8", "1.2.3.4; flush ruleset", "$(reboot)"])

    assert proc.returncode == 0, proc.stderr
    assert proc.stderr.count("refusing unexpected entry") == 2
    # Only the valid address reaches the firewall parser, and the injected
    # token never becomes part of the transaction.
    assert _transaction(tmp_path) == [
        "flush set inet filter daygle_blocklist",
        "add element inet filter daygle_blocklist { 8.8.8.8 }",
    ]
    assert not any("flush ruleset" in line for line in _transaction(tmp_path))


def test_empty_feed_clears_the_set(tmp_path):
    proc = _run(tmp_path, [])

    assert proc.returncode == 0, proc.stderr
    assert _transaction(tmp_path) == ["flush set inet filter daygle_blocklist"]


def test_forwards_thresholds_and_uses_configured_names(tmp_path):
    proc = _run(
        tmp_path,
        ["8.8.8.8"],
        extra_env={
            "FAMILY_TABLE": "inet edge",
            "SET_NAME": "banned",
            "MIN_EVENTS": "9",
            "WINDOW_HOURS": "0",
        },
    )

    assert proc.returncode == 0, proc.stderr
    assert "--min-events 9 --window-hours 0" in _docker_call(tmp_path)
    assert _transaction(tmp_path) == [
        "flush set inet edge banned",
        "add element inet edge banned { 8.8.8.8 }",
    ]


def test_stops_before_touching_nft_when_the_feed_fails(tmp_path):
    proc = _run(tmp_path, ["8.8.8.8"], docker_status=1)

    # A failed feed collection must not reach the firewall: flushing the set
    # with a partial or empty list would drop every existing block.
    assert proc.returncode != 0
    assert _nft_calls(tmp_path) == []


def test_systemd_timer_runs_the_executable_sync_script():
    assert os.access(SYNC_SCRIPT, os.X_OK), "systemd ExecStart needs the script to be executable"

    exec_start = next(
        line for line in SERVICE_UNIT.read_text(encoding="utf-8").splitlines() if line.startswith("ExecStart=")
    )
    assert Path(exec_start.split("=", 1)[1].strip()).name == SYNC_SCRIPT.name
    assert TIMER_UNIT.stem == SERVICE_UNIT.stem
