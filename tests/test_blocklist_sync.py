"""deploy/blocklist-sync.sh, driven against a stub docker and a stub nft.

The script is the one part of the blocklist feature that runs as root on the
host, and it cannot run for real in CI (no nftables, no compose stack). Here a
stub `docker` supplies the feed and a stub `nft` records what the script does,
so the assertions cover the script's own behaviour: the thresholds it forwards,
whether it creates or reuses the table and set, the single transaction it pipes
into `nft -f -`, and its refusal to hand anything but an IPv4 address or
subnet to the firewall parser.
"""

from __future__ import annotations

import os
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SYNC_SCRIPT = REPO_ROOT / "deploy" / "blocklist-sync.sh"

# Records every invocation, answers the two existence probes from the
# environment, and captures the transaction the script writes to its stdin.
NFT_STUB = r"""#!/bin/sh
printf '%s\n' "$*" >> "$NFT_LOG"
if [ "$1" = "-f" ]; then
  cat > "$NFT_STDIN"
  exit 0
fi
case "$1 $2" in
  "list table") exit "${NFT_TABLE_STATUS:-0}" ;;
  "list set") printf '%s\n' "$NFT_SET_FLAGS"; exit "${NFT_SET_STATUS:-0}" ;;
esac
exit 0
"""

# Stands in for `docker compose exec` reading the maintenance CLI's output.
DOCKER_STUB = r"""#!/bin/sh
printf '%s\n' "$*" >> "$DOCKER_LOG"
cat "$DOCKER_OUTPUT"
exit "${DOCKER_STATUS:-0}"
"""


@dataclass(frozen=True)
class SyncRun:
    """One execution of the script, as observed through the stubs."""

    code: int
    stderr: str
    nft_calls: list[str]
    transaction: list[str]
    feed_call: str


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.exists() else ""


def _run(
    tmp_path: Path,
    addresses: list[str],
    *,
    table_exists: bool = True,
    set_exists: bool = True,
    set_flags: str = "flags interval auto-merge",
    feed_status: int = 0,
    env: dict[str, str] | None = None,
) -> SyncRun:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("nft", NFT_STUB), ("docker", DOCKER_STUB)):
        stub = bin_dir / name
        stub.write_text(body, encoding="utf-8")
        stub.chmod(0o755)

    feed = tmp_path / "feed.txt"
    feed.write_text("".join(f"{address}\n" for address in addresses), encoding="utf-8")

    nft_log = tmp_path / "nft.log"
    transaction = tmp_path / "nft.transaction"
    docker_log = tmp_path / "docker.log"
    environment = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
        "HOME": str(tmp_path),
        "COMPOSE_DIR": str(tmp_path),
        "NFT_LOG": str(nft_log),
        "NFT_STDIN": str(transaction),
        "NFT_TABLE_STATUS": "0" if table_exists else "1",
        "NFT_SET_STATUS": "0" if set_exists else "1",
        "NFT_SET_FLAGS": set_flags,
        "DOCKER_LOG": str(docker_log),
        "DOCKER_OUTPUT": str(feed),
        "DOCKER_STATUS": str(feed_status),
    }
    environment.update(env or {})

    proc = subprocess.run(  # noqa: S603 - fixed repo path, not untrusted input
        ["/bin/sh", str(SYNC_SCRIPT)],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return SyncRun(
        code=proc.returncode,
        stderr=proc.stderr,
        nft_calls=_read(nft_log).splitlines(),
        transaction=_read(transaction).splitlines(),
        feed_call=_read(docker_log),
    )


def test_creates_missing_table_and_set_before_filling_them(tmp_path):
    run = _run(tmp_path, ["8.8.8.8", "4.4.4.4"], table_exists=False, set_exists=False)

    assert run.code == 0, run.stderr
    assert "add table inet filter" in run.nft_calls
    assert (
        "add set inet filter daygle_blocklist { type ipv4_addr; flags interval; auto-merge; }"
        in run.nft_calls
    )
    assert run.transaction == [
        "flush set inet filter daygle_blocklist",
        "add element inet filter daygle_blocklist { 8.8.8.8 }",
        "add element inet filter daygle_blocklist { 4.4.4.4 }",
    ]


def test_reuses_existing_table_and_set(tmp_path):
    run = _run(tmp_path, ["8.8.8.8"])

    assert run.code == 0, run.stderr
    assert "list table inet filter" in run.nft_calls
    assert "list set inet filter daygle_blocklist" in run.nft_calls
    assert [call for call in run.nft_calls if call.startswith(("add table", "add set"))] == []


def test_refuses_entries_that_are_not_plain_ipv4(tmp_path):
    run = _run(tmp_path, ["8.8.8.8", "1.2.3.4; flush ruleset", "$(reboot)"])

    assert run.code == 0, run.stderr
    assert run.stderr.count("refusing unexpected entry") == 2
    assert run.transaction == [
        "flush set inet filter daygle_blocklist",
        "add element inet filter daygle_blocklist { 8.8.8.8 }",
    ]


def test_subnet_blocks_reach_the_set(tmp_path):
    run = _run(tmp_path, ["8.8.4.0/24", "8.8.8.8"])

    assert run.code == 0, run.stderr
    assert run.transaction == [
        "flush set inet filter daygle_blocklist",
        "add element inet filter daygle_blocklist { 8.8.4.0/24 }",
        "add element inet filter daygle_blocklist { 8.8.8.8 }",
    ]


def test_subnets_are_reported_and_skipped_when_the_set_cannot_hold_them(tmp_path):
    # One subnet would make nft reject the transaction, single addresses included.
    run = _run(tmp_path, ["8.8.4.0/24", "8.8.8.8"], set_flags="type ipv4_addr")

    assert run.code == 0, run.stderr
    assert "skipping subnet 8.8.4.0/24" in run.stderr
    assert run.transaction == [
        "flush set inet filter daygle_blocklist",
        "add element inet filter daygle_blocklist { 8.8.8.8 }",
    ]


def test_empty_feed_clears_the_set(tmp_path):
    run = _run(tmp_path, [])

    assert run.code == 0, run.stderr
    assert run.transaction == ["flush set inet filter daygle_blocklist"]


def test_forwards_thresholds_and_configured_names(tmp_path):
    run = _run(
        tmp_path,
        ["8.8.8.8"],
        env={"FAMILY_TABLE": "inet edge", "SET_NAME": "banned", "MIN_EVENTS": "9", "WINDOW_HOURS": "0"},
    )

    assert run.code == 0, run.stderr
    assert "--min-events 9 --window-hours 0" in run.feed_call
    assert run.transaction == [
        "flush set inet edge banned",
        "add element inet edge banned { 8.8.8.8 }",
    ]


def test_stops_before_touching_nft_when_the_feed_fails(tmp_path):
    run = _run(tmp_path, ["8.8.8.8"], feed_status=1)

    # A failed feed must not reach the firewall: flushing on a partial or empty
    # list would drop every existing block.
    assert run.code != 0
    assert run.nft_calls == []


def test_sync_script_keeps_its_executable_bit():
    # systemd runs the file directly through ExecStart, so the executable bit
    # git stores (100755) is what makes the timer work on a fresh checkout.
    mode = stat.S_IMODE(SYNC_SCRIPT.stat().st_mode)
    assert mode & 0o111, f"ExecStart needs an executable script, found mode {mode:o}"
