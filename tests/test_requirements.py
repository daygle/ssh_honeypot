"""The lock files must agree, or CI would test other versions than it ships."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _pins(name: str) -> dict[str, str]:
    text = (ROOT / name).read_text()
    found = re.findall(r"^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?==([^\s;\\]+)", text, re.MULTILINE)
    return {re.sub(r"[-_.]+", "-", package).lower(): version for package, version in found}


def test_lock_files_agree():
    runtime = _pins("requirements.txt")
    dev = _pins("requirements-dev.txt")
    browser = _pins("requirements-browser.txt")
    assert runtime
    assert runtime.items() <= dev.items() <= browser.items()


def test_lock_files_match_their_sources():
    for name in ("requirements", "requirements-dev", "requirements-browser"):
        direct = _pins(f"{name}.in")
        assert direct
        assert direct.items() <= _pins(f"{name}.txt").items()
