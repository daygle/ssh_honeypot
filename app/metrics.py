"""Small, dependency-free Prometheus metrics registry.

The app is a single process, so an in-memory registry is enough. Counters are
incremented from async tasks and the database writer thread, hence the lock.
"""

from __future__ import annotations

import re
import threading
from collections import defaultdict

_lock = threading.Lock()
_counters: dict[str, int] = defaultdict(int)
_gauges: dict[str, float] = {}

_PREFIX = "daygle_"
_VALID_NAME = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*$")


def _name(name: str) -> str:
    if not _VALID_NAME.match(name):
        raise ValueError(f"invalid metric name: {name!r}")
    return name if name.startswith(_PREFIX) else _PREFIX + name


def inc(name: str, amount: int = 1) -> None:
    """Increment a monotonic counter."""
    with _lock:
        _counters[_name(name)] += int(amount)


def set_gauge(name: str, value: float) -> None:
    """Set a point-in-time gauge."""
    with _lock:
        _gauges[_name(name)] = float(value)


def render() -> str:
    """Render the registry in Prometheus text exposition format."""
    lines: list[str] = []
    with _lock:
        counters = sorted(_counters.items())
        gauges = sorted(_gauges.items())
    for key, value in counters:
        lines.append(f"# TYPE {key} counter")
        lines.append(f"{key} {int(value)}")
    for key, value in gauges:
        lines.append(f"# TYPE {key} gauge")
        lines.append(f"{key} {value:g}")
    return "\n".join(lines) + ("\n" if lines else "")


def reset() -> None:
    """Clear all metrics (tests only)."""
    with _lock:
        _counters.clear()
        _gauges.clear()
