"""Turn stored connection evidence into firewall-ready blocklists.

Only globally routable IPv4 addresses are emitted. Blocking loopback, RFC1918 or
documentation ranges would either lock the operator out or be meaningless, and
the decoy listens on IPv4 (`HONEYPOT_HOST` defaults to 0.0.0.0). Entries are
parsed with `ipaddress` rather than trusted: they are attacker-influenced text
that ends up in firewall rules.
"""

from __future__ import annotations

import ipaddress
import json
from typing import Any

# Statistics rows carry the per-IP counts; anything without a valid IPv4 `ip`
# is dropped before rendering.
Row = dict[str, Any]


def select(rows: list[Row], include_reserved: bool = False) -> list[Row]:
    """Keep valid IPv4 rows, dropping non-global addresses unless asked."""
    selected: list[Row] = []
    for row in rows:
        try:
            address = ipaddress.ip_address(str(row.get("ip", "")))
        except ValueError:
            continue
        if address.version != 4:
            continue
        if not include_reserved and not address.is_global:
            continue
        selected.append({**row, "ip": str(address)})
    return selected


def render_plain(rows: list[Row]) -> str:
    """One address per line, accepted by ipset, fail2ban and nftables scripts."""
    return "".join(f"{row['ip']}\n" for row in rows)


def render_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True) + "\n"
