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

# Ranges operators use on their own networks. `is_global` is False for these, but
# True for a wider network around them (192.0.0.0/8 contains 192.168.0.0/16), so
# networks are also checked for overlap.
_LOCAL_NETWORKS = tuple(
    ipaddress.IPv4Network(cidr)
    for cidr in (
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
    )
)


def is_public_network(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """True for an IPv4 network that is public and contains no local range."""
    return (
        isinstance(network, ipaddress.IPv4Network)
        and network.is_global
        and not any(network.overlaps(local) for local in _LOCAL_NETWORKS)
    )


def select(rows: list[Row], include_reserved: bool = False) -> list[Row]:
    """Keep valid IPv4 address or CIDR rows, dropping non-global ones unless asked."""
    selected: list[Row] = []
    for row in rows:
        raw = str(row.get("ip", "")).strip()
        if not raw:
            continue
        try:
            if "/" in raw:
                network = ipaddress.ip_network(raw, strict=False)
                if network.version != 4:
                    continue
                if not include_reserved and not is_public_network(network):
                    continue
                normalized = str(network)
            else:
                address = ipaddress.ip_address(raw)
                if address.version != 4:
                    continue
                if not include_reserved and not address.is_global:
                    continue
                normalized = str(address)
        except ValueError:
            continue
        selected.append({**row, "ip": normalized})
    return selected


def merged_networks(rows: list[Row]) -> list[str]:
    """Collapse adjacent or overlapping IPv4 addresses into sorted CIDR ranges."""
    networks: list[ipaddress.IPv4Network] = []
    for row in rows:
        raw = str(row.get("ip", "")).strip()
        if not raw:
            continue
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            continue
        if network.version != 4:
            continue
        networks.append(network)
    if not networks:
        return []
    return [str(net) for net in ipaddress.collapse_addresses(networks)]


def render_plain(rows: list[Row]) -> str:
    """One address per line, accepted by ipset, fail2ban and nftables scripts."""
    return "".join(f"{row['ip']}\n" for row in rows)


def render_fail2ban(rows: list[Row]) -> str:
    """Merged CIDR ranges, one per line, with a trailing newline when non-empty."""
    networks = merged_networks(rows)
    return "".join(f"{net}\n" for net in networks)


def render_iptables(rows: list[Row]) -> str:
    """iptables drop rules for the merged IPv4 ranges."""
    networks = merged_networks(rows)
    return "".join(f"iptables -A INPUT -s {net} -j DROP\n" for net in networks)


def render_nftables(rows: list[Row]) -> str:
    """nftables set elements for the merged IPv4 ranges."""
    networks = merged_networks(rows)
    return "".join(
        f"add element inet filter ssh_blocklist {{ {net} }}\n" for net in networks
    )


def render_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True) + "\n"


_RENDERERS = {
    "plain": render_plain,
    "fail2ban": render_fail2ban,
    "iptables": render_iptables,
    "nftables": render_nftables,
}


def render(rows: list[Row], fmt: str = "plain") -> str:
    """Render rows using a named firewall format."""
    try:
        renderer = _RENDERERS[fmt]
    except KeyError:
        raise ValueError(f"unknown blocklist format: {fmt!r}") from None
    return renderer(rows)
