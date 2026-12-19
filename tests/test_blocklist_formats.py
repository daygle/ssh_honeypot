"""Firewall tool exports and CIDR range merging."""

from __future__ import annotations

from app import blocklist


def _rows(*ips: str) -> list[dict[str, object]]:
    return [{"ip": ip} for ip in ips]


def test_select_accepts_cidr_rows_and_filters_reserved():
    rows = _rows("8.8.8.0/24", "8.8.4.4", "203.0.113.0/24", "10.0.0.0/8", "2001:db8::/32")

    selected = blocklist.select(rows)

    assert [row["ip"] for row in selected] == ["8.8.8.0/24", "8.8.4.4"]
    assert [row["ip"] for row in blocklist.select(rows, include_reserved=True)] == [
        "8.8.8.0/24",
        "8.8.4.4",
        "203.0.113.0/24",
        "10.0.0.0/8",
    ]


def test_select_normalizes_cidr_host_bits():
    selected = blocklist.select(_rows("8.8.8.9/24"))
    assert [row["ip"] for row in selected] == ["8.8.8.0/24"]


def test_merged_networks_collapses_adjacent_addresses_and_ranges():
    merged = blocklist.merged_networks(
        _rows("8.8.8.10", "8.8.8.8", "8.8.8.9", "1.1.1.1", "8.8.8.11")
    )
    assert merged == ["1.1.1.1/32", "8.8.8.8/30"]
    # An existing /30 joins the next /30 into a /29.
    merged = blocklist.merged_networks(
        _rows("8.8.8.0/30", "8.8.8.4", "8.8.8.5", "8.8.8.6", "8.8.8.7")
    )
    assert merged == ["8.8.8.0/29"]


def test_merged_networks_empty_and_ignores_invalid_values():
    assert blocklist.merged_networks([]) == []
    assert blocklist.merged_networks(_rows("not-an-ip", "2001:db8::1")) == []


def test_renderers_use_merged_ranges():
    rows = _rows("8.8.8.8", "8.8.8.9")

    assert blocklist.render_plain(rows) == "8.8.8.8\n8.8.8.9\n"
    assert blocklist.render_fail2ban(rows) == "8.8.8.8/31\n"
    assert blocklist.render_iptables(rows) == (
        "iptables -A INPUT -s 8.8.8.8/31 -j DROP\n"
    )
    assert blocklist.render_nftables(rows) == (
        "add element inet filter ssh_blocklist { 8.8.8.8/31 }\n"
    )


def test_renderers_empty_lists_return_empty_text():
    for renderer in (
        blocklist.render_plain,
        blocklist.render_fail2ban,
        blocklist.render_iptables,
        blocklist.render_nftables,
    ):
        assert renderer([]) == ""


def test_render_dispatches_and_rejects_unknown_format():
    rows = _rows("8.8.8.8")
    assert blocklist.render(rows, "plain") == "8.8.8.8\n"
    assert blocklist.render(rows, "fail2ban") == "8.8.8.8/32\n"
    assert blocklist.render(rows, "iptables") == "iptables -A INPUT -s 8.8.8.8/32 -j DROP\n"
    assert blocklist.render(rows, "nftables") == (
        "add element inet filter ssh_blocklist { 8.8.8.8/32 }\n"
    )
    try:
        blocklist.render(rows, "pf")
    except ValueError as exc:
        assert "unknown blocklist format" in str(exc)
    else:
        raise AssertionError("unknown format should raise ValueError")
