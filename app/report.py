"""Short per-IP incident report in Markdown."""

from __future__ import annotations

import html
import re
from typing import Any


def _cell(value: Any, limit: int = 160) -> str:
    text = " ".join(str(value if value is not None else "-").split())
    if len(text) > limit:
        text = text[: limit - 3] + "..."
    # Captured text must stay literal when viewed in a Markdown renderer.
    return re.sub(r"([\\|`*~_\[\]])", r"\\\1", html.escape(text, quote=False)) or "-"


def render_incident_report(
    ip: str,
    summary: dict[str, Any],
    events: list[dict[str, Any]],
    credentials: list[dict[str, Any]],
    banners: list[dict[str, Any]],
    rules: dict[str, str],
    generated_at: str,
) -> str:
    """Render a short Markdown report with timeline and suggested block rules."""
    lines: list[str] = [
        f"# Incident report: {ip}",
        "",
        f"Generated: {generated_at}",
        "",
        "## Summary",
        "",
        f"- Events: {summary.get('total', 0)}",
        f"- Connections: {summary.get('connections', 0)}",
        f"- Credential attempts: {summary.get('auth_attempts', 0)}",
        f"- First seen: {summary.get('first_seen') or '-'}",
        f"- Last seen: {summary.get('last_seen') or '-'}",
        "",
        "## Suggested block rules",
        "",
        f"- iptables: `{rules.get('iptables', '')}`",
        f"- nftables: `{rules.get('nftables', '')}`",
        f"- fail2ban: `{rules.get('fail2ban', '')}`",
        "",
        "## Credentials tried",
        "",
        "| Method | Username | Password / Key | Attempts | Last seen |",
        "| --- | --- | --- | --- | --- |",
    ]
    if credentials:
        for row in credentials[:50]:
            lines.append(
                f"| {_cell(row.get('event'))} | {_cell(row.get('username'))} | "
                f"{_cell(row.get('detail'))} | {row.get('attempts', 0)} | "
                f"{_cell(row.get('last_seen'))} |"
            )
    else:
        lines.append("| - | - | - | - | - |")
    lines.extend(
        [
            "",
            "## Client banners",
            "",
            "| Banner | Events | Last seen |",
            "| --- | --- | --- |",
        ]
    )
    if banners:
        for row in banners[:20]:
            lines.append(
                f"| {_cell(row.get('banner'))} | {row.get('events', 0)} | "
                f"{_cell(row.get('last_seen'))} |"
            )
    else:
        lines.append("| - | - | - |")
    lines.extend(
        [
            "",
            "## Timeline",
            "",
            "| Time (UTC) | Port | Event | Username | Credential | Banner |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    if events:
        for row in events[:100]:
            lines.append(
                f"| {_cell(row.get('ts'))} | {row.get('ip_port') if row.get('ip_port') is not None else '-'} | "
                f"{_cell(row.get('event'))} | {_cell(row.get('username'))} | "
                f"{_cell(row.get('detail'))} | {_cell(row.get('client_version'))} |"
            )
    else:
        lines.append("| - | - | - | - | - | - |")
    lines.append("")
    return "\n".join(lines)
