"""Offline maintenance commands for the SQLite store.

Run these while the dashboard is stopped (or during a quiet window)::

    python -m app.maintenance backup
    python -m app.maintenance backup --keep 7
    python -m app.maintenance backup --output /data/backups/honeypot.db
    python -m app.maintenance stats
    python -m app.maintenance vacuum
    python -m app.maintenance purge --days 30 --yes
    python -m app.maintenance prune
    python -m app.maintenance cleanup --yes
    python -m app.maintenance restore --input /data/backups/honeypot.db --yes
    python -m app.maintenance blocklist --min-events 5 --window-hours 24

Backups use SQLite's online backup API, so they are consistent even while the
app is running. ``--keep N`` rotates the auto-named backups in the destination
directory, keeping the newest N; without it every backup is kept. ``restore``
validates the source (SQLite integrity and honeypot tables) before replacing the
live database and must be explicitly confirmed; stop the app first so no
connection is holding the old file.

The destructive commands (`purge`, `prune`, `cleanup`, `restore`) append a row to
`admin_actions` with the actor `cli:<user>`, so a deletion run from cron shows
up in the System audit log alongside changes made from the dashboard.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import blocklist as blocklist_feed
from . import config, db


def _default_backup_path() -> Path:
    # Microseconds keep two backups in the same second from overwriting each
    # other, which hourly cron jobs would otherwise do at the boundary.
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
    return config.DATA_DIR / "backups" / f"honeypot-{stamp}.db"


def _cli_actor() -> str:
    """Audit actor for a command run outside the dashboard, typically from cron."""
    try:
        user = getpass.getuser()
    except (ImportError, KeyError, OSError):
        user = "unknown"
    return f"cli:{user}"


def _cmd_backup(args: argparse.Namespace) -> int:
    dest = Path(args.output) if args.output else _default_backup_path()
    db.init_db()
    db.backup_to(dest)
    removed = db.prune_backups(dest.parent, args.keep)
    print(
        json.dumps(
            {
                "backup": str(dest),
                "bytes": dest.stat().st_size,
                "pruned": [str(path) for path in removed],
            }
        )
    )
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    if not args.yes:
        print("restore replaces the live database; re-run with --yes", file=sys.stderr)
        return 2
    try:
        db.restore_from(Path(args.input))
    except (FileNotFoundError, ValueError) as exc:
        print(f"cannot restore: {exc}", file=sys.stderr)
        return 2
    # Bring an older backup up to the current schema before serving it.
    db.init_db()
    # The backup may hold sessions that were signed out after it was taken.
    db.delete_all_admin_sessions()
    # The restored file brings its own audit log, so the row saying this swap
    # happened has to be written afterwards, into the new database.
    db.record_admin_action(
        _cli_actor(),
        "cli_restored_backup",
        f"backup={Path(args.input).name} schema_version={db.schema_version()}",
    )
    print(json.dumps({"restored": args.input, "schema_version": db.schema_version()}))
    return 0


def _cmd_blocklist(args: argparse.Namespace) -> int:
    """Emit firewall-ready addresses that crossed the configured threshold."""
    settings = db.honeypot_settings()
    min_events = max(
        1, args.min_events if args.min_events is not None else settings["min_events"]
    )
    window_hours = max(
        0,
        args.window_hours
        if args.window_hours is not None
        else settings["window_hours"],
    )
    limit = args.limit if args.limit is not None else settings["max_ips"]
    rows = db.blocklist_rows(
        min_events=min_events,
        window_hours=window_hours,
        limit=max(1, limit),
    )
    selected = blocklist_feed.select(rows, include_reserved=args.include_reserved)

    if args.format == "json":
        text = blocklist_feed.render_json(
            {
                "generated_at": db.now_iso(),
                "min_events": min_events,
                "window_hours": window_hours,
                "count": len(selected),
                "skipped": len(rows) - len(selected),
                "ips": selected,
            }
        )
    else:
        text = blocklist_feed.render(selected, args.format)

    if args.output:
        path = Path(args.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    else:
        sys.stdout.write(text)
    return 0


def _cmd_vacuum(args: argparse.Namespace) -> int:
    db.init_db()
    before = db.database_size_bytes()
    db.vacuum()
    print(json.dumps({"before_bytes": before, "after_bytes": db.database_size_bytes()}))
    return 0


def _cmd_purge(args: argparse.Namespace) -> int:
    if args.days < 1:
        print("--days must be >= 1", file=sys.stderr)
        return 2
    if not args.yes:
        print(
            f"would delete events older than {args.days} days; re-run with --yes",
            file=sys.stderr,
        )
        return 2
    db.init_db()
    removed = db.delete_events_older_than(args.days * 24)
    if removed:
        # A cron-run purge with no dashboard open would otherwise look like
        # events that never arrived.
        db.record_admin_action(
            _cli_actor(),
            "cli_purged_events",
            f"older_than_days={args.days} removed={removed}",
        )
    print(json.dumps({"days": args.days, "removed": removed}))
    return 0


def _cmd_prune(args: argparse.Namespace) -> int:
    """Cap the admin audit log, which the retention worker also does hourly.

    Installs that run with RETENTION_AUTO_PURGE=0 have no retention worker, so
    this command is what keeps `admin_actions` bounded when scheduled.
    """
    if args.keep < 0:
        print("--keep must be >= 0", file=sys.stderr)
        return 2
    db.init_db()
    pruned = db.prune_admin_actions(args.keep)
    if pruned:
        # Recorded after the trim, so the record is the newest row: a repeat run
        # reports it as the single row it removes.
        db.record_admin_action(
            _cli_actor(), "cli_pruned_actions", f"keep={args.keep} pruned={pruned}"
        )
    print(json.dumps({"keep": args.keep, "pruned": pruned}))
    return 0


def _cmd_cleanup(args: argparse.Namespace) -> int:
    """Delete event rows whose `ip` is not a valid IPv4 or IPv6 address."""
    if not args.yes:
        print(
            "would delete events whose IP is not a valid address; re-run with --yes",
            file=sys.stderr,
        )
        return 2
    db.init_db()
    removed = db.delete_invalid_ip_events()
    if removed:
        db.record_admin_action(
            _cli_actor(), "cli_cleaned_events", f"invalid_ip_removed={removed}"
        )
    print(json.dumps({"removed": removed}))
    return 0


def _cmd_stats(args: argparse.Namespace) -> int:
    db.init_db()
    summary = db.get_summary(recent_limit=0)
    print(
        json.dumps(
            {
                "database": str(config.DB_PATH),
                "database_bytes": db.database_size_bytes(),
                "disk_free_bytes": db.disk_free_bytes(),
                "events_total": summary["connections_total"] + summary["auth_total"],
                "connections_total": summary["connections_total"],
                "auth_total": summary["auth_total"],
                "unique_ips": summary["unique_ips"],
                "last_seen": summary["last_seen"],
                "retention_days": db.retention_days(),
            }
        )
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.maintenance",
        description="Backup, restore, vacuum, purge or prune the honeypot database.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    backup = sub.add_parser("backup", help="write a consistent online backup")
    backup.add_argument("--output", help="destination file (default: DATA_DIR/backups/...)")
    backup.add_argument(
        "--keep",
        type=int,
        default=config.BACKUP_KEEP,
        help="keep only the newest N auto-named backups in the destination directory (0 keeps all)",
    )
    backup.set_defaults(handler=_cmd_backup)

    restore = sub.add_parser("restore", help="replace the live database from a backup")
    restore.add_argument("--input", required=True, help="backup file to restore")
    restore.add_argument("--yes", action="store_true", help="confirm the replacement")
    restore.set_defaults(handler=_cmd_restore)

    vacuum = sub.add_parser("vacuum", help="rebuild the database file and reclaim space")
    vacuum.set_defaults(handler=_cmd_vacuum)

    blocklist = sub.add_parser(
        "blocklist", help="print firewall-ready addresses seen above a threshold"
    )
    blocklist.add_argument(
        "--format",
        choices=("plain", "json", "fail2ban", "iptables", "nftables"),
        default="plain",
    )
    blocklist.add_argument(
        "--min-events", type=int, default=None, help="events required (default: saved setting)"
    )
    blocklist.add_argument(
        "--window-hours",
        type=int,
        default=None,
        help="only count events this recent (0 = all history; default: saved setting)",
    )
    blocklist.add_argument(
        "--limit", type=int, default=None, help="maximum automatic entries (default: saved setting)"
    )
    blocklist.add_argument(
        "--include-reserved",
        action="store_true",
        help="include private/loopback/documentation IPv4 ranges (normally excluded)",
    )
    blocklist.add_argument(
        "--output", help="write to this file with an atomic replace instead of stdout"
    )
    blocklist.set_defaults(handler=_cmd_blocklist)

    purge = sub.add_parser("purge", help="delete events older than N days")
    purge.add_argument("--days", type=int, required=True)
    purge.add_argument("--yes", action="store_true", help="confirm the deletion")
    purge.set_defaults(handler=_cmd_purge)

    prune = sub.add_parser(
        "prune", help="cap the admin audit log to its newest rows"
    )
    prune.add_argument(
        "--keep",
        type=int,
        default=db.ADMIN_ACTIONS_KEEP,
        help=f"admin actions to keep (default: {db.ADMIN_ACTIONS_KEEP})",
    )
    prune.set_defaults(handler=_cmd_prune)

    cleanup = sub.add_parser(
        "cleanup", help="delete events whose IP is not a valid address"
    )
    cleanup.add_argument("--yes", action="store_true", help="confirm the deletion")
    cleanup.set_defaults(handler=_cmd_cleanup)

    stats = sub.add_parser("stats", help="print database size and event counts")
    stats.set_defaults(handler=_cmd_stats)

    args = parser.parse_args(argv)
    return int(args.handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
