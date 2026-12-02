"""Offline maintenance commands for the SQLite store.

Run these while the dashboard is stopped (or during a quiet window)::

    python -m app.maintenance backup
    python -m app.maintenance backup --output /data/backups/honeypot.db
    python -m app.maintenance stats
    python -m app.maintenance vacuum
    python -m app.maintenance purge --days 30 --yes
    python -m app.maintenance prune
    python -m app.maintenance restore --input /data/backups/honeypot.db --yes

Backups use SQLite's online backup API, so they are consistent even while the
app is running. ``restore`` replaces the live database and must be explicitly
confirmed; stop the app first so no connection is holding the old file.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import config, db


def _default_backup_path() -> Path:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return config.DATA_DIR / "backups" / f"honeypot-{stamp}.db"


def _cmd_backup(args: argparse.Namespace) -> int:
    dest = Path(args.output) if args.output else _default_backup_path()
    db.init_db()
    db.backup_to(dest)
    print(json.dumps({"backup": str(dest), "bytes": dest.stat().st_size}))
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    if not args.yes:
        print("restore replaces the live database; re-run with --yes", file=sys.stderr)
        return 2
    db.init_db()
    db.restore_from(Path(args.input))
    db.init_db()
    print(json.dumps({"restored": args.input}))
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
    print(json.dumps({"keep": args.keep, "pruned": pruned}))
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
    backup.set_defaults(handler=_cmd_backup)

    restore = sub.add_parser("restore", help="replace the live database from a backup")
    restore.add_argument("--input", required=True, help="backup file to restore")
    restore.add_argument("--yes", action="store_true", help="confirm the replacement")
    restore.set_defaults(handler=_cmd_restore)

    vacuum = sub.add_parser("vacuum", help="rebuild the database file and reclaim space")
    vacuum.set_defaults(handler=_cmd_vacuum)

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

    stats = sub.add_parser("stats", help="print database size and event counts")
    stats.set_defaults(handler=_cmd_stats)

    args = parser.parse_args(argv)
    return int(args.handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
