"""Offline maintenance commands for the SQLite store.

Run these while the dashboard is stopped (or during a quiet window)::

    python -m app.maintenance backup
    python -m app.maintenance backup --keep 7
    python -m app.maintenance backup --output /data/backups/honeypot.db
    python -m app.maintenance stats
    python -m app.maintenance vacuum
    python -m app.maintenance purge --days 30 --yes
    python -m app.maintenance restore --input /data/backups/honeypot.db --yes

Backups use SQLite's online backup API, so they are consistent even while the
app is running. ``--keep N`` rotates the auto-named backups in the destination
directory, keeping the newest N; without it every backup is kept. ``restore``
validates the source (SQLite integrity and honeypot tables) before replacing the
live database and must be explicitly confirmed; stop the app first so no
connection is holding the old file.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import config, db


def _default_backup_path() -> Path:
    # Microseconds keep two backups in the same second from overwriting each
    # other, which hourly cron jobs would otherwise do at the boundary.
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
    return config.DATA_DIR / "backups" / f"honeypot-{stamp}.db"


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
    print(json.dumps({"restored": args.input, "schema_version": db.schema_version()}))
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
        description="Backup, restore, vacuum or purge the honeypot database.",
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

    purge = sub.add_parser("purge", help="delete events older than N days")
    purge.add_argument("--days", type=int, required=True)
    purge.add_argument("--yes", action="store_true", help="confirm the deletion")
    purge.set_defaults(handler=_cmd_purge)

    stats = sub.add_parser("stats", help="print database size and event counts")
    stats.set_defaults(handler=_cmd_stats)

    args = parser.parse_args(argv)
    return int(args.handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
