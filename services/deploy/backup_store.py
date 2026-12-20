"""Backup a service SQLite store using the SQLite backup API.

Never copy the live main file directly; this script produces a consistent
snapshot while the service is running. Use a controlled directory with no
existing target or SQLite sidecars. Only initialized v1 service stores are
supported. A continuously locked input aborts the copy after about two seconds.
"""

from __future__ import annotations

import argparse
import os
import tempfile
from pathlib import Path

if __package__:
    from .sqlite_snapshot import display_path, prepare_target, snapshot_database
else:
    from sqlite_snapshot import display_path, prepare_target, snapshot_database


def _require_unused_target(target: Path) -> None:
    if os.path.lexists(target):
        raise SystemExit(f"refuse to overwrite existing backup: {target}")
    for suffix in ("-wal", "-shm", "-journal"):
        if os.path.lexists(f"{target}{suffix}"):
            raise SystemExit(f"refuse to publish backup beside existing SQLite sidecar: {target}{suffix}")


def backup(source: Path, target: Path) -> None:
    if not source.exists():
        raise SystemExit(f"source store missing: {source}")
    target = prepare_target(target)
    _require_unused_target(target)
    descriptor, name = tempfile.mkstemp(prefix=".cvt-backup-", dir=target.parent)
    os.close(descriptor)
    pending = Path(name)
    try:
        snapshot_database(source, pending, label="backup")
        # The hard link protects the main name only. SQLite also opens
        # journals by the final name, which can change during the backup.
        _require_unused_target(target)
        os.link(pending, target)
    except FileExistsError:
        raise SystemExit(f"refuse to overwrite existing backup: {target}") from None
    finally:
        pending.unlink(missing_ok=True)
    print(f"backup={display_path(target)} bytes={target.stat().st_size}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="live sqlite3 store")
    parser.add_argument("--target", type=Path, required=True, help="new backup file path")
    args = parser.parse_args()
    try:
        backup(args.source, args.target)
    except OSError as error:
        raise SystemExit(f"backup file operation failed: {error}") from None


if __name__ == "__main__":
    main()
