"""Backup a service SQLite store using the SQLite backup API.

Never copy the live main file directly; this script produces a consistent
snapshot while the service is running. The backup target must not exist.
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path


def backup(source: Path, target: Path) -> None:
    if target.exists():
        raise SystemExit(f"refuse to overwrite existing backup: {target}")
    if not source.exists():
        raise SystemExit(f"source store missing: {source}")
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(prefix=".cvt-backup-", dir=target.parent)
    os.close(descriptor)
    pending = Path(name)
    try:
        with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as origin:
            with closing(sqlite3.connect(pending)) as destination:
                origin.backup(destination)
                result = destination.execute("PRAGMA integrity_check").fetchone()
                if result != ("ok",):
                    raise SystemExit("backup integrity check failed")
        os.link(pending, target)
    except FileExistsError:
        raise SystemExit(f"refuse to overwrite existing backup: {target}") from None
    except sqlite3.DatabaseError:
        raise SystemExit("backup integrity check failed") from None
    finally:
        pending.unlink(missing_ok=True)
    print(f"backup={target} bytes={target.stat().st_size}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="live sqlite3 store")
    parser.add_argument("--target", type=Path, required=True, help="new backup file path")
    args = parser.parse_args()
    backup(args.source, args.target)


if __name__ == "__main__":
    main()
