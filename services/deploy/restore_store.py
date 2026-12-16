"""Restore a service SQLite store from a backup snapshot.

Restoring retires every capability present in the snapshot. After a restore you must
re-provision fresh routes/authorizations for clients; never reuse pre-backup
credentials. The service must be stopped before restore.
"""

from __future__ import annotations

import argparse
import shutil
import sqlite3
import os
import tempfile
import secrets
import time
from pathlib import Path


def _schema_signature(connection: sqlite3.Connection) -> tuple[int, frozenset[str]]:
    version = connection.execute("PRAGMA user_version").fetchone()[0]
    tables = frozenset(
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )
    )
    if "slots" in tables or "grants" in tables:
        tables = tables - {"service_clock"}
    return version, tables


def _snapshot_database(source: Path, destination: Path) -> None:
    origin = sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        snapshot = sqlite3.connect(destination)
        valid = False
        try:
            origin.backup(snapshot)
            result = snapshot.execute("PRAGMA integrity_check").fetchone()
            if result is None or result[0] != "ok":
                raise SystemExit("restore rollback snapshot integrity check failed")
            valid = True
        except sqlite3.DatabaseError:
            raise SystemExit("restore rollback snapshot integrity check failed") from None
        finally:
            snapshot.close()
            if not valid:
                destination.unlink(missing_ok=True)
    finally:
        origin.close()


def _retire_snapshot_capabilities(path: Path) -> int | None:
    retired_until = None
    connection = sqlite3.connect(path)
    try:
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for table in ("slots", "grants", "entries"):
            if table in tables:
                connection.execute(f"UPDATE {table} SET state=2,body=NULL")
        if "rooms" in tables:
            connection.execute("DELETE FROM rooms")
            connection.execute("UPDATE allocation_state SET generation=?,next_route=1,clock_floor=max(clock_floor,?)",
                               (secrets.token_bytes(8), int(time.time())))
        if "metadata" in tables and "entries" in tables:
            # Snapshot rollback loses routes allocated after the backup. Retire
            # the entire previous issuance horizon, including those absent rows.
            connection.execute("UPDATE metadata SET work_key=?,clock_floor=max(clock_floor,?),"
                               "retired_until=max(clock_floor,?)+86400 WHERE id=1",
                               (secrets.token_bytes(32), int(time.time()), int(time.time())))
            retired_until = connection.execute("SELECT retired_until FROM metadata WHERE id=1").fetchone()[0]
        connection.commit()
        return retired_until
    finally:
        connection.close()


def _publish_rollback(snapshot: Path, target: Path) -> Path:
    # Keep the first snapshot's historical name. Never replace a prior
    # rollback point, including one selected as this restore's input.
    base = Path(f"{target}.pre-restore")
    for attempt in range(32):
        candidate = base if not attempt else Path(f"{base}-{secrets.token_hex(8)}")
        if any(Path(f"{candidate}{suffix}").exists() for suffix in ("-wal", "-shm", "-journal")):
            continue
        try:
            os.link(snapshot, candidate)
            return candidate
        except FileExistsError:
            continue
    raise SystemExit("could not reserve a new rollback snapshot")


def restore(backup: Path, target: Path) -> None:
    if not backup.exists():
        raise SystemExit(f"backup missing: {backup}")
    for destination in (target, Path(f"{target}-wal"), Path(f"{target}-shm"), Path(f"{target}-journal")):
        if destination.resolve() == backup.resolve() or (destination.exists() and destination.samefile(backup)):
            raise SystemExit("backup and restore target must be different")
    try:
        connection = sqlite3.connect(backup.resolve().as_uri() + "?mode=ro", uri=True)
    except sqlite3.DatabaseError:
        raise SystemExit("backup is not a SQLite database") from None
    try:
        try:
            result = connection.execute("PRAGMA integrity_check").fetchone()
            snapshot_schema = _schema_signature(connection)
        except sqlite3.DatabaseError:
            raise SystemExit("backup integrity check failed") from None
        if result is None or result[0] != "ok":
            raise SystemExit("backup integrity check failed")
    finally:
        connection.close()
    if target.exists():
        try:
            target_connection = sqlite3.connect(target.resolve().as_uri() + "?mode=ro", uri=True)
            target_schema = _schema_signature(target_connection)
        except sqlite3.DatabaseError:
            raise SystemExit("restore target is not a SQLite database") from None
        finally:
            if "target_connection" in locals():
                target_connection.close()
        if target_schema != snapshot_schema:
            raise SystemExit("backup schema does not match restore target")
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".cvt-restore-", dir=target.parent)
    os.close(descriptor)
    temporary = Path(temporary)
    try:
        shutil.copyfile(backup, temporary)
        retired_until = _retire_snapshot_capabilities(temporary)
        # Service must be stopped. Only publish after all retirement commits.
        if target.exists():
            rollback_descriptor, rollback_temporary = tempfile.mkstemp(
                prefix=f".{target.name}.pre-restore-", dir=target.parent
            )
            os.close(rollback_descriptor)
            rollback_temporary = Path(rollback_temporary)
            try:
                _snapshot_database(target, rollback_temporary)
                rollback = _publish_rollback(rollback_temporary, target)
                print(f"rollback={rollback}")
            finally:
                rollback_temporary.unlink(missing_ok=True)
        for suffix in ("-wal", "-shm"):
            stale = Path(str(target) + suffix)
            if stale.exists():
                stale.unlink()
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
    if retired_until is not None:
        print("contact_card_issuance_resumes_utc=" + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(retired_until)))
    print(f"restored={target}; re-provision all routes before serving traffic")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup", type=Path, required=True)
    parser.add_argument("--target", type=Path, required=True)
    args = parser.parse_args()
    restore(args.backup, args.target)


if __name__ == "__main__":
    main()
