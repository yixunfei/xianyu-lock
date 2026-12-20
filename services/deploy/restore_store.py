"""Restore a service SQLite store from a backup snapshot.

Restoring retires every capability present in the snapshot. After a restore you must
re-provision fresh routes/authorizations for clients; never reuse pre-backup
credentials. The service must be stopped before restore. Use a v1 service
snapshot. Resolve any existing rollback journal with its original database
first. A continuously locked input aborts the copy after about two seconds.
Concurrent restores to the same target are refused. On Unix, leave the
empty .restore-*.lock file in place for future restores.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import secrets
import sqlite3
import tempfile
import time
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

if __package__:
    from .sqlite_snapshot import (
        CARD_LIFETIME, StoreState, display_path, fits_sqlite_filename, prepare_target, service_state, snapshot_database,
    )
else:
    from sqlite_snapshot import (
        CARD_LIFETIME, StoreState, display_path, fits_sqlite_filename, prepare_target, service_state, snapshot_database,
    )


@contextmanager
def _restore_lock(target: Path):
    # A sibling lock stays stable across os.replace and aliases of the parent.
    key = hashlib.sha256(os.fsencode(os.path.normcase(target.name))).hexdigest()[:32]
    path = target.with_name(f".restore-{key}.lock")
    busy = "restore already in progress for this target; retry after it finishes"
    if os.name == "nt":
        # Exclusive creation with kernel cleanup even on abrupt process exit.
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_TEMPORARY, 0o600)
        except FileExistsError:
            raise SystemExit(busy) from None
    else:
        import fcntl
        # Never unlink the inode on which other processes might be locking.
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        if os.name != "nt":
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise SystemExit(busy) from None
        yield
    finally:
        os.close(fd)


def _require_no_rollback_journal(target: Path) -> None:
    # A hot rollback journal can replay old pages into the replacement on
    # its first open. Never delete or attach one of unknown provenance.
    if os.path.lexists(f"{target}-journal"):
        raise SystemExit("restore target has a rollback journal; recover the original database first")


def _restored_state(snapshot: StoreState, previous: StoreState) -> StoreState:
    if previous.service != snapshot.service:
        raise SystemExit("backup schema does not match restore target")
    floor = max(snapshot.floor, previous.floor, int(time.time()))
    retired_until = 0
    if snapshot.service == "entries":
        # Cover routes issued after the backup without shortening either quarantine.
        retired_until = max(snapshot.retired_until, previous.retired_until, floor + CARD_LIFETIME)
    return StoreState(snapshot.service, floor, retired_until)


def _retire_snapshot_capabilities(path: Path, state: StoreState) -> None:
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        if state.service == "rooms":
            db.execute("DELETE FROM rooms")
            db.execute("UPDATE allocation_state SET generation=?,next_route=1,clock_floor=? WHERE id=1",
                       (secrets.token_bytes(8), state.floor))
        else:
            db.execute(f"UPDATE {state.service} SET state=2,body=NULL")
            if state.service == "entries":
                db.execute("UPDATE metadata SET work_key=?,clock_floor=?,retired_until=? WHERE id=1",
                           (secrets.token_bytes(32), state.floor, state.retired_until))
            else:
                # Legacy v1 mailboxes and relays can lack the clock table or its row.
                db.execute("CREATE TABLE IF NOT EXISTS service_clock "
                           "(id INTEGER PRIMARY KEY CHECK(id=1), floor INTEGER NOT NULL)")
                db.execute("INSERT INTO service_clock(id,floor) VALUES(1,?) "
                           "ON CONFLICT(id) DO UPDATE SET floor=excluded.floor", (state.floor,))
        if service_state(db) != state:
            raise SystemExit("restored database clock did not persist")


def _publish_rollback(snapshot: Path, target: Path) -> Path:
    # Keep the first snapshot's historical name. Never replace a prior
    # rollback point, including one selected as this restore's input.
    base = Path(f"{target}.pre-restore")
    for attempt in range(32):
        candidate = base if not attempt else Path(f"{base}-{secrets.token_hex(8)}")
        if not fits_sqlite_filename(candidate):
            candidate = target.with_name(f"cvt-{secrets.token_hex(12)}.pre-restore")
        if any(Path(f"{candidate}{suffix}").exists() for suffix in ("-wal", "-shm", "-journal")):
            continue
        try:
            os.link(snapshot, candidate)
            return candidate
        except FileExistsError:
            continue
    raise SystemExit("could not reserve a new rollback snapshot")


def _checkpoint_target(target: Path) -> None:
    # The service must be stopped. Make the old main file self-contained
    # before removing sidecars, even if publication is interrupted.
    db = sqlite3.connect(target.resolve().as_uri() + "?mode=rw", uri=True, timeout=1)
    try:
        db.execute("PRAGMA locking_mode=EXCLUSIVE")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN EXCLUSIVE")
        db.commit()
        busy, frames, written = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if busy or frames != written:
            raise SystemExit("restore target is busy; stop all database users and retry")
    except sqlite3.DatabaseError as error:
        raise SystemExit("cannot checkpoint restore target; stop all database users and retry") from error
    finally:
        db.close()


def restore(backup: Path, target: Path) -> None:
    if not backup.exists():
        raise SystemExit(f"backup missing: {backup}")
    target = prepare_target(target)
    with _restore_lock(target):
        _restore_locked(backup, target)


def _restore_locked(backup: Path, target: Path) -> None:
    for destination in (target, Path(f"{target}-wal"), Path(f"{target}-shm"), Path(f"{target}-journal")):
        if destination.resolve() == backup.resolve() or (destination.exists() and destination.samefile(backup)):
            raise SystemExit("backup and restore target must be different")
    _require_no_rollback_journal(target)
    descriptor, temporary = tempfile.mkstemp(prefix=".cvt-restore-", dir=target.parent)
    os.close(descriptor)
    temporary = Path(temporary)
    rollback_temporary = None
    resume_utc = None
    try:
        snapshot = snapshot_database(backup, temporary, label="backup")
        previous = snapshot
        if target.exists():
            # Read the clock from the exact committed view retained for rollback, including WAL.
            rollback_descriptor, rollback_name = tempfile.mkstemp(prefix=".cvt-rollback-", dir=target.parent)
            rollback_temporary = Path(rollback_name)
            os.close(rollback_descriptor)
            previous = snapshot_database(target, rollback_temporary, label="restore rollback snapshot")
        state = _restored_state(snapshot, previous)
        if state.service == "entries":
            # The service rejects requests through retired_until, inclusive.
            resume = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(seconds=state.retired_until + 1)
            resume_utc = resume.strftime("%Y-%m-%dT%H:%M:%SZ")
        _retire_snapshot_capabilities(temporary, state)
        # Service must be stopped. Only publish after all retirement commits.
        _require_no_rollback_journal(target)
        if rollback_temporary is not None:
            rollback = _publish_rollback(rollback_temporary, target)
            rollback_temporary.unlink()
            rollback_temporary = None
            print(f"rollback={display_path(rollback)}")
            _checkpoint_target(target)
        elif target.exists():
            raise SystemExit("restore target appeared during preparation; retry with the service stopped")
        _require_no_rollback_journal(target)
        for suffix in ("-wal", "-shm"):
            stale = Path(str(target) + suffix)
            if stale.exists():
                stale.unlink()
        _require_no_rollback_journal(target)
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
        if rollback_temporary is not None:
            rollback_temporary.unlink(missing_ok=True)
    if resume_utc is not None:
        print("contact_card_issuance_resumes_utc=" + resume_utc)
    print(f"restored={display_path(target)}; re-provision all routes before serving traffic")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup", type=Path, required=True)
    parser.add_argument("--target", type=Path, required=True)
    args = parser.parse_args()
    try:
        restore(args.backup, args.target)
    except OSError as error:
        raise SystemExit(f"restore file operation failed: {error}") from None


if __name__ == "__main__":
    main()
