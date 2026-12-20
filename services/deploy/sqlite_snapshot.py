"""Shared SQLite snapshot and path handling for the service maintenance commands."""

from __future__ import annotations

import os
import sqlite3
import stat
import sys
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path


# The four independent service stores all use user_version 1. Older v1
# mailboxes and relays acquire service_clock when the service opens them.
_COLUMNS = {
    "slots": "route size expires state body",
    "grants": "route sender recipient sender_binding recipient_binding generation size expires state body",
    "service_clock": "id floor",
    "entries": "route owner expires state body",
    "metadata": "id work_key clock_floor retired_until",
    "rooms": ("route_digest creator_token_digest peer_token_digest binding_digest expires creator_offer "
              "peer_offer creator_deleted peer_deleted creator_fetched peer_fetched"),
    "allocation_state": "id generation next_route clock_floor",
}
_SERVICE_TABLES = ({"slots"}, {"grants"}, {"entries", "metadata"}, {"rooms", "allocation_state"})
_PRIMARY_KEYS = {
    "slots": ("route",), "grants": ("route",), "entries": ("expires", "route"), "rooms": ("route_digest",),
    "service_clock": ("id",), "metadata": ("id",), "allocation_state": ("id",),
}
_INTEGER_COLUMNS = {
    "id", "size", "expires", "state", "floor", "clock_floor", "retired_until", "next_route",
    "creator_deleted", "peer_deleted", "creator_fetched", "peer_fetched",
}
# Leave room for each v1 service's longest lifetime in a four-digit UTC year.
_MAX_UTC_SECOND = 253402300799  # 9999-12-31T23:59:59Z
CARD_LIFETIME = 86400
_CLOCKS = {
    "slots": ("service_clock", "floor", 7 * 86400),
    "grants": ("service_clock", "floor", 600),
    "rooms": ("allocation_state", "clock_floor", 120),
    "entries": ("metadata", "clock_floor", CARD_LIFETIME + 1),  # Last blocked second is inclusive.
}
_BUSY_SECONDS = 2.0


def fits_sqlite_filename(path: Path) -> bool:
    """Allow the longest SQLite sidecar suffix on the same filesystem."""
    name = path.name + "-journal"
    if os.name == "nt":
        return len(name.encode("utf-16-le", errors="surrogatepass")) // 2 <= 255
    limit = os.pathconf(path.parent, "PC_NAME_MAX")
    return limit == -1 or len(os.fsencode(name)) <= limit


def prepare_target(target: Path) -> Path:
    # Win32 can strip a trailing dot or space from the main name but keep
    # it inside the derived journal and lock names. Reject before any writes.
    if os.name == "nt" and os.path.isreserved(target):
        raise SystemExit("ambiguous or reserved Windows target path; avoid trailing dots and spaces")
    if os.name == "nt":
        # Expand existing 8.3 names before deriving locks, sidecars and rollback
        # names. Replacing the alias itself would rename the database. Do not
        # redirect a replacement through a final symbolic link.
        try:
            entry = target.lstat()
        except FileNotFoundError:
            pass  # A new file has no short alias.
        else:
            if stat.S_ISREG(entry.st_mode):
                target = target.resolve(strict=True)
    target.parent.mkdir(parents=True, exist_ok=True)
    if not fits_sqlite_filename(target):
        raise SystemExit("target filename is too long for SQLite sidecars")
    return target


def display_path(path: Path) -> str:
    """Escape only characters the output stream cannot represent."""
    text = str(path)
    encoding = getattr(sys.stdout, "encoding", None)
    if not encoding:
        return text
    return text.encode(encoding, errors="backslashreplace").decode(encoding)


@dataclass(frozen=True)
class StoreState:
    service: str
    floor: int
    retired_until: int = 0

    def __post_init__(self):
        horizon = _CLOCKS[self.service][2]
        if type(self.floor) is not int or not 0 <= self.floor <= _MAX_UTC_SECOND - horizon:
            raise SystemExit("invalid service database clock")
        if type(self.retired_until) is not int or not 0 <= self.retired_until < _MAX_UTC_SECOND:
            raise SystemExit("invalid contact card retirement clock")


def _preserves_integer(declaration: str, *, strict: bool) -> bool:
    # SQLite affinity precedence matters, e.g. INT wins over CHAR. NUMERIC
    # and untyped columns also preserve integers bound by the service.
    kind = declaration.upper()
    if strict:
        return kind in {"INT", "INTEGER", "ANY"}
    if "INT" in kind:
        return True
    if any(marker in kind for marker in ("CHAR", "CLOB", "TEXT")):
        return False
    return "BLOB" in kind or not any(marker in kind for marker in ("REAL", "FLOA", "DOUB"))


def _check_columns(db: sqlite3.Connection, table: str) -> None:
    # table_info includes ordinary writable columns, not generated columns.
    columns = {row[1]: row for row in db.execute(f"PRAGMA table_info({table})")}
    expected = set(_COLUMNS[table].split())
    if not expected.issubset(columns):
        raise SystemExit("incomplete service database schema")
    keys = sorted((row[5], name) for name, row in columns.items() if row[5])
    if tuple(name for _, name in keys) != _PRIMARY_KEYS[table]:
        raise SystemExit("incompatible service database schema: primary key")
    numeric = expected & _INTEGER_COLUMNS
    info = db.execute(f"PRAGMA table_list({table})").fetchone()
    strict = bool(info and info[5])
    for name in numeric:
        if not _preserves_integer(columns[name][2], strict=strict):
            raise SystemExit(f"incompatible service database schema: {table}.{name} must preserve integers")
    if strict:
        # All remaining v1 fields are bound as bytes (including digests and keys).
        for name in expected - numeric:
            if columns[name][2].upper() not in {"BLOB", "ANY"}:
                raise SystemExit(f"incompatible service database schema: {table}.{name} must accept bytes")
    # Check existing values too. Clock bounds and types are checked in StoreState.
    checks = [f"typeof({name}) != 'integer'" for name in numeric - {"floor", "clock_floor", "retired_until"}]
    if checks and db.execute(f"SELECT 1 FROM {table} WHERE {' OR '.join(checks)} LIMIT 1").fetchone():
        raise SystemExit(f"invalid service database integer in {table}")
    for name, (_, _, _, not_null, default, _) in columns.items():
        if name in expected and name in {"body", "creator_offer", "peer_offer"} and not_null:
            raise SystemExit("incompatible service database schema: nullable field required")
        # Only extension columns are omitted on insert.
        if name not in expected:
            if not_null and (default is None or default.strip("() \t\r\n").upper() == "NULL"):
                raise SystemExit("incompatible service database schema: required column without default")


def service_state(db: sqlite3.Connection) -> StoreState:
    version = db.execute("PRAGMA user_version").fetchone()[0]
    tables = frozenset(
        row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT GLOB 'sqlite_*'"
        )
    )
    required = tables - {"service_clock"} if tables & {"slots", "grants"} else tables
    if version != 1 or required not in _SERVICE_TABLES:
        raise SystemExit("missing or unsupported service database schema")
    # Only an unused name permits the legacy service to install its clock.
    if required & {"slots", "grants"} and "service_clock" not in tables:
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='service_clock' COLLATE NOCASE "
                      "AND type IN ('view','index')").fetchone():
            raise SystemExit("incompatible service database schema: service_clock name in use")
    for table in tables:
        _check_columns(db, table)
    service, = required & _CLOCKS.keys()
    table, column, _ = _CLOCKS[service]
    if table not in tables:
        return StoreState(service, 0)  # Legacy mailbox/relay without service_clock.
    fields = "clock_floor, retired_until" if table == "metadata" else column
    row = db.execute(f"SELECT {fields} FROM {table} WHERE id=1").fetchone()
    if row is None:
        if table == "service_clock":
            return StoreState(service, 0)
        raise SystemExit("missing service database initialization state")
    return StoreState(service, *row)


def snapshot_database(source: Path, destination: Path, *, label: str) -> StoreState:
    """Copy a committed view including WAL. The caller owns the private destination."""
    busy_since = None

    def progress(status: int, remaining: int, total: int) -> None:
        nonlocal busy_since
        if status not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            busy_since = None
            return
        now = time.monotonic()
        if busy_since is None:
            busy_since = now
        elif now - busy_since >= _BUSY_SECONDS:
            raise SystemExit(f"{label} database is busy; release the lock and retry")

    try:
        uri = source.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=0.1)) as origin:
            with closing(sqlite3.connect(destination)) as snapshot:
                origin.backup(snapshot, pages=256, progress=progress, sleep=0.05)
                if snapshot.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                    raise SystemExit(f"{label} integrity check failed")
                return service_state(snapshot)
    except sqlite3.DatabaseError as error:
        code = getattr(error, "sqlite_errorcode", 0) & 0xff
        if code in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB):
            raise SystemExit(f"{label} integrity check failed") from None
        detail = getattr(error, "sqlite_errorname", "SQLite error")
        if code in (sqlite3.SQLITE_IOERR, sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_FULL,
                    sqlite3.SQLITE_READONLY, sqlite3.SQLITE_PERM):
            raise SystemExit(f"{label} file access failed ({detail}); check paths, permissions and disk space") from None
        raise SystemExit(f"{label} snapshot failed ({detail})") from None
