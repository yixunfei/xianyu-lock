"""Durable one-use ciphertext slots. The service never owns MLS keys."""

from __future__ import annotations

import base64
from contextlib import closing
import hashlib
import re
import secrets
import sqlite3
import time
import os
import tempfile
from pathlib import Path

MAX_OBJECT_BYTES = 768 * 1024
MAX_ROUTES = 4096
MAX_STORED_BYTES = 256 * 1024 * 1024
MAX_LIFETIME_SECONDS = 7 * 24 * 60 * 60
_ROUTE = re.compile(r"[A-Za-z0-9_-]{22}\Z")


def route_digest(route: str) -> bytes:
    if not _ROUTE.fullmatch(route):
        raise ValueError("Invalid route")
    decoded = base64.urlsafe_b64decode(route + "==")
    if not any(decoded) or base64.urlsafe_b64encode(decoded).decode().rstrip("=") != route:
        raise ValueError("Invalid route")
    return hashlib.sha256(b"cvt-ciphertext-route-v1\0" + decoded).digest()


def connect_store(path: Path, *, pragmas: tuple[str, ...] = (
    "journal_mode=WAL", "synchronous=FULL", "busy_timeout=2000",
)) -> sqlite3.Connection:
    """Transfer ownership to the caller only after configuration succeeds."""
    connection = sqlite3.connect(path, timeout=2, isolation_level=None)
    try:
        deadline = time.monotonic() + 2
        for pragma in pragmas:
            while True:
                try:
                    connection.execute(f"PRAGMA {pragma}")
                    break
                except sqlite3.OperationalError as error:
                    # WAL negotiation can return BUSY immediately on first open.
                    if (pragma.lower() != "journal_mode=wal" or
                            getattr(error, "sqlite_errorcode", None) != sqlite3.SQLITE_BUSY or
                            time.monotonic() >= deadline):
                        raise
                    time.sleep(0.01)
        return connection
    except BaseException:
        connection.close()
        raise


def install_clock(connection: sqlite3.Connection) -> None:
    connection.execute("CREATE TABLE IF NOT EXISTS service_clock "
                       "(id INTEGER PRIMARY KEY CHECK(id=1), floor INTEGER NOT NULL)")
    connection.execute("INSERT OR IGNORE INTO service_clock(id, floor) VALUES (1,0)")


def effective_time(connection: sqlite3.Connection, wall_time: int) -> int:
    connection.execute("UPDATE service_clock SET floor=? WHERE id=1 AND floor<?", (wall_time, wall_time))
    return connection.execute("SELECT floor FROM service_clock WHERE id=1").fetchone()[0]


class CiphertextStore:
    """Each call owns its connection; BEGIN IMMEDIATE serializes quota and CAS.

    Retired/expired rows are deliberately retained: neither DELETE nor expiry
    makes a capability writable again. Provisioning is local administration.
    """

    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1):
                raise ValueError("Unsupported ciphertext store schema")
            if version == 0:
                connection.execute("""
                    CREATE TABLE slots (
                        route BLOB PRIMARY KEY CHECK(length(route) = 32),
                        size INTEGER NOT NULL CHECK(size BETWEEN 1 AND 786432),
                        expires INTEGER NOT NULL,
                        state INTEGER NOT NULL CHECK(state IN (0, 1, 2)),
                        body BLOB,
                        CHECK((state = 1 AND length(body) = size) OR
                              (state IN (0, 2) AND body IS NULL))
                    )
                """)
                connection.execute("PRAGMA user_version = 1")

            install_clock(connection)
            connection.execute("CREATE INDEX IF NOT EXISTS slots_active ON slots(expires, size) WHERE state != 2")
            connection.execute("CREATE INDEX IF NOT EXISTS slots_bodies ON slots(expires, size) "
                               "WHERE state = 1 AND body IS NOT NULL")

    def _connect(self) -> sqlite3.Connection:
        return connect_store(self.path)

    @staticmethod
    def _retire_expired(connection: sqlite3.Connection, now: int, limit: int) -> int:
        # Compatible v1 snapshots may omit the implicit rowid or shadow it with a column.
        return connection.execute(
            "UPDATE slots SET state = 2, body = NULL WHERE state != 2 AND expires <= ? AND route IN "
            "(SELECT route FROM slots WHERE state != 2 AND expires <= ? ORDER BY expires LIMIT ?)",
            (now, now, limit),
        ).rowcount

    def sweep_expired(self, *, budget_seconds: float = 0.1) -> bool:
        """Return true if another pass is needed. Yield the write lock between batches."""
        deadline = time.monotonic() + budget_seconds
        batch = 32
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA busy_timeout=50")
            while True:
                with connection:
                    connection.execute("BEGIN IMMEDIATE")
                    now = effective_time(connection, int(time.time()))
                    retired = self._retire_expired(connection, now, batch)
                if retired < batch:
                    return False
                if time.monotonic() >= deadline:
                    return True

    def provision(self, size: int, lifetime: int) -> str:
        return self.provision_batch([size], lifetime)[0]

    def provision_fixed(self, route: str, size: int, lifetime: int) -> str:
        """Reserve a caller-supplied canonical route exactly once.

        Public contact-card entries derive their route from the signed card,
        so a random route cannot be advertised in the card.  Provisioning is
        still an offline administrative operation and keeps the same exact
        length, quota, expiry and non-revival guarantees as random slots.
        """
        if (type(route) is not str or type(size) is not int or
                type(lifetime) is not int or not 1 <= size <= MAX_OBJECT_BYTES
                or not 1 <= lifetime <= MAX_LIFETIME_SECONDS):
            raise ValueError("Invalid route, size or lifetime")
        digest = route_digest(route)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            now = effective_time(connection, int(time.time()))
            self._retire_expired(connection, now, 256)
            count, reserved = connection.execute(
                "SELECT count(*), coalesce(sum(size), 0) FROM slots WHERE state != 2 AND expires > ?", (now,)
            ).fetchone()
            if count >= MAX_ROUTES or reserved + size > MAX_STORED_BYTES:
                raise ValueError("Ciphertext store capacity exhausted")
            try:
                connection.execute(
                    "INSERT INTO slots(route, size, expires, state, body) VALUES (?, ?, ?, 0, NULL)",
                    (digest, size, now + lifetime),
                )
            except sqlite3.IntegrityError:
                raise ValueError("Route is already provisioned") from None
            connection.commit()
        finally:
            connection.close()
        return route

    def provision_batch(self, sizes: list[int], lifetime: int) -> list[str]:
        """Reserve all one-use slots atomically, or reserve none on any failure."""
        if (not sizes or len(sizes) > MAX_ROUTES
                or any(type(size) is not int or not 1 <= size <= MAX_OBJECT_BYTES for size in sizes)
                or type(lifetime) is not int or not 1 <= lifetime <= MAX_LIFETIME_SECONDS):
            raise ValueError("Invalid size or lifetime")
        routes = [base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip("=")
                  for _ in sizes]
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            # Expiry releases byte reservations even when nobody GETs a route.
            # Tombstones remain; a retired capability can never become writable.
            now = effective_time(connection, int(time.time()))
            self._retire_expired(connection, now, 256)
            count, reserved = connection.execute(
                "SELECT count(*), coalesce(sum(size), 0) FROM slots WHERE state != 2 AND expires > ?", (now,)
            ).fetchone()
            if count + len(sizes) > MAX_ROUTES or reserved + sum(sizes) > MAX_STORED_BYTES:
                raise ValueError("Ciphertext store capacity exhausted")
            connection.executemany(
                "INSERT INTO slots(route, size, expires, state, body) VALUES (?, ?, ?, 0, NULL)",
                [(route_digest(route), size, now + lifetime) for route, size in zip(routes, sizes)],
            )
            connection.commit()
        finally:
            connection.close()
        return routes

    def release_unpublished(self, routes: list[str]) -> None:
        # Only used for a newly committed allocation whose private descriptor
        # could not be published. Never revive a used or retired capability.
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.executemany("DELETE FROM slots WHERE route = ? AND state = 0",
                                   [(route_digest(route),) for route in routes])

    def transact(self, method: str, route: str, body: bytes = b"") -> tuple[int, bytes]:
        digest = route_digest(route)
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            now = effective_time(connection, int(time.time()))
            row = connection.execute(
                "SELECT size, expires, state, body FROM slots WHERE route = ?", (digest,)
            ).fetchone()
            if row is None:
                return 404, b""
            size, expires, state, stored = row
            if expires <= now or state == 2:
                connection.execute("UPDATE slots SET state = 2, body = NULL WHERE route = ?", (digest,))
                return 410, b""
            if method == "GET":
                return (200, stored) if state == 1 else (404, b"")
            if method == "DELETE":
                connection.execute("UPDATE slots SET state = 2, body = NULL WHERE route = ?", (digest,))
                return 204, b""
            if method != "PUT":
                return 405, b""
            if state != 0:
                return 412, b""
            if len(body) != size:
                return 400, b""
            connection.execute("UPDATE slots SET state = 1, body = ? WHERE route = ?", (body, digest))
            return 201, b""


def write_private(path: Path, contents: str) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="ascii") as stream:
        stream.write(contents)
        stream.flush()
        os.fsync(stream.fileno())


def publish_allocation(store: CiphertextStore, routes: list[str], target: Path,
                       render, *, replace_bootstrap=False) -> None:
    published = False
    try:
        with tempfile.TemporaryDirectory(dir=target.parent, prefix=".provision-") as directory:
            staged = Path(directory) / "descriptor"
            write_private(staged, render())
            if replace_bootstrap:
                os.replace(staged, target)
            else:
                os.link(staged, target)
            published = True
    finally:
        if not published:
            store.release_unpublished(routes)
