"""Durable capability store for two-party rendezvous rooms.

The service never parses or authenticates an offer.  The native direct
endpoint signs the offer and the receiving endpoint performs the identity,
recipient and MLS-generation checks.  The store only provides a short-lived
two-slot capability with a separate token for each participant.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

MAX_TTL = 120
MAX_ROOMS = 1024
MAX_OFFER_BYTES = 4096
MAX_DATABASE_PAGES = 4096  # 16 MiB, including the bounded room envelopes.
ROUTE_BYTES = 16
TOKEN_BYTES = 32


class RendezvousError(Exception):
    """Expected store failure with an HTTP-friendly status."""

    def __init__(self, status: int, message: str = "rendezvous operation failed"):
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class RoomCredentials:
    route: str
    creator_token: str
    peer_token: str
    binding_digest: str
    expires: int


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _decode(value: str, size: int) -> bytes:
    if not isinstance(value, str) or len(value) > 128:
        raise ValueError("invalid capability")
    if not value or any(char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for char in value):
        raise ValueError("invalid capability")
    padding = "=" * ((4 - len(value) % 4) % 4)
    raw = base64.urlsafe_b64decode((value + padding).encode("ascii"))
    if len(raw) != size or _encode(raw) != value:
        raise ValueError("invalid capability")
    return raw


def _digest(value: bytes) -> bytes:
    return hashlib.sha256(b"cvt/rendezvous/v1/" + value).digest()


def _transactional(method):
    """Serialize state transitions on the shared SQLite connection."""
    def wrapped(self, *args, **kwargs):
        with self._lock:
            self._ensure_available()
            self._db.execute("BEGIN IMMEDIATE")
            rejection = None
            try:
                try:
                    self._advance_clock()
                    result = method(self, *args, **kwargs)
                except RendezvousError as error:
                    # Commit expiration/clock maintenance before reporting rejection.
                    rejection = error
                self._db.commit()
            except BaseException:
                if self._db.in_transaction:
                    try:
                        self._db.rollback()
                    except BaseException:
                        # Never let another request inherit an uncertain transaction.
                        self._failed = True
                        self._db.close()
                raise
            if rejection is not None:
                raise rejection
            return result
    return wrapped


class RendezvousStore:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._failed = False
        self._closed = False
        self._db = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False)
        try:
            with self._db:
                self._initialize()
        except BaseException:
            self._db.close()
            raise

    def _initialize(self) -> None:
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA busy_timeout=2000")
        self._db.execute("PRAGMA wal_autocheckpoint=256")
        self._db.execute("PRAGMA journal_size_limit=1048576")
        self._db.execute(f"PRAGMA max_page_count={MAX_DATABASE_PAGES}")
        self._db.execute("PRAGMA secure_delete=ON")
        self._db.execute("BEGIN IMMEDIATE")
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, 1) or (version == 0 and self._db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='rooms'").fetchone()):
            raise ValueError("Unsupported rendezvous schema; use a fresh deployment store")
        self._db.execute("""CREATE TABLE IF NOT EXISTS rooms(
                route_digest BLOB PRIMARY KEY,
                creator_token_digest BLOB NOT NULL UNIQUE,
                peer_token_digest BLOB NOT NULL UNIQUE,
                binding_digest BLOB NOT NULL DEFAULT (zeroblob(32)),
                expires INTEGER NOT NULL,
                creator_offer BLOB,
                peer_offer BLOB,
                creator_deleted INTEGER NOT NULL DEFAULT 0,
                peer_deleted INTEGER NOT NULL DEFAULT 0,
                creator_fetched INTEGER NOT NULL DEFAULT 0,
                peer_fetched INTEGER NOT NULL DEFAULT 0
            )""")
        self._db.execute("""CREATE TABLE IF NOT EXISTS allocation_state(
                id INTEGER PRIMARY KEY CHECK(id=1),
                generation BLOB NOT NULL CHECK(length(generation)=8),
                next_route INTEGER NOT NULL,
                clock_floor INTEGER NOT NULL
            )""")
        self._db.execute("INSERT OR IGNORE INTO allocation_state(id, generation, next_route, clock_floor) "
                         "VALUES(1,?,1,?)",
                         (secrets.token_bytes(8), int(time.time())))
        self._db.execute("PRAGMA user_version=1")

    def _advance_clock(self):
        floor = self._db.execute("SELECT clock_floor FROM allocation_state WHERE id=1").fetchone()[0]
        self._now = max(int(time.time()), floor)
        self._db.execute("UPDATE allocation_state SET clock_floor=? WHERE id=1", (self._now,))
        self._purge(self._now)

    def _next_route(self):
        generation, counter = self._db.execute(
            "SELECT generation,next_route FROM allocation_state WHERE id=1").fetchone()
        if counter >= (1 << 63) - 1:
            raise RendezvousError(503, "deployment generation retired")
        self._db.execute("UPDATE allocation_state SET next_route=next_route+1 WHERE id=1")
        return generation + counter.to_bytes(8, "big")

    def _ensure_available(self) -> None:
        if self._closed:
            raise RendezvousError(503)
        if not self._failed:
            return
        try:
            # A failed rollback must not reset the deployment generation.
            # Reopen the existing file only, without creating a new store.
            db = sqlite3.connect(self.path.resolve().as_uri() + "?mode=rw", uri=True,
                                 isolation_level=None, check_same_thread=False)
            try:
                if (db.execute("PRAGMA user_version").fetchone() != (1,) or
                        db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",) or
                        db.execute("SELECT length(generation) FROM allocation_state WHERE id=1").fetchone() != (8,)):
                    raise RendezvousError(503)
                db.execute("SELECT route_digest, expires FROM rooms LIMIT 0")
                self._db = db
                with db:
                    self._initialize()
            except BaseException:
                db.close()
                raise
        except (sqlite3.Error, OSError, ValueError):
            raise RendezvousError(503) from None
        self._failed = False

    def check_health(self) -> None:
        with self._lock:
            self._ensure_available()
            try:
                self._db.execute("SELECT expires FROM rooms LIMIT 1").fetchone()
            except sqlite3.Error:
                raise RendezvousError(503) from None

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._db.close()

    @_transactional
    def create(self, binding_digest: bytes, ttl: int = MAX_TTL) -> RoomCredentials:
        if not isinstance(binding_digest, bytes) or len(binding_digest) != 32 or not any(binding_digest):
            raise RendezvousError(400, "invalid binding digest")
        if type(ttl) is not int or ttl <= 0 or ttl > MAX_TTL:
            raise RendezvousError(400, "invalid lifetime")
        now = self._now
        self._purge(now)
        active = self._db.execute("SELECT COUNT(*) FROM rooms").fetchone()[0]
        if active >= MAX_ROOMS:
            raise RendezvousError(503, "rendezvous capacity exhausted")
        for _ in range(8):
            route = self._next_route()
            creator = secrets.token_bytes(TOKEN_BYTES)
            peer = secrets.token_bytes(TOKEN_BYTES)
            route_digest = _digest(route)
            try:
                self._db.execute(
                    "INSERT INTO rooms(route_digest, creator_token_digest, peer_token_digest, binding_digest, expires, "
                    "creator_offer, peer_offer, creator_deleted, peer_deleted, creator_fetched, peer_fetched) "
                    "VALUES(?,?,?,?,?,NULL,NULL,0,0,0,0)",
                    (route_digest, _digest(creator), _digest(peer), binding_digest, now + ttl),
                )
                return RoomCredentials(_encode(route), _encode(creator), _encode(peer), _encode(binding_digest), now + ttl)
            except sqlite3.IntegrityError:
                continue
        raise RendezvousError(503, "rendezvous allocation failed")

    @_transactional
    def put(self, route: str, token: str, binding_digest: bytes, offer: bytes) -> None:
        route_bytes, token_bytes = self._capabilities(route, token)
        if not isinstance(binding_digest, bytes) or len(binding_digest) != 32 or not any(binding_digest):
            raise RendezvousError(400, "invalid binding digest")
        if not isinstance(offer, bytes) or not offer or len(offer) > MAX_OFFER_BYTES:
            raise RendezvousError(413, "offer is outside the bounded envelope")
        now = self._now
        row = self._room(route_bytes, now)
        if not hmac.compare_digest(row[2], binding_digest):
            raise RendezvousError(403, "binding digest mismatch")
        digest = _digest(token_bytes)
        if hmac.compare_digest(row[0], digest):
            column = "creator_offer"
        elif hmac.compare_digest(row[1], digest):
            column = "peer_offer"
        else:
            raise RendezvousError(403, "invalid rendezvous token")
        deleted = "creator_deleted" if column == "creator_offer" else "peer_deleted"
        current = self._db.execute(
            f"SELECT {column}, {deleted} FROM rooms WHERE route_digest=?", (_digest(route_bytes),)
        ).fetchone()
        if current is None or current[1]:
            raise RendezvousError(410, "room participant is closed")
        if current[0] is not None:
            raise RendezvousError(409, "offer already published")
        self._db.execute(
            f"UPDATE rooms SET {column}=? WHERE route_digest=?", (offer, _digest(route_bytes))
        )

    @_transactional
    def get(self, route: str, token: str, binding_digest: bytes) -> bytes | None:
        route_bytes, token_bytes = self._capabilities(route, token)
        if not isinstance(binding_digest, bytes) or len(binding_digest) != 32 or not any(binding_digest):
            raise RendezvousError(400, "invalid binding digest")
        row = self._room(route_bytes, self._now)
        if not hmac.compare_digest(row[2], binding_digest):
            raise RendezvousError(403, "binding digest mismatch")
        digest = _digest(token_bytes)
        if hmac.compare_digest(row[0], digest):
            if row[5] or row[7]:
                raise RendezvousError(410, "room participant is closed")
            if row[4] is None:
                return None
            self._db.execute("UPDATE rooms SET creator_fetched=1 WHERE route_digest=?", (_digest(route_bytes),))
            return row[4]
        if hmac.compare_digest(row[1], digest):
            if row[6] or row[8]:
                raise RendezvousError(410, "room participant is closed")
            if row[3] is None:
                return None
            self._db.execute("UPDATE rooms SET peer_fetched=1 WHERE route_digest=?", (_digest(route_bytes),))
            return row[3]
        if row[6]:
            raise RendezvousError(410, "room participant is closed")
        raise RendezvousError(403, "invalid rendezvous token")

    @_transactional
    def delete(self, route: str, token: str) -> None:
        route_bytes, token_bytes = self._capabilities(route, token)
        row = self._room(route_bytes, self._now)
        digest = _digest(token_bytes)
        if not (hmac.compare_digest(row[0], digest) or hmac.compare_digest(row[1], digest)):
            raise RendezvousError(403, "invalid rendezvous token")
        # A cancellation is a room-wide terminal transition. Leaving the
        # other participant's capability live would permit stale candidates
        # to be published after the initiator has abandoned the exchange.
        self._burn(_digest(route_bytes), self._now)

    def _capabilities(self, route: str, token: str) -> tuple[bytes, bytes]:
        try:
            return _decode(route, ROUTE_BYTES), _decode(token, TOKEN_BYTES)
        except (ValueError, binascii.Error) as error:
            raise RendezvousError(404, "unknown rendezvous room") from error

    def _room(self, route: bytes, now: int) -> tuple:
        digest = _digest(route)
        row = self._db.execute(
            "SELECT creator_token_digest, peer_token_digest, binding_digest, creator_offer, peer_offer, creator_deleted, peer_deleted, creator_fetched, peer_fetched, expires FROM rooms WHERE route_digest=?",
            (digest,),
        ).fetchone()
        if row is None:
            raise RendezvousError(404, "unknown rendezvous room")
        if row[9] <= now:
            self._burn(digest, now)
            raise RendezvousError(410, "rendezvous room expired")
        return row

    def _burn(self, digest: bytes, now: int) -> None:
        self._db.execute("DELETE FROM rooms WHERE route_digest=?", (digest,))

    def _purge(self, now: int) -> None:
        self._db.execute("DELETE FROM rooms WHERE expires<=?", (now,))
