"""Expiring anonymous routes with work admission and bounded durable storage.

The full public address includes its immutable expiry. A retired address is
never reallocated, even after its tombstone is collected or the service restarts.
"""
import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from contextlib import closing
from pathlib import Path

import online_card_work
from store import route_digest

MAX_ENTRIES = 4096
MAX_BYTES = 256 * 1024
MAX_RESERVED = 64 * 1024 * 1024
MAX_LIFETIME = 86400
MAX_DATABASE_PAGES = 24576  # 96 MiB with the fixed 4096-byte page size.


def token_digest(token):
    if not isinstance(token, str) or len(token) != 43:
        raise ValueError("Invalid receiver capability")
    raw = base64.b64decode(token + "=", altchars=b"-_", validate=True)
    if len(raw) != 32 or not any(raw) or base64.urlsafe_b64encode(raw).decode().rstrip("=") != token:
        raise ValueError("Invalid receiver capability")
    return hashlib.sha256(b"cvt-online-receiver-v1\0" + raw).digest()


def parse_address(address):
    expiry, separator, route = address.partition("/")
    if (not separator or not expiry.isascii() or not expiry.isdigit() or
            len(expiry) > 12 or str(int(expiry)) != expiry):
        raise ValueError("Invalid expiring public address")
    return int(expiry), route_digest(route)


class OnlineCardStore:
    def __init__(self, path: Path):
        self.path = path
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1):
                raise ValueError("Unsupported online card schema; use a fresh deployment store")
            if version == 0:
                db.execute("""CREATE TABLE entries (
                        route BLOB NOT NULL CHECK(length(route)=32),
                        owner BLOB NOT NULL CHECK(length(owner)=32),
                        expires INTEGER NOT NULL,
                        state INTEGER NOT NULL CHECK(state IN (0,1,2)),
                        body BLOB,
                        PRIMARY KEY(expires,route),
                        CHECK((state=1 AND length(body) BETWEEN 1 AND 262144)
                              OR (state IN (0,2) AND body IS NULL))
                    )""")
                db.execute("""CREATE TABLE metadata (id INTEGER PRIMARY KEY CHECK(id=1),
                               work_key BLOB NOT NULL CHECK(length(work_key)=32),
                               clock_floor INTEGER NOT NULL, retired_until INTEGER NOT NULL)""")
                db.execute("INSERT INTO metadata VALUES(1,?,?,0)", (secrets.token_bytes(32), int(time.time())))
                db.execute("PRAGMA user_version=1")

    def connect(self):
        db = sqlite3.connect(self.path, isolation_level=None, timeout=2)
        db.execute("PRAGMA page_size=4096")
        db.execute(f"PRAGMA max_page_count={MAX_DATABASE_PAGES}")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA wal_autocheckpoint=256")
        db.execute("PRAGMA journal_size_limit=1048576")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA secure_delete=ON")
        return db

    def _maintain(self, db):
        key, floor = db.execute("SELECT work_key,clock_floor FROM metadata WHERE id=1").fetchone()
        now = max(int(time.time()), floor)
        db.execute("UPDATE metadata SET clock_floor=? WHERE id=1", (now,))
        db.execute("DELETE FROM entries WHERE expires<=?", (now,))
        return key, now

    @staticmethod
    def _metadata(body, now, *, proof):
        value = json.loads(body)
        fields = {"routes", "expires", "challenge", "nonce"} if proof else {"routes", "expires"}
        if not isinstance(value, dict) or set(value) != fields:
            raise ValueError()
        routes, expires = value["routes"], value["expires"]
        if (not isinstance(routes, list) or not 1 <= len(routes) <= 8 or
                type(expires) is not int or not now < expires <= now + MAX_LIFETIME):
            raise ValueError()
        digests = [route_digest(route) for route in routes]
        if len(set(digests)) != len(digests):
            raise ValueError()
        return value, digests

    def challenge(self, body, token):
        owner = token_digest(token)
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            key, now = self._maintain(db)
            if now <= db.execute("SELECT retired_until FROM metadata WHERE id=1").fetchone()[0]:
                return 503, b""
            try:
                value, _ = self._metadata(body, now, proof=False)
            except (ValueError, TypeError, KeyError, UnicodeError):
                return 400, b""
            return 200, online_card_work.issue(key, owner, value["routes"], value["expires"], now)

    def provision(self, body: bytes, token: str):
        owner = token_digest(token)
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            key, now = self._maintain(db)
            if now <= db.execute("SELECT retired_until FROM metadata WHERE id=1").fetchone()[0]:
                return 503, b""
            try:
                value, digests = self._metadata(body, now, proof=True)
            except (ValueError, TypeError, KeyError, UnicodeError):
                return 400, b""
            expires = value["expires"]
            if not online_card_work.verify(key, owner, value["routes"], expires, now,
                                           value["challenge"], value["nonce"]):
                return 403, b""
            missing = []
            for route in digests:
                row = db.execute("SELECT owner FROM entries WHERE route=? AND expires=?", (route, expires)).fetchone()
                if row is None:
                    missing.append(route)
                elif not hmac.compare_digest(row[0], owner):
                    return 409, b""
            total, active = db.execute("SELECT count(*),coalesce(sum(state!=2),0) FROM entries").fetchone()
            if total + len(missing) > MAX_ENTRIES or (active + len(missing)) * MAX_BYTES > MAX_RESERVED:
                return 429, b""
            db.executemany("INSERT INTO entries VALUES(?,?,?,0,NULL)",
                           [(route, owner, expires) for route in missing])
        return 204, b""

    def transact(self, method, address, token, body):
        expires, digest = parse_address(address)
        owner = token_digest(token) if method in ("GET", "DELETE") else None
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            _, now = self._maintain(db)
            if expires <= now:
                return 410, b""
            row = db.execute("SELECT owner,state,body FROM entries WHERE route=? AND expires=?", (digest, expires)).fetchone()
            if row is None:
                return 404, b""
            if owner is not None and not hmac.compare_digest(owner, row[0]):
                return 403, b""
            if row[1] == 2:
                return 410, b""
            if method == "GET":
                return (200, row[2]) if row[1] == 1 else (204, b"")
            if method == "DELETE":
                db.execute("UPDATE entries SET state=2,body=NULL WHERE route=? AND expires=?", (digest, expires))
                return 204, b""
            if method != "PUT" or not 0 < len(body) <= MAX_BYTES:
                return 400, b""
            if row[1] != 0:
                return 412, b""
            db.execute("UPDATE entries SET state=1,body=? WHERE route=? AND expires=?", (body, digest, expires))
        return 201, b""
