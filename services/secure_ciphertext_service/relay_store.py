"""Short-lived, direction-scoped relay grants; never an MLS trust authority."""

from __future__ import annotations

import base64
from contextlib import closing
import hashlib
import hmac
import re
import secrets
import sqlite3
import time
from pathlib import Path

from store import MAX_OBJECT_BYTES, connect_store, effective_time, install_clock, route_digest

MAX_LIFETIME = 600
MAX_GRANTS = 4096
MAX_RESERVED_BYTES = 64 * 1024 * 1024


def canonical(value: str, size: int) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("Invalid relay credential")
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError:
        raise ValueError("Invalid relay credential") from None
    if (len(decoded) != size or not any(decoded) or
            base64.urlsafe_b64encode(decoded).decode().rstrip("=") != value):
        raise ValueError("Invalid relay credential")
    return decoded


def _random(size: int) -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(size)).decode().rstrip("=")


def _token_digest(token: str) -> bytes:
    return hashlib.sha256(b"cvt-relay-token-v1\0" + canonical(token, 32)).digest()


def parse_authorization(headers: dict[bytes, bytes]) -> tuple[str, str, str]:
    try:
        bearer = headers.get(b"authorization", b"").decode("ascii")
        if not bearer.startswith("Bearer "):
            raise ValueError("Missing relay authorization")
        token = bearer[7:]
        binding = headers.get(b"x-cvt-binding-digest", b"").decode("ascii")
        generation = headers.get(b"x-cvt-generation", b"").decode("ascii")
        canonical(token, 32)
        canonical(binding, 32)
        canonical(generation, 16)
        return token, binding, generation
    except (ValueError, UnicodeError):
        raise ValueError("Invalid relay authorization") from None


class RelayStore:
    """Separate schema preserves existing mailbox data and route semantics.

    Tokens are hashed at rest. Revoked/expired tombstones remain across restarts.
    Both peers may revoke; only the sender may PUT and the recipient may GET.
    Binding digests are opaque metadata supplied by an offline administrator;
    clients must independently match them to their current native admission.
    """

    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1):
                raise ValueError("Unsupported relay schema")
            if version == 0:
                connection.execute("""
                    CREATE TABLE grants (
                        route BLOB PRIMARY KEY CHECK(length(route) = 32),
                        sender BLOB NOT NULL CHECK(length(sender) = 32),
                        recipient BLOB NOT NULL CHECK(length(recipient) = 32),
                        sender_binding BLOB NOT NULL CHECK(length(sender_binding) = 32),
                        recipient_binding BLOB NOT NULL CHECK(length(recipient_binding) = 32),
                        generation BLOB NOT NULL CHECK(length(generation) = 16),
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
            connection.execute("CREATE INDEX IF NOT EXISTS grants_active ON grants(expires, size) WHERE state != 2")

    def _connect(self) -> sqlite3.Connection:
        return connect_store(self.path)

    def provision(self, *, sender_binding: str, recipient_binding: str,
                  generation: str, size: int, lifetime: int) -> tuple[dict, dict]:
        sender_scope = canonical(sender_binding, 32)
        recipient_scope = canonical(recipient_binding, 32)
        generation_bytes = canonical(generation, 16)
        if (type(size) is not int or not 1 <= size <= MAX_OBJECT_BYTES or
                type(lifetime) is not int or not 1 <= lifetime <= MAX_LIFETIME):
            raise ValueError("Invalid relay size or lifetime")
        route, sender, recipient = _random(16), _random(32), _random(32)
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            now = effective_time(connection, int(time.time()))
            expires = now + lifetime
            connection.execute(
                "UPDATE grants SET state = 2, body = NULL WHERE route IN (SELECT route FROM grants WHERE state != 2 AND expires <= ? ORDER BY expires LIMIT 256)", (now,))
            count, reserved = connection.execute(
                "SELECT count(*), coalesce(sum(size), 0) FROM grants WHERE state != 2 AND expires > ?", (now,)
            ).fetchone()
            if count >= MAX_GRANTS or reserved + size > MAX_RESERVED_BYTES:
                raise ValueError("Relay capacity exhausted")
            connection.execute(
                "INSERT INTO grants(route, sender, recipient, sender_binding, recipient_binding, "
                "generation, size, expires, state, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, NULL)",
                (route_digest(route), _token_digest(sender), _token_digest(recipient),
                 sender_scope, recipient_scope, generation_bytes, size, expires))
            connection.commit()
        common = {"version": 1, "type": "cvt-relay-authorization", "route": route,
                  "generation": generation, "objectBytes": size, "expiresAt": expires}
        return (dict(common, permission="send", token=sender, bindingDigest=sender_binding),
                dict(common, permission="receive", token=recipient, bindingDigest=recipient_binding))

    def release_unpublished(self, grant: dict) -> None:
        with closing(self._connect()) as connection, connection:
            connection.execute("DELETE FROM grants WHERE route=? AND sender=? AND state=0",
                               (route_digest(grant["route"]), _token_digest(grant["token"])))

    def transact(self, method: str, route: str, token: str, binding: str,
                 generation: str, body: bytes = b"") -> tuple[int, bytes]:
        route_hash = route_digest(route)
        token_hash = _token_digest(token)
        binding_bytes = canonical(binding, 32)
        generation_bytes = canonical(generation, 16)
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            now = effective_time(connection, int(time.time()))
            row = connection.execute(
                "SELECT sender, recipient, sender_binding, recipient_binding, generation, size, expires, state, body FROM grants WHERE route = ?",
                (route_hash,)).fetchone()
            if row is None:
                return 403, b""
            sender, recipient, sender_scope, recipient_scope, expected_generation, size, expires, state, stored = row
            is_sender = hmac.compare_digest(token_hash, sender)
            is_recipient = hmac.compare_digest(token_hash, recipient)
            expected_scope = sender_scope if is_sender else recipient_scope
            if (not (is_sender or is_recipient) or
                    not hmac.compare_digest(binding_bytes, expected_scope) or
                    not hmac.compare_digest(generation_bytes, expected_generation)):
                return 403, b""
            if method == "DELETE":
                connection.execute("UPDATE grants SET state = 2, body = NULL WHERE route = ?", (route_hash,))
                return 204, b""
            if expires <= now or state == 2:
                connection.execute("UPDATE grants SET state = 2, body = NULL WHERE route = ?", (route_hash,))
                return 410, b""
            if method == "GET":
                if not is_recipient:
                    return 403, b""
                return (200, stored) if state == 1 else (404, b"")
            if method == "HEAD":
                return 204, b""
            if method != "PUT" or not is_sender:
                return 403, b""
            if state != 0:
                return 412, b""
            if len(body) != size:
                return 400, b""
            connection.execute("UPDATE grants SET state = 1, body = ? WHERE route = ?", (body, route_hash))
            return 201, b""
