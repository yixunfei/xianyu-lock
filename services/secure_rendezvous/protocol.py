"""Bounded HTTP/1.1 protocol for the rendezvous service."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

try:
    from .store import MAX_OFFER_BYTES, RendezvousError, RendezvousStore, _decode
except ImportError:  # Direct `python protocol.py`/`python server.py` execution.
    from store import MAX_OFFER_BYTES, RendezvousError, RendezvousStore, _decode

HEADER_LIMIT = 8192
BODY_LIMIT = MAX_OFFER_BYTES + 512
_HEADER_NAME = re.compile(rb"[a-z0-9!#$%&'*+.^_`|~-]+\Z")


@dataclass(frozen=True)
class Request:
    method: str
    path: str
    headers: dict[bytes, bytes]
    body: bytes


def parse_headers(raw: bytes) -> tuple[str, str, dict[bytes, bytes], int]:
    if len(raw) > HEADER_LIMIT:
        raise RendezvousError(431, "headers too large")
    lines = raw.split(b"\r\n")
    try:
        method, target, version = lines[0].decode("ascii").split(" ")
    except (ValueError, UnicodeError):
        raise RendezvousError(400, "malformed request") from None
    if version != "HTTP/1.1" or method not in ("GET", "POST", "PUT", "DELETE"):
        raise RendezvousError(405, "method not allowed")
    if not target.startswith("/") or "?" in target or "#" in target or "\\" in target:
        raise RendezvousError(400, "non-canonical target")
    headers: dict[bytes, bytes] = {}
    for line in lines[1:-2]:
        name, separator, value = line.partition(b":")
        name = name.lower()
        if not separator or not _HEADER_NAME.fullmatch(name) or name in headers:
            raise RendezvousError(400, "malformed header")
        if any(byte < 32 and byte != 9 or byte == 127 for byte in value):
            raise RendezvousError(400, "malformed header")
        headers[name] = value.strip()
    host = headers.get(b"host", b"")
    if not host or b" " in host or b"\t" in host or any(key in headers for key in (b"transfer-encoding", b"content-encoding", b"expect", b"upgrade")):
        raise RendezvousError(400, "unsupported request")
    raw_length = headers.get(b"content-length", b"0")
    if not re.fullmatch(rb"0|[1-9][0-9]{0,5}", raw_length):
        raise RendezvousError(400, "invalid body length")
    length = int(raw_length)
    if length > BODY_LIMIT:
        raise RendezvousError(413, "body too large")
    if method in ("GET", "DELETE") and length != 0:
        raise RendezvousError(400, "unexpected request body")
    return method, target, headers, length


async def read_request(reader) -> Request:
    import asyncio

    try:
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        method, path, headers, length = parse_headers(raw)
        body = await asyncio.wait_for(reader.readexactly(length), 15)
        return Request(method, path, headers, body)
    except (asyncio.LimitOverrunError, asyncio.IncompleteReadError):
        raise RendezvousError(400, "malformed request") from None
    except TimeoutError:
        raise RendezvousError(408, "request timeout") from None


def bearer(headers: dict[bytes, bytes]) -> str:
    value = headers.get(b"authorization", b"")
    if not value.startswith(b"Bearer "):
        raise RendezvousError(401, "missing authorization")
    try:
        token = value[7:].decode("ascii")
    except UnicodeDecodeError:
        raise RendezvousError(401, "invalid authorization") from None
    if not token or len(token) > 128:
        raise RendezvousError(401, "invalid authorization")
    return token


def _json(body: bytes) -> dict:
    if len(body) > 512:
        raise RendezvousError(413, "request metadata too large")
    try:
        value = json.loads(body.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise RendezvousError(400, "invalid JSON") from None
    if not isinstance(value, dict) or set(value) - {"ttl", "bindingDigest"}:
        raise RendezvousError(400, "unknown metadata")
    if "bindingDigest" not in value:
        raise RendezvousError(400, "binding digest required")
    try:
        value["bindingDigest"] = _decode(value["bindingDigest"], 32)
        if not any(value["bindingDigest"]):
            raise ValueError("zero binding digest")
    except (ValueError, TypeError):
        raise RendezvousError(400, "invalid binding digest") from None
    return value


def _content_type(headers: dict[bytes, bytes], expected: bytes) -> None:
    if headers.get(b"content-type", b"").lower() != expected:
        raise RendezvousError(415, "invalid content type")


def dispatch(store: RendezvousStore, request: Request) -> tuple[int, bytes, str]:
    if request.method == "GET" and request.path == "/v1/status":
        store.check_health()
        return 204, b"", "application/octet-stream"
    if request.method == "POST" and request.path == "/v1/rooms":
        _content_type(request.headers, b"application/json")
        metadata = _json(request.body)
        credentials = store.create(metadata["bindingDigest"], metadata.get("ttl", 120))
        body = json.dumps({
            "version": 1,
            "route": credentials.route,
            "creatorToken": credentials.creator_token,
            "peerToken": credentials.peer_token,
            "bindingDigest": credentials.binding_digest,
            "expires": credentials.expires,
        }, separators=(",", ":")).encode("ascii")
        return 201, body, "application/json"
    prefix = "/v1/rooms/"
    if not request.path.startswith(prefix):
        raise RendezvousError(404, "unknown endpoint")
    suffix = request.path[len(prefix):]
    if suffix.endswith("/offer"):
        route = suffix[:-6]
        token = bearer(request.headers)
        try:
            digest_text = request.headers.get(b"x-cvt-binding-digest", b"").decode("ascii")
            binding_digest = _decode(digest_text, 32)
            if not any(binding_digest):
                raise ValueError("zero binding digest")
        except (ValueError, TypeError):
            raise RendezvousError(400, "binding digest required") from None
        if request.method == "PUT":
            _content_type(request.headers, b"application/octet-stream")
            store.put(route, token, binding_digest, request.body)
            return 204, b"", "application/octet-stream"
        if request.method == "GET":
            offer = store.get(route, token, binding_digest)
            return (204, b"", "application/octet-stream") if offer is None else (200, offer, "application/octet-stream")
        raise RendezvousError(405, "method not allowed")
    route = suffix
    if request.method == "DELETE":
        store.delete(route, bearer(request.headers))
        return 204, b"", "application/octet-stream"
    raise RendezvousError(405, "method not allowed")


async def respond(writer, status: int, body: bytes, content_type: str,
                  *, retry_after: int | None = None) -> None:
    import asyncio

    reason = {200: "OK", 201: "Created", 204: "No Content"}.get(status, "Error")
    headers = [
        f"HTTP/1.1 {status} {reason}",
        f"content-length: {len(body)}",
        f"content-type: {content_type}",
        "cache-control: no-store",
        "connection: close",
        "x-content-type-options: nosniff",
    ]
    if retry_after is not None:
        headers.append(f"retry-after: {max(1, retry_after)}")
    writer.write(("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body)
    await asyncio.wait_for(writer.drain(), 10)
