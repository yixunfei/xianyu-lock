"""Strict, bounded HTTP/1.1 surface, one request per TLS connection."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass

from store import MAX_OBJECT_BYTES, route_digest
from relay_store import parse_authorization
from online_card_protocol import parse_online_headers

HEADER_LIMIT = 8192
HEADER_TIMEOUT = 5
BODY_TIMEOUT = 15
WRITE_TIMEOUT = 10
_HEADER_NAME = re.compile(rb"[a-z0-9!#$%&'*+.^_`|~-]+\Z")


class RequestError(Exception):
    def __init__(self, status: int):
        self.status = status


@dataclass(frozen=True)
class Request:
    method: str
    route: str | None
    body: bytes
    relay_authorization: tuple[str, str, str] | None = None
    online_operation: tuple[str, str] | None = None


def parse_headers(raw: bytes) -> tuple[str, str | None, int]:
    return _parse_headers(raw)[:3]


def _parse_headers(raw: bytes):
    if len(raw) > HEADER_LIMIT:
        raise RequestError(431)
    lines = raw.split(b"\r\n")
    try:
        method, target, version = lines[0].decode("ascii").split(" ")
    except (ValueError, UnicodeError):
        raise RequestError(400) from None
    if version != "HTTP/1.1" or method not in ("GET", "PUT", "DELETE", "HEAD", "POST"):
        raise RequestError(405)
    headers: dict[bytes, bytes] = {}
    for line in lines[1:-2]:
        name, separator, value = line.partition(b":")
        name = name.lower()
        if not separator or not _HEADER_NAME.fullmatch(name) or name in headers:
            raise RequestError(400)
        if any(byte < 32 and byte != 9 or byte == 127 for byte in value):
            raise RequestError(400)
        headers[name] = value.strip()
    host = headers.get(b"host", b"")
    if not host or b" " in host or b"\t" in host:
        raise RequestError(400)
    if any(name in headers for name in (b"transfer-encoding", b"content-encoding", b"expect", b"upgrade")):
        raise RequestError(400)
    length = headers.get(b"content-length", b"0")
    if not re.fullmatch(rb"0|[1-9][0-9]{0,6}", length):
        raise RequestError(400)
    count = int(length)
    if count > MAX_OBJECT_BYTES:
        raise RequestError(413)
    if target.startswith("/public-card/v1/"):
        return parse_online_headers(method, target, headers, count)
    if method == "POST":
        raise RequestError(405)
    if method != "PUT" and count != 0:
        raise RequestError(400)
    if target in ("/v1/status", "/relay/v1/status") and method == "GET":
        return method, None, 0, None, None
    relay = target.startswith("/relay/v1/objects/")
    if method == "HEAD" and not relay:
        raise RequestError(405)
    prefix = "/relay/v1/objects/" if relay else "/v1/objects/"
    if not target.startswith(prefix):
        raise RequestError(404)
    route = target[len(prefix):]
    try:
        route_digest(route)
    except ValueError:
        raise RequestError(404) from None
    if method == "PUT" and (
        headers.get(b"if-none-match") != b"*"
        or headers.get(b"content-type", b"").lower() != b"application/octet-stream"
        or count == 0
    ):
        raise RequestError(400)
    try:
        authorization = parse_authorization(headers) if relay else None
    except ValueError:
        raise RequestError(403) from None
    return method, route, count, authorization, None


async def read_request(reader: asyncio.StreamReader) -> Request:
    try:
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEADER_TIMEOUT)
        method, route, count, authorization, online = _parse_headers(raw)
        body = await asyncio.wait_for(reader.readexactly(count), BODY_TIMEOUT)
        return Request(method, route, body, authorization, online)
    except (asyncio.LimitOverrunError, asyncio.IncompleteReadError):
        raise RequestError(400) from None
    except TimeoutError:
        raise RequestError(408) from None


async def respond(writer: asyncio.StreamWriter, status: int, body: bytes = b"", *,
                  deployment: bool = False, authorized_relay: bool = False,
                  retry_after: int | None = None):
    headers = [
        f"HTTP/1.1 {status} Result", f"content-length: {len(body)}",
        "connection: close", "cache-control: no-store",
        "content-type: application/octet-stream", "x-content-type-options: nosniff",
    ]
    if deployment:
        headers += ["x-cvt-mailbox-protocol: 1", "x-cvt-relay-protocol: 1",
                    f"x-cvt-mailbox-max-object-bytes: {MAX_OBJECT_BYTES}"]
        if authorized_relay:
            headers.append("x-cvt-authorized-relay-protocol: 1")
    if retry_after is not None:
        headers.append(f"retry-after: {max(1, retry_after)}")
    writer.write(("\r\n".join(headers) + "\r\n\r\n").encode("ascii"))
    writer.write(body)
    await asyncio.wait_for(writer.drain(), WRITE_TIMEOUT)
