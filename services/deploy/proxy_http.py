"""Strict HTTP framing for the single-request secure communication edge."""

import asyncio
import re

MAX_BODY_BYTES = 1024 * 1024
MAX_HEADER_BYTES = 8192
_TOKEN = re.compile(rb"[a-z0-9!#$%&'*+.^_`|~-]+\Z")
_LENGTH = re.compile(rb"(?:0|[1-9][0-9]{0,6})\Z")
_HOST = re.compile(rb"(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::[0-9]{1,5})?\Z")
_HOP = frozenset((b"connection", b"keep-alive", b"proxy-authenticate",
                  b"proxy-authorization", b"te", b"trailer", b"upgrade",
                  b"transfer-encoding", b"proxy-connection"))


class HttpFramingError(Exception):
    """Fixed error text, never retain remote headers or capability URLs."""

    def __init__(self):
        super().__init__("Invalid HTTP framing")


def parse_headers(raw: bytes) -> tuple[bytes, dict[bytes, bytes]]:
    if len(raw) > MAX_HEADER_BYTES or not raw.endswith(b"\r\n\r\n"):
        raise HttpFramingError()
    lines = raw[:-4].split(b"\r\n")
    headers = {}
    for line in lines[1:]:
        name, separator, value = line.partition(b":")
        name = name.lower()
        if not separator or not _TOKEN.fullmatch(name) or name in headers:
            raise HttpFramingError()
        if any(byte < 32 and byte != 9 or byte == 127 for byte in value):
            raise HttpFramingError()
        headers[name] = value.strip()
    if any(name in headers for name in
           (b"transfer-encoding", b"content-encoding", b"expect", b"upgrade")):
        raise HttpFramingError()
    return lines[0], headers


def content_length(headers: dict[bytes, bytes]) -> int:
    length = headers.get(b"content-length", b"0")
    if not _LENGTH.fullmatch(length) or int(length) > MAX_BODY_BYTES:
        raise HttpFramingError()
    return int(length)


def parse_request(raw: bytes):
    line, headers = parse_headers(raw)
    try:
        method, target, version = line.decode("ascii").split(" ")
    except (ValueError, UnicodeError):
        raise HttpFramingError() from None
    if version != "HTTP/1.1" or method not in ("GET", "PUT", "POST", "DELETE", "HEAD"):
        raise HttpFramingError()
    if (len(target) > 4096 or not target.startswith("/")
            or any(ord(char) < 33 or ord(char) > 126 for char in target)
            or any(char in target for char in "?#\\%") or "//" in target
            or any(part in (".", "..") for part in target.split("/"))):
        raise HttpFramingError()
    if not _HOST.fullmatch(headers.get(b"host", b"")):
        raise HttpFramingError()
    length = content_length(headers)
    if method in ("GET", "HEAD", "DELETE") and length:
        raise HttpFramingError()
    return method, target, version, list(headers.items()), length


def clean_headers(headers: dict[bytes, bytes], *, request: bool) -> bytes:
    nominated = {part.strip().lower() for part in headers.get(b"connection", b"").split(b",")}
    excluded = _HOP | nominated | {b"content-length"}
    if request:
        excluded |= {b"host", b"forwarded", b"x-forwarded-for", b"x-forwarded-host",
                     b"x-forwarded-proto", b"x-real-ip"}
    return b"".join(name + b": " + value + b"\r\n"
                    for name, value in headers.items() if name not in excluded)


def build_request(method, path, version, headers, body, host, port) -> bytes:
    authority = f"[{host}]" if ":" in host else host
    head = f"{method} {path} {version}\r\nHost: {authority}:{port}\r\n".encode("ascii")
    head += clean_headers(dict(headers), request=True)
    return head + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body


async def read_response(reader: asyncio.StreamReader, method: str) -> bytes:
    # Buffer at most one bounded object so a malformed/truncated response is
    # never converted into an accepted receipt followed by a second status.
    async with asyncio.timeout(20):
        raw = await reader.readuntil(b"\r\n\r\n")
        line, headers = parse_headers(raw)
        parts = line.split(b" ", 2)
        if (len(parts) != 3 or parts[0] != b"HTTP/1.1"
                or not re.fullmatch(rb"[2-5][0-9]{2}", parts[1])
                or any(byte < 32 or byte > 126 for byte in parts[2])
                or b"content-length" not in headers):
            raise HttpFramingError()
        length = content_length(headers)
        if int(parts[1]) in (204, 304) and length:
            raise HttpFramingError()
        if method == "HEAD" and length:
            raise HttpFramingError()
        body = await reader.readexactly(0 if method == "HEAD" else length)
        return (line + b"\r\n" + clean_headers(headers, request=False)
                + f"Content-Length: {length}\r\nConnection: close\r\n\r\n".encode("ascii") + body)
