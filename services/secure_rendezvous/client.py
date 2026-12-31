"""Standard-library client for the TLS rendezvous room API."""

from __future__ import annotations

import base64
import http.client
from contextlib import closing
import json
from dataclasses import dataclass
from urllib.parse import urlparse

MAX_RESPONSE_BYTES = 64 * 1024
_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


class RendezvousError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(f"rendezvous request failed ({status}): {message}")
        self.status = status
        self.message = message


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def binding_digest(value: bytes) -> str:
    """Encode a 32-byte session binding digest for the wire protocol."""
    if type(value) is not bytes or len(value) != 32:
        raise ValueError("binding digest must be exactly 32 bytes")
    return _encode(value)


@dataclass(frozen=True)
class RendezvousClient:
    base_url: str
    timeout: float = 15

    def _request(self, method: str, path: str, *, token: str | None = None,
                 headers: dict[str, str] | None = None, body: bytes = b"") -> tuple[int, bytes, str]:
        parsed = urlparse(self.base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("base_url must be an absolute http(s) URL")
        if parsed.query or parsed.fragment or parsed.params:
            raise ValueError("base_url must contain only an origin and optional path prefix")
        path = parsed.path.rstrip("/") + path
        try:
            hostname = parsed.hostname
            port = parsed.port
        except ValueError:
            raise ValueError("base_url contains an invalid host or port") from None
        if not hostname:
            raise ValueError("base_url must include a hostname")
        if parsed.scheme == "http" and hostname not in _LOOPBACK_HOSTS:
            raise ValueError("plaintext rendezvous is only allowed on loopback")
        klass = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        connection = klass(hostname, port, timeout=self.timeout)
        authority = f"[{hostname}]" if ":" in hostname else hostname
        if port is not None:
            authority += f":{port}"
        request_headers = {**(headers or {}), "Host": authority,
                           "Cache-Control": "no-store", "Content-Length": str(len(body))}
        if token is not None:
            request_headers["Authorization"] = f"Bearer {token}"
        try:
            connection.request(method, path, body=body, headers=request_headers)
            with closing(connection.getresponse()) as response:
                status = response.status
                expected = {"POST": (201,), "GET": (200, 204), "PUT": (204,), "DELETE": (204,)}
                if status < 400 and status not in expected[method]:
                    raise RendezvousError(status, "unexpected response status")
                offer = method == "GET" and path.endswith("/offer") and status == 200
                limit = 4096 if offer else MAX_RESPONSE_BYTES
                declared = response.getheader("content-length")
                if declared is not None and (
                    not declared.isascii() or not declared.isdecimal() or len(declared) > 20
                    or int(declared) > limit or response.getheader("transfer-encoding") is not None
                ):
                    raise RendezvousError(status, "invalid response length")
                try:
                    payload = response.read(limit + 1)
                except http.client.IncompleteRead:
                    raise RendezvousError(status, "truncated response") from None
                if len(payload) > limit or (declared is not None and int(declared) != len(payload)):
                    raise RendezvousError(status, "invalid response length")
                content_type = response.getheader("content-type", "").split(";")[0].strip().lower()
                if ((offer and (not payload or content_type != "application/octet-stream"))
                        or (status == 204 and payload)
                        or (status == 201 and content_type != "application/json")):
                    raise RendezvousError(status, "invalid response body")
        finally:
            connection.close()
        if status >= 400:
            raise RendezvousError(status, payload.decode("utf-8", errors="replace")[:256])
        return status, payload, content_type

    def create(self, digest: str, ttl: int = 120) -> dict:
        if type(ttl) is not int or not 1 <= ttl <= 120:
            raise ValueError("Invalid lifetime")
        body = json.dumps({"bindingDigest": digest, "ttl": ttl}, separators=(",", ":")).encode("ascii")
        _, payload, _ = self._request("POST", "/v1/rooms", headers={"Content-Type": "application/json"}, body=body)
        return json.loads(payload.decode("ascii"))

    def publish(self, room: dict, token_key: str, offer: bytes) -> None:
        digest = room["bindingDigest"]
        try:
            raw_digest = base64.urlsafe_b64decode(
                digest + "=" * ((4 - len(digest) % 4) % 4)
            )
        except (TypeError, ValueError):
            raise ValueError("invalid room bindingDigest") from None
        if binding_digest(raw_digest) != digest:
            raise ValueError("invalid room bindingDigest")
        if type(offer) is not bytes or not 1 <= len(offer) <= 4096:
            raise ValueError("offer is outside the bounded protocol")
        self._request("PUT", f"/v1/rooms/{room['route']}/offer", token=room[token_key],
                      headers={"Content-Type": "application/octet-stream", "X-CVT-Binding-Digest": digest}, body=offer)

    def fetch(self, room: dict, token_key: str) -> bytes | None:
        digest = room["bindingDigest"]
        _, payload, _ = self._request("GET", f"/v1/rooms/{room['route']}/offer", token=room[token_key],
                                      headers={"X-CVT-Binding-Digest": digest})
        return payload or None

    def delete(self, room: dict, token_key: str) -> None:
        self._request("DELETE", f"/v1/rooms/{room['route']}", token=room[token_key])
