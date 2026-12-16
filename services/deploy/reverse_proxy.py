#!/usr/bin/env python3
"""TLS-terminating reverse proxy for the self-hosted secure communication services.

Purpose (F-010): give the rendezvous and ciphertext services a single public
edge with one certificate pair, per-IP token-bucket rate limiting, and a
SHA-256 pinned upstream TLS hop so a swapped upstream certificate fails closed.

Topology:
    client --TLS 1.3--> proxy :PROXY_PORT --TLS 1.3 + pinned sha256--> upstream

Path routing (prefix stripped upstream, the remainder must stay absolute):
    /rendezvous/v1/...  -> rendezvous upstream /v1/... (default 127.0.0.1:9443)
    /mailbox/v1/...     -> ciphertext/mailbox upstream /v1/... (default 127.0.0.1:8443)
    /relay/v1/...       -> ciphertext authorized-relay /relay/v1/... (same upstream)
    /health             -> local 204, never proxied
The bare prefixes (/rendezvous/, /mailbox/, /relay/) carry no remainder and
get 404 without touching an upstream.

Security properties:
- TLS 1.3 only on both hops (PROTOCOL_TLS_SERVER / PROTOCOL_TLS_CLIENT,
  minimum_version = TLSv1_3).
- The upstream hop does not trust the system store. It verifies the upstream
  leaf certificate SHA-256 fingerprint against an operator-supplied pin, so a
  self-signed upstream stays deployable without a public CA.
- Per-client-IP token-bucket rate limit with bounded identity state. A full
  table evicts the least recently admitted identity, and 429 responses include
  a Retry-After estimate.
- Request line and headers are bounded before any route work; bodies are
  capped at 1 MiB; each response is validated before forwarding its status.

Deployment: see services/deploy/README.md. Certificates are mounted
read-only; the proxy needs its own keypair plus the upstream fingerprints.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import ipaddress
import logging
import os
import re
import ssl
from dataclasses import dataclass

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from secure_transport_common.tls_listener import BoundedTlsListener
from secure_transport_common.request_budget import TokenBucketLimiter

try:
    from .proxy_http import HttpFramingError, parse_request, build_request, read_response
except ImportError:
    from proxy_http import HttpFramingError, parse_request, build_request, read_response

HEADER_TIMEOUT = 5
BODY_TIMEOUT = 15
EXCHANGE_TIMEOUT = 45


class ClientRequestTimeout(TimeoutError):
    pass

log = logging.getLogger("cvt.reverse_proxy")


@dataclass(frozen=True)
class Route:
    prefix: str
    upstream_host: str
    upstream_port: int
    upstream_pin_sha256: str
    # Public prefix removed before forwarding so upstreams keep their native
    # /v1/... surfaces; the stripped prefix excludes its trailing slash.
    strip_prefix: str = ""

    def __post_init__(self):
        if (not self.prefix.startswith("/") or not self.prefix.endswith("/")
                or not self.upstream_host or not 0 <= self.upstream_port <= 65535
                or not re.fullmatch(r"[a-fA-F0-9]{64}", self.upstream_pin_sha256)
                or self.strip_prefix and not self.prefix.startswith(self.strip_prefix + "/")):
            raise ValueError("Invalid upstream route")
        if any(ord(char) < 33 or ord(char) > 126 or char in "/\\@?#"
               for char in self.upstream_host):
            raise ValueError("Invalid upstream host")


@dataclass(frozen=True)
class ProxyConfig:
    listen_host: str
    listen_port: int
    certificate: str
    key: str
    routes: tuple[Route, ...]
    rate_limit_max: int = 60
    rate_limit_window: float = 60.0


class ProxyService:
    def __init__(self, config: ProxyConfig):
        self._config = config
        self._limiter = TokenBucketLimiter(config.rate_limit_max, config.rate_limit_window)
        self._allocations = TokenBucketLimiter(4, 60)
        self._challenges = TokenBucketLimiter(16, 60)

    def _route_for(self, path: str) -> tuple[Route, str] | None:
        for route in self._config.routes:
            if not path.startswith(route.prefix):
                continue
            if route.strip_prefix:
                remainder = path[len(route.strip_prefix):]
                # The remainder must stay an absolute path with real content;
                # the bare prefix alone never reaches an upstream.
                if not remainder.startswith("/") or len(remainder) <= 1:
                    return None
                return route, remainder
            return route, path
        return None

    async def handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername")
        client_ip = _client_ip(peer)
        try:
            if not self._limiter.admit(client_ip):
                await self._respond(writer, 429, b"rate limited\n",
                                    retry_after=self._limiter.retry_after(client_ip))
                return
            request = await self._read_request(reader)
            if request is None:
                await self._respond(writer, 400, b"bad request\n")
                return
            method, path, version, headers, body = request
            if method == "POST" and path in ("/public-card/v1/entries", "/public-card/v1/challenge"):
                budget = self._challenges if path.endswith("/challenge") else self._allocations
                if not budget.admit(client_ip):
                    await self._respond(writer, 429, b"rate limited\n",
                                        retry_after=budget.retry_after(client_ip))
                    return
            if path == "/health" and method == "GET":
                await self._respond(writer, 204, b"")
                return
            routed = self._route_for(path)
            if routed is None:
                await self._respond(writer, 404, b"no route\n")
                return
            route, upstream_path = routed
            response = await asyncio.wait_for(
                self._forward(route, method, upstream_path, version, headers, body),
                EXCHANGE_TIMEOUT,
            )
            # Once a response starts, failure closes the connection; never append
            # another status that might turn an uncertain write into a retry.
            try:
                writer.write(response)
                await asyncio.wait_for(writer.drain(), 10)
            except (OSError, TimeoutError):
                return
        except ClientRequestTimeout:
            await self._respond(writer, 408, b"request timed out\n")
        except TimeoutError:
            await self._respond(writer, 504, b"exchange timed out\n")
        except (HttpFramingError, asyncio.IncompleteReadError, asyncio.LimitOverrunError,
                OSError):
            log.warning("proxy exchange failed")
            await self._respond(writer, 502, b"upstream failure\n")
        finally:
            await _close(writer)

    async def _read_request(
        self, reader: asyncio.StreamReader
    ) -> tuple[str, str, str, list[tuple[bytes, bytes]], bytes] | None:
        try:
            head = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"), HEADER_TIMEOUT,
            )
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            return None
        except TimeoutError:
            raise ClientRequestTimeout() from None
        try:
            method, target, version, headers, length = parse_request(head)
            body = await asyncio.wait_for(reader.readexactly(length), BODY_TIMEOUT)
            return method, target, version, headers, body
        except (HttpFramingError, asyncio.IncompleteReadError):
            return None
        except TimeoutError:
            raise ClientRequestTimeout() from None

    async def _forward(
        self,
        route: Route,
        method: str,
        path: str,
        version: str,
        headers: list[tuple[bytes, bytes]],
        body: bytes,
    ) -> bytes:
        upstream_writer = None
        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(
                    route.upstream_host, route.upstream_port,
                    ssl=_pinned_upstream_context(), server_hostname=route.upstream_host,
                    ssl_handshake_timeout=5, ssl_shutdown_timeout=2, limit=8192,
                ), HEADER_TIMEOUT,
            )
            _verify_upstream_pin(upstream_writer, route.upstream_pin_sha256)
            upstream_head = build_request(method, path, version, headers, body,
                                          route.upstream_host, route.upstream_port)
            upstream_writer.write(upstream_head)
            await asyncio.wait_for(upstream_writer.drain(), 10)
            return await read_response(upstream_reader, method)
        finally:
            if upstream_writer is not None:
                await _close(upstream_writer)

    async def _respond(self, writer: asyncio.StreamWriter, status: int, body: bytes,
                       *, retry_after: int | None = None) -> None:
        reasons = {204: b"No Content", 400: b"Bad Request", 404: b"Not Found", 408: b"Request Timeout", 429: b"Too Many Requests", 502: b"Bad Gateway", 504: b"Gateway Timeout"}
        reason = reasons.get(status, b"Error")
        head = b"HTTP/1.1 " + str(status).encode() + b" " + reason + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\n"
        if retry_after is not None:
            head += b"Retry-After: " + str(max(1, retry_after)).encode() + b"\r\n"
        head += b"Connection: close\r\n\r\n"
        writer.write(head + body)
        await asyncio.wait_for(writer.drain(), 10)


def _client_ip(peer) -> str:
    if not peer:
        return "unknown"
    host = peer[0] if isinstance(peer, tuple) else str(peer)
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return str(host)


def _pinned_upstream_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["http/1.1"])
    # Self-signed upstreams cannot chain to a public CA; authentication is the
    # operator pin verified in _verify_upstream_pin after the handshake.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _verify_upstream_pin(writer: asyncio.StreamWriter, pin_sha256: str) -> None:
    ssl_object = writer.get_extra_info("ssl_object")
    if ssl_object is None:
        raise ssl.SSLError("upstream is not TLS")
    der = ssl_object.getpeercert(binary_form=True)
    if der is None:
        raise ssl.SSLError("upstream presented no certificate")
    digest = hashlib.sha256(der).hexdigest()
    if digest.lower() != pin_sha256.lower():
        raise ssl.SSLError("upstream certificate mismatch")


async def _close(writer: asyncio.StreamWriter) -> None:
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), 2)
    except (OSError, TimeoutError):
        writer.transport.abort()


def _server_context(certificate: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(certificate, key)
    return ctx


def parse_routes(args: argparse.Namespace) -> tuple[Route, ...]:
    return (
        Route("/rendezvous/v1/", args.rendezvous_host, args.rendezvous_port,
              args.rendezvous_pin_sha256, strip_prefix="/rendezvous"),
        Route("/mailbox/v1/", args.mailbox_host, args.mailbox_port,
              args.mailbox_pin_sha256, strip_prefix="/mailbox"),
        # The relay service already owns the native /relay/v1 namespace. The
        # public edge must preserve it so relay authorization is not routed to
        # the ordinary mailbox store.
        Route("/public-card/v1/", args.mailbox_host, args.mailbox_port,
              args.mailbox_pin_sha256),
        Route("/relay/v1/", args.mailbox_host, args.mailbox_port,
              args.mailbox_pin_sha256),
    )


async def _serve(config: ProxyConfig) -> None:
    service = ProxyService(config)
    listener = await BoundedTlsListener(
        _server_context(config.certificate, config.key), service.handle,
        config.listen_host, config.listen_port,
    ).start()
    log.info("reverse proxy listener ready")
    try:
        await listener.serve_forever()
    finally:
        await listener.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="secure communication reverse proxy")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--certificate", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--rendezvous-host", default="127.0.0.1")
    parser.add_argument("--rendezvous-port", type=int, default=9443)
    parser.add_argument("--rendezvous-pin-sha256", default=os.environ.get("RENDEZVOUS_PIN"))
    parser.add_argument("--mailbox-host", default="127.0.0.1")
    parser.add_argument("--mailbox-port", type=int, default=8443)
    parser.add_argument("--mailbox-pin-sha256", default=os.environ.get("MAILBOX_PIN"))
    parser.add_argument("--rate-limit-max", type=int, default=60)
    parser.add_argument("--rate-limit-window", type=float, default=60.0)
    args = parser.parse_args()
    for pin in (args.rendezvous_pin_sha256, args.mailbox_pin_sha256):
        if not isinstance(pin, str) or len(pin) != 64 or any(
            character not in '0123456789abcdefABCDEF' for character in pin
        ):
            parser.error("Both upstream SHA-256 certificate pins are required")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    config = ProxyConfig(
        listen_host=args.host,
        listen_port=args.port,
        certificate=args.certificate,
        key=args.key,
        routes=parse_routes(args),
        rate_limit_max=args.rate_limit_max,
        rate_limit_window=args.rate_limit_window,
    )
    try:
        asyncio.run(_serve(config))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
