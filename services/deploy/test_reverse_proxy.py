"""End-to-end fixtures for the reverse proxy (F-010).

Spins up a real TLS upstream with a self-signed certificate, a real proxy, and
drives both through raw TLS sockets: routing, /health, 404 for unmapped paths,
the 61st-request 429 under the default 60/60s window, and a fail-closed pin
mismatch. No external network — everything binds loopback.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import http.client
import socket
import ssl
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from reverse_proxy import ProxyConfig, ProxyService, Route, parse_routes  # noqa: E402

from services.deploy.generate_selfsigned_tls import main as gen_main  # noqa: E402


def _make_certpair(directory: Path, common_name: str) -> tuple[Path, Path]:
    cert = directory / f"{common_name}.pem"
    key = directory / f"{common_name}.key"
    args = [
        "generate_selfsigned_tls",
        "--common-name", common_name,
        "--bits", "2048",
        "--certificate", str(cert),
        "--key", str(key),
    ]
    with patch.object(sys, "argv", args):
        gen_main()
    return cert, key


def _fingerprint(cert_pem: Path) -> str:
    der = ssl.PEM_cert_to_DER_cert(cert_pem.read_text(encoding="ascii"))
    return hashlib.sha256(der).hexdigest()


async def _echo_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Minimal upstream mirroring the real services' semantics.

    /v1/status -> 204 with no body (as secure_rendezvous/secure_ciphertext do);
    anything else under the routed prefix -> 200 with a marker body so the test
    proves the body stream is forwarded intact.
    """
    try:
        head = await reader.readuntil(b"\r\n\r\n")
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        writer.close()
        await writer.wait_closed()
        return
    request_line = head.split(b"\r\n", 1)[0].decode("ascii", "replace")
    target = request_line.split(" ")[1] if " " in request_line else ""
    headers = dict(line.lower().split(b":", 1) for line in head.split(b"\r\n")[1:] if b":" in line)
    length = int(headers.get(b"content-length", b"0"))
    request_body = await reader.readexactly(length)
    if target in ("/v1/status", "/relay/v1/status"):
        head_out = (
            b"HTTP/1.1 204 No Content\r\n"
            b"X-Upstream: fixture\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n\r\n"
        )
        writer.write(head_out)
    else:
        # Echo the upstream-visible target so tests prove prefix stripping.
        body = b"upstream-ok " + target.encode("ascii", "replace") + request_body
        head_out = (
            b"HTTP/1.1 200 OK\r\n"
            b"X-Upstream: fixture\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n"
            b"Connection: close\r\n\r\n"
        )
        writer.write(head_out + body)
    await writer.drain()
    writer.close()
    await writer.wait_closed()


class _Fixture:
    def __init__(self, tmp: Path, pin_override: str | None = None):
        self.tmp = tmp
        self.upstream_cert, self.upstream_key = _make_certpair(tmp, "upstream")
        self.proxy_cert, self.proxy_key = _make_certpair(tmp, "proxy")
        pin = pin_override or _fingerprint(self.upstream_cert)
        route = Route("/rendezvous/", "127.0.0.1", 0, pin, strip_prefix="/rendezvous")
        self.config = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            certificate=str(self.proxy_cert),
            key=str(self.proxy_key),
            routes=(route,),
            rate_limit_max=60,
            rate_limit_window=60.0,
        )
        self.loop = asyncio.new_event_loop()
        self.upstream_port: int = 0
        self.proxy_port: int = 0
        self.ready = threading.Event()
        self._servers: list = []
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        upstream_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        upstream_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        upstream_ctx.load_cert_chain(self.upstream_cert, self.upstream_key)

        async def boot() -> None:
            upstream = await asyncio.start_server(_echo_upstream, "127.0.0.1", 0, ssl=upstream_ctx)
            self.upstream_port = upstream.sockets[0].getsockname()[1]
            # Point the route at the real bound upstream port now that we know it.
            args = argparse.Namespace(
                rendezvous_host="127.0.0.1", rendezvous_port=self.upstream_port,
                rendezvous_pin_sha256=self.config.routes[0].upstream_pin_sha256,
                mailbox_host="127.0.0.1", mailbox_port=self.upstream_port,
                mailbox_pin_sha256=self.config.routes[0].upstream_pin_sha256,
            )
            object.__setattr__(self.config, "routes", parse_routes(args))
            service = ProxyService(self.config)
            proxy_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            proxy_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            proxy_ctx.load_cert_chain(self.config.certificate, self.config.key)
            proxy = await asyncio.start_server(service.handle, "127.0.0.1", 0, ssl=proxy_ctx)
            self.proxy_port = proxy.sockets[0].getsockname()[1]
            self._servers.extend([upstream, proxy])
            self.ready.set()

        try:
            self.loop.run_until_complete(boot())
            self.loop.run_forever()
        finally:
            for server in self._servers:
                server.close()
                # Python 3.13 waits for every accepted TLS connection. These
                # listeners belong exclusively to this completed test.
                server.abort_clients()

            async def cleanup():
                tasks = [task for task in asyncio.all_tasks() if task is not asyncio.current_task()]
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                await asyncio.gather(*(server.wait_closed() for server in self._servers))
            self.loop.run_until_complete(cleanup())
            self.loop.close()

    def start(self) -> "_Fixture":
        self.thread.start()
        if not self.ready.wait(timeout=10):
            raise RuntimeError("fixture did not bind")
        return self

    def stop(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(timeout=5)
        if self.thread.is_alive():
            raise RuntimeError("fixture failed to stop")

    def client(self) -> http.client.HTTPSConnection:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return http.client.HTTPSConnection("127.0.0.1", self.proxy_port, context=ctx, timeout=10)


class ReverseProxyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_ctx = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp_ctx.name)
        self.fixture = _Fixture(self.tmp).start()

    def tearDown(self) -> None:
        try:
            self.fixture.stop()
        finally:
            self._tmp_ctx.cleanup()

    def _status(self, path: str) -> tuple[int, bytes, dict]:
        conn = self.fixture.client()
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, body, headers

    def test_health_is_local_204(self) -> None:
        status, _, _ = self._status("/health")
        self.assertEqual(status, 204)

    def test_unmapped_path_404(self) -> None:
        status, _, _ = self._status("/nope/")
        self.assertEqual(status, 404)

    def test_rendezvous_route_proxied_status_204_with_marker(self) -> None:
        status, _, headers = self._status("/rendezvous/v1/status")
        self.assertEqual(status, 204)
        self.assertEqual(headers.get("x-upstream"), "fixture")

    def test_rendezvous_route_proxied_body_streamed(self) -> None:
        # A non-status path exercises the streaming body path end to end; the
        # fixture echoes the upstream-visible target so the test proves the
        # public /rendezvous prefix was stripped before forwarding.
        status, body, headers = self._status("/rendezvous/v1/rooms/some-route")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("x-upstream"), "fixture")
        self.assertEqual(body, b"upstream-ok /v1/rooms/some-route")

    def test_relay_namespace_is_preserved(self) -> None:
        status, body, _ = self._status("/relay/v1/objects/test")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"upstream-ok /relay/v1/objects/test")
        status, _, headers = self._status("/relay/relay/v1/objects/test")
        self.assertEqual(status, 404)
        self.assertNotIn("x-upstream", headers)

    def test_mailbox_request_body_arrives_exactly(self) -> None:
        conn = self.fixture.client()
        conn.request("PUT", "/mailbox/v1/objects/test", b"ciphertext-fixture",
                     {"Content-Type": "application/octet-stream"})
        response = conn.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.read(), b"upstream-ok /v1/objects/testciphertext-fixture")
        conn.close()

    def test_bare_prefix_never_reaches_upstream(self) -> None:
        # "/rendezvous/" alone (and "/rendezvous" without a remainder) carries
        # no upstream path; it must 404 at the proxy without an upstream hit.
        status, _, headers = self._status("/rendezvous/")
        self.assertEqual(status, 404)
        self.assertNotIn("x-upstream", headers)

    def test_prefix_mismatch_never_routes(self) -> None:
        # A path that merely shares the route's leading characters must not be
        # treated as a routed prefix (no startswith confusion).
        status, _, headers = self._status("/rendezvousx/v1/status")
        self.assertEqual(status, 404)
        self.assertNotIn("x-upstream", headers)

    def test_61st_request_in_window_is_429(self) -> None:
        # 60 allowed by the default window; the next must be limited.
        for _ in range(60):
            status, _, _ = self._status("/health")
            self.assertEqual(status, 204)
        status, body, _ = self._status("/health")
        self.assertEqual(status, 429)
        self.assertIn(b"rate limited", body)


class PinMismatchTests(unittest.TestCase):
    def test_upstream_pin_mismatch_fails_closed_502(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            # Pin against a different certificate than the upstream presents.
            other_cert, _ = _make_certpair(tmp, "other")
            wrong_pin = _fingerprint(other_cert)
            fixture = _Fixture(tmp, pin_override=wrong_pin).start()
            try:
                conn = fixture.client()
                conn.request("GET", "/rendezvous/v1/status")
                resp = conn.getresponse()
                self.assertEqual(resp.status, 502)
                self.assertEqual(resp.read(), b"upstream failure\n")
                conn.close()
            finally:
                fixture.stop()


if __name__ == "__main__":
    unittest.main()
