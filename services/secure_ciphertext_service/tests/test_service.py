from __future__ import annotations

import asyncio
import concurrent.futures
from contextlib import closing
import sqlite3
import ssl
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "test/secure_communication/fixtures"))
from prepare_tls import ensure_tls
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE))
from protocol import RequestError, parse_headers
from server import CiphertextService, storage_status
from store import CiphertextStore, route_digest
from listener import BoundedTlsListener


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / "ciphertext.sqlite3"
        self.store = CiphertextStore(self.path)
        self.route = self.store.provision(4, 60)

    def tearDown(self):
        self.directory.cleanup()

    def test_exact_put_survives_reopen_and_delete_never_reopens_slot(self):
        self.assertEqual(self.store.transact("GET", self.route), (404, b""))
        self.assertEqual(self.store.transact("PUT", self.route, b"abc"), (400, b""))
        self.assertEqual(self.store.transact("PUT", self.route, b"abcd"), (201, b""))
        reopened = CiphertextStore(self.path)
        self.assertEqual(reopened.transact("GET", self.route), (200, b"abcd"))
        self.assertEqual(reopened.transact("PUT", self.route, b"efgh"), (412, b""))
        self.assertEqual(reopened.transact("DELETE", self.route), (204, b""))
        self.assertEqual(CiphertextStore(self.path).transact("PUT", self.route, b"abcd"), (410, b""))

    def test_clock_rollback_after_a_failed_request_and_reopen(self):
        with patch("store.time.time", return_value=4_000_000_000):
            self.assertEqual(self.store.transact("GET", "AQ" + "A" * 20)[0], 404)
        with patch("store.time.time", return_value=100):
            self.assertEqual(CiphertextStore(self.path).transact("PUT", self.route, b"abcd")[0], 410)

    def test_local_storage_status_reports_only_capacity_and_timing(self):
        status = storage_status(self.path, "slots")
        self.assertEqual(set(status), {"bytes", "read_ms"})
        self.assertGreaterEqual(status["bytes"], self.path.stat().st_size)
        self.assertGreaterEqual(status["read_ms"], 0)

    def test_competing_writers_publish_only_one_exact_object(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            outputs = list(executor.map(
                lambda value: self.store.transact("PUT", self.route, value),
                [b"aaaa", b"bbbb", b"cccc", b"dddd"],
            ))
        self.assertEqual([code for code, _ in outputs].count(201), 1)
        self.assertEqual([code for code, _ in outputs].count(412), 3)

    def test_expired_and_unknown_capabilities_cannot_allocate_or_reactivate(self):
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute("UPDATE slots SET expires = 0")
        self.assertEqual(self.store.transact("PUT", self.route, b"abcd"), (410, b""))
        self.assertEqual(self.store.transact("GET", "AQ" + "A" * 20), (404, b""))

    def test_expired_tombstones_do_not_consume_route_quota(self):
        with patch("store.MAX_ROUTES", 1):
            with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
                connection.execute("UPDATE slots SET expires = 0")
            replacement = self.store.provision(4, 60)
        self.assertNotEqual(replacement, self.route)
        self.assertEqual(self.store.transact("PUT", self.route, b"abcd")[0], 410)

    def test_expired_tombstones_do_not_consume_fixed_route_quota(self):
        fixed_route = "Ag" + "A" * 20
        with patch("store.MAX_ROUTES", 1):
            with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
                connection.execute("UPDATE slots SET expires = 0")
            self.assertEqual(self.store.provision_fixed(fixed_route, 4, 60), fixed_route)
        self.assertEqual(self.store.transact("PUT", fixed_route, b"card"), (201, b""))
        self.assertEqual(self.store.transact("PUT", self.route, b"abcd"), (410, b""))

    def test_fixed_route_provisioning_supports_signed_public_card_routes(self):
        route = "AQ" + "A" * 20
        self.assertEqual(self.store.provision_fixed(route, 4, 60), route)
        self.assertEqual(self.store.transact("PUT", route, b"card"), (201, b""))
        self.assertEqual(self.store.transact("GET", route), (200, b"card"))
        with self.assertRaises(ValueError):
            self.store.provision_fixed(route, 4, 60)
        self.assertEqual(self.store.transact("PUT", route, b"new!"), (412, b""))

    def test_noncanonical_capability_and_unsupported_schema_rejected(self):
        for route in ("A" * 22, "../bad", "AQ" + "A" * 19 + "B"):
            with self.assertRaises(ValueError):
                route_digest(route)
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute("PRAGMA user_version=2")
        with self.assertRaises(ValueError):
            CiphertextStore(self.path)


class ProtocolTests(unittest.TestCase):
    def test_smuggling_and_unbounded_requests_rejected(self):
        for headers in (
            b"content-length: 1\r\ncontent-length: 1\r\n",
            b"transfer-encoding: chunked\r\n",
            b"content-encoding: gzip\r\n",
            b"content-length: 9999999\r\n",
            b" content-length: 0\r\n",
            b"content-length: +0\r\n",
        ):
            with self.subTest(headers=headers):
                with self.assertRaises(RequestError):
                    parse_headers(b"GET /v1/status HTTP/1.1\r\nhost: localhost\r\n" + headers + b"\r\n")

    def test_query_fragment_and_absolute_targets_rejected(self):
        for path in ("/v1/status?x=1", "https://localhost/v1/status", "/v1/objects/%41", "/v1/status#x"):
            with self.assertRaises(RequestError):
                parse_headers(f"GET {path} HTTP/1.1\r\nhost: localhost\r\n\r\n".encode())


class TlsTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.store = CiphertextStore(Path(self.directory.name) / "store.sqlite3")
        self.route = self.store.provision(4, 60)
        fixtures = ensure_tls()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(fixtures / "localhost_certificate.pem", fixtures / "localhost_test_key.pem")
        self.client_context = ssl.create_default_context(cafile=str(fixtures / "localhost_certificate.pem"))
        self.service = CiphertextService(self.store)
        self.server = await BoundedTlsListener(context, self.service.handle, "127.0.0.1", 0).start()
        self.port = self.server.port

    async def asyncTearDown(self):
        await self.server.close()
        self.directory.cleanup()

    async def request(self, method, target, body=b"", headers=b""):
        reader, writer = await asyncio.wait_for(asyncio.open_connection(
            "127.0.0.1", self.port, ssl=self.client_context, server_hostname="localhost"
        ), 3)
        try:
            writer.write(f"{method} {target} HTTP/1.1\r\nhost: localhost\r\ncontent-length: {len(body)}\r\n".encode() + headers + b"\r\n" + body)
            await writer.drain()
            response = await asyncio.wait_for(reader.read(), 5)
            raw_headers, content = response.split(b"\r\n\r\n", 1)
            return int(raw_headers.split(b" ")[1]), raw_headers.lower(), content
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_tls_deployment_and_restart_safe_exact_object_protocol(self):
        status, headers, body = await self.request("GET", "/v1/status")
        self.assertEqual(status, 204)
        self.assertIn(b"x-cvt-mailbox-protocol: 1", headers)
        self.assertEqual(body, b"")
        target = f"/v1/objects/{self.route}"
        write_headers = b"if-none-match: *\r\ncontent-type: application/octet-stream\r\n"
        self.assertEqual((await self.request("PUT", target, b"abcd", write_headers))[0], 201)
        self.assertEqual((await self.request("GET", target))[2], b"abcd")
        self.assertEqual((await self.request("PUT", target, b"efgh", write_headers))[0], 412)
        self.assertEqual((await self.request("DELETE", target))[0], 204)
        self.assertEqual((await self.request("GET", target))[0], 410)

    async def test_slow_tls_handshakes_are_bounded_before_http_admission(self):
        self.server.maximum_connections = 2
        self.server.handshake_timeout = 0.3
        held = []
        try:
            for _ in range(2):
                held.append(await asyncio.open_connection("127.0.0.1", self.port))
            async with asyncio.timeout(1):
                while len(self.server.connections) < 2:
                    await asyncio.sleep(0.005)
            reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
            held.append((reader, writer))
            try:
                self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b"")
            except ConnectionResetError:
                pass  # An excess socket is rejected before TLS allocates state.
            self.assertEqual(self.service.active, 0)
            async with asyncio.timeout(2):
                while self.server.connections:
                    await asyncio.sleep(0.01)
            self.assertEqual((await self.request("GET", "/v1/status"))[0], 204)
        finally:
            for _, writer in held:
                writer.close()
                try:
                    await writer.wait_closed()
                except ConnectionResetError:
                    pass


if __name__ == "__main__":
    unittest.main()
