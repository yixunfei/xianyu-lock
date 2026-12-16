"""Real TLS rendezvous and adversarial resource/protocol regression checks."""

import asyncio
import base64
import json
import ssl
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "test/secure_communication/fixtures"))
from prepare_tls import ensure_tls

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from secure_rendezvous.listener import BoundedTlsListener
from secure_rendezvous.protocol import Request, dispatch, parse_headers
from secure_rendezvous.server import RendezvousService
from secure_rendezvous.store import RendezvousError, RendezvousStore
from secure_transport_common.request_budget import RequestBudget

DIGEST = base64.urlsafe_b64encode(bytes(range(1, 33))).rstrip(b"=")


class ProtocolBoundaryTests(unittest.TestCase):
    def test_noncanonical_tokens_are_rejected_without_internal_error(self):
        with tempfile.TemporaryDirectory() as root:
            store = RendezvousStore(Path(root) / "rooms.db")
            try:
                room = store.create(bytes(range(1, 33)))
                for token in ("A", "!", "a" * 43, room.peer_token + "=", "\u00ff"):
                    with self.subTest(token_length=len(token)):
                        with self.assertRaises(RendezvousError) as rejected:
                            store.get(room.route, token, bytes(range(1, 33)))
                        self.assertIn(rejected.exception.status, (403, 404))
            finally:
                store.close()

    def test_path_aliases_and_non_ascii_digest_never_consume_offer(self):
        with tempfile.TemporaryDirectory() as root:
            store = RendezvousStore(Path(root) / "rooms.db")
            try:
                room = store.create(bytes(range(1, 33)))
                store.put(room.route, room.creator_token, bytes(range(1, 33)), b"signed")
                headers = {b"authorization": b"Bearer " + room.peer_token.encode(),
                           b"x-cvt-binding-digest": DIGEST}
                requests = [
                    Request("GET", f"/v1/rooms/{room.route}//offer", headers, b""),
                    Request("DELETE", f"/v1/rooms/{room.route}/", headers, b""),
                    Request("GET", f"/v1/rooms/{room.route}/offer",
                            {**headers, b"x-cvt-binding-digest": b"\xff" + DIGEST}, b""),
                ]
                for request in requests:
                    with self.assertRaises(RendezvousError):
                        dispatch(store, request)
                self.assertEqual(store.get(room.route, room.peer_token, bytes(range(1, 33))), b"signed")
            finally:
                store.close()

    def test_bodyless_methods_and_host_have_unambiguous_framing(self):
        for method, host, length in (("GET", "localhost", 1),
                                      ("DELETE", "localhost", 1),
                                      ("GET", "local host", 0),
                                      ("GET", "local\thost", 0)):
            with self.assertRaises(RendezvousError):
                parse_headers(f"{method} /v1/status HTTP/1.1\r\nhost: {host}\r\ncontent-length: {length}\r\n\r\n".encode())

    def test_request_budget_refills_gradually_and_reports_retry_after(self):
        now = [0]
        budget = RequestBudget(per_minute=2, clock=lambda: now[0])
        self.assertTrue(budget.admit("client"))
        self.assertTrue(budget.admit("client"))
        self.assertFalse(budget.admit("client"))
        self.assertEqual(budget.retry_after("client"), 30)
        now[0] = 29
        self.assertFalse(budget.admit("client"))
        now[0] = 31
        self.assertTrue(budget.admit("client"))

    def test_request_budget_evicts_least_recently_used_identity_at_capacity(self):
        budget = RequestBudget(per_minute=2, maximum_identities=2, clock=lambda: 0)
        self.assertTrue(budget.admit("first"))
        self.assertTrue(budget.admit("second"))
        self.assertTrue(budget.admit("first"))
        self.assertTrue(budget.admit("third"))
        self.assertEqual(list(budget._buckets), ["first", "third"])


class RendezvousTlsTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.store = RendezvousStore(Path(self.root.name) / "rooms.db")
        fixtures = ensure_tls()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(fixtures / "localhost_certificate.pem", fixtures / "localhost_test_key.pem")
        self.client = ssl.create_default_context(cafile=str(fixtures / "localhost_certificate.pem"))
        self.service = RendezvousService(self.store)
        self.server = await BoundedTlsListener(context, self.service.handle, "127.0.0.1", 0).start()
        self.port = self.server.port

    async def asyncTearDown(self):
        await self.server.close()
        self.store.close()
        self.root.cleanup()

    async def request(self, method, path, body=b"", *, token=None):
        reader, writer = await asyncio.wait_for(asyncio.open_connection(
            "127.0.0.1", self.port, ssl=self.client, server_hostname="localhost"), 3)
        self.assertEqual(writer.get_extra_info("ssl_object").version(), "TLSv1.3")
        headers = [f"{method} {path} HTTP/1.1", "host: localhost", f"content-length: {len(body)}"]
        if method == "POST":
            headers.append("content-type: application/json")
        if token:
            headers.extend([f"authorization: Bearer {token}",
                            "x-cvt-binding-digest: " + DIGEST.decode(),
                            "content-type: application/octet-stream"])
        try:
            writer.write(("\r\n".join(headers) + "\r\n\r\n").encode() + body)
            await writer.drain()
            raw, payload = (await asyncio.wait_for(reader.read(), 3)).split(b"\r\n\r\n", 1)
            return int(raw.split(b" ")[1]), payload
        finally:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), 2)

    async def test_tls_two_party_exchange_read_once_and_cancellation(self):
        metadata = json.dumps({"bindingDigest": DIGEST.decode(), "ttl": 60}).encode()
        status, body = await self.request("POST", "/v1/rooms", metadata)
        self.assertEqual(status, 201)
        room = json.loads(body)
        path = "/v1/rooms/" + room["route"]
        self.assertEqual(await self.request("PUT", path + "/offer", b"creator-offer", token=room["creatorToken"]), (204, b""))
        self.assertEqual(await self.request("GET", path + "/offer", token=room["peerToken"]), (200, b"creator-offer"))
        self.assertEqual((await self.request("GET", path + "/offer", token=room["peerToken"]))[0], 410)
        self.assertEqual(await self.request("PUT", path + "/offer", b"peer-offer", token=room["peerToken"]), (204, b""))
        self.assertEqual(await self.request("GET", path + "/offer", token=room["creatorToken"]), (200, b"peer-offer"))
        self.assertEqual((await self.request("DELETE", path, token=room["peerToken"]))[0], 204)
        self.assertEqual((await self.request("GET", path + "/offer", token=room["creatorToken"]))[0], 404)

    async def test_rate_limit_precedes_request_processing(self):
        self.service.requests = RequestBudget(per_minute=1)
        self.assertEqual((await self.request("GET", "/v1/status"))[0], 204)
        self.assertEqual((await self.request("GET", "/v1/status"))[0], 429)

    async def test_incomplete_handshakes_are_bounded_and_shutdown_drains_them(self):
        self.server.maximum_connections = 1
        held_reader, held = await asyncio.open_connection("127.0.0.1", self.port)
        excess = None
        try:
            async with asyncio.timeout(1):
                while len(self.server.connections) != 1:
                    await asyncio.sleep(0.005)
            rejected, excess = await asyncio.open_connection("127.0.0.1", self.port)
            try:
                self.assertEqual(await asyncio.wait_for(rejected.read(1), 1), b"")
            except ConnectionResetError:
                pass
            await asyncio.wait_for(self.server.close(), 3)
            self.assertFalse(self.server.connections)
            try:
                self.assertEqual(await asyncio.wait_for(held_reader.read(1), 1), b"")
            except ConnectionResetError:
                pass
        finally:
            for writer in (held, excess):
                if writer:
                    writer.close()
                    try:
                        await asyncio.wait_for(writer.wait_closed(), 1)
                    except (ConnectionResetError, TimeoutError):
                        pass
