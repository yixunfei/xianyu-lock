"""Real proxy/backend fairness, spoofed origin headers and TLS pre-admission."""
import asyncio
import base64
import hashlib
import json
import ssl
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "test/secure_communication/fixtures"))
from prepare_tls import ensure_tls

SERVICES = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVICES / 'secure_ciphertext_service'))
sys.path.insert(0, str(SERVICES / 'secure_ciphertext_service/tests'))
from online_card_store import OnlineCardStore
from online_card_test_support import solve_body
from server import CiphertextService
from store import CiphertextStore
from services.deploy.reverse_proxy import ProxyConfig, ProxyService, Route
from services.deploy.proxy_smoke import Probe
from services.secure_transport_common.tls_listener import BoundedTlsListener
from services.secure_transport_common.request_budget import RequestBudget


class OnlineEdgeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        root = Path(self.directory.name)
        fixtures = ensure_tls()
        certificate = fixtures / 'localhost_certificate.pem'
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(certificate, fixtures / 'localhost_test_key.pem')
        self.client = ssl.create_default_context(cafile=str(certificate))
        self.online = OnlineCardStore(root / 'online.db')
        self.service = CiphertextService(CiphertextStore(root / 'mailbox.db'), online=self.online,
                                         edge_peers=('127.0.0.1',))
        self.backend = await BoundedTlsListener(context, self.service.handle, '127.0.0.1', 0,
                                                edge_peers=('127.0.0.1',)).start()
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate.read_text())).hexdigest()
        routes = (Route('/public-card/v1/', '127.0.0.1', self.backend.port, pin),)
        self.proxy_service = ProxyService(ProxyConfig('127.0.0.1', 0, str(certificate), 'unused', routes))
        self.proxy = await BoundedTlsListener(context, self.proxy_service.handle, '127.0.0.1', 0).start()
        self.context = context
        self.token = base64.urlsafe_b64encode(bytes([2]) * 32).decode().rstrip('=')
        self.expires = int(time.time()) + 60

    async def asyncTearDown(self):
        await self.proxy.close()
        await self.backend.close()
        self.directory.cleanup()

    async def request(self, port, source, method, path, body=b'', forwarded='spoofed'):
        reader, writer = await asyncio.wait_for(asyncio.open_connection(
            '127.0.0.1', port, ssl=self.client, server_hostname='localhost',
            local_addr=(source, 0)), 3)
        headers = [f'{method} {path} HTTP/1.1', 'Host: localhost',
                   f'Content-Length: {len(body)}', f'Authorization: Bearer {self.token}',
                   f'X-Forwarded-For: {forwarded}']
        if method == 'POST':
            headers.append('Content-Type: application/json')
        try:
            writer.write(('\r\n'.join(headers) + '\r\n\r\n').encode() + body)
            await writer.drain()
            response = await asyncio.wait_for(reader.read(), 5)
            head, payload = response.split(b'\r\n\r\n', 1)
            return int(head.split(b' ')[1]), payload
        finally:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), 2)

    async def test_bad_requests_from_one_client_cannot_consume_another_clients_provision_budget(self):
        for index in range(4):
            status, _ = await self.request(self.proxy.port, '127.0.0.2', 'POST',
                                           '/public-card/v1/entries', b'{}', forwarded=f'192.0.2.{index}')
            self.assertEqual(status, 400)
        self.assertEqual((await self.request(self.proxy.port, '127.0.0.2', 'POST',
                                            '/public-card/v1/entries', b'{}'))[0], 429)
        # Six other clients share the same backend proxy peer. The former
        # backend four-per-minute bucket would reject all of them here.
        for index in range(6):
            source = f'127.0.0.{index + 3}'
            route = base64.urlsafe_b64encode(bytes([index + 1]) * 16).decode().rstrip('=')
            metadata = {'routes': [route], 'expires': self.expires}
            status, challenge = await self.request(self.proxy.port, source, 'POST',
                                                   '/public-card/v1/challenge', json.dumps(metadata).encode())
            self.assertEqual(status, 200)
            proof = await asyncio.to_thread(self.solve, metadata, json.loads(challenge))
            self.assertEqual((await self.request(self.proxy.port, source, 'POST',
                                                '/public-card/v1/entries', proof))[0], 204)

    @staticmethod
    def solve(metadata, work):
        raw = base64.urlsafe_b64decode(work['challenge'])
        for nonce in range(1 << 26):
            encoded = nonce.to_bytes(8, 'big')
            digest = hashlib.sha256(b'cvt-online-work-v1\0' + raw + encoded).digest()
            if int.from_bytes(digest, 'big') >> (256 - work['difficulty']) == 0:
                return json.dumps({**metadata, 'challenge': work['challenge'], 'nonce': encoded.hex()}).encode()
        raise AssertionError('Test work deadline exceeded')

    async def test_untrusted_peer_cannot_delegate_source_limits_using_headers(self):
        self.service.requests = RequestBudget(per_minute=1)
        self.assertEqual((await self.request(self.backend.port, '127.0.0.2', 'GET',
                                            '/public-card/v1/status', forwarded='192.0.2.1'))[0], 204)
        self.assertEqual((await self.request(self.backend.port, '127.0.0.2', 'GET',
                                            '/public-card/v1/status', forwarded='192.0.2.2'))[0], 429)

    async def test_deployment_smoke_uses_real_challenge_and_expiring_object_address(self):
        certificate = ensure_tls() / 'localhost_certificate.pem'
        probe = Probe('localhost', self.proxy.port, certificate)
        await asyncio.wait_for(asyncio.to_thread(probe.online_card), 35)
        self.assertEqual(probe.checks, ['online_work_provision_private_receive_and_expiring_tombstone'])

    async def test_slow_handshake_source_keeps_slots_for_other_sources(self):
        listener = await BoundedTlsListener(self.context, self.service.handle, '127.0.0.1', 0,
                                            maximum_per_source=2, handshake_timeout=1).start()
        held = []
        try:
            for _ in range(2):
                _, writer = await asyncio.open_connection('127.0.0.1', listener.port,
                                                          local_addr=('127.0.0.2', 0))
                held.append(writer)
            async with asyncio.timeout(1):
                while listener.sources.get('127.0.0.2', 0) != 2:
                    await asyncio.sleep(0.005)
            rejected, third = await asyncio.open_connection('127.0.0.1', listener.port,
                                                             local_addr=('127.0.0.2', 0))
            held.append(third)
            try:
                self.assertEqual(await asyncio.wait_for(rejected.read(1), 1), b'')
            except ConnectionResetError:
                pass
            self.assertEqual((await self.request(listener.port, '127.0.0.3', 'GET',
                                                '/public-card/v1/status'))[0], 204)
        finally:
            await listener.close()
            for writer in held:
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), 1)
                except (TimeoutError, ConnectionResetError):
                    pass
        self.assertFalse(listener.sources)


if __name__ == '__main__':
    unittest.main()
