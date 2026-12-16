"""Bounded local TLS fixture; credentials only travel through the parent pipe."""

import asyncio
import base64
import json
from pathlib import Path
import ssl
import sys
import tempfile
import threading

FIXTURES = Path(__file__).resolve().parent
sys.path.insert(0, str(FIXTURES.parents[2] / "services/secure_ciphertext_service"))
from prepare_tls import ensure_tls
from server import CiphertextService
from listener import BoundedTlsListener
from relay_store import RelayStore
from store import CiphertextStore


def encoded(size, byte):
    return base64.urlsafe_b64encode(bytes([byte]) * size).decode().rstrip("=")


async def run():
    with tempfile.TemporaryDirectory(prefix="cvt-relay-test-") as directory:
        root = Path(directory)
        relay = RelayStore(root / "relay.db")
        sender, recipient = relay.provision(
            sender_binding=encoded(32, 1), recipient_binding=encoded(32, 2),
            generation=encoded(16, 3), size=4, lifetime=60)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        tls = ensure_tls()
        context.load_cert_chain(tls / "localhost_certificate.pem",
                                tls / "localhost_test_key.pem")
        service = CiphertextService(CiphertextStore(root / "mailbox.db"), relay)
        listener = await BoundedTlsListener(context, service.handle, "127.0.0.1", 0).start()
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()

        def wait_for_parent():
            sys.stdin.buffer.read(1)
            if not loop.is_closed():
                loop.call_soon_threadsafe(stop.set)

        threading.Thread(target=wait_for_parent, daemon=True).start()
        print(json.dumps(dict(port=listener.port, sender=sender, recipient=recipient)), flush=True)
        try:
            await asyncio.wait_for(stop.wait(), 45)
        except TimeoutError:
            pass
        finally:
            await listener.close()


if __name__ == "__main__":
    asyncio.run(run())
