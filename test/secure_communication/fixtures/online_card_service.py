"""Bounded local TLS fixture; credentials only travel through the parent pipe."""

import asyncio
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
from online_card_store import OnlineCardStore
from store import CiphertextStore


async def run():
    with tempfile.TemporaryDirectory(prefix="cvt-online-test-") as directory:
        root = Path(directory)
        online = OnlineCardStore(root / "online.db")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        tls = ensure_tls()
        context.load_cert_chain(tls / "localhost_certificate.pem",
                                tls / "localhost_test_key.pem")
        service = CiphertextService(CiphertextStore(root / "mailbox.db"), online=online)
        listener = await BoundedTlsListener(context, service.handle, "127.0.0.1", 0).start()
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()

        def wait_for_parent():
            sys.stdin.buffer.read(1)
            if not loop.is_closed():
                loop.call_soon_threadsafe(stop.set)

        threading.Thread(target=wait_for_parent, daemon=True).start()
        print(json.dumps(dict(port=listener.port)), flush=True)
        try:
            await asyncio.wait_for(stop.wait(), 45)
        except TimeoutError:
            pass
        finally:
            await listener.close()


if __name__ == "__main__":
    asyncio.run(run())
