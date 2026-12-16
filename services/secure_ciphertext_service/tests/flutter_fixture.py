"""Test-only loopback TLS fixture; emits configuration only to its parent pipe."""

import asyncio
import json
import ssl
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "test/secure_communication/fixtures"))
from prepare_tls import ensure_tls

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from server import CiphertextService
from store import CiphertextStore
from listener import BoundedTlsListener


async def main():
    fixtures = ensure_tls()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(fixtures / "localhost_certificate.pem", fixtures / "localhost_test_key.pem")
    with tempfile.TemporaryDirectory(prefix="cvt-tls-fixture-") as directory:
        store = CiphertextStore(Path(directory) / "objects.sqlite3")
        route = store.provision(4, 60)
        service = CiphertextService(store)
        server = await BoundedTlsListener(context, service.handle, "127.0.0.1", 0).start()
        try:
            print(json.dumps({"port": server.port, "route": route}), flush=True)
            # EOF is a graceful shutdown signal. No service stays alive after
            # the test closes its stdin; the hard deadline bounds orphaning.
            stopped = asyncio.Event()
            loop = asyncio.get_running_loop()

            def stop_on_eof():
                sys.stdin.buffer.read(1)
                if not loop.is_closed():
                    loop.call_soon_threadsafe(stopped.set)

            threading.Thread(target=stop_on_eof, daemon=True).start()
            await asyncio.wait_for(stopped.wait(), 45)
        finally:
            await server.close()
        async with asyncio.timeout(3):
            while service.active:
                await asyncio.sleep(0.01)


if __name__ == "__main__":
    asyncio.run(main())
