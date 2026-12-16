"""Self-hosted TLS rendezvous for short-lived signed direct offers."""

from __future__ import annotations

import argparse
import asyncio
import sqlite3
import ssl
from pathlib import Path

try:
    from .listener import BoundedTlsListener
    from .protocol import dispatch, read_request, respond
    from .store import RendezvousError, RendezvousStore
except ImportError:  # direct script execution
    from listener import BoundedTlsListener
    from protocol import dispatch, read_request, respond
    from store import RendezvousError, RendezvousStore

from secure_transport_common.request_budget import RequestBudget
from secure_transport_common.edge_policy import EdgePolicy


class RendezvousService:
    def __init__(self, store: RendezvousStore, *, edge_peers=()):
        self.store = store
        self.requests = RequestBudget()
        self.edge = EdgePolicy(edge_peers)

    async def handle(self, reader, writer):
        try:
            peer = writer.get_extra_info("peername")
            if not self.edge.admit(peer, self.requests):
                await respond(writer, 429, b"", "application/octet-stream",
                              retry_after=self.edge.retry_after(peer, self.requests))
                return
            request = await read_request(reader)
            status, body, content_type = await asyncio.to_thread(dispatch, self.store, request)
            await respond(writer, status, body, content_type)
        except RendezvousError as error:
            await respond(writer, error.status, b"", "application/octet-stream")
        except (sqlite3.Error, OSError, TimeoutError, ConnectionError):
            # Do not put capabilities, addresses or offer bytes in logs.
            pass
        finally:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 2)
            except (TimeoutError, OSError):
                pass


async def serve(args) -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["http/1.1"])
    context.load_cert_chain(args.certificate, args.key)
    service = RendezvousService(RendezvousStore(args.store), edge_peers=args.edge_peer)
    server = await BoundedTlsListener(context, service.handle, args.host, args.port,
                                     edge_peers=args.edge_peer).start()
    try:
        await server.serve_forever()
    finally:
        await server.close()
        service.store.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", type=Path, required=True)
    action = parser.add_subparsers(dest="action", required=True)
    run = action.add_parser("serve")
    run.add_argument("--host", default="127.0.0.1")
    run.add_argument("--port", type=int, default=9443)
    run.add_argument("--certificate", type=Path, required=True)
    run.add_argument("--key", type=Path, required=True)
    run.add_argument("--edge-peer", action="append", default=[],
                     help="Exact controlled proxy socket IP; restrict network access to that peer")
    args = parser.parse_args()
    if args.action == "serve":
        asyncio.run(serve(args))


if __name__ == "__main__":
    main()
