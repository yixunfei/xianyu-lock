"""Self-hosted TLS ciphertext transport; no account database or remote admin."""

from __future__ import annotations

import argparse
import asyncio
from contextlib import closing
import json
import os
import sqlite3
import ssl
import time
from pathlib import Path

from protocol import RequestError, read_request, respond
from listener import BoundedTlsListener
from secure_transport_common.request_budget import RequestBudget
from secure_transport_common.edge_policy import EdgePolicy
from store import CiphertextStore
from attachments import DEFAULT_CHUNK_BYTES, provision_attachment
from relay_store import RelayStore
from online_card_store import OnlineCardStore
from relay_cli import add_relay_command, provision_relay, relay_path

MAX_CONNECTIONS = 32
MAX_RATE_IDENTITIES = 4096
CONNECTIONS_PER_MINUTE = 120


class CiphertextService:
    def __init__(self, store: CiphertextStore, relay: RelayStore | None = None, online: OnlineCardStore | None = None,
                 *, edge_peers=()):
        self.store = store
        self.relay = relay
        self.online = online
        self.edge = EdgePolicy(edge_peers)
        self.provisions = RequestBudget(per_minute=4, maximum_identities=MAX_RATE_IDENTITIES)
        self.challenges = RequestBudget(per_minute=16, maximum_identities=MAX_RATE_IDENTITIES)
        self.edge_allocations = RequestBudget(per_minute=256, maximum_identities=1)
        self.active = 0
        self.requests = RequestBudget(
            per_minute=CONNECTIONS_PER_MINUTE,
            maximum_identities=MAX_RATE_IDENTITIES,
        )

    def _admit(self, writer: asyncio.StreamWriter) -> bool:
        if self.active >= MAX_CONNECTIONS:
            return False
        peer = writer.get_extra_info("peername")
        if not peer:
            return False
        return self.edge.admit(peer, self.requests)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        admitted = self._admit(writer)
        if admitted:
            self.active += 1
        try:
            if not admitted:
                peer = writer.get_extra_info("peername")
                retry_after = (None if self.active >= MAX_CONNECTIONS else
                               self.edge.retry_after(peer, self.requests))
                await respond(writer, 429, retry_after=retry_after)
                return
            request = await read_request(reader)
            if request.online_operation is not None:
                await self.handle_online(request, writer)
                return
            if request.route is None:
                await respond(writer, 204, deployment=True, authorized_relay=self.relay is not None)
                return
            # The worker keeps its transaction owner if the socket disconnects.
            # There are at most MAX_CONNECTIONS workers, and SQLite waits are
            # bounded. Receipt loss never rewrites an occupied slot.
            if request.relay_authorization is not None:
                if self.relay is None:
                    await respond(writer, 404)
                    return
                status, body = await asyncio.to_thread(
                    self.relay.transact, request.method, request.route,
                    *request.relay_authorization, request.body)
            else:
                status, body = await asyncio.to_thread(
                    self.store.transact, request.method, request.route, request.body)
            verified = request.method == "HEAD" and request.relay_authorization is not None and status == 204
            await respond(writer, status, body, deployment=verified, authorized_relay=verified)
        except RequestError as error:
            await respond(writer, error.status)
        except (sqlite3.Error, OSError, TimeoutError, ConnectionError):
            # No URL, exception text, headers or ciphertext enter logs.
            # A persistence failure can have an uncertain commit outcome.
            pass
        finally:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 2)
            except (TimeoutError, OSError):
                pass
            if admitted:
                self.active -= 1

    async def handle_online(self, request, writer):
        if self.online is None:
            await respond(writer, 404)
            return
        target, token = request.online_operation
        if target == "status":
            await respond(writer, 204)
            return
        if target in ("challenge", "provision"):
            peer = writer.get_extra_info("peername")
            budget = self.challenges if target == "challenge" else self.provisions
            admitted = (self.edge_allocations.admit("controlled-edge") if self.edge.is_edge(peer)
                        else bool(peer) and budget.admit(str(peer[0])))
            if not admitted:
                if not peer:
                    retry_after = 1
                elif self.edge.is_edge(peer):
                    retry_after = self.edge_allocations.retry_after("controlled-edge")
                else:
                    retry_after = budget.retry_after(str(peer[0]))
                await respond(writer, 429, retry_after=retry_after)
                return
            operation = self.online.challenge if target == "challenge" else self.online.provision
            status, body = await asyncio.to_thread(operation, request.body, token)
        else:
            status, body = await asyncio.to_thread(self.online.transact, request.method,
                                                  request.route, token, request.body)
        await respond(writer, status, body)


async def serve(args):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["http/1.1"])
    context.load_cert_chain(args.certificate, args.key)
    service = CiphertextService(CiphertextStore(args.store), RelayStore(relay_path(args.store)),
                                OnlineCardStore(Path(str(args.store) + ".online")), edge_peers=args.edge_peer)
    server = await BoundedTlsListener(context, service.handle, args.host, args.port,
                                     edge_peers=args.edge_peer).start()
    try:
        await server.serve_forever()
    finally:
        await server.close()


def storage_status(path: Path, table: str) -> dict:
    # Counts filesystem bytes and times one indexed active-slot query. Route
    # identities, grants and ciphertext never appear in monitoring output.
    started = time.perf_counter()
    if table not in ("slots", "grants"):
        raise ValueError("Unknown store type")
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.execute(f"SELECT expires FROM {table} WHERE state != 2 ORDER BY expires LIMIT 1").fetchone()
    elapsed_ms = (time.perf_counter() - started) * 1000
    total = path.stat().st_size
    for suffix in ("-wal", "-shm"):
        try:
            total += Path(str(path) + suffix).stat().st_size
        except FileNotFoundError:
            pass
    return {"bytes": total, "read_ms": round(elapsed_ms, 2)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", type=Path, required=True)
    actions = parser.add_subparsers(dest="action", required=True)
    monitor = actions.add_parser("storage-status", help="local capacity and indexed read latency")
    monitor.add_argument("--max-bytes", type=int, required=True, help="combined SQLite file budget")
    monitor.add_argument("--max-read-ms", type=int, required=True, help="per-store read latency budget")
    add_relay_command(actions)
    run = actions.add_parser("serve")
    run.add_argument("--host", default="127.0.0.1")
    run.add_argument("--port", type=int, default=8443)
    run.add_argument("--certificate", type=Path, required=True)
    run.add_argument("--key", type=Path, required=True)
    run.add_argument("--edge-peer", action="append", default=[],
                     help="Exact controlled proxy socket IP; restrict network access to that peer")
    provision = actions.add_parser("provision")
    provision.add_argument("--bytes", type=int, required=True)
    provision.add_argument("--lifetime", type=int, default=86400)
    provision.add_argument("--output", type=Path, required=True)
    public_card = actions.add_parser("provision-public-card")
    public_card.add_argument("--route", required=True,
                             help="canonical Base64url route derived by the signed card")
    public_card.add_argument("--bytes", type=int, required=True,
                             help="exact encoded public-card proof length")
    public_card.add_argument("--lifetime", type=int, default=86400)
    public_card.add_argument("--output", type=Path, required=True)
    attachment = actions.add_parser("provision-attachment")
    attachment.add_argument("--file-id", required=True)
    attachment.add_argument("--bytes", type=int, required=True)
    attachment.add_argument("--chunk-bytes", type=int, default=DEFAULT_CHUNK_BYTES)
    attachment.add_argument("--lifetime", type=int, default=86400)
    attachment.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.action == "serve":
        asyncio.run(serve(args))
    elif args.action == "storage-status":
        if min(args.max_bytes, args.max_read_ms) <= 0:
            parser.error("monitoring budgets must be positive")
        stores = {"mailbox": storage_status(args.store, "slots")}
        if relay_path(args.store).exists():
            stores["relay"] = storage_status(relay_path(args.store), "grants")
        print(json.dumps(stores, separators=(",", ":")))
        if (sum(store["bytes"] for store in stores.values()) > args.max_bytes or
                any(store["read_ms"] > args.max_read_ms for store in stores.values())):
            raise SystemExit(1)
    elif args.action == "provision-relay":
        provision_relay(args)
    else:
        # Exclusive output creation avoids overwriting an existing capability.
        # No capability is printed to stdout or passed on a process command line.
        descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="ascii") as output:
            store = CiphertextStore(args.store)
            if args.action == "provision-attachment":
                value = provision_attachment(store, args.file_id, args.bytes,
                                             args.chunk_bytes, args.lifetime)
                output.write(json.dumps(value, separators=(",", ":")) + "\n")
            elif args.action == "provision-public-card":
                route = store.provision_fixed(args.route, args.bytes, args.lifetime)
                value = {
                    "version": 1,
                    "type": "cvt-public-card-route",
                    "route": route,
                    "objectBytes": args.bytes,
                }
                output.write(json.dumps(value, separators=(",", ":")) + "\n")
            else:
                output.write(store.provision(args.bytes, args.lifetime) + "\n")
            output.flush()
            os.fsync(output.fileno())


if __name__ == "__main__":
    main()
