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
from store import CiphertextStore, publish_allocation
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


async def maintain_expiry(store: CiphertextStore, stop: asyncio.Event):
    while not stop.is_set():
        try:
            more = await asyncio.to_thread(store.sweep_expired)
            delay = 0.1 if more else 30
        except (sqlite3.Error, OSError):
            # Bounded retry on lock contention or transient storage failures.
            delay = 5
        try:
            await asyncio.wait_for(stop.wait(), delay)
        except TimeoutError:
            pass


def _online_path(store: Path) -> Path:
    return store.with_name(store.name + ".online")


async def serve(args):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["http/1.1"])
    context.load_cert_chain(args.certificate, args.key)
    service = CiphertextService(CiphertextStore(args.store), RelayStore(relay_path(args.store)),
                                OnlineCardStore(_online_path(args.store)), edge_peers=args.edge_peer)
    server = await BoundedTlsListener(context, service.handle, args.host, args.port,
                                     edge_peers=args.edge_peer).start()
    stop = asyncio.Event()
    maintenance = asyncio.create_task(maintain_expiry(service.store, stop))
    try:
        await server.serve_forever()
    finally:
        stop.set()
        try:
            await server.close()
        finally:
            await maintenance


def _mailbox_status_time(db: sqlite3.Connection) -> int:
    # Before the first service start a v1 mailbox may have no clock table or row.
    floor = 0
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='service_clock'").fetchone():
        row = db.execute("SELECT floor FROM service_clock WHERE id=1").fetchone()
        if row is not None:
            floor = row[0]
    return max(int(time.time()), floor)


def storage_status(path: Path, table: str) -> dict:
    # Route identities, grants and ciphertext never appear in monitoring output.
    started = time.perf_counter()
    if table not in ("slots", "grants", "entries"):
        raise ValueError("Unknown store type")
    backlog = {}
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.execute("BEGIN")  # Read the clock and backlog from the same snapshot.
        db.execute(f"SELECT expires FROM {table} WHERE state != 2 ORDER BY expires LIMIT 1").fetchone()
        if table == "slots":
            count, size, oldest = db.execute(
                "SELECT count(*), coalesce(sum(size), 0), min(expires) FROM slots "
                "WHERE state = 1 AND body IS NOT NULL AND expires <= ?", (_mailbox_status_time(db),)
            ).fetchone()
            backlog = {"expired_bodies": count, "expired_bytes": size,
                       "oldest_expiry": oldest}
    elapsed_ms = (time.perf_counter() - started) * 1000
    total = path.stat().st_size
    for suffix in ("-wal", "-shm"):
        try:
            total += Path(str(path) + suffix).stat().st_size
        except FileNotFoundError:
            pass
    return {"bytes": total, "read_ms": round(elapsed_ms, 2), **backlog}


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
        online = _online_path(args.store)
        if online.exists():
            stores["online"] = storage_status(online, "entries")
        print(json.dumps(stores, separators=(",", ":")))
        if (sum(store["bytes"] for store in stores.values()) > args.max_bytes or
                any(store["read_ms"] > args.max_read_ms for store in stores.values())):
            raise SystemExit(1)
    elif args.action == "provision-relay":
        provision_relay(args)
    else:
        if os.path.lexists(args.output):
            raise FileExistsError(args.output)
        store = CiphertextStore(args.store)
        if args.action == "provision-attachment":
            value = provision_attachment(store, args.file_id, args.bytes,
                                         args.chunk_bytes, args.lifetime)
            routes = value["routes"]
        elif args.action == "provision-public-card":
            route = store.provision_fixed(args.route, args.bytes, args.lifetime)
            routes = [route]
            value = {"version": 1, "type": "cvt-public-card-route",
                     "route": route, "objectBytes": args.bytes}
        else:
            route = store.provision(args.bytes, args.lifetime)
            publish_allocation(store, [route], args.output, lambda: route + "\n")
            return
        publish_allocation(store, routes, args.output,
                           lambda: json.dumps(value, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    main()
