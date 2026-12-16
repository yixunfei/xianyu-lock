"""Own accepted sockets before TLS allocates handshake state."""

from __future__ import annotations

import asyncio
import logging
import socket
import ssl
from functools import partial
from .edge_policy import EdgePolicy
from .request_budget import RequestBudget


class BoundedTlsListener:
    def __init__(self, context: ssl.SSLContext, handler, host: str, port: int,
                 *, maximum_connections: int = 32, handshake_timeout: float = 5,
                 maximum_per_source: int = 8, edge_peers=()):
        if not 1 <= maximum_connections <= 32 or not 0 < handshake_timeout <= 5:
            raise ValueError("Invalid TLS listener limits")
        if not 1 <= maximum_per_source <= 32:
            raise ValueError("Invalid TLS source limit")
        self.edge = EdgePolicy(edge_peers)
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.socket = socket.create_server((host, port), family=family, backlog=64)
        self.socket.setblocking(False)
        self.context = context
        self.handler = handler
        self.maximum_connections = maximum_connections
        self.handshake_timeout = handshake_timeout
        self.maximum_per_source = min(maximum_per_source, maximum_connections)
        self.sources: dict[str, int] = {}
        self.accepts = RequestBudget(per_minute=120)
        self.connections: set[asyncio.Task] = set()
        self.accepting: asyncio.Task | None = None
        self.closed = False

    @property
    def port(self) -> int:
        return self.socket.getsockname()[1]

    async def start(self):
        if self.closed or self.accepting is not None:
            raise RuntimeError("Listener unavailable or already started")
        self.accepting = asyncio.create_task(self._accept())
        return self

    async def _accept(self):
        loop = asyncio.get_running_loop()
        while True:
            connection, peer = await loop.sock_accept(self.socket)
            source = str(peer[0])
            source_limit = self.maximum_connections if self.edge.is_edge(peer) else self.maximum_per_source
            if (len(self.connections) >= self.maximum_connections or
                    self.sources.get(source, 0) >= source_limit or
                    not self.edge.admit(peer, self.accepts)):
                connection.close()
                continue
            self.sources[source] = self.sources.get(source, 0) + 1
            task = asyncio.create_task(self._connection(connection))
            self.connections.add(task)
            task.add_done_callback(partial(self._finished, connection=connection, source=source))

    def _finished(self, task, *, connection, source):
        # A task cancelled before its first coroutine step never enters the
        # coroutine's finally block; its accepted socket still needs an owner.
        connection.close()
        self.connections.discard(task)
        remaining = self.sources[source] - 1
        if remaining:
            self.sources[source] = remaining
        else:
            del self.sources[source]
        if not task.cancelled() and task.exception() is not None:
            # Do not render the exception: it may contain remote input.
            logging.getLogger(__name__).error("TLS connection handler failed")

    async def _connection(self, connection: socket.socket):
        transport = None
        try:
            loop = asyncio.get_running_loop()
            reader = asyncio.StreamReader(limit=8192)
            protocol = asyncio.StreamReaderProtocol(reader)
            transport, _ = await loop.connect_accepted_socket(
                lambda: protocol, connection, ssl=self.context,
                ssl_handshake_timeout=self.handshake_timeout, ssl_shutdown_timeout=2,
            )
            writer = asyncio.StreamWriter(transport, protocol, reader, loop)
            await self.handler(reader, writer)
        except (OSError, TimeoutError, ConnectionError):
            pass
        finally:
            if transport is not None:
                transport.abort()
            else:
                connection.close()

    async def serve_forever(self):
        if self.closed or self.accepting is None:
            raise RuntimeError("Listener not running")
        await self.accepting

    async def close(self):
        self.closed = True
        if self.accepting is not None:
            self.accepting.cancel()
            await asyncio.gather(self.accepting, return_exceptions=True)
        self.socket.close()
        pending = list(self.connections)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
