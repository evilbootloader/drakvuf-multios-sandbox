"""The listener's own limits: how many connections, and how long one may keep the server waiting.

`python -m uvicorn` has neither. `--limit-concurrency` counts a connection that never sends a request
and then answers 503 to those that do, `--timeout-keep-alive` starts only after a first response, and
asyncio gives a TLS handshake 60 seconds. So a client with no account could open connections, say
nothing, and take every descriptor of the one process that also serves Dom0's heartbeats: running jobs
lost their lease (review of 2026-12-24, finding 24). The unit (Makefile, `web_sandbox`) therefore runs

    python -m uvicorn sandbox_platform.app:app --loop sandbox_platform.server:new_loop
                                               --http sandbox_platform.server:Protocol

Both flags, or neither: the loop admits connections and does the handshake, the protocol says which of
them are waiting for their client.

**The rule: when the server is full, the connection that has kept it waiting longest goes.** Waiting is
no complete request yet (the handshake included), an idle keep-alive, or an answer the client does not
read. A client that sends its request is not waiting, so a flood of silent connections costs an honest
one nothing, and an event stream or a worker's long poll is never closed to make room. When every
connection is being served, the new one is refused.

**Raising the descriptor limit alone would make this worse.** An accepted TLS connection costs about
313 KiB before a byte is read (asyncio's buffer; measured 2026-12-24 with 1,000 of them), so 65,536
descriptors would be 20 GiB on a 4 GiB DomU. `MAX_CONNECTIONS` is the bound, and the unit's LimitNOFILE
sits far above it.
"""

from __future__ import annotations

import asyncio
import logging
import time

from uvicorn.protocols.http.h11_impl import H11Protocol

from .config import settings

log = logging.getLogger("uvicorn.error")


class Connections:
    """Every open connection by its socket, and the waiting ones, the longest-waiting first."""

    def __init__(self, limit: int):
        self.limit = limit
        self._open: dict[object, asyncio.Transport] = {}
        self._waiting: dict[object, None] = {}      # a dict keeps insertion order
        self._shed, self._reported = 0, 0.0

    def __len__(self) -> int:
        return len(self._open)

    def admit(self, transport: asyncio.Transport) -> bool:
        """Take a new connection in, closing the longest-waiting one if the server is full."""
        while len(self._open) >= self.limit:
            self._report()
            oldest = next(iter(self._waiting), None)
            if oldest is None:
                return False
            old = self._open[oldest]
            self.forget(oldest)
            old.abort()
        key = transport.get_extra_info("socket")
        self._open[key] = transport
        self._waiting[key] = None
        return True

    def waits(self, key: object, waiting: bool) -> None:
        if not waiting:
            self._waiting.pop(key, None)
        elif key in self._open:
            self._waiting.setdefault(key)

    def forget(self, key: object) -> None:
        self._open.pop(key, None)
        self._waiting.pop(key, None)

    def _report(self) -> None:
        """One line a minute at most: a flood must not also fill the disk with its own log."""
        self._shed += 1
        now = time.monotonic()
        if now - self._reported >= 60 or not self._reported:
            log.warning("connection limit (MAX_CONNECTIONS=%d) reached; %d connection(s) closed or refused"
                        " since the last such line", self.limit, self._shed)
            self._shed, self._reported = 0, now


connections = Connections(settings.max_connections)


class _Early(asyncio.Protocol):
    """Holds what arrives between the end of a handshake and the HTTP protocol taking over."""

    def __init__(self):
        self.data, self.lost = [], False

    def data_received(self, data):
        self.data.append(data)

    def connection_lost(self, exc):
        self.lost = True


class _Accepted(asyncio.Protocol):
    """A connection from accept() to the HTTP protocol: admission, then the TLS handshake."""

    def __init__(self, loop, factory, context):
        self._loop, self._factory, self._context = loop, factory, context

    def connection_made(self, transport):
        if not connections.admit(transport):
            transport.abort()
        elif self._context is None:
            protocol = self._factory()
            transport.set_protocol(protocol)
            protocol.connection_made(transport)
        else:
            transport.pause_reading()       # what comes belongs to the TLS protocol, set a moment later
            self._handshaking = self._loop.create_task(self._handshake(transport))

    async def _handshake(self, transport):
        early = _Early()
        try:
            tls = await self._loop.start_tls(transport, early, self._context, server_side=True,
                                             ssl_handshake_timeout=settings.tls_handshake_timeout)
        except Exception as exc:  # noqa: BLE001 - a scanner, a plain-HTTP client, or one closed to make room
            log.debug("TLS handshake failed: %s", exc)
            connections.forget(transport.get_extra_info("socket"))
            transport.abort()
            return
        if tls is None or early.lost:       # gone during, or right after, its handshake
            connections.forget(transport.get_extra_info("socket"))
            return
        protocol = self._factory()
        tls.set_protocol(protocol)
        protocol.connection_made(tls)
        for data in early.data:
            protocol.data_received(data)


class _Loop(asyncio.SelectorEventLoop):
    async def create_server(self, protocol_factory, *args, ssl=None, **kwargs):
        return await super().create_server(lambda: _Accepted(self, protocol_factory, ssl), *args, **kwargs)


def new_loop() -> asyncio.AbstractEventLoop:
    """For uvicorn's `--loop`."""
    return _Loop()


class Protocol(H11Protocol):
    """uvicorn's HTTP protocol, for its `--http`, with a time limit on every wait for the client."""

    _socket = _request_timer = _write_timer = None

    def connection_made(self, transport):
        super().connection_made(transport)
        self._socket = transport.get_extra_info("socket")
        self._settle()

    def _settle(self) -> None:
        """Whether the client has the next move, and since when."""
        cycle = self.cycle
        no_request = cycle is None or cycle.response_complete or cycle.more_body
        if not no_request:
            self._stop("_request_timer")
        elif self._request_timer is None:
            self._request_timer = self.loop.call_later(settings.request_timeout, self.transport.abort)
        connections.waits(self._socket, no_request or self.flow.write_paused)

    def _stop(self, name: str) -> None:
        timer = getattr(self, name)
        if timer is not None:
            timer.cancel()
            setattr(self, name, None)

    def data_received(self, data):
        super().data_received(data)
        if self._socket is not None:
            self._settle()

    def on_response_complete(self):
        super().on_response_complete()
        if self._socket is not None:
            self._settle()

    def pause_writing(self):
        super().pause_writing()
        self._stop("_write_timer")
        self._write_timer = self.loop.call_later(settings.write_timeout, self.transport.abort)
        connections.waits(self._socket, True)

    def resume_writing(self):
        super().resume_writing()
        self._stop("_write_timer")
        if self._socket is not None:
            self._settle()

    def _done(self) -> None:
        self._stop("_request_timer")
        self._stop("_write_timer")
        connections.forget(self._socket)
        self._socket = None

    def handle_websocket_upgrade(self, event):
        # A complete request, and from here the console's: its own handler authenticates and closes it
        self._done()
        super().handle_websocket_upgrade(event)

    def connection_lost(self, exc):
        self._done()
        super().connection_lost(exc)
