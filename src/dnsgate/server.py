"""Async DNS listener (UDP + TCP) that forwards queries upstream."""

import asyncio
import logging
import struct
from typing import Protocol

from dnslib import RCODE, DNSRecord

log = logging.getLogger(__name__)

TCP_IDLE_TIMEOUT_S = 10.0  # RFC 7766 suggests seconds, not minutes


class Handler(Protocol):
    async def handle(self, data: bytes, via_tcp: bool, client: str) -> bytes | None: ...


async def query_udp(packet: bytes, addr: tuple[str, int], timeout: float) -> bytes:
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()
    query_id = packet[:2]

    class _Client(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, _addr) -> None:
            # Ignore stray datagrams whose transaction id does not match ours.
            if data[:2] == query_id and not fut.done():
                fut.set_result(data)

        def error_received(self, exc: Exception) -> None:
            if not fut.done():
                fut.set_exception(exc)

    transport, _ = await loop.create_datagram_endpoint(_Client, remote_addr=addr)
    try:
        transport.sendto(packet)
        return await asyncio.wait_for(fut, timeout)
    finally:
        transport.close()


async def query_tcp(packet: bytes, addr: tuple[str, int], timeout: float) -> bytes:
    async with asyncio.timeout(timeout):
        reader, writer = await asyncio.open_connection(*addr)
        try:
            writer.write(struct.pack("!H", len(packet)) + packet)
            await writer.drain()
            (length,) = struct.unpack("!H", await reader.readexactly(2))
            return await reader.readexactly(length)
        finally:
            writer.close()


def servfail(request: DNSRecord) -> bytes:
    reply = request.reply()
    reply.header.rcode = RCODE.SERVFAIL
    return reply.pack()


class Forwarder:
    """Plain forwarding handler: relays the client's packet upstream over the same transport."""

    def __init__(self, upstream: tuple[str, int], timeout: float = 3.0):
        self.upstream = upstream
        self.timeout = timeout

    async def forward(self, request: DNSRecord, data: bytes, via_tcp: bool) -> bytes:
        query = query_tcp if via_tcp else query_udp
        try:
            return await query(data, self.upstream, self.timeout)
        except (TimeoutError, OSError) as e:
            log.warning("upstream failed for %s: %r", request.q.qname, e)
            return servfail(request)

    async def handle(self, data: bytes, via_tcp: bool, client: str) -> bytes | None:
        try:
            request = DNSRecord.parse(data)
        except Exception:
            return None
        return await self.forward(request, data, via_tcp)


class _UDPServer(asyncio.DatagramProtocol):
    def __init__(self, handler: Handler):
        self.handler = handler
        self.tasks: set[asyncio.Task] = set()

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        task = asyncio.create_task(self._reply(data, addr))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def _reply(self, data: bytes, addr) -> None:
        response = await self.handler.handle(data, False, addr[0])
        if response is not None:
            self.transport.sendto(response, addr)


async def _serve_tcp(handler: Handler, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    client = writer.get_extra_info("peername")[0]
    try:
        while True:
            # Close idle or slow connections so clients cannot pin file descriptors.
            async with asyncio.timeout(TCP_IDLE_TIMEOUT_S):
                (length,) = struct.unpack("!H", await reader.readexactly(2))
                data = await reader.readexactly(length)
            response = await handler.handle(data, True, client)
            if response is None:
                break
            writer.write(struct.pack("!H", len(response)) + response)
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError, TimeoutError):
        pass
    finally:
        writer.close()


class Listener:
    def __init__(self, udp: asyncio.DatagramTransport, tcp: asyncio.Server, port: int):
        self.udp, self.tcp, self.port = udp, tcp, port

    def close(self) -> None:
        self.udp.close()
        self.tcp.close()


async def start(handler: Handler, host: str, port: int) -> Listener:
    loop = asyncio.get_running_loop()
    # Port 0: the OS picks a free UDP port whose TCP twin may be in use, so try a few.
    for attempts_left in reversed(range(5 if port == 0 else 1)):
        udp, _ = await loop.create_datagram_endpoint(
            lambda: _UDPServer(handler), local_addr=(host, port)
        )
        bound = udp.get_extra_info("sockname")[1]
        try:
            tcp = await asyncio.start_server(lambda r, w: _serve_tcp(handler, r, w), host, bound)
        except OSError:
            udp.close()
            if not attempts_left:
                raise
        else:
            return Listener(udp, tcp, bound)
