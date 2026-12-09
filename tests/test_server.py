import dns.rcode
import pytest

from dnsgate import server

from .conftest import UPSTREAM_IP, ask


@pytest.mark.parametrize("tcp", [False, True])
async def test_forwards_over_both_transports(upstream, tcp):
    listener = await server.start(server.Forwarder(upstream.addr), "127.0.0.1", 0)
    try:
        resp = await ask(listener.port, "example.com", tcp=tcp)
    finally:
        listener.close()
    assert resp.answer[0][0].address == UPSTREAM_IP
    assert upstream.queries == ["example.com."]


async def test_upstream_timeout_returns_servfail():
    # Nothing listens on this port, so the upstream query times out or is refused.
    forwarder = server.Forwarder(("127.0.0.1", 9), timeout=0.2)
    listener = await server.start(forwarder, "127.0.0.1", 0)
    try:
        resp = await ask(listener.port, "example.com")
    finally:
        listener.close()
    assert resp.rcode() == dns.rcode.SERVFAIL


async def test_garbage_is_dropped():
    forwarder = server.Forwarder(("127.0.0.1", 9))
    assert await forwarder.handle(b"\x00\x01garbage", False, "127.0.0.1") is None
