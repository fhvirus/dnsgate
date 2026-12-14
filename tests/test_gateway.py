import sqlite3

import pytest

from dnsgate import server
from dnsgate.gateway import Gateway
from dnsgate.policy import Policy
from dnsgate.store import Store

from .conftest import UPSTREAM_IP, ask


@pytest.fixture
async def gateway(upstream):
    store = Store()
    policy = Policy(store, blocklist={"ads.example"})
    gw = Gateway(policy, store, upstream.addr)
    listener = await server.start(gw, "127.0.0.1", 0)
    gw.port = listener.port
    yield gw
    listener.close()


@pytest.mark.parametrize("tcp", [False, True])
async def test_blocked_a_and_aaaa_are_null_routed(gateway, upstream, tcp):
    a = await ask(gateway.port, "x.ads.example", "A", tcp=tcp)
    aaaa = await ask(gateway.port, "x.ads.example", "AAAA", tcp=tcp)
    assert a.answer[0][0].address == "0.0.0.0"
    assert aaaa.answer[0][0].address == "::"
    assert upstream.queries == []


async def test_blocked_https_record_gets_nodata(gateway, upstream):
    resp = await ask(gateway.port, "ads.example", "HTTPS")
    assert resp.answer == []
    assert upstream.queries == []


async def test_unknown_domain_is_forwarded_and_logged(gateway, upstream):
    resp = await ask(gateway.port, "Example.COM", "A")
    assert resp.answer[0][0].address == UPSTREAM_IP
    rows = gateway.store.db.execute(
        "SELECT domain, qtype, action, reason FROM query_log"
    ).fetchall()
    assert rows == [("example.com", "A", "allow", "unclassified")]


async def test_answers_even_when_the_query_log_fails(gateway, monkeypatch):
    def readonly(*args):
        raise sqlite3.OperationalError("attempt to write a readonly database")

    monkeypatch.setattr(gateway.store, "log_query", readonly)
    assert (await ask(gateway.port, "example.com")).answer[0][0].address == UPSTREAM_IP


async def test_block_page_address_replaces_null_route(upstream):
    store = Store()
    gw = Gateway(
        Policy(store, blocklist={"ads.example"}), store, upstream.addr, block_ip="10.0.0.1"
    )
    listener = await server.start(gw, "127.0.0.1", 0)
    try:
        a = await ask(listener.port, "ads.example", "A")
        aaaa = await ask(listener.port, "ads.example", "AAAA")
    finally:
        listener.close()
    assert a.answer[0][0].address == "10.0.0.1"
    assert aaaa.answer == []  # NODATA, so browsers use IPv4 and reach the page
