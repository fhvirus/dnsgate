import asyncio
import sqlite3

import pytest

from dnsgate import server
from dnsgate.classifier import INVALID_REPLY_TTL_S, Classifier
from dnsgate.gateway import PROVISIONAL_TTL, Gateway
from dnsgate.llm import INVALID_REPLY
from dnsgate.policy import Policy
from dnsgate.store import Store

from .conftest import UPSTREAM_IP, ask
from .fakes import FakeJudge


async def test_concurrent_submits_share_one_judge_call():
    judge = FakeJudge({}, delay=0.05)
    classifier = Classifier(judge, Store(), ttl_s=60)
    tasks = [classifier.submit("example.com") for _ in range(5)]
    results = await asyncio.gather(*tasks)
    assert len(judge.calls) == 1
    assert all(r.category == "benign" for r in results)
    assert classifier.inflight == {}


async def test_failure_is_not_cached_and_backs_off():
    judge = FakeJudge({})
    judge.fail = True
    store = Store()
    classifier = Classifier(judge, store, ttl_s=60, retry_after_s=60)
    assert await classifier.submit("example.com") is None
    assert store.get_verdict("example.com") is None
    assert classifier.submit("example.com") is None  # in backoff: no new LLM call
    assert len(judge.calls) == 1


async def test_unwritable_database_still_returns_verdict_without_paying_again():
    def readonly(*_):
        raise sqlite3.OperationalError("attempt to write a readonly database")

    judge = FakeJudge({"evil.com": ("phishing", True)})
    store = Store()
    store.put_verdict = readonly
    classifier = Classifier(judge, store, ttl_s=60, retry_after_s=60)
    verdict = await classifier.submit("evil.com")
    assert verdict.block
    assert classifier.submit("evil.com") is None  # backing off, no second LLM call
    assert len(judge.calls) == 1


async def test_hostnames_beyond_budget_share_one_verdict():
    judge = FakeJudge({"evil.com": ("phishing", True)})
    store = Store()
    classifier = Classifier(judge, store, ttl_s=60, max_hostnames=2)
    for name in ("a.evil.com", "b.evil.com", "c.evil.com", "d.evil.com"):
        if Policy(store).lookup(name) is None:  # as the gateway does: cache first
            await classifier.submit(name)
    # Two hostnames on their own, then one call for the registrable domain, shared.
    assert [c[0] for c in judge.calls] == ["a.evil.com", "b.evil.com", "evil.com"]
    assert store.get_verdict("*.evil.com").block
    assert Policy(store).lookup("e.evil.com").reason == "cache:phishing"
    assert Policy(store).lookup("a.evil.com").reason == "cache:benign"  # own verdict first


async def test_expired_backoffs_are_dropped():
    judge = FakeJudge({})
    judge.fail = True
    classifier = Classifier(judge, Store(), ttl_s=60, retry_after_s=0)
    await classifier.submit("a.com")
    await classifier.submit("b.com")
    assert list(classifier.failed_until) == ["b.com"]


async def test_invalid_reply_is_cached_for_at_most_an_hour():
    store = Store()
    classifier = Classifier(FakeJudge({"x.com": (INVALID_REPLY, True)}), store, ttl_s=86400)
    await classifier.submit("x.com")
    created, expires = store.db.execute(
        "SELECT created_at, expires_at FROM verdict WHERE domain = 'x.com'"
    ).fetchone()
    assert expires - created == INVALID_REPLY_TTL_S


async def make_gateway(upstream, judge, mode, hold_timeout_s=1.0):
    store = Store()
    classifier = Classifier(judge, store, ttl_s=60)
    gw = Gateway(Policy(store), store, upstream.addr, 3.0, classifier, mode, hold_timeout_s)
    listener = await server.start(gw, "127.0.0.1", 0)
    return gw, listener


def reasons(gw):
    return [r[0] for r in gw.store.db.execute("SELECT reason FROM query_log ORDER BY ts")]


async def test_hold_mode_blocks_on_first_query(upstream):
    gw, listener = await make_gateway(
        upstream, FakeJudge({"www.casino.bet": ("gambling", True)}), "hold"
    )
    try:
        first = await ask(listener.port, "www.casino.bet")
        second = await ask(listener.port, "www.casino.bet")
    finally:
        listener.close()
    assert first.answer[0][0].address == "0.0.0.0"
    assert second.answer[0][0].address == "0.0.0.0"
    assert reasons(gw) == ["llm:gambling", "cache:gambling"]
    assert upstream.queries == []


async def test_hold_timeout_allows_with_short_ttl_then_cache_blocks(upstream):
    judge = FakeJudge({"casino.bet": ("gambling", True)}, delay=0.3)
    gw, listener = await make_gateway(upstream, judge, "hold", hold_timeout_s=0.05)
    try:
        first = await ask(listener.port, "casino.bet")
        await asyncio.sleep(0.4)
        second = await ask(listener.port, "casino.bet")
    finally:
        listener.close()
    assert first.answer[0][0].address == UPSTREAM_IP
    assert first.answer[0].ttl <= PROVISIONAL_TTL
    assert second.answer[0][0].address == "0.0.0.0"
    assert reasons(gw) == ["hold-timeout", "cache:gambling"]


@pytest.mark.parametrize(("mode", "first_ip"), [("open", UPSTREAM_IP), ("closed", "0.0.0.0")])
async def test_open_and_closed_modes_do_not_wait(upstream, mode, first_ip):
    judge = FakeJudge({}, delay=0.2)
    gw, listener = await make_gateway(upstream, judge, mode)
    try:
        first = await ask(listener.port, "example.com")
        await asyncio.sleep(0.3)
        second = await ask(listener.port, "example.com")
    finally:
        listener.close()
    assert first.answer[0][0].address == first_ip
    assert second.answer[0][0].address == UPSTREAM_IP
    assert reasons(gw) == ["pending", "cache:benign"]


async def test_each_hostname_is_classified_once(upstream):
    # Per hostname: user sites on one builder (a.weeblysite.com) each get their own verdict.
    judge = FakeJudge({})
    gw, listener = await make_gateway(upstream, judge, "hold")
    try:
        for name in ("a.example.com", "a.example.com", "b.example.com"):
            await ask(listener.port, name)
    finally:
        listener.close()
    assert [c[0] for c in judge.calls] == ["a.example.com", "b.example.com"]
