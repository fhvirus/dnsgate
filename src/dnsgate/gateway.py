"""DNS handler that applies the policy before forwarding."""

import asyncio
import logging
import sqlite3
import time
from typing import Literal

from dnslib import AAAA, OPCODE, QTYPE, RR, A, DNSRecord

from .classifier import Classifier
from .policy import Decision, Policy, normalize
from .server import Forwarder
from .store import Store

log = logging.getLogger(__name__)

BLOCK_TTL = 60
# Answers allowed before a verdict exists get a short TTL so clients re-ask soon.
PROVISIONAL_TTL = 30
PROVISIONAL_REASONS = {"pending", "hold-timeout", "classify-error"}

Mode = Literal["open", "hold", "closed"]


def block_reply(request: DNSRecord, block_ip: str | None = None) -> bytes:
    """Null-route A/AAAA; answer every other type (HTTPS, SVCB, ...) with NODATA.

    With a block page, A points at it and AAAA gets NODATA, so browsers reach the page over
    IPv4 instead of failing on `::` first.
    """
    reply = request.reply()
    qname, qtype = request.q.qname, request.q.qtype
    if qtype == QTYPE.A:
        reply.add_answer(RR(qname, QTYPE.A, rdata=A(block_ip or "0.0.0.0"), ttl=BLOCK_TTL))
    elif qtype == QTYPE.AAAA and block_ip is None:
        reply.add_answer(RR(qname, QTYPE.AAAA, rdata=AAAA("::"), ttl=BLOCK_TTL))
    return reply.pack()


def cap_ttl(response: bytes, ttl: int) -> bytes:
    try:
        record = DNSRecord.parse(response)
    except Exception:
        return response
    for rr in record.rr + record.auth + record.ar:
        # OPT's TTL field carries EDNS flags, not a TTL.
        if rr.rtype != QTYPE.OPT:
            rr.ttl = min(rr.ttl, ttl)
    return record.pack()


class Gateway(Forwarder):
    def __init__(
        self,
        policy: Policy,
        store: Store,
        upstream: tuple[str, int],
        timeout: float = 3.0,
        classifier: Classifier | None = None,
        mode: Mode = "hold",
        hold_timeout_s: float = 1.5,
        block_ip: str | None = None,
    ):
        super().__init__(upstream, timeout)
        self.policy = policy
        self.store = store
        self.classifier = classifier
        self.mode = mode
        self.hold_timeout_s = hold_timeout_s
        self.block_ip = block_ip

    async def decide(self, domain: str) -> Decision:
        if decision := self.policy.lookup(domain):
            return decision
        if self.classifier is None:
            return Decision("allow", "unclassified")

        # Unknown without a verdict: only "closed" mode fails closed.
        fallback = "block" if self.mode == "closed" else "allow"
        task = self.classifier.submit(domain)
        if task is None:
            return Decision(fallback, "classify-error")
        if self.mode != "hold":
            return Decision(fallback, "pending")
        try:
            verdict = await asyncio.wait_for(asyncio.shield(task), self.hold_timeout_s)
        except TimeoutError:
            return Decision(fallback, "hold-timeout")
        if verdict is None:
            return Decision(fallback, "classify-error")
        return Decision("block" if verdict.block else "allow", f"llm:{verdict.category}")

    async def handle(self, data: bytes, via_tcp: bool, client: str) -> bytes | None:
        start = time.perf_counter()
        try:
            request = DNSRecord.parse(data)
        except Exception:
            return None
        if request.header.opcode != OPCODE.QUERY or not request.questions:
            return await self.forward(request, data, via_tcp)

        domain = normalize(str(request.q.qname))
        decision = await self.decide(domain)
        if decision.blocked:
            response = block_reply(request, self.block_ip)
        else:
            response = await self.forward(request, data, via_tcp)
            if decision.reason in PROVISIONAL_REASONS:
                response = cap_ttl(response, PROVISIONAL_TTL)

        latency_ms = (time.perf_counter() - start) * 1000
        qtype = QTYPE.get(request.q.qtype, str(request.q.qtype))
        try:
            self.store.log_query(
                client, domain, qtype, decision.action, decision.reason, latency_ms
            )
        except sqlite3.Error as e:  # a logging failure must not drop the DNS answer
            log.warning("query log write failed: %r", e)
        if decision.blocked:
            log.info("block %s (%s)", domain, decision.reason)
        return response
