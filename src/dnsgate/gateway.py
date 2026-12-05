"""DNS handler that applies the policy before forwarding."""

import logging
import time

from dnslib import AAAA, OPCODE, QTYPE, RR, A, DNSRecord

from .policy import Decision, Policy, normalize
from .server import Forwarder
from .store import Store

log = logging.getLogger(__name__)

BLOCK_TTL = 60


def block_reply(request: DNSRecord) -> bytes:
    """Null-route A/AAAA; answer every other type (HTTPS, SVCB, ...) with NODATA."""
    reply = request.reply()
    qname, qtype = request.q.qname, request.q.qtype
    if qtype == QTYPE.A:
        reply.add_answer(RR(qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=BLOCK_TTL))
    elif qtype == QTYPE.AAAA:
        reply.add_answer(RR(qname, QTYPE.AAAA, rdata=AAAA("::"), ttl=BLOCK_TTL))
    return reply.pack()


class Gateway(Forwarder):
    def __init__(
        self, policy: Policy, store: Store, upstream: tuple[str, int], timeout: float = 3.0
    ):
        super().__init__(upstream, timeout)
        self.policy = policy
        self.store = store

    async def decide(self, domain: str) -> Decision:
        return self.policy.lookup(domain) or Decision("allow", "unclassified")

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
            response = block_reply(request)
        else:
            response = await self.forward(request, data, via_tcp)

        latency_ms = (time.perf_counter() - start) * 1000
        qtype = QTYPE.get(request.q.qtype, str(request.q.qtype))
        self.store.log_query(client, domain, qtype, decision.action, decision.reason, latency_ms)
        if decision.blocked:
            log.info("block %s (%s)", domain, decision.reason)
        return response
