import dns.asyncquery
import dns.message
import pytest
from dnslib import QTYPE, RR, A, DNSRecord

from dnsgate import server

UPSTREAM_IP = "203.0.113.7"


class FakeUpstream:
    """Answers every A query with `answer_ip` (default UPSTREAM_IP); records queries."""

    def __init__(self):
        self.queries: list[str] = []
        self.answer_ip = UPSTREAM_IP

    async def handle(self, data: bytes, via_tcp: bool, client: str) -> bytes:
        request = DNSRecord.parse(data)
        self.queries.append(str(request.q.qname))
        reply = request.reply()
        if request.q.qtype == QTYPE.A:
            reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A(self.answer_ip), ttl=300))
        return reply.pack()


@pytest.fixture
async def upstream():
    fake = FakeUpstream()
    listener = await server.start(fake, "127.0.0.1", 0)
    fake.addr = ("127.0.0.1", listener.port)
    yield fake
    listener.close()


async def ask(port: int, name: str, rdtype: str = "A", tcp: bool = False) -> dns.message.Message:
    q = dns.message.make_query(name, rdtype)
    query = dns.asyncquery.tcp if tcp else dns.asyncquery.udp
    return await query(q, "127.0.0.1", port=port, timeout=3)
