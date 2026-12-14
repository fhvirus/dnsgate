"""Baseline: ask public filtering resolvers about the eval dataset.

Each domain is resolved through an unfiltered reference (Cloudflare 1.1.1.1) and every filtering
resolver below. A filter counts as blocking when it answers NXDOMAIN/REFUSED, 0.0.0.0 / ::,
or an address in BLOCK_PAGE_IPS while the reference resolves the name. Names the reference
cannot resolve are "dead" (taken down already) and reported apart, since a filter's NXDOMAIN
means nothing for them.

Usage: uv run python eval/baseline.py [eval/data/dataset.csv] [--out eval/results/baseline.csv]
"""

import argparse
import asyncio
import csv
from pathlib import Path

import dns.asyncquery
import dns.exception
import dns.message
import dns.rcode
import dns.rdatatype

# DNS over TLS: plain UDP/TCP answers for some phishing names were dropped on the path from
# our network, which would look like "not blocked". (DoH is not used: Quad9 requires HTTP/2.)
REFERENCE = ("1.1.1.1", "cloudflare-dns.com")  # unfiltered
FILTERS = {
    "cloudflare-security": ("1.1.1.2", "security.cloudflare-dns.com"),
    "quad9": ("9.9.9.9", "dns.quad9.net"),
    "adguard": ("94.140.14.14", "dns.adguard-dns.com"),
    # The secondary address: the primary (185.228.168.9) stopped answering us on 2026-12-12.
    "cleanbrowsing-security": ("185.228.169.9", "security-filter-dns.cleanbrowsing.org"),
}
# Answers some filters give instead of NXDOMAIN (block pages); extend if a run shows others.
BLOCK_PAGE_IPS = {"0.0.0.0", "94.140.14.33", "94.140.14.35"}


async def resolve(server: tuple[str, str], name: str) -> str:
    """'nx' for NXDOMAIN/REFUSED/no A record, 'err' on failure, else sorted A addresses."""
    ip, hostname = server
    query = dns.message.make_query(name, "A")
    for _ in range(3):
        try:
            reply = await dns.asyncquery.tls(query, ip, timeout=6, server_hostname=hostname)
            break
        # EOFError: the server closed the TLS stream mid-reply (seen on a recheck).
        except (OSError, EOFError, dns.exception.DNSException):
            continue
    else:
        return "err"
    if reply.rcode() == dns.rcode.SERVFAIL:
        return "err"
    addresses = sorted(
        r.address for rrset in reply.answer if rrset.rdtype == dns.rdatatype.A for r in rrset
    )
    return " ".join(addresses) or "nx"


def blocked(answer: str) -> bool:
    return answer == "nx" or any(ip in BLOCK_PAGE_IPS for ip in answer.split())


async def query_all(names: list[str]) -> list[dict[str, str]]:
    semaphore = asyncio.Semaphore(8)
    servers = {"reference": REFERENCE, **FILTERS}

    async def one(name: str) -> dict[str, str]:
        async with semaphore:
            answers = await asyncio.gather(*(resolve(s, name) for s in servers.values()))
            return dict(zip(servers, answers, strict=True))

    return await asyncio.gather(*(one(n) for n in names))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("dataset", nargs="?", default="eval/data/dataset.csv")
    parser.add_argument("--out", default="eval/results/baseline.csv")
    args = parser.parse_args()
    with open(args.dataset, newline="") as f:
        rows = [(r["domain"].strip(), r["label"].strip().lower()) for r in csv.DictReader(f)]

    results = asyncio.run(query_all([d for d, _ in rows]))

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["domain", "label", "reference", *FILTERS])
        for (domain, label), res in zip(rows, results, strict=True):
            writer.writerow([domain, label, res["reference"], *(res[k] for k in FILTERS)])

    live = [
        (label, res)
        for (_, label), res in zip(rows, results, strict=True)
        if res["reference"] not in ("nx", "err")
    ]
    for label in sorted({label for _, label in rows}):
        n_all = sum(lb == label for _, lb in rows)
        n_live = sum(lb == label for lb, _ in live)
        print(f"{label}: {n_live}/{n_all} resolve through the reference")
        for name in FILTERS:
            hits = sum(lb == label and blocked(res[name]) for lb, res in live)
            print(f"  {name:24} blocks {hits}/{n_live} live ({hits / n_live:.1%})")
        errors = sum(lb == label and res[name] == "err" for lb, res in live for name in FILTERS)
        print(f"  failed lookups (counted as not blocked): {errors}")
    print(f"per-domain answers: {out}")


if __name__ == "__main__":
    main()
