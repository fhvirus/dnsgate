"""Fetch a short text summary of a domain's homepage as evidence for the LLM."""

import asyncio
import ipaddress
import logging
import re
import socket
from html.parser import HTMLParser

import aiohttp
from aiohttp.abc import AbstractResolver, ResolveResult
from dnslib import QTYPE, DNSRecord

from .server import query_udp

log = logging.getLogger(__name__)

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0 Safari/537.36"
)


class SafeResolver(AbstractResolver):
    """Resolve via the upstream and refuse non-public addresses.

    Going to the upstream directly avoids the gateway resolving through itself (where a
    pending verdict would hold or block its own fetch). Refusing private/loopback/link-local
    IPs stops a domain pointed at e.g. 192.168.1.1 from making the gateway fetch an internal
    page and send it to the LLM provider (SSRF / DNS rebinding).
    """

    def __init__(self, upstream: tuple[str, int], timeout: float):
        self.upstream = upstream
        self.timeout = timeout

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET
    ) -> list[ResolveResult]:
        try:
            addrs = [str(ipaddress.ip_address(host))]
        except ValueError:
            packet = DNSRecord.question(host, "A").pack()
            response = DNSRecord.parse(await query_udp(packet, self.upstream, self.timeout))
            # shortcut: IPv4 only, IPv6-only sites are judged by name; add AAAA when needed.
            addrs = [str(rr.rdata) for rr in response.rr if rr.rtype == QTYPE.A]
        public = [a for a in addrs if ipaddress.ip_address(a).is_global]
        if not public:
            raise OSError(f"no public address for {host} (got {addrs})")
        return [
            ResolveResult(
                hostname=host,
                host=a,
                port=port,
                family=socket.AF_INET,
                proto=0,
                flags=socket.AI_NUMERICHOST,
            )
            for a in public
        ]

    async def close(self) -> None:
        pass


class _TextExtractor(HTMLParser):
    # Not "head": `</head>` is optional in HTML, and skipping it would drop the whole body.
    SKIP = {"script", "style", "noscript", "template", "svg"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.description = ""
        self.chunks: list[str] = []
        self._skip_depth = 0
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            a = dict(attrs)
            if (a.get("name") or a.get("property") or "").lower() in (
                "description",
                "og:description",
            ):
                self.description = self.description or (a.get("content") or "")
        elif tag in self.SKIP:
            self._skip_depth += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag in self.SKIP and self._skip_depth:
            self._skip_depth -= 1

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif not self._skip_depth and (text := " ".join(data.split())):
            self.chunks.append(text)


_META_CHARSET = re.compile(rb"""<meta[^>]+charset\s*=\s*["']?([\w.:-]+)""", re.IGNORECASE)


def decode_html(raw: bytes, header_charset: str | None) -> str:
    """Decode with the header charset, else <meta charset> (common on Big5 pages), else UTF-8."""
    meta = _META_CHARSET.search(raw[:4096])
    for encoding in (header_charset, meta and meta.group(1).decode()):
        if encoding:
            try:
                return raw.decode(encoding, errors="replace")
            except LookupError:  # unknown or bogus charset name from the site
                pass
    return raw.decode("utf-8", errors="replace")


def summarize_html(html: str, final_url: str, max_chars: int) -> str:
    parser = _TextExtractor()
    parser.feed(html)
    parts = [f"Final URL: {final_url}"]
    if title := " ".join(parser.title.split()):
        parts.append(f"Title: {title}")
    if parser.description:
        parts.append(f"Description: {' '.join(parser.description.split())}")
    parts.append("")
    parts.append(" ".join(parser.chunks))
    return "\n".join(parts)[:max_chars]


class Fetcher:
    def __init__(
        self,
        upstream: tuple[str, int],
        timeout_s: float = 3.0,
        max_bytes: int = 200_000,
        max_chars: int = 2000,
    ):
        self.resolver = SafeResolver(upstream, timeout_s)
        self.timeout = aiohttp.ClientTimeout(total=timeout_s)
        self.max_bytes = max_bytes
        self.max_chars = max_chars

    async def fetch(self, domain: str) -> str | None:
        async with aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(resolver=self.resolver),
            timeout=self.timeout,
            headers={"User-Agent": USER_AGENT, "Accept-Language": "en-US,en;q=0.9"},
        ) as session:
            for scheme in ("https", "http"):
                try:
                    # Certificates are not verified: phishing sites often have broken TLS
                    # and we only read the page, never send anything sensitive.
                    async with session.get(
                        f"{scheme}://{domain}/", max_redirects=3, ssl=False
                    ) as resp:
                        if "html" not in resp.headers.get("Content-Type", "html"):
                            return f"Final URL: {resp.url}\n(non-HTML: {resp.content_type})"
                        # read(n) returns only what has arrived so far; read up to the cap.
                        try:
                            raw = await resp.content.readexactly(self.max_bytes)
                        except asyncio.IncompleteReadError as e:
                            raw = e.partial
                        html = decode_html(raw, resp.charset)
                        return summarize_html(html, str(resp.url), self.max_chars)
                except (aiohttp.ClientError, TimeoutError, OSError) as e:
                    log.debug("fetch %s://%s failed: %r", scheme, domain, e)
        return None
