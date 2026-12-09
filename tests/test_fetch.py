import asyncio
import socket

import pytest
from aiohttp import web

from dnsgate.fetch import Fetcher, SafeResolver, decode_html, summarize_html

PAGE = """<html><head><title> Sign in to
 Your Bank </title><meta name="description" content="Secure login">
<style>.x{color:red}</style><script>var token = 1;</script></head>
<body><h1>Welcome</h1><p>Enter your   password</p><noscript>enable js</noscript></body></html>"""


def test_summarize_html_keeps_visible_text_only():
    text = summarize_html(PAGE, "https://bank.example/login", 2000)
    assert text.splitlines()[:3] == [
        "Final URL: https://bank.example/login",
        "Title: Sign in to Your Bank",
        "Description: Secure login",
    ]
    assert text.endswith("Welcome Enter your password")
    assert "token" not in text and "color" not in text and "enable js" not in text


def test_summarize_html_reads_page_text_shipped_as_json():
    # Excerpt of a real phishing page on a site builder: the text only exists inside a script.
    html = (
        '<html><body><script>window.__DATA__ = {"plan":{"password_protection":false},'
        '"ops":[{"insert":"Sign in to access AT\\u0026T Mail "},{"insert":"\\n"}],'
        '"css":"display: none; color: red","msg":"\\u8acb\\u8f38\\u5165\\u5bc6\\u78bc"};'
        "</script></body></html>"
    )
    text = summarize_html(html, "https://x.weeblysite.com/", 2000)
    assert text.endswith("Text found in scripts: Sign in to access AT&T Mail | 請輸入密碼")


def test_summarize_html_without_closing_head_keeps_body():
    html = "<html><head><title>Login</title><body><h1>Enter your password</h1>"
    assert summarize_html(html, "u", 2000).endswith("Enter your password")


def test_summarize_html_truncates():
    assert len(summarize_html(PAGE, "https://x", 30)) == 30


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254"])
async def test_resolver_refuses_private_addresses(upstream, ip):
    upstream.answer_ip = ip
    with pytest.raises(OSError, match="no public address"):
        await SafeResolver(upstream.addr, 1.0).resolve("internal.example")


async def test_resolver_returns_public_addresses_from_upstream(upstream):
    upstream.answer_ip = "93.184.215.14"
    result = await SafeResolver(upstream.addr, 1.0).resolve("example.com", 443)
    assert [(r["host"], r["port"]) for r in result] == [("93.184.215.14", 443)]
    assert upstream.queries == ["example.com."]


async def test_fetch_of_domain_pointing_inside_is_refused(upstream):
    # Even with something listening on localhost, the fetch must not reach it.
    upstream.answer_ip = "127.0.0.1"
    assert await Fetcher(upstream.addr, timeout_s=1.0).fetch("rebind.example") is None


class _LocalResolver(SafeResolver):
    """Points every name at 127.0.0.1, so a local test server can stand in for a site."""

    def __init__(self):
        super().__init__(("127.0.0.1", 9), 1.0)

    async def resolve(self, host, port=0, family=socket.AF_INET):
        return [
            {
                "hostname": host,
                "host": "127.0.0.1",
                "port": port,
                "family": family,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            }
        ]


async def serve_page(chunks: list[bytes], content_type: str):
    async def handler(request):
        resp = web.StreamResponse(headers={"Content-Type": content_type})
        await resp.prepare(request)
        for chunk in chunks:
            await resp.write(chunk)
            await asyncio.sleep(0.05)  # separate network chunks
        await resp.write_eof()
        return resp

    app = web.Application()
    app.router.add_get("/", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    return runner, site._server.sockets[0].getsockname()[1]


async def fetch_local(chunks: list[bytes], content_type: str = "text/html") -> str | None:
    runner, port = await serve_page(chunks, content_type)
    try:
        fetcher = Fetcher(("127.0.0.1", 9), timeout_s=2.0)
        fetcher.resolver = _LocalResolver()
        return await fetcher.fetch(f"site.example:{port}")
    finally:
        await runner.cleanup()


async def test_fetch_reads_past_first_network_chunk():
    text = await fetch_local([b"<html><title>Login</title>", b"<p>Enter your password</p>"])
    assert text.endswith("Enter your password")


async def serve_redirects():
    """/to-ip redirects to an IP literal (must be refused), /to-name to a name (followed)."""

    async def handler(request):
        port = request.url.port
        if request.path == "/to-ip/":
            raise web.HTTPFound(f"http://127.0.0.1:{port}/secret")
        if request.path == "/to-name/":
            raise web.HTTPFound(f"http://other.example:{port}/page")
        name = "INTERNAL PAGE" if request.path == "/secret" else "public page"
        return web.Response(text=f"<p>{name}</p>", content_type="text/html")

    app = web.Application()
    app.router.add_get("/{tail:.*}", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    return runner, site._server.sockets[0].getsockname()[1]


async def test_redirect_to_internal_ip_literal_is_refused():
    runner, port = await serve_redirects()
    try:
        fetcher = Fetcher(("127.0.0.1", 9), timeout_s=2.0)
        fetcher.resolver = _LocalResolver()  # names resolve; IP literals bypass any resolver
        # The domain carries the path, so the first request hits /to-ip/ or /to-name/.
        assert await fetcher.fetch(f"site.example:{port}/to-ip") is None
        assert (await fetcher.fetch(f"site.example:{port}/to-name")).endswith("public page")
    finally:
        await runner.cleanup()


BIG5_PAGE = '<html><meta charset="big5"><title>登入</title>'.encode("big5")


@pytest.mark.parametrize(
    ("raw", "header", "expected"),
    [
        (BIG5_PAGE, None, "登入"),  # charset only in <meta>
        (BIG5_PAGE, "big5", "登入"),
        ("<p>héllo</p>".encode(), "no-such-charset", "héllo"),  # bogus header falls back
        ("<p>héllo</p>".encode(), None, "héllo"),
    ],
)
def test_decode_html(raw, header, expected):
    assert expected in decode_html(raw, header)


async def test_fetch_survives_bogus_charset_header():
    text = await fetch_local([b"<p>Enter your password</p>"], "text/html; charset=bogus")
    assert text.endswith("Enter your password")
