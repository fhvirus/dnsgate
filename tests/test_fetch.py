import pytest

from dnsgate.fetch import Fetcher, SafeResolver, summarize_html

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
