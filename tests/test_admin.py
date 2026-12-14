import base64

from aiohttp.test_utils import TestClient, TestServer

from dnsgate.admin import make_app
from dnsgate.store import Store, Verdict


async def get(store: Store, password: str | None, path: str = "/", warnings=()):
    async with TestClient(TestServer(make_app(store, "secret", "m", list(warnings)))) as client:
        token = base64.b64encode(f"admin:{password}".encode()).decode()
        headers = {"Authorization": f"Basic {token}"} if password else {}
        resp = await client.get(path, headers=headers)
        return resp.status, await resp.text()


async def test_requires_password():
    assert (await get(Store(), None))[0] == 401
    assert (await get(Store(), "wrong"))[0] == 401


async def test_shows_blocks_with_llm_explanation_escaped():
    store = Store()
    store.log_query("10.0.0.2", "login.evil.com", "A", "block", "llm:phishing", 3.0)
    store.log_query("10.0.0.3", "example.org", "A", "allow", "top-list", 1.0)
    store.put_verdict(Verdict("login.evil.com", "phishing", True, 0.9, "<b>fake bank</b>"), 60)
    status, html = await get(store, "secret", "/?action=block")
    assert status == 200
    assert "login.evil.com" in html and "example.org" not in html
    assert "&lt;b&gt;fake bank&lt;/b&gt;" in html and "<b>fake bank" not in html
    assert "<td>0.90</td>" in html


async def test_warns_about_setup_and_unverdicted_queries():
    store = Store()
    store.log_query("10.0.0.2", "new.example", "A", "allow", "unclassified", 1.0)
    store.log_query("10.0.0.2", "other.example", "A", "allow", "hold-timeout", 1.0)
    _, html = await get(store, "secret", warnings=["llm.model is not set"])
    assert "llm.model is not set" in html
    assert "2 queries were allowed without an LLM verdict" in html
    assert '<tr class="unverdicted">' in html


async def test_lists_unblock_requests_escaped():
    store = Store()
    store.request_unblock("10.0.0.4", "login.evil.com", "<img src=x onerror=alert(1)>")
    _, html = await get(store, "secret")
    assert "login.evil.com" in html
    assert "<img" not in html and "&lt;img src=x" in html
