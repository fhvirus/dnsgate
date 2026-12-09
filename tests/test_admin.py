import base64

from aiohttp.test_utils import TestClient, TestServer

from dnsgate.admin import make_app
from dnsgate.store import Store, Verdict


async def get(store: Store, password: str | None, path: str = "/"):
    async with TestClient(TestServer(make_app(store, "secret"))) as client:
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
    store.put_verdict(Verdict("evil.com", "phishing", True, 0.9, "<b>fake bank</b>"), 60)
    status, html = await get(store, "secret", "/?action=block")
    assert status == 200
    assert "login.evil.com" in html and "example.org" not in html
    assert "&lt;b&gt;fake bank&lt;/b&gt;" in html and "<b>fake bank" not in html
