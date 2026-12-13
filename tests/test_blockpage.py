from aiohttp.test_utils import TestClient, TestServer

from dnsgate.blockpage import MAX_REQUESTS_PER_CLIENT, make_app
from dnsgate.store import Store


def blocked_store() -> Store:
    store = Store()
    store.log_query("10.0.0.2", "login.evil.com", "A", "block", "llm:phishing", 3.0)
    store.log_query("10.0.0.2", "example.org", "A", "allow", "top-list", 1.0)
    return store


async def test_blocked_host_shows_category_and_form():
    async with TestClient(TestServer(make_app(blocked_store()))) as client:
        resp = await client.get("/some/path", headers={"Host": "login.evil.com"})
        html = await resp.text()
    assert resp.status == 200
    assert "login.evil.com" in html and "phishing" in html
    assert 'action="/request"' in html


async def test_lookup_of_unblocked_and_escaped_names():
    async with TestClient(TestServer(make_app(blocked_store()))) as client:
        ok = await (await client.get("/?domain=example.org")).text()
        xss = await (await client.get("/?domain=<script>x</script>")).text()
        own = await (await client.get("/", headers={"Host": "192.168.1.2"})).text()
    assert "has not blocked <b>example.org</b>" in ok
    assert "<script>x" not in xss and "&lt;script&gt;" in xss
    assert "Enter a site" in own


async def test_request_is_recorded_once_and_only_for_blocked_names():
    store = blocked_store()
    async with TestClient(TestServer(make_app(store))) as client:
        first = await client.post("/request", data={"domain": "Login.Evil.com", "note": "x" * 999})
        again = await client.post("/request", data={"domain": "login.evil.com", "note": "hi"})
        other = await client.post("/request", data={"domain": "example.org", "note": "spam"})
        assert "Request sent" in await first.text()
        assert "already requested" in await again.text()
        assert other.status == 400
    rows = store.db.execute("SELECT domain, note FROM unblock_request").fetchall()
    assert rows == [("login.evil.com", "x" * 300)]


async def test_requests_per_client_are_capped():
    store = Store()
    names = [f"n{i}.evil.com" for i in range(MAX_REQUESTS_PER_CLIENT + 1)]
    for name in names:
        store.log_query("10.0.0.2", name, "A", "block", "blocklist", 1.0)
    async with TestClient(TestServer(make_app(store))) as client:
        statuses = [(await client.post("/request", data={"domain": n})).status for n in names]
    assert statuses == [200] * MAX_REQUESTS_PER_CLIENT + [429]
