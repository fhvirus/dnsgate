import base64
import re

from aiohttp.test_utils import TestClient, TestServer
from multidict import MultiDict

from dnsgate.admin import make_app
from dnsgate.llm import LLMJudge
from dnsgate.store import PolicySettings, Store, Verdict


def _auth(password: str | None) -> dict[str, str]:
    if not password:
        return {}
    token = base64.b64encode(f"admin:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "csrf_token hidden input not found"
    return match.group(1)


async def get(store: Store, password: str | None, path: str = "/", warnings=()):
    async with TestClient(TestServer(make_app(store, "secret", "m", list(warnings)))) as client:
        resp = await client.get(path, headers=_auth(password))
        return resp.status, await resp.text()


async def test_requires_password():
    assert (await get(Store(), None))[0] == 401
    assert (await get(Store(), "wrong"))[0] == 401
    assert (await get(Store(), None, "/policy"))[0] == 401


async def test_rejects_unexpected_host_header():
    app = make_app(Store(), "secret", allowed_hosts={"127.0.0.1:8053"})
    async with TestClient(TestServer(app)) as client:
        resp = await client.get("/", headers={**_auth("secret"), "Host": "evil.example:8053"})
        assert resp.status == 403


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


async def test_policy_page_has_no_auto_refresh_and_escapes_values():
    store = Store()
    default = PolicySettings(
        "Prompt with </textarea><script>alert(1)</script>",
        {"benign": '<b>"safe"</b>'},
        [],
        0.5,
    )
    app = make_app(store, "secret", default_policy=default)
    async with TestClient(TestServer(app)) as client:
        resp = await client.get("/policy", headers=_auth("secret"))
        html = await resp.text()
    assert resp.status == 200
    assert 'http-equiv="refresh"' not in html
    assert "</textarea><script>alert(1)</script>" not in html
    assert "&lt;/textarea&gt;&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;b&gt;&quot;safe&quot;&lt;/b&gt;" in html


async def test_policy_post_requires_valid_csrf():
    store = Store()
    app = make_app(store, "secret")
    async with TestClient(TestServer(app)) as client:
        resp = await client.post(
            "/policy",
            headers=_auth("secret"),
            data={"csrf_token": "wrong", "system_prompt": "x", "min_confidence": "0.5"},
        )
        assert resp.status == 403
        assert store.get_policy_override() is None


async def test_policy_post_updates_store_judge_and_clears_verdicts_and_resets():
    store = Store()
    store.put_verdict(Verdict("old.example", "benign", False, 0.9, "old"), 3600)
    default = PolicySettings(
        "Default prompt",
        {"benign": "safe", "phishing": "scam"},
        ["phishing"],
        0.6,
    )
    judge = LLMJudge(
        None, "m", store, default.system_prompt, dict(default.categories), {"phishing"}, 0.6
    )
    app = make_app(store, "secret", default_policy=default, judge=judge)

    async with TestClient(TestServer(app)) as client:
        page = await (await client.get("/policy", headers=_auth("secret"))).text()
        token = _csrf(page)

        form = MultiDict(
            [
                ("csrf_token", token),
                ("system_prompt", "Stricter campus prompt"),
                ("min_confidence", "0.8"),
                ("cat_key", "benign"),
                ("cat_desc", "safe site"),
                ("cat_key", "gaming"),
                ("cat_desc", "online games"),
                ("block_categories", "gaming"),
            ]
        )
        resp = await client.post(
            "/policy", headers=_auth("secret"), data=form, allow_redirects=False
        )
        assert resp.status == 303
        assert resp.headers["Location"] == "/policy?saved=1"

        # Persisted in SQLite, applied live to LLMJudge, and old verdicts cleared.
        saved = store.get_policy_override()
        assert saved == PolicySettings(
            "Stricter campus prompt",
            {"benign": "safe site", "gaming": "online games"},
            ["gaming"],
            0.8,
        )
        assert judge.system_prompt == "Stricter campus prompt"
        assert judge.categories == {"benign": "safe site", "gaming": "online games"}
        assert judge.block_categories == {"gaming"}
        assert judge.min_confidence == 0.8
        assert store.get_verdict("old.example") is None

        # Reset restores defaults live and clears override + verdicts.
        store.put_verdict(Verdict("new.example", "gaming", True, 0.9, "game"), 3600)
        reset_resp = await client.post(
            "/policy/reset",
            headers=_auth("secret"),
            data={"csrf_token": token},
            allow_redirects=False,
        )
        assert reset_resp.status == 303
        assert reset_resp.headers["Location"] == "/policy?reset=1"
        assert store.get_policy_override() is None
        assert judge.system_prompt == "Default prompt"
        assert judge.categories == {"benign": "safe", "phishing": "scam"}
        assert judge.block_categories == {"phishing"}
        assert judge.min_confidence == 0.6
        assert store.get_verdict("new.example") is None


async def test_policy_post_rejects_block_category_not_in_categories():
    store = Store()
    default = PolicySettings("Default", {"benign": "safe"}, [], 0.6)
    judge = LLMJudge(None, "m", store, "Default", {"benign": "safe"}, set(), 0.6)
    app = make_app(store, "secret", default_policy=default, judge=judge)

    async with TestClient(TestServer(app)) as client:
        token = _csrf(await (await client.get("/policy", headers=_auth("secret"))).text())
        form = MultiDict(
            [
                ("csrf_token", token),
                ("system_prompt", "Updated"),
                ("min_confidence", "0.7"),
                ("cat_key", "benign"),
                ("cat_desc", "safe"),
                ("block_categories", "nonexistent"),
            ]
        )
        resp = await client.post("/policy", headers=_auth("secret"), data=form)
        body = await resp.text()
        assert resp.status == 400
        assert "block_categories not in categories" in body
        assert store.get_policy_override() is None
        assert judge.system_prompt == "Default"
