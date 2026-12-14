"""Admin page: recent queries, unblock requests, and live policy editor."""

import asyncio
import base64
import secrets
from html import escape
from typing import Literal

from aiohttp import web

from .config import (
    DEFAULT_CATEGORIES,
    DEFAULT_SYSTEM_PROMPT,
    parse_addr,
    validate_policy_settings,
)
from .gateway import PROVISIONAL_REASONS
from .llm import LLMJudge
from .policy import registrable
from .store import PolicySettings, Store

# Allowed without an LLM verdict: no classifier, still pending, hold timed out, LLM failed.
UNVERDICTED = PROVISIONAL_REASONS | {"unclassified"}

DEFAULT_POLICY = PolicySettings(
    DEFAULT_SYSTEM_PROMPT,
    dict(DEFAULT_CATEGORIES),
    ["phishing", "malware", "ads_tracking", "adult", "gambling"],
    0.6,
)

SHARED_CSS = """
body { font: 14px system-ui, sans-serif; margin: 0; background: #f6f7f9; color: #1f2328; }
header { background: #1f3a5f; color: #fff; padding: .8rem 1.5rem;
  display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: .5rem; }
header h1 { margin: 0; font-size: 1.3rem; }
header p { margin: .2rem 0 0; opacity: .8; }
.tabs a { color: #dbe7f5; text-decoration: none; margin-left: 1rem; padding: .3rem .6rem;
  border-radius: .3rem; font-weight: 600; }
.tabs a.active, .tabs a:hover { background: rgba(255,255,255,.16); color: #fff; }
main { padding: 1rem 1.5rem; }
.warn { background: #fff4d6; border-left: 4px solid #e0a100; padding: .5rem .8rem;
  margin-bottom: .5rem; }
.ok { background: #dcf3e3; border-left: 4px solid #1a7f37; padding: .5rem .8rem;
  margin-bottom: .8rem; }
.err { background: #fde2e1; border-left: 4px solid #b42318; padding: .5rem .8rem;
  margin-bottom: .8rem; }
.info { background: #e8f1fb; border-left: 4px solid #1f3a5f; padding: .5rem .8rem;
  margin-bottom: .8rem; }
.stats span { display: inline-block; padding: .3rem .7rem; margin-right: .5rem;
  border-radius: 1rem; font-weight: 600; }
.s-allow { background: #dcf3e3; color: #1a7f37; }
.s-block { background: #fde2e1; color: #b42318; }
.s-unverdicted { background: #fff4d6; color: #8a6100; }
nav { margin: 1rem 0 .5rem; }
nav a { margin-right: 1rem; color: #1f3a5f; }
table { border-collapse: collapse; width: 100%; background: #fff; }
th { background: #e8ecf1; }
th, td { text-align: left; padding: .3rem .6rem; border-bottom: 1px solid #e3e6ea; }
tr.allow td:nth-child(5) { color: #1a7f37; font-weight: 600; }
tr.block { background: #fdf0ef; }
tr.block td:nth-child(5) { color: #b42318; font-weight: 600; }
tr.unverdicted { background: #fffaeb; }
tr.unverdicted td:nth-child(5) { color: #8a6100; font-weight: 600; }
.field { margin-bottom: 1rem; max-width: 960px; }
.field label { display: block; font-weight: 600; margin-bottom: .3rem; }
textarea { width: 100%; font: 13px ui-monospace, monospace; padding: .5rem;
  box-sizing: border-box; border: 1px solid #cfd6df; border-radius: .3rem; }
input[type="text"], input[type="number"] { padding: .35rem .5rem;
  border: 1px solid #cfd6df; border-radius: .3rem; font: inherit; }
.cat-table input[type="text"] { width: 100%; box-sizing: border-box; }
.cat-table td:nth-child(1) { width: 18%; }
.cat-table td:nth-child(3) { width: 8%; text-align: center; }
.cat-table td:nth-child(4) { width: 10%; }
button { padding: .45rem .9rem; border-radius: .3rem; border: 1px solid #1f3a5f;
  background: #1f3a5f; color: #fff; font: inherit; cursor: pointer; }
button.secondary { background: #fff; color: #1f3a5f; }
button.danger { background: #fff; color: #b42318; border-color: #b42318; }
.actions { display: flex; gap: .6rem; align-items: center; margin-top: 1rem; }
"""

PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><meta http-equiv="refresh" content="5">
<title>dnsgate</title>
<style>{css}</style></head><body>
<header>
<div><h1>dnsgate</h1><p>LLM: {llm}</p></div>
<div class="tabs"><a href="/" class="active">Queries</a><a href="/policy">Policy</a></div>
</header>
<main>
{warnings}
<div class="stats">{stats}</div>
<nav><a href="?">all</a><a href="?action=block">blocked</a><a href="?action=allow">allowed</a>
</nav>
<table>
<tr><th>time</th><th>client</th><th>domain</th><th>type</th><th>action</th><th>reason</th>
<th>confidence</th><th>LLM explanation</th></tr>
{rows}
</table>
<p>Showing the latest {shown}. Refreshes every 5 s.</p>
<h2>Unblock requests</h2>
<p>From the block page. To allow one, add it to <code>allow</code> in the policy file and
restart dnsgate.</p>
<table>
<tr><th>time</th><th>client</th><th>domain</th><th>note</th></tr>
{requests}
</table>
</main>
</body></html>"""

POLICY_PAGE = """<!doctype html>
<html><head><meta charset="utf-8">
<title>dnsgate — Policy</title>
<style>{css}</style></head><body>
<header>
<div><h1>dnsgate</h1><p>LLM: {llm}</p></div>
<div class="tabs"><a href="/">Queries</a><a href="/policy" class="active">Policy</a></div>
</header>
<main>
{notices}
<form method="post" action="/policy" id="policy-form">
<input type="hidden" name="csrf_token" value="{csrf}">
<div class="field">
  <label for="system_prompt">System prompt</label>
  <textarea id="system_prompt" name="system_prompt" rows="6" required>{system_prompt}</textarea>
</div>
<div class="field">
  <label for="min_confidence">Minimum confidence (0.0 – 1.0)</label>
  <input id="min_confidence" type="number" name="min_confidence" min="0" max="1" step="0.05"
    value="{min_confidence}" required>
</div>
<div class="field">
  <label>Categories &amp; block list</label>
  <table class="cat-table" id="cat-table">
    <thead><tr><th>Category</th><th>Description</th><th>Block</th><th></th></tr></thead>
    <tbody>
{cat_rows}
    </tbody>
  </table>
  <p><button type="button" class="secondary" id="add-cat">+ Add category</button></p>
</div>
<div class="actions">
  <button type="submit">Save policy</button>
</div>
</form>
{reset_form}
</main>
<script>
function syncRow(tr) {{
  const key = tr.querySelector('input[name="cat_key"]');
  const cb = tr.querySelector('input[name="block_categories"]');
  if (key && cb) cb.value = key.value.trim().toLowerCase();
}}
function wireRow(tr) {{
  const key = tr.querySelector('input[name="cat_key"]');
  const del = tr.querySelector('.btn-del');
  if (key) key.addEventListener('input', () => syncRow(tr));
  if (del) del.addEventListener('click', () => tr.remove());
  syncRow(tr);
}}
document.querySelectorAll('#cat-table tbody tr').forEach(wireRow);
document.getElementById('add-cat').addEventListener('click', () => {{
  const tr = document.createElement('tr');
  tr.innerHTML =
    '<td><input type="text" name="cat_key" placeholder="e.g. phishing" required></td>' +
    '<td><input type="text" name="cat_desc" placeholder="short description" required></td>' +
    '<td><input type="checkbox" name="block_categories" value=""></td>' +
    '<td><button type="button" class="danger btn-del">Delete</button></td>';
  document.querySelector('#cat-table tbody').appendChild(tr);
  wireRow(tr);
  tr.querySelector('input[name="cat_key"]').focus();
}});
document.getElementById('policy-form').addEventListener('submit', () => {{
  document.querySelectorAll('#cat-table tbody tr').forEach(syncRow);
}});
</script>
</body></html>"""


def _authorized(request: web.Request, password: str) -> bool:
    """HTTP Basic auth; any username, only the password is checked."""
    scheme, _, value = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "basic":
        return False
    try:
        given = base64.b64decode(value, validate=True).decode().partition(":")[2]
    except ValueError:  # bad base64 (binascii.Error) or bad UTF-8
        return False
    return secrets.compare_digest(given.encode(), password.encode())


def _host_allowed(request_host: str, allowed_hosts: set[str] | Literal["loopback", "any"]) -> bool:
    """Reject unexpected Host headers to defend against DNS rebinding."""
    if allowed_hosts == "any":
        return True
    if not request_host:
        return False
    if allowed_hosts == "loopback":
        try:
            host, _ = parse_addr(request_host, 80)
        except ValueError:
            return False
        return host.lower() in {"127.0.0.1", "localhost", "::1"}
    return request_host.lower() in allowed_hosts


def _allowed_hosts_for_bind(host: str, port: int) -> set[str] | Literal["any"]:
    if host in ("0.0.0.0", "::", ""):
        return "any"
    if host in ("127.0.0.1", "localhost", "::1"):
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
        if port == 80:
            hosts |= {"127.0.0.1", "localhost", "[::1]"}
        return hosts
    formatted = f"[{host}]" if ":" in host else host
    hosts = {f"{formatted}:{port}"}
    if port == 80:
        hosts.add(formatted)
    return hosts


def _render_category_rows(rows: list[tuple[str, str]], blocked: set[str]) -> str:
    html_rows = []
    for key, desc in rows:
        checked = " checked" if key.strip().lower() in blocked else ""
        k_esc = escape(key, quote=True)
        d_esc = escape(desc, quote=True)
        html_rows.append(
            "<tr>"
            f'<td><input type="text" name="cat_key" value="{k_esc}" required></td>'
            f'<td><input type="text" name="cat_desc" value="{d_esc}" required></td>'
            f'<td><input type="checkbox" name="block_categories" value="{k_esc}"{checked}></td>'
            '<td><button type="button" class="danger btn-del">Delete</button></td>'
            "</tr>"
        )
    return "\n".join(html_rows)


def make_app(
    store: Store,
    password: str,
    llm: str = "not configured",
    setup_warnings: list[str] = (),
    limit: int = 200,
    default_policy: PolicySettings | None = None,
    judge: LLMJudge | None = None,
    allowed_hosts: set[str] | Literal["loopback", "any"] = "loopback",
) -> web.Application:
    baseline_policy = default_policy or DEFAULT_POLICY
    csrf_token = secrets.token_urlsafe(32)
    save_lock = asyncio.Lock()

    @web.middleware
    async def security_middleware(request: web.Request, handler):
        if not _host_allowed(request.host, allowed_hosts):
            return web.Response(status=403, text="Forbidden: invalid Host header")
        if not _authorized(request, password):
            return web.Response(status=401, headers={"WWW-Authenticate": 'Basic realm="dnsgate"'})
        return await handler(request)

    def _render_policy_page(
        *,
        system_prompt: str,
        cat_rows: list[tuple[str, str]],
        blocked: set[str],
        min_confidence: str,
        is_overridden: bool,
        ok_msg: str = "",
        err_msg: str = "",
        status: int = 200,
    ) -> web.Response:
        notices = []
        if ok_msg:
            notices.append(f'<div class="ok">{escape(ok_msg)}</div>')
        if err_msg:
            notices.append(f'<div class="err">{escape(err_msg)}</div>')
        if is_overridden:
            notices.append(
                '<div class="info">Using custom policy saved in the database'
                " (overriding policy.yaml).</div>"
            )
        reset_form = ""
        if is_overridden:
            reset_form = (
                '<form method="post" action="/policy/reset" style="margin-top: 1rem;">'
                f'<input type="hidden" name="csrf_token" value="{escape(csrf_token, quote=True)}">'
                '<button type="submit" class="danger">Reset to policy.yaml defaults</button>'
                "</form>"
            )
        page = POLICY_PAGE.format(
            css=SHARED_CSS,
            llm=escape(llm),
            notices="\n".join(notices),
            csrf=escape(csrf_token, quote=True),
            system_prompt=escape(system_prompt),
            min_confidence=escape(min_confidence, quote=True),
            cat_rows=_render_category_rows(cat_rows, blocked),
            reset_form=reset_form,
        )
        return web.Response(status=status, text=page, content_type="text/html")

    async def index(request: web.Request) -> web.Response:
        action = request.query.get("action")
        where, args = ("WHERE action = ?", (action,)) if action in ("allow", "block") else ("", ())
        rows = store.db.execute(
            "SELECT datetime(ts, 'unixepoch', 'localtime'), client, domain, qtype, action, reason"
            f" FROM query_log {where} ORDER BY ts DESC LIMIT ?",
            (*args, limit),
        ).fetchall()
        counts = dict(store.db.execute("SELECT action, COUNT(*) FROM query_log GROUP BY action"))
        unverdicted = store.db.execute(
            f"SELECT COUNT(*) FROM query_log WHERE action = 'allow'"
            f" AND reason IN ({','.join('?' * len(UNVERDICTED))})",
            tuple(UNVERDICTED),
        ).fetchone()[0]

        explanations: dict[str, tuple[str, str]] = {}
        html_rows = []
        for ts, client, domain, qtype, act, reason in rows:
            confidence = explanation = ""
            if reason.startswith(("llm:", "cache:")):
                if domain not in explanations:
                    hit = store.db.execute(
                        "SELECT confidence, reason FROM verdict WHERE domain IN (?, ?)"
                        " ORDER BY domain LIKE '*.%'",  # the hostname's own verdict first
                        (domain, f"*.{registrable(domain)}"),
                    ).fetchone()
                    explanations[domain] = (f"{hit[0]:.2f}", hit[1]) if hit else ("", "")
                confidence, explanation = explanations[domain]
            row_class = "unverdicted" if reason in UNVERDICTED else act
            # Domains and LLM explanations are attacker-controlled: escape every cell.
            cells = (ts, client, domain, qtype, act, reason, confidence, explanation)
            html_rows.append(
                f'<tr class="{escape(row_class)}">'
                + "".join(f"<td>{escape(str(c))}</td>" for c in cells)
                + "</tr>"
            )

        requests = store.db.execute(
            "SELECT datetime(ts, 'unixepoch', 'localtime'), client, domain, note"
            " FROM unblock_request ORDER BY ts DESC LIMIT ?",
            (limit,),
        ).fetchall()
        # Notes are typed by any LAN client: escaped like everything else.
        html_requests = [
            "<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in r) + "</tr>" for r in requests
        ]

        warnings = list(setup_warnings)
        if unverdicted:
            warnings.append(
                f"{unverdicted} queries were allowed without an LLM verdict"
                " (unclassified, pending, hold timeout or LLM error)."
            )
        stats = (
            f'<span class="s-allow">{counts.get("allow", 0)} allowed</span>'
            f'<span class="s-block">{counts.get("block", 0)} blocked</span>'
            f'<span class="s-unverdicted">{unverdicted} without verdict</span>'
        )
        page = PAGE.format(
            css=SHARED_CSS,
            llm=escape(llm),
            warnings="".join(f'<div class="warn">⚠ {escape(w)}</div>' for w in warnings),
            stats=stats,
            rows="\n".join(html_rows),
            shown=len(rows),
            requests="\n".join(html_requests),
        )
        return web.Response(text=page, content_type="text/html")

    async def get_policy(request: web.Request) -> web.Response:
        override = store.get_policy_override()
        current = override or baseline_policy
        ok_msg = ""
        if request.query.get("saved") == "1":
            ok_msg = (
                "Policy saved. Cached verdicts were cleared so changes take effect immediately."
            )
        elif request.query.get("reset") == "1":
            ok_msg = "Policy reset to policy.yaml defaults. Cached verdicts were cleared."
        return _render_policy_page(
            system_prompt=current.system_prompt,
            cat_rows=list(current.categories.items()),
            blocked=set(current.block_categories),
            min_confidence=f"{current.min_confidence:g}",
            is_overridden=override is not None,
            ok_msg=ok_msg,
        )

    async def post_policy(request: web.Request) -> web.Response:
        post = await request.post()
        given_csrf = str(post.get("csrf_token", ""))
        if not secrets.compare_digest(given_csrf, csrf_token):
            return web.Response(status=403, text="Forbidden: invalid CSRF token")

        raw_prompt = str(post.get("system_prompt", ""))
        raw_conf = str(post.get("min_confidence", "")).strip()
        keys = [str(k) for k in post.getall("cat_key", [])]
        descs = [str(d) for d in post.getall("cat_desc", [])]
        raw_blocks = [str(b) for b in post.getall("block_categories", [])]

        submitted_rows: list[tuple[str, str]] = [
            (k, d) for k, d in zip(keys, descs, strict=False) if k.strip() or d.strip()
        ]
        try:
            if len(keys) != len(descs):
                raise ValueError("mismatched category keys and descriptions")
            categories: dict[str, str] = {}
            for k, d in submitted_rows:
                norm_k = k.strip().lower()
                if norm_k in categories:
                    raise ValueError(f"duplicate category key {norm_k!r}")
                categories[norm_k] = d
            try:
                conf = float(raw_conf)
            except ValueError as e:
                raise ValueError("min_confidence must be a number between 0.0 and 1.0") from e
            settings = validate_policy_settings(raw_prompt, categories, raw_blocks, conf)
        except ValueError as e:
            return _render_policy_page(
                system_prompt=raw_prompt,
                cat_rows=submitted_rows,
                blocked={b.strip().lower() for b in raw_blocks if b.strip()},
                min_confidence=raw_conf,
                is_overridden=store.get_policy_override() is not None,
                err_msg=str(e),
                status=400,
            )

        async with save_lock:
            store.put_policy_override(settings)
            store.clear_verdicts()
            if judge is not None:
                judge.update_policy(settings)
        raise web.HTTPSeeOther("/policy?saved=1")

    async def reset_policy(request: web.Request) -> web.Response:
        post = await request.post()
        given_csrf = str(post.get("csrf_token", ""))
        if not secrets.compare_digest(given_csrf, csrf_token):
            return web.Response(status=403, text="Forbidden: invalid CSRF token")
        async with save_lock:
            store.delete_policy_override()
            store.clear_verdicts()
            if judge is not None:
                judge.update_policy(baseline_policy)
        raise web.HTTPSeeOther("/policy?reset=1")

    app = web.Application(middlewares=[security_middleware])
    app.router.add_get("/", index)
    app.router.add_get("/policy", get_policy)
    app.router.add_post("/policy", post_policy)
    app.router.add_post("/policy/reset", reset_policy)
    return app


async def start(
    store: Store,
    password: str,
    host: str,
    port: int,
    llm: str = "not configured",
    setup_warnings: list[str] = (),
    default_policy: PolicySettings | None = None,
    judge: LLMJudge | None = None,
) -> web.AppRunner:
    runner = web.AppRunner(
        make_app(
            store,
            password,
            llm,
            setup_warnings,
            default_policy=default_policy,
            judge=judge,
            allowed_hosts=_allowed_hosts_for_bind(host, port),
        )
    )
    await runner.setup()
    await web.TCPSite(runner, host, port).start()
    return runner
