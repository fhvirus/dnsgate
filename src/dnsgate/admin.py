"""Read-only admin page: recent queries, what was blocked and why, unblock requests."""

import base64
import secrets
from html import escape

from aiohttp import web

from .gateway import PROVISIONAL_REASONS
from .policy import registrable
from .store import Store

# Allowed without an LLM verdict: no classifier, still pending, hold timed out, LLM failed.
UNVERDICTED = PROVISIONAL_REASONS | {"unclassified"}

PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><meta http-equiv="refresh" content="5">
<title>dnsgate</title>
<style>
body {{ font: 14px system-ui, sans-serif; margin: 0; background: #f6f7f9; color: #1f2328; }}
header {{ background: #1f3a5f; color: #fff; padding: .8rem 1.5rem; }}
header h1 {{ margin: 0; font-size: 1.3rem; }}
header p {{ margin: .2rem 0 0; opacity: .8; }}
main {{ padding: 1rem 1.5rem; }}
.warn {{ background: #fff4d6; border-left: 4px solid #e0a100; padding: .5rem .8rem;
  margin-bottom: .5rem; }}
.stats span {{ display: inline-block; padding: .3rem .7rem; margin-right: .5rem;
  border-radius: 1rem; font-weight: 600; }}
.s-allow {{ background: #dcf3e3; color: #1a7f37; }}
.s-block {{ background: #fde2e1; color: #b42318; }}
.s-unverdicted {{ background: #fff4d6; color: #8a6100; }}
nav {{ margin: 1rem 0 .5rem; }}
nav a {{ margin-right: 1rem; color: #1f3a5f; }}
table {{ border-collapse: collapse; width: 100%; background: #fff; }}
th {{ background: #e8ecf1; }}
th, td {{ text-align: left; padding: .3rem .6rem; border-bottom: 1px solid #e3e6ea; }}
tr.allow td:nth-child(5) {{ color: #1a7f37; font-weight: 600; }}
tr.block {{ background: #fdf0ef; }}
tr.block td:nth-child(5) {{ color: #b42318; font-weight: 600; }}
tr.unverdicted {{ background: #fffaeb; }}
tr.unverdicted td:nth-child(5) {{ color: #8a6100; font-weight: 600; }}
</style></head><body>
<header><h1>dnsgate</h1><p>LLM: {llm}</p></header>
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


def make_app(
    store: Store,
    password: str,
    llm: str = "not configured",
    setup_warnings: list[str] = (),
    limit: int = 200,
) -> web.Application:
    async def index(request: web.Request) -> web.Response:
        if not _authorized(request, password):
            return web.Response(status=401, headers={"WWW-Authenticate": 'Basic realm="dnsgate"'})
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
            llm=escape(llm),
            warnings="".join(f'<div class="warn">⚠ {escape(w)}</div>' for w in warnings),
            stats=stats,
            rows="\n".join(html_rows),
            shown=len(rows),
            requests="\n".join(html_requests),
        )
        return web.Response(text=page, content_type="text/html")

    app = web.Application()
    app.router.add_get("/", index)
    return app


async def start(
    store: Store,
    password: str,
    host: str,
    port: int,
    llm: str = "not configured",
    setup_warnings: list[str] = (),
) -> web.AppRunner:
    runner = web.AppRunner(make_app(store, password, llm, setup_warnings))
    await runner.setup()
    await web.TCPSite(runner, host, port).start()
    return runner
