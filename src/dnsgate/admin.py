"""Read-only admin page: recent queries, what was blocked and why."""

import base64
import secrets
from html import escape

from aiohttp import web

from .policy import registrable
from .store import Store

PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><meta http-equiv="refresh" content="5">
<title>dnsgate</title>
<style>
body {{ font: 14px system-ui, sans-serif; margin: 1.5rem; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ text-align: left; padding: .25rem .5rem; border-bottom: 1px solid #ddd; }}
.block {{ color: #b00020; font-weight: 600; }}
nav a {{ margin-right: 1rem; }}
</style></head><body>
<h1>dnsgate</h1>
<p>{summary}</p>
<nav><a href="?">all</a><a href="?action=block">blocked</a><a href="?action=allow">allowed</a></nav>
<table>
<tr><th>time</th><th>client</th><th>domain</th><th>type</th><th>action</th><th>reason</th>
<th>LLM explanation</th></tr>
{rows}
</table>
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


def make_app(store: Store, password: str, limit: int = 200) -> web.Application:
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
        explanations: dict[str, str] = {}
        html_rows = []
        for ts, client, domain, qtype, act, reason in rows:
            explanation = ""
            if reason.startswith(("llm:", "cache:")) and (reg := registrable(domain)):
                if reg not in explanations:
                    hit = store.db.execute(
                        "SELECT reason FROM verdict WHERE domain = ?", (reg,)
                    ).fetchone()
                    explanations[reg] = hit[0] if hit else ""
                explanation = explanations[reg]
            # Domains and LLM explanations are attacker-controlled: escape every cell.
            cells = (ts, client, domain, qtype, act, reason, explanation)
            row_class = ' class="block"' if act == "block" else ""
            html_rows.append(
                f"<tr{row_class}>" + "".join(f"<td>{escape(str(c))}</td>" for c in cells) + "</tr>"
            )
        summary = (
            f"{sum(counts.values())} queries logged: {counts.get('allow', 0)} allowed, "
            f"{counts.get('block', 0)} blocked. Showing the latest {len(rows)}."
        )
        return web.Response(
            text=PAGE.format(summary=summary, rows="\n".join(html_rows)),
            content_type="text/html",
        )

    app = web.Application()
    app.router.add_get("/", index)
    return app


async def start(store: Store, password: str, host: str, port: int) -> web.AppRunner:
    runner = web.AppRunner(make_app(store, password))
    await runner.setup()
    await web.TCPSite(runner, host, port).start()
    return runner
