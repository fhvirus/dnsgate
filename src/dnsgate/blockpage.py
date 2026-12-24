"""Block page for LAN clients: why a name was blocked, and a form to ask the admin to allow it.

Blocked A queries point here when `block_page.listen` is set, so a browser opening a blocked
http:// site lands on this page. https:// sites can't (the certificate would not match), so
the page also answers on its own address, e.g. http://192.168.1.2/, with a lookup form.

No login: anyone on the LAN can use it. It only reads the query log and records requests;
allowing a name stays the admin's decision (`allow` in policy.yaml).
"""

from html import escape

from aiohttp import web

from .policy import normalize
from .store import Store

MAX_NOTE = 300
MAX_REQUESTS_PER_CLIENT = 20

PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><title>Blocked by dnsgate</title>
<style>
body {{ font: 16px system-ui, sans-serif; max-width: 40rem; margin: 3rem auto; padding: 0 1rem;
  color: #1f2328; }}
h1 {{ font-size: 1.4rem; }}
.box {{ background: #fdf0ef; border-left: 4px solid #b42318; padding: .6rem 1rem;
  overflow-wrap: anywhere; }}
input[type=text], textarea {{ width: 100%; box-sizing: border-box; font: inherit; }}
button {{ font: inherit; margin-top: .5rem; }}
</style></head><body>
<h1>dnsgate</h1>
{body}
<form method="get" action="/"><p>Look up another site:</p>
<input type="text" name="domain" placeholder="example.com"><button>Look up</button></form>
</body></html>"""

REASONS = {
    "manual-block": "The network administrator blocked it.",
    "blocklist": "It is on a blocklist of known ads, trackers or malicious sites.",
    "classify-error": "It has not been checked yet, and this network blocks unchecked sites.",
    "pending": "It has not been checked yet, and this network blocks unchecked sites.",
    "hold-timeout": "It has not been checked yet, and this network blocks unchecked sites.",
}


def _reason_text(reason: str) -> str:
    if reason.startswith(("llm:", "cache:")):
        # Only the category: the LLM's explanation can echo the site's own text, and this
        # page should not repeat a phishing page's words to the people it is protecting.
        return f"An automatic check classified it as: {reason.partition(':')[2]}."
    return REASONS.get(reason, reason)


def _last_block(store: Store, domain: str) -> str | None:
    row = store.db.execute(
        "SELECT reason FROM query_log WHERE domain = ? AND action = 'block'"
        " ORDER BY ts DESC LIMIT 1",
        (domain,),
    ).fetchone()
    return row[0] if row else None


def make_app(store: Store) -> web.Application:
    def page(body: str, status: int = 200) -> web.Response:
        return web.Response(text=PAGE.format(body=body), status=status, content_type="text/html")

    async def show(request: web.Request) -> web.Response:
        # A blocked site's name arrives as the Host header; a lookup as ?domain=.
        host = request.host  # "name" or "name:port"; the Host header, so client-controlled
        host = host.rpartition(":")[0] if host.count(":") == 1 else host
        domain = normalize(request.query.get("domain") or host)
        reason = _last_block(store, domain) if domain else None
        if reason is None:
            if not request.query.get("domain"):
                return page("<p>Enter a site that this network blocked to see why.</p>")
            return page(f"<p>dnsgate has not blocked <b>{escape(domain)}</b>.</p>")
        return page(
            f'<div class="box"><p>This network blocked <b>{escape(domain)}</b>.</p>'
            f"<p>{escape(_reason_text(reason))}</p></div>"
            "<p>If you think this is a mistake, ask the administrator to allow it:</p>"
            '<form method="post" action="/request">'
            f'<input type="hidden" name="domain" value="{escape(domain)}">'
            f'<textarea name="note" rows="3" maxlength="{MAX_NOTE}"'
            ' placeholder="What do you need this site for? (optional)"></textarea>'
            "<button>Request access</button></form>"
        )

    async def request_unblock(request: web.Request) -> web.Response:
        form = await request.post()
        domain = normalize(str(form.get("domain", "")))
        note = str(form.get("note", ""))[:MAX_NOTE]
        client = request.remote or "unknown"
        # Only names dnsgate blocked, so the admin's list can't be filled with arbitrary text.
        if not domain or _last_block(store, domain) is None:
            return page("<p>Only sites this network blocked can be requested.</p>", 400)
        count = store.db.execute(
            "SELECT COUNT(*) FROM unblock_request WHERE client = ?", (client,)
        ).fetchone()[0]
        if count >= MAX_REQUESTS_PER_CLIENT:
            return page("<p>Too many requests from this device. Ask the administrator.</p>", 429)
        if store.request_unblock(client, domain, note):
            return page(
                f"<p>Request sent for <b>{escape(domain)}</b>. "
                "The administrator will review it.</p>"
            )
        return page(f"<p>You have already requested <b>{escape(domain)}</b>.</p>")

    # Small forms only: a domain and a short note.
    app = web.Application(client_max_size=4096)
    app.router.add_get("/{path:.*}", show)
    app.router.add_post("/request", request_unblock)
    return app


async def start(store: Store, host: str, port: int) -> web.AppRunner:
    runner = web.AppRunner(make_app(store))
    await runner.setup()
    await web.TCPSite(runner, host, port).start()
    return runner
