# AGENTS.md

Onboarding notes for new contributors and coding agents. Read this first, then the
[README](README.md) for the TODO and [docs/](docs/) for details. Keep this file current when
something here stops being true.

## The project in one paragraph

dnsgate is a DNS forwarder for a home or campus network. Known domains are decided by lists
(manual allow/block, blocklists such as OISD, a Tranco top list) and a verdict cache. For an
unknown hostname it fetches the homepage, asks an LLM to pick one **category**, and the
**policy** (`block_categories`, `min_confidence`) decides whether that category blocks. It is a
course project (PPC 2026 Fall, Group 3): presentation **12/14**, final submission **12/24
23:59** (slides, demo video, GitHub). Grading rewards problem, solution, market size,
feasibility and a working PoC with code, and **deducts points for obvious security holes**,
so security fixes come before features.

## Where things are

| Path | What |
|---|---|
| `src/dnsgate/cli.py` | Typer CLI: `serve`, `classify`, `clear`, `eval`, `injection`, `bench` |
| `src/dnsgate/config.py` | pydantic `Config`; loads `dnsgate.yaml` plus the policy file it names; builds policy and classifier |
| `src/dnsgate/server.py` | UDP/TCP DNS listener and plain forwarder |
| `src/dnsgate/gateway.py` | per-query decision: policy lookup, then classify according to `mode` |
| `src/dnsgate/policy.py` | list parsing, suffix match, `registrable()` (eTLD+1 via tldextract, offline PSL), cache lookup |
| `src/dnsgate/classifier.py` | background classification: in-flight dedup, concurrency limit, failure backoff, hostname budget |
| `src/dnsgate/fetch.py` | SSRF-safe homepage fetcher and HTML-to-text (incl. strings from inline scripts) |
| `src/dnsgate/llm.py` | prompt with untrusted-input fence, reply parsing, block decision |
| `src/dnsgate/store.py` | SQLite: `verdict`, `query_log`, `llm_usage`, `unblock_request`, `policy_override` |
| `src/dnsgate/admin.py` | admin page: query log, unblock requests, and live policy editor (aiohttp, Basic auth, CSRF, `Host` check, escaped HTML) |
| `src/dnsgate/blockpage.py` | block page for LAN clients: why a name was blocked, unblock request form (no auth) |
| `src/dnsgate/evaluate.py` | dataset eval, injection cases, DNS latency bench |
| `eval/` | `build_dataset.py` (downloads Tranco, OISD, OpenPhish) and `injection_cases.yaml` |
| `tests/` | pytest; `conftest.py` has a fake upstream DNS server, `fakes.py` a fake judge and OpenAI client |
| `dnsgate.example.yaml` → `dnsgate.yaml` | deployment settings (this machine); `dnsgate.yaml` is git-ignored |
| `policy.yaml` | what gets blocked; committed |
| `.env` | API keys; git-ignored |

## Running it

```sh
uv sync
cp dnsgate.example.yaml dnsgate.yaml     # set llm.model etc.
uv run --env-file .env dnsgate serve     # DNS on 127.0.0.1:5300, admin on 127.0.0.1:8053
uv run pytest
uv run ruff check . && uv run ruff format --check .
```

**Which model to use is not decided yet** (an open TODO in the README). For local testing
Gemini 3.5 Flash-Lite on the free tier works through Google's OpenAI-compatible endpoint
(`GEMINI_API_KEY` in `.env`; setup in [usage](docs/usage.md#configuration-files)). Free-tier
rate limits are low: keep concurrency at 1–2 when evaluating.

## Decisions and why

Each of these was chosen deliberately; read the linked reasoning before changing one.

- **The model picks a category; the policy decides blocking.** A page can push the category
  but can't ask for "block: false". Replies outside the format become `invalid_reply`
  (blocked, cached for at most 1 h). See [design](docs/design.md#how-the-llm-is-used).
- **Verdicts are per full hostname, with a budget.** Site builders missing from the public
  suffix list (e.g. `*.weeblysite.com`) would otherwise share one verdict; a real AT&T
  phishing page was allowed that way. After 10 hostnames per registrable domain per TTL,
  further ones share a `*.<registrable>` verdict to cap LLM cost. See
  [design](docs/design.md#hostnames-vs-registrable-domain) and
  [case studies](docs/case-studies.md).
- **No hardcoded lists of site builders or brands to "help" the model.** The project's claim
  is that LLMs work for this when used correctly, so fixes should improve the evidence the
  model gets (full hostname, text from scripts), not replace the model with rules.
- **Fetcher safety.** Resolve via upstream, refuse non-public addresses, follow redirects by
  hand and check every hop (aiohttp skips the resolver for IP literals), IPv4 only, no
  JavaScript. See [design](docs/design.md#fetching-safely).
- **Fail open on LLM errors in `hold`/`open`, closed in `closed`.** A DNS filter that breaks
  browsing gets uninstalled; the gap is documented in the threat model.
- **The full hostname goes to the LLM provider.** A privacy cost accepted for accuracy;
  documented in [threat model A2](docs/threat-model.md#in-scope).
- **Config split.** `dnsgate.yaml` (machine, git-ignored) vs `policy.yaml` (what gets
  blocked, committed); a key in the wrong file is an error. Without `dnsgate.yaml`, commands
  fall back to `policy.yaml` alone (the old single-file layout).

## Gotchas

- **Port 5353 is mDNS**; dnsgate listens on 5300 by default.
- **SQLite side files.** `dnsgate.db-wal` and `-shm` take the database's file mode. If another
  user opens the database first, they own those files and the owner gets "attempt to write a
  readonly database". Don't open someone else's `dnsgate.db`, even read-only; copy it.
- **Shared folder.** The repo is shared by group; new files get group access through a
  default ACL. `chmod 600 .env` so keys stay private.
- **Cached verdicts outlive changes.** After changing the model, prompt, categories or
  `block_categories`, run `uv run dnsgate clear --verdicts-only`. A restart also resets the
  in-memory retry pause and hostname budget.
- **`hold_timeout_ms` must stay under client DNS timeouts** (glibc 5 s, Windows about 1 s), and
  dnsgate must be the clients' only DNS server; otherwise clients ask an unfiltered second
  server.
- **`dnsgate classify` uses an in-memory database**, so it records no token usage.
- **The venv may import `dnsgate` from the working tree.** When testing an older commit from
  an exported copy, set `PYTHONPATH=<copy>/src`, or you test the current code.
- **One test is flaky** (fails about one run in several, likely port or timing related); not
  yet identified.
- **Tests that hit the network**: none; fetch and DNS tests use local servers on 127.0.0.1.

## Testing patterns

- `pytest-asyncio` in auto mode: write `async def test_...` directly.
- DNS end to end: the `upstream` fixture (`tests/conftest.py`) is a fake upstream; `ask()`
  sends real queries with dnspython.
- LLM: `FakeJudge` (scripted verdicts, `.fail`, `.calls`) and `FakeOpenAI` in `tests/fakes.py`.
- Fetching: a local aiohttp server plus `_LocalResolver` in `tests/test_fetch.py`.
- A bug fix gets a test that fails on the old code; check that it does.

## Working conventions

- **Don't commit unless asked.** When asked, split the work into reviewable commits, one
  concern each, and make every commit pass tests and ruff on its own.
- **Commit messages:** Conventional Commits subject (`fix(fetch): ...`, `feat: ...`,
  `docs: ...`), then a body that says what was wrong and why the change is right.
- **Keep docs in step with code**, in the same commit. The README is for humans: short, with
  the TODO at the top. Details go to `docs/`. New ideas go to `docs/backlog.md`; scheduled work
  goes to the README TODO.
- **Don't put secrets or personal data in the repo**: keys in `.env`, admin passwords in
  `dnsgate.yaml`, both ignored.
- **Smallest complete change.** No options, layers or dependencies nobody asked for; mark
  deliberate shortcuts with a `shortcut: <limit>, <when to upgrade>` comment.

## Current state (2026-12-12)

- The pipeline, admin page, config split and the audit fixes (redirect SSRF, unwritable
  database, hostname budget, eval by hostname, hold timeout) are in.
- **First evaluation done** with Gemini 3.5 Flash-Lite: see [results](docs/results.md).
  Most false positives are `suspicious` on hosts without a homepage. The free tier's
  15 requests/min limit makes `eval` hit 429s above concurrency 1.
- Open findings not yet fixed: no index on `query_log(ts)` (admin page slows as the log
  grows); see the README TODO.
