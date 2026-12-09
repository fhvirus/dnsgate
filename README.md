# PPC2026F-FP

PPC 2026 Fall Group 3 Final Project — **dnsgate**, a DNS filtering gateway that uses an LLM
with a user-defined policy to classify domains that no blocklist knows about.

## How it works

```
client ──DNS──▶ gateway ──▶ policy ──hit──▶ allow / block (A 0.0.0.0, AAAA ::, others NODATA)
                              │ miss
                              ▼
                        classifier (dedup by eTLD+1, bounded concurrency)
                          fetch homepage text (SSRF-safe) ─▶ LLM (your system prompt)
                              │
                        verdict cache (SQLite, TTL) ◀── later queries hit here
```

Decision order for a query:

1. manual `allow`, then manual `block` (suffix match)
2. `blocklists` (suffix match) — checked before the top list, since ad/tracker domains rank high
3. names outside the public DNS (`.lan`, `.arpa`, ...) are allowed
4. registrable domain (eTLD+1, PSL private suffixes included so `x.github.io` is its own site)
   in the `top_list` → allow
5. cached LLM verdict for the registrable domain
6. unknown → classify according to `mode`:
   `open` (allow, classify in background), `hold` (wait up to `hold_timeout_ms`), `closed` (block)

The LLM only picks a **category**; whether that blocks is decided by `block_categories` and
`min_confidence` in the config, so text on a page cannot talk the model into "block: false".

## Quick start

```sh
uv sync
uv run python eval/build_dataset.py   # optional: Tranco, OISD and an eval set into lists/, eval/data/
$EDITOR policy.yaml                   # set llm.model / llm.base_url, lists, mode, categories
export OPENAI_API_KEY=...             # or whatever llm.api_key_env names
uv run dnsgate serve -c policy.yaml
dig @127.0.0.1 -p 5353 example.com
```

Any OpenAI-compatible endpoint works (`llm.base_url`); provider-specific request options go in
`llm.params`. Without `llm.model` the gateway is a plain list-based filter.

Other commands:

| Command | Purpose |
|---|---|
| `dnsgate classify DOMAIN` | one-off verdict, bypassing lists and cache |
| `dnsgate eval eval/data/dataset.csv` | precision / recall / FPR, LLM latency and token usage over a labelled `domain,label` CSV |
| `dnsgate injection eval/injection_cases.yaml` | whether prompt-injection pages flip the verdict |
| `dnsgate bench DOMAINS --server HOST:PORT` | DNS latency of a running server (run against the gateway and the upstream to compare) |

## Security notes

- **Prompt injection**: page text is fenced with a per-request random tag and declared
  untrusted; the block decision is derived from the category, not from model output fields.
- **SSRF / DNS rebinding**: the fetcher resolves through the upstream (not through the gateway
  itself) and refuses private, loopback and link-local addresses, so a domain pointed at
  `192.168.1.1` cannot make the gateway read an internal page and send it to the LLM provider.
- **Fail behaviour**: LLM errors are not cached and back off for 60 s; answers allowed before a
  verdict exists get a 30 s TTL so clients re-ask soon.
- **Known limits**: cloaking (serving crawlers a clean page), phishing hosted under a top-list
  registrable domain, and DoH/DoT clients that bypass the gateway entirely.

## Development

```sh
uv run pytest
uv run ruff check . && uv run ruff format --check .
```
