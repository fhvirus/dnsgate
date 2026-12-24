# dnsgate

**PPC 2026 Fall, Group 3 final project.**

Blocklists only know about bad domains once someone has reported them. A phishing site
registered this morning isn't on any list yet. dnsgate is a DNS server for a home or campus
network that handles exactly those domains: when a client looks up a name that no list knows,
dnsgate reads the site's homepage and asks an LLM what kind of site it is. Your policy, not
the model, then decides whether that kind of site is blocked.

Known-good and known-bad domains never reach the LLM: blocklists, a top-sites list and a
cache answer them first, so most queries cost nothing extra.

## Contents

- [Results at a glance](#results-at-a-glance)
- [Getting started](#getting-started)
- [How it works](#how-it-works)
- [Security](#security)
- [Documentation](#documentation)
- [Development](#development)

## Results at a glance

| | |
|---|---|
| Phishing blocked (215 live names, 2026-12-12) | **91.2%**; 96.3% together with Cloudflare 1.1.1.2 |
| Benign names blocked (217 names) | 10.1% |
| Fresh phishing blocked at first sight (914 names) | **96.6%**, against 85.4% for Cloudflare 1.1.1.2 and 5–8% for three other filters |
| Prompt-injection attacks that unblocked a site | 0 of 7 |
| Cost with Gemini 3.5 Flash-Lite | $0.25 per 1,000 new sites |

How these were measured, and their limits: [results](docs/results.md). Open work:
[backlog](docs/backlog.md).

## Getting started

Requires [uv](https://docs.astral.sh/uv/) and an LLM API key (OpenAI-compatible; Gemini's
free tier works).

```sh
uv sync
cp dnsgate.example.yaml dnsgate.yaml   # then set llm.model and admin.password in it
echo 'OPENAI_API_KEY=...' > .env && chmod 600 .env   # the name set in llm.api_key_env
uv run --env-file .env dnsgate serve
dig @127.0.0.1 -p 5300 example.com
```

Open http://127.0.0.1:8053/ to see every query, whether it was allowed or blocked, and why.
Its Policy tab edits the prompt, categories and threshold live.
Set `block_page.listen` to show blocked users why and let them ask for access
([usage](docs/usage.md#block-page-and-unblock-requests)).

There are two config files:

- **`dnsgate.yaml`** describes this machine: addresses, database, LLM endpoint, admin page. It
  is not in git; copy it from `dnsgate.example.yaml`.
- **`policy.yaml`** describes what gets blocked: lists, categories, how to treat unknown
  domains. It is in git.

Two things to know before using it on a real network:

- Make dnsgate the clients' **only** DNS server. A client that waits too long asks its next
  server, and an unfiltered second server would answer exactly the domains being checked.
- After changing the model, prompt or categories, run `uv run dnsgate clear --verdicts-only`
  so old verdicts don't hide the change.

Configuration details, all commands, cache clearing and evaluation: **[docs/usage.md](docs/usage.md)**.

## How it works

```
client ──DNS──▶ gateway ──▶ lists, top sites, cache ──known──▶ allow / block
                                   │ unknown
                                   ▼
                       fetch the homepage ─▶ LLM picks a category
                                   │
                       policy: is that category blocked? ─▶ answer, and cache the verdict
```

1. Your own allow and block lists, then blocklists such as OISD.
2. Popular sites (Tranco top 10k) are allowed without asking the LLM.
3. A cached verdict, if this hostname was judged recently.
4. Otherwise dnsgate fetches the homepage, and the LLM picks one category (benign, phishing,
   malware, adult, …). The model only names the category; `policy.yaml` decides whether it
   blocks, so a page can't talk the model into "don't block me".

While a new domain is being judged, `mode` decides what the client gets: wait for the verdict
(`hold`, the default), allow now (`open`), or block until judged (`closed`).

More, including why each hostname is judged separately: **[docs/design.md](docs/design.md)**.

## Security

dnsgate reads pages chosen by attackers and sends data to an LLM provider, so it has risks a
plain blocklist doesn't. The threat model covers two attackers: **site operators** (prompt
injection, cloaking, pointing a domain at your internal network) and a **curious LLM
provider** (what it learns about your browsing). Defences in place include an untrusted-input
fence around page text, blocking decided by policy instead of the model, and a fetcher that
refuses internal addresses. Known gaps are listed honestly, e.g. the first visit to a new
phishing site can get through in `hold` mode if the LLM is slow.

Full analysis: **[docs/threat-model.md](docs/threat-model.md)**.

## Documentation

| Document | What's in it |
|---|---|
| [usage.md](docs/usage.md) | setup, configuration files, commands, clearing the cache, evaluation |
| [design.md](docs/design.md) | the decision pipeline, how the LLM is used, safe fetching, hostnames vs registrable domains |
| [threat-model.md](docs/threat-model.md) | attackers, attacks, defences, gaps, out of scope |
| [results.md](docs/results.md) | recorded eval, injection and latency results |
| [case-studies.md](docs/case-studies.md) | misclassified domains we found by hand and what we changed |
| [research.md](docs/research.md) | literature, market data sources, baselines, evaluation workflows |
| [backlog.md](docs/backlog.md) | ideas not yet scheduled |
| [minor-issues.md](docs/minor-issues.md) | small code notes |
| [AGENTS.md](AGENTS.md) | onboarding notes for new contributors and coding agents |

## Development

```sh
uv run pytest
uv run ruff check . && uv run ruff format --check .
```
