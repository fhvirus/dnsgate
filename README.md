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

- [TODO](#todo)
- [Getting started](#getting-started)
- [How it works](#how-it-works)
- [Security](#security)
- [Documentation](#documentation)
- [Development](#development)

## TODO

### Before the presentation (12/14)

- [ ] Decide which model to use: Flash-Lite 3.5 vs Flash 3.5 vs Pro 3.1 are
      [compared](docs/results.md#models)
- [x] Build the dataset and run `dnsgate eval`, `injection` and `bench`; record the results
      ([results](docs/results.md))
- [ ] Market: primary customer, TAM/SAM/SOM with sources, competitor pricing, cost per user
      per month
- [ ] Literature: Bui et al. (CoNEXT 2024) and how our design responds; one slide per
      direction in [research](docs/research.md#literature-review)
- [ ] Demo: block, allow, cache hit, failed injection, the AT&T-on-Weebly case; backup video
- [ ] Check the [case-study](docs/case-studies.md) changes on real browsing (LLM calls per
      hostname, false positives from script text)
- [x] Lead-time experiment (`eval/leadtime.py`): first results as of 12/13 20:00 in
      [results](docs/results.md#lead-time-dnsgate-vs-filtering-resolvers-on-fresh-phishing); the
      loop runs on Hyper's machine until 12/14 10:00, then update the numbers

### Before the final submission (12/24)

- [ ] Eval methodology: page snapshots, harder benign set, realistic base rate, fetch-failure
      rate, more categories (ads, adult, gambling)
- [ ] Baselines: OISD only, lexical model, local model, Google Web Risk
      ([research](docs/research.md#baselines-and-second-opinions)); name-only vs name+page and
      filtering resolvers are [done](docs/results.md#filtering-resolvers-on-the-same-dataset)
- [ ] Real trace with 3–5 users
- [ ] Decide the "under discussion" threats (cost DoS, bypass, privacy against the admin)
- [ ] Close or document the A1 gaps ([threat model](docs/threat-model.md#in-scope))
- [ ] Document provider data retention
- [ ] Check `min_confidence: 0.85` (adopted from a what-if on the eval data) on a fresh
      dataset
- [ ] Code: answer private reverse zones locally, query log retention, `query_log(ts)` index,
      keep partial page on fetch timeout, IPv6 fetch, the flaky test
- [ ] Every number in the slides reproducible from the repo; final demo video

Unscheduled ideas: [design backlog](docs/backlog.md).

## Getting started

Requires [uv](https://docs.astral.sh/uv/) and an LLM API key (OpenAI-compatible; Gemini's
free tier works).

```sh
uv sync
cp dnsgate.example.yaml dnsgate.yaml   # then set llm.model and admin.password in it
echo 'OPENAI_API_KEY=...' > .env && chmod 600 .env
uv run --env-file .env dnsgate serve
dig @127.0.0.1 -p 5300 example.com
```

Open http://127.0.0.1:8053/ to see every query, whether it was allowed or blocked, and why.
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
