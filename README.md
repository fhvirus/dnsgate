# PPC2026F-FP

PPC 2026 Fall Group 3 Final Project — **dnsgate**, a DNS filtering gateway that uses an LLM
with a user-defined policy to classify domains that no blocklist knows about.

## How it works

```
client ──DNS──▶ gateway ──▶ policy ──hit──▶ allow / block (A 0.0.0.0, AAAA ::, others NODATA)
                              │ miss
                              ▼
                        classifier (dedup by hostname, bounded concurrency)
                          fetch homepage text (SSRF-safe) ─▶ LLM (your system prompt)
                          + readable strings from inline scripts
                              │
                        verdict cache (SQLite, TTL) ◀── later queries hit here
```

Decision order for a query:

1. manual `allow`, then manual `block` (suffix match)
2. `blocklists` (suffix match) — checked before the top list, since ad/tracker domains rank high
3. names outside the public DNS (`.lan`, `.arpa`, ...) are allowed
4. registrable domain (eTLD+1, PSL private suffixes included so `x.github.io` is its own site)
   in the `top_list` → allow
5. cached LLM verdict for the full hostname, else the shared `*.<registrable>` verdict (see
   [Hostnames vs registrable domain](#hostnames-vs-registrable-domain))
6. unknown → classify according to `mode`:
   `open` (allow, classify in background), `hold` (wait up to `hold_timeout_ms`), `closed` (block)

The LLM only picks a **category**; whether that blocks is decided by `block_categories` and
`min_confidence` in the config, so text on a page cannot talk the model into "block: false".

### Hostnames vs registrable domain

**Decision.** The LLM judges, and the cache stores, the **full hostname**, up to
`MAX_HOSTNAMES_PER_DOMAIN` (10, in `classifier.py`) distinct hostnames per registrable domain
per verdict TTL. Beyond that, further hostnames share one verdict stored as `*.<registrable>`,
judged on the registrable domain's own name and homepage. A hostname's own verdict always
wins over the shared one.

**Why per hostname.** Site builders missing from the PSL private section collapse to one
registrable domain: a fake AT&T Mail login at `<random>.weeblysite.com` was judged as
`weeblysite.com` (Weebly's front page) and allowed, and every Weebly site would have shared
that verdict. See [docs/case-studies.md](docs/case-studies.md).

**Why a budget.** Without it, a page that loads `r1.evil.com` … `r1000.evil.com` costs 1000
fetches and paid LLM calls, which on a free tier uses up the rate limit, after which every
unknown domain is allowed (`classify-error`). With it, one registrable domain costs at most
11 calls per TTL.

**Limitations.**
- Once a registrable domain has used its budget, new hostnames get the shared verdict. For a
  busy site builder (many Weebly sites visited in a day on a campus) that is the builder's
  front page, usually benign: a phishing site there visited after the budget is allowed, as
  before this change.
- Campaigns that give each victim their own subdomain: the first 10 are judged one by one,
  each first visit depending on the hold timeout; after that the shared verdict applies,
  which catches them only if the registrable domain's own page or name looks malicious.
- `www.x.com` and `x.com` count as two hostnames, and both are classified.
- Full hostnames reach the LLM provider (see A2 below).
- An attacker with many registrable domains still costs one budget each; per-client rate
  limits are under discussion.
- The budget is counted in memory: it resets on restart.

## Quick start

```sh
uv sync
uv run python eval/build_dataset.py   # optional: Tranco, OISD and an eval set into lists/, eval/data/
cp dnsgate.example.yaml dnsgate.yaml  # this machine's settings: set llm.model, admin.password
echo 'OPENAI_API_KEY=...' > .env && chmod 600 .env   # or the variable llm.api_key_env names
$EDITOR policy.yaml                   # optional: lists, mode, categories, block_categories
uv run --env-file .env dnsgate serve
dig @127.0.0.1 -p 5300 example.com
# admin page (query log, blocks, LLM confidence and explanations): http://127.0.0.1:8053/,
# any username, password from admin.password in dnsgate.yaml
```

Give clients dnsgate as their **only** DNS server, and keep `hold_timeout_ms` under their
DNS timeout (glibc gives up on a server after 5 s, Windows after about 1 s). A client that
times out moves on to its next DNS server, so a second, unfiltered resolver (DHCP often hands
out two) would answer exactly the domains still being checked.

### Configuration files

| File | In git | Holds |
|---|---|---|
| `dnsgate.yaml` | no (copy of `dnsgate.example.yaml`) | **deployment**, i.e. this machine: `listen`, `upstream`, `db`, `llm` (endpoint, model, key variable), `fetch`, `admin` (address, password), and `policy:`, the path of the policy file |
| `policy.yaml` | yes | **policy**, i.e. what gets blocked: `allow`, `block`, `blocklists`, `top_list`, `mode`, `hold_timeout_ms`, `verdict_ttl_hours`, `system_prompt`, `categories`, `block_categories`, `min_confidence` |
| `.env` | no | secrets: the LLM API key |
| `dnsgate.db`, `lists/`, `eval/data/` | no | runtime data: verdicts, query log, token usage; downloaded lists |

Every command reads `dnsgate.yaml` from the current directory; `-c PATH` picks another
deployment file. The `policy:` path is relative to the deployment file, so several policies
(e.g. a stricter `family.yaml`) can sit side by side and one line switches between them. A key
in the wrong file is an error. Without a `dnsgate.yaml`, commands fall back to `policy.yaml`
alone as the full config (the old single-file layout) and say so.

Any OpenAI-compatible endpoint works (`llm.base_url`); provider-specific request options go in
`llm.params`. Without `llm.model` the gateway is a plain list-based filter.

Gemini (free tier) through its OpenAI-compatible endpoint, with `GEMINI_API_KEY=...` in `.env`;
`dnsgate.example.yaml` has these lines commented out:

```yaml
llm:
  model: gemini-3.5-flash-lite
  base_url: https://generativelanguage.googleapis.com/v1beta/openai/
  api_key_env: GEMINI_API_KEY
```

Free-tier prompts may be used by the provider; see the threat model (A2).

### Commands

| Command | Purpose |
|---|---|
| `dnsgate serve` | run the gateway (DNS on `listen`, admin page if `admin.password` is set) |
| `dnsgate classify DOMAIN` | one-off verdict, bypassing lists and cache; stores nothing |
| `dnsgate clear [--verdicts-only]` | empty the database; see below |
| `dnsgate eval eval/data/dataset.csv` | precision / recall / FPR, LLM latency and token usage over a labelled `domain,label` CSV |
| `dnsgate injection eval/injection_cases.yaml` | whether prompt-injection pages flip the verdict |
| `dnsgate bench DOMAINS --server HOST:PORT` | DNS latency of a running server (run against the gateway and the upstream to compare) |

Commands that call the LLM need the key: run them as `uv run --env-file .env dnsgate ...`, or
set `UV_ENV_FILE=.env` once in your shell.

### Clearing the cache

```sh
uv run dnsgate clear --verdicts-only   # forget LLM verdicts, keep the query log and token usage
uv run dnsgate clear                   # empty everything: verdicts, query log, token usage
```

- **What it clears:** the tables in the database at `db:` of the deployment file
  (`-c PATH` for another one). It empties the tables rather than deleting the file, so it is
  safe while `serve` runs; the next query for each domain is classified again.
- **When to use `--verdicts-only`:** after changing the model, the prompt, `categories` or the
  fetcher, so old verdicts don't hide the change (they would otherwise stay for
  `verdict_ttl_hours`). Also after changing `block_categories` or `min_confidence`: each
  cached verdict stores its own block decision, so without a clear the change applies only
  to new verdicts.
- **What it does not clear:** state kept in memory by a running `serve`: the 60 s retry pause
  after a failed LLM call and the per-domain hostname budget. Restart `serve` to reset those.
- **Run it as the database's owner** (or a user with write access to it and its folder):
  SQLite creates `dnsgate.db-wal`/`-shm` next to it, and a copy owned by someone else makes the
  database read-only for the owner.

## Threat model

### Setting

dnsgate is the resolver for a **household or campus network**. The admin (parent, IT staff)
is trusted and runs the gateway; clients get it via DHCP. Users range from family members to
semi-trusted students. The LLM is a **cloud endpoint by default, with minimized data**; a
local model (any OpenAI-compatible server, e.g. Ollama, via `llm.base_url`) is an option.

Assets: (1) users, kept away from phishing, malware and content the policy forbids;
(2) users' browsing privacy; (3) the internal network the gateway sits in.

Scope rule: we defend against what our method **adds** to a plain DNS blocklist: judging
attacker-controlled content with an LLM, fetching that content, and sending data to an
LLM provider. Attacks that already exist for any ordinary DNS resolver are out of scope
but listed below.

### In scope

**A1. Malicious site operators.** They control the domain and everything it serves, and
can register fresh domains whenever they like.

| Attack | Mitigation | Status |
|---|---|---|
| Fresh domain no blocklist knows yet | LLM classifies unknown hostnames; page text includes readable strings from inline scripts, where site builders ship content as JSON | done, accuracy not yet measured |
| Prompt injection in page text | random per-request fence, page declared untrusted; block derived from category + `min_confidence`, not from a model "block" field | done; `dnsgate injection` cases, results not yet recorded |
| Slow or broken page so the first visit passes (`hold` allows after `hold_timeout_ms`, `open` always allows first) | 30 s TTL on unverdicted answers; `closed` mode blocks instead | **gap**: first visit leaks in `open`/`hold` |
| Cloaking: clean page for our fetcher (by IP, UA, referrer, JS-only content) | browser UA; LLM can still judge the name when the page says little; readable strings from inline scripts cover builders that ship content as JSON | **gap**; fetcher IP is the gateway's and no JS runs |
| Bait-and-switch: benign while classified, malicious afterwards | verdict TTL (`verdict_ttl_hours`, 24 h) | **gap** within the TTL |
| SSRF / DNS rebinding: domain points at an internal IP so the gateway reads an internal page and sends it to the LLM | fetcher resolves via upstream, refuses private/loopback/link-local addresses; redirects are followed by hand and every hop is checked, since aiohttp skips the resolver for IP literals (`http://192.168.1.1/`) | done |
| Exploiting the fetcher (malicious HTML, huge bodies) | no JS execution, `max_bytes`/`max_chars`/timeouts | done (aiohttp parser is the remaining surface) |
| Crawler reveals the gateway: the fetch tells the operator that a network behind this IP looked them up | none | **gap**, document |

**A2. Curious LLM provider.** Honest about answering but keeps and reads what it receives.

| Leak | Mitigation | Status |
|---|---|---|
| Visited hostnames | none: the full hostname is sent, since phishing hides in subdomains of free site builders (a fake AT&T login at `<random>.weeblysite.com` looked benign as `weeblysite.com`); top-listed sites never reach the LLM | **residual**, accepted for accuracy |
| Who visited | no client IP, query log or timing per client is sent; verdicts are shared across clients | done |
| Private page content | page fetched by the gateway without user cookies, so only public content is sent | done |
| Internal names | `.lan` and other non-public names (`non-public`) and reverse lookups under `.arpa` (`reverse-lookup`) are allowed before the LLM | done; but still forwarded upstream, see TODO |
| The network's long-tail browsing: the set of unknown domains and when they were first seen | caching (one call per hostname per TTL); local model option | **residual**; subdomains can carry identifying labels (tracking tokens, device names under dynamic DNS) |
| Provider retention/training on requests | choose a no-training / zero-retention tier | **todo**: document per provider |

### Admin page and planned components (attack surface they add)

**Admin page** (built, read-only). Meant to be reachable only by the DNS admin, so set up
correctly it adds no surface reachable by LAN clients or the internet. Today: binds to
`127.0.0.1:8053`, disabled unless `admin.password` is set (in the git-ignored `dnsgate.yaml`,
so the password is not committed), HTTP Basic auth with a constant-time password check,
every cell HTML-escaped, no state-changing requests. Risks that remain:
- **Misconfiguration**: bound to `0.0.0.0`, or a weak password such as a demo value left in place.
  Basic auth over plain HTTP sends the password in clear text, so keep it on localhost or a
  trusted management network.
- **Attacker-controlled data in the UI**: domain names and the LLM's explanation (which page
  text can influence) are shown to the admin; escaped, with a test.
- **Attacks through the admin's browser**: harmless while the page is read-only. Once it can
  change lists, add CSRF tokens and a `Host` header check (DNS rebinding).
- **Privacy**: the query log is per-client browsing history (see "Under discussion").

**JavaScript rendering (if added).** A headless browser runs attacker code.
- Chromium's own sandbox is often turned off in containers (`--no-sandbox`, running as root).
  Run the renderer non-root, sandbox on, in its own container with CPU, memory and time limits,
  and a fresh profile per page.
- The browser resolves and fetches subresources itself, so our SSRF guard does not cover it.
  The renderer's network must be egress-only, with private ranges firewalled.
- Fingerprintable headless browsers make cloaking easier, not harder.

### Under discussion (not yet decided)

- **Abusive LAN clients.** Anyone who can query the resolver can send random unknown domains,
  and each one costs a fetch and a paid LLM call (cost DoS). The cost comes from our method, so
  under the scope rule it may belong in scope. Today concurrency is capped at
  `llm.max_concurrency` and each registrable domain at 11 calls per TTL (see "Hostnames vs
  registrable domain"), but random registrable domains are not capped.
- **Users bypassing policy** (kids, students): DoH/DoT, VPNs, hardcoded resolvers, raw IPs.
- **User privacy against the admin**: `query_log` stores client IP, domain and time, i.e. each
  user's browsing history, readable by whoever runs the gateway. Open: retention period,
  whether to log allowed queries at all, per-client vs. aggregated logs, telling users they
  are logged.

### Out of scope (known limits)

- **Compromised endpoints or a malicious admin.**
- **Encrypted DNS bypass**: clients using DoH/DoT/VPN never reach the gateway. Mitigation is a
  network policy (block port 853 and known DoH endpoints), not ours.
- **Phishing on big platforms**: pages under top-list registrable domains (Google Forms,
  shared hosting) are allowed; DNS cannot see URL paths.
- **Network-level attackers**: spoofed upstream replies, cache poisoning (no DNSSEC validation
  in the PoC).
- **Generic resolver attacks**: amplification/reflection if exposed publicly (bind to the LAN
  only), DNS tunnelling and exfiltration, NXDOMAIN floods.
- **New TLDs**: the public suffix list is a bundled offline snapshot (tldextract), so domains
  under a TLD delegated after that snapshot look non-public and are allowed unclassified.
  Update the `tldextract` package to refresh it.
- **IPv6-only sites** (design choice): the fetcher resolves A records only, which keeps the
  SSRF check to one address family. A site reachable only over IPv6 is never fetched and is
  judged by its name alone. DNS answers to clients are unaffected (AAAA is forwarded and
  blocked like A).

## TODO

Presentation (Group 3): **12/14**. Final submission (slides, demo video, GitHub): **12/24 23:59**.

Before 12/14:

- [ ] Run `eval/build_dataset.py` + `dnsgate eval` with 1-2 models; record confusion matrix,
      FPR, latency, tokens/call in `eval/results/` and the slides
- [ ] Run `dnsgate injection` and `dnsgate bench` (gateway vs upstream); record results
- [ ] Market: pick a primary customer; TAM/SAM/SOM with sources; competitor pricing table
      (NextDNS, DNSFilter, Cloudflare Gateway, Cisco Umbrella, 中華電信色情守門員, Quad101);
      cost per user per month from measured tokens
- [ ] Literature: say what Bui et al. (CoNEXT 2024) found (prompting weak, fine-tuned small
      models best, zero-day drop, cloud privacy) and how our design responds (cheap-first
      cascade, category-decided blocking, minimized data, local option)
- [ ] Demo: block / allow / cache hit / failed injection
- [ ] Measure the changes in [docs/case-studies.md](docs/case-studies.md): LLM calls per
      hostname vs per eTLD+1 on real browsing, false positives from script strings, the
      lookalike prompt line (guthib.com flips between phishing and suspicious)
- [ ] Start the lead-time experiment: fresh phishing domains not on OISD today, judge now,
      re-check OISD in a few days

Before 12/24:

- [ ] Eval methodology: report at a realistic base rate (FPR per 1000 unknown domains), harder
      benign set (long tail), snapshot pages at build time, report fetch-failure rate and how
      many phishing domains the top list excludes
- [ ] Baselines: OISD only, lexical model on the name, LLM name-only, LLM name+page, local model,
      filtering resolvers (Cloudflare 1.1.1.2/1.1.1.3, Quad9, AdGuard Family) and APIs
      (Google Web Risk / Safe Browsing, OpenAI Moderation); see [docs/research.md](docs/research.md)
- [ ] Extend the dataset beyond phishing: ads/tracking, adult, gambling
- [ ] Real trace on 3-5 users: share of queries reaching the LLM, cache hit rate, added
      latency in `hold`, tokens/user/day; collect user feedback
- [ ] Decide the "under discussion" threats; if cost DoS is in scope, add per-client rate
      limit, queue cap and daily token budget
- [ ] Close or document A1 gaps (first-visit leak, cloaking, bait-and-switch, crawler exposure)
- [ ] Document provider retention settings for the default cloud model
- [ ] README reproduces every number in the slides
- [ ] Answer private reverse zones (`10.in-addr.arpa`, `168.192.in-addr.arpa`, ...; RFC 6303)
      and local names (`.lan`, `.local`, `.internal`) locally instead of forwarding them, so the
      upstream does not learn the internal network layout
- [ ] Query log retention: delete `query_log` rows older than a `log_retention_days` setting
      (and expired `verdict` rows) at startup and hourly; ties into the privacy discussion
- [ ] Fetch over IPv6 too: also query AAAA in `SafeResolver` and apply the same public-address
      check (see the IPv6-only limit above)
- [ ] `min_confidence` is model output the page can influence; decide whether to ignore it for
      `phishing`/`malware`, and add an injection case that asks for low confidence
- [ ] Keep partial page text on a slow fetch: `readexactly` plus the 3 s total timeout throws
      away everything already received; read into a buffer and keep it on timeout

Design backlog (see [docs/research.md](docs/research.md) for reading lists;
minor code notes in [docs/minor-issues.md](docs/minor-issues.md)):

- [ ] **Literature review**: one slide per direction in `docs/research.md`; replace the
      proposal's citation with the ones we actually use
- [ ] **Market data**: sources listed in `docs/research.md`; every number in the slides cited
- [ ] **Look-alike domains**: deterministic check before the LLM. Compare the unknown eTLD+1
      against the top list and an admin "protected brands" list (e.g. the campus's own
      domains) by Unicode confusable skeleton (UTS #39), punycode/IDN, edit distance 1-2 and
      brand-as-substring (combosquatting); block outright or pass "looks like X" to the LLM as
      evidence. Eval: dnstwist permutations of top-list and protected domains
- [ ] **Defaults**: `hold` mode; block `phishing`, `malware` by default; `suspicious` logged,
      never blocked (the example `policy.yaml` blocks it for now: see
      [docs/case-studies.md](docs/case-studies.md)); ads/tracking via OISD rather than the LLM
      (ad hosts rarely have a homepage)
- [ ] **Setup wizard**: presets Security (default), Family (+adult, gambling),
      Privacy (+ads/tracking lists); pick LLM endpoint (cloud minimized / local); protected brands
- [ ] **Admin page** (`src/dnsgate/admin.py`; read-only today):
  - [x] query log with allow/block filter, reason, the LLM's confidence and explanation;
        auto-refresh
  - [ ] add/remove allow and block entries (needs CSRF token and `Host` check first)
  - [ ] "Something stopped working": blocks in the last N minutes for this client (from
        `query_log`), one click to allow for 1 h or for good
  - [ ] filter by client and reason
  - [ ] analytics: block rate over time, by reason/category, LLM calls, tokens and cost
  - [ ] future: alerts when block rate leaves its baseline; bisect tool for breakage
- [ ] **Classification**: today one call per domain, one shared system prompt, categories as
      one-line descriptions in `policy.yaml`, single label. Consider multi-label output
      (`[{category, confidence}]`) and few-shot examples per category; per-category prompts
      only if one category's precision stays bad
- [ ] **Moderation signals**: evaluate Llama Guard / ShieldGemma (local) and OpenAI Moderation
      as an injection-resistant second opinion for `adult`
- [ ] **Systematic coverage**: map attacks we detect to MITRE ATT&CK, attacks on dnsgate itself
      to OWASP Top 10 for LLM Applications / MITRE ATLAS (and OWASP Top 10 for the admin page);
      comparisons with products go in the report
      ([docs/research.md](docs/research.md#systematic-coverage))
- [ ] **List-disagreement eval**: OISD vs. StevenBlack (Pi-hole default) set differences
      ([workflow](docs/research.md#list-disagreement-evaluation))
- [ ] **Two-axis verdict**: one call returns `threat` (benign/phishing/malware/suspicious) and
      `content` (benign/adult/gambling/ads_tracking/content_farm/...); block if either is in
      `block_categories`. Fixes "gambling site that also phishes" being allowed when only
      security categories are blocked
- [ ] **`content_farm` category** (not blocked by default); compare with the 終結內容農場
      (Content Farm Terminator) list. Misinformation stays out of scope: judging truth per site
      is unreliable and contentious
- [ ] **Scam-page script signals**: regex over raw `<script>` text before it is stripped
      (`pushState`/`replaceState` inside a `popstate` handler, `onbeforeunload`,
      `requestFullscreen`, alert loops); pass hits to the LLM as evidence, not as a verdict.
      Strong for tech-support scams / browser lockers, weak for credential phishing; misses
      external and obfuscated JS. JS rendering only after the sandbox requirements above
- [ ] **Report limitations**: no message to the user while held or blocked (DNS cannot carry
      one; an HTTPS block page needs a client-trusted CA); deployment next to an org's DNS is
      out of PoC scope (PoC is a plain forwarder)

## Development

```sh
uv run pytest
uv run ruff check . && uv run ruff format --check .
```
