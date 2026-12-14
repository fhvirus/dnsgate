# Threat model

What dnsgate defends against, what it doesn't, and what is still open. Status values: **done**
(mitigated in code), **gap** (known weakness, not mitigated), **residual** (accepted
trade-off), **todo** (planned).

## Setting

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

## In scope

**A1. Malicious site operators.** They control the domain and everything it serves, and
can register fresh domains whenever they like.

| Attack | Mitigation | Status |
|---|---|---|
| Fresh domain no blocklist knows yet | LLM classifies unknown hostnames; page text includes readable strings from inline scripts, where site builders ship content as JSON | done; recall 98%, FPR 26% on the first eval ([results](results.md)) |
| Prompt injection in page text | random per-request fence, page declared untrusted; block derived from category + `min_confidence`, not from a model "block" field | done; `dnsgate injection` 8/8 pass ([results](results.md#prompt-injection)) |
| Host on a name that is itself a public suffix (any EC2 hostname under the PSL rule `*.compute-1.amazonaws.com`, a company's own PSL entry) so it looks non-public and is allowed unclassified | such names are judged as their own site; only bare TLDs and names under no known suffix count as non-public | done |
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
| Internal names | `.lan` and other non-public names (`non-public`) and reverse lookups under `.arpa` (`reverse-lookup`) are allowed before the LLM | done; but still forwarded upstream ([TODO](../README.md#todo)) |
| The network's long-tail browsing: the set of unknown domains and when they were first seen | caching (one call per hostname per TTL); local model option | **residual**; subdomains can carry identifying labels (tracking tokens, device names under dynamic DNS) |
| Provider retention/training on requests | choose a no-training / zero-retention tier | **todo**: document per provider |

## Admin page and planned components (attack surface they add)

**Admin page** (query log and live policy editor). Meant to be reachable only by the DNS
admin, so set up correctly it adds no surface reachable by LAN clients or the internet. Today:
binds to `127.0.0.1:8053`, disabled unless `admin.password` is set (in the git-ignored
`dnsgate.yaml`, so the password is not committed), HTTP Basic auth with a constant-time
password check, every cell and form value HTML-escaped, CSRF token on `POST` requests, and a
`Host` header check (DNS rebinding defense) when bound to a specific address. Policy edits
are stored in SQLite (`policy_override`) rather than rewriting `policy.yaml`. Risks that
remain:
- **Misconfiguration**: bound to `0.0.0.0` (which also relaxes the `Host` header check), or a
  weak password such as a demo value left in place. Basic auth over plain HTTP sends the
  password in clear text, so keep it on localhost or a trusted management network.
- **Attacker-controlled data in the UI**: domain names and the LLM's explanation (which page
  text can influence) are shown to the admin; escaped, with a test.
- **Attacks through the admin's browser**: mitigated by CSRF tokens on state-changing `POST`
  routes and `Host` header validation for loopback/explicit binds.
- **Privacy**: the query log is per-client browsing history (see [Under discussion](#under-discussion-not-yet-decided)).

**Block page** (built). Unlike the admin page it is meant for every LAN client, with no
password: it shows why a name was blocked and records unblock requests for the admin.
- **Attacker-controlled data**: the name comes from the `Host` header or a query parameter,
  the note from a form; all escaped on the page and the admin page, with tests.
- **Phishing text on a trusted page**: the page shows only the category, never the LLM's
  explanation, which can echo the blocked site's own words ("call support at ...").
- **Spam**: requests only for names in the query log as blocked, one per client and name, 20
  per client, notes cut to 300 characters, request bodies capped at 4 KB.
- **Forged requests (CSRF)**: any site a user visits could submit a request in the user's
  name. Accepted: a request changes nothing until the admin edits the policy.
- **Information**: anyone on the LAN can learn whether a name was blocked and its category,
  which a DNS query already tells them; who was blocked is not shown.
- **Grants stay manual**: the admin edits `allow`, so the page can't be used to unblock.

**JavaScript rendering (if added).** A headless browser runs attacker code.
- Chromium's own sandbox is often turned off in containers (`--no-sandbox`, running as root).
  Run the renderer non-root, sandbox on, in its own container with CPU, memory and time limits,
  and a fresh profile per page.
- The browser resolves and fetches subresources itself, so our SSRF guard does not cover it.
  The renderer's network must be egress-only, with private ranges firewalled.
- Fingerprintable headless browsers make cloaking easier, not harder.

## Under discussion (not yet decided)

- **Abusive LAN clients.** Anyone who can query the resolver can send random unknown domains,
  and each one costs a fetch and a paid LLM call (cost DoS). The cost comes from our method, so
  under the scope rule it may belong in scope. Today concurrency is capped at
  `llm.max_concurrency` and each registrable domain at 11 calls per TTL (see
  [design](design.md#hostnames-vs-registrable-domain)), but random registrable domains are
  not capped.
- **Users bypassing policy** (kids, students): DoH/DoT, VPNs, hardcoded resolvers, raw IPs.
- **User privacy against the admin**: `query_log` stores client IP, domain and time, i.e. each
  user's browsing history, readable by whoever runs the gateway. Open: retention period,
  whether to log allowed queries at all, per-client vs. aggregated logs, telling users they
  are logged.

## Out of scope (known limits)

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
