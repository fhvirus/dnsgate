# Design

How dnsgate decides what to do with a DNS query, and why it is built this way. For setup and
commands see [usage](usage.md); for attacks and defences see the [threat model](threat-model.md).

## Pipeline

```
client ──DNS──▶ gateway ──▶ policy ──hit──▶ allow / block (A 0.0.0.0 or the block page, AAAA ::, others NODATA)
                              │ miss
                              ▼
                        classifier (dedup by hostname, bounded concurrency)
                          fetch homepage text (SSRF-safe) ─▶ LLM (your system prompt)
                          + readable strings from inline scripts
                              │
                        verdict cache (SQLite, TTL) ◀── later queries hit here
```

A query is checked in this order; the first step that decides wins:

1. **Manual lists**: `allow`, then `block` from `policy.yaml`. Suffix match, so `example.com`
   also covers `a.example.com`.
2. **Blocklists** (e.g. OISD). Checked before the top list, because ad and tracker domains
   rank high on popularity lists.
3. **Names outside the public DNS** (`nas.lan`, reverse lookups under `.arpa`): allowed.
   There is no website to judge.
4. **Top list** (e.g. Tranco top 10k): if the registrable domain (eTLD+1, like `google.com`
   for `mail.google.com`) is popular, allow without asking the LLM. Private suffixes from the
   public suffix list count, so `someone.github.io` is its own site, not GitHub.
5. **Cached verdict** for the full hostname, else the shared `*.<registrable>` verdict
   (see [below](#hostnames-vs-registrable-domain)).
6. **Unknown**: classify, and meanwhile act according to `mode`:
   - `open`: allow now, classify in the background;
   - `hold`: wait up to `hold_timeout_ms` for the verdict, then allow;
   - `closed`: block until a verdict says otherwise.

   Answers given before a verdict exists get a 30 s TTL, so clients ask again soon.

## How the LLM is used

- **Evidence.** The gateway fetches the site's homepage itself (no user cookies) and gives
  the LLM the title, description and visible text, plus readable strings from inline scripts
  (site builders ship page text as JSON), cut to `max_chars`.
- **Untrusted input.** Page text is wrapped in a random per-request tag and declared
  untrusted, so a page can't fake the end of its own section.
- **The model only names a category.** Whether that blocks is decided by our config
  (`block_categories`, `min_confidence`), never by a "block" field the model writes. Text on
  a page therefore can't talk the model into "block: false"; at most it can push the
  category.
- **Fail closed on nonsense.** A reply outside the JSON format, or with an unknown category,
  becomes `invalid_reply`: blocked, and cached for at most 1 h.
- **Failures.** If the LLM call fails, the domain is allowed (`classify-error`, except in
  `closed` mode) and retried after 60 s.

## Fetching safely

The fetcher reads pages chosen by attackers, so it:

- resolves names through the upstream resolver and refuses private, loopback and link-local
  addresses (otherwise a domain pointing at `192.168.1.1` would make the gateway read the
  router's admin page and send it to the LLM provider);
- follows redirects itself and checks every hop, because aiohttp skips the resolver for
  addresses written as IP numbers;
- never runs JavaScript, caps the body at `max_bytes`, and gives up after `timeout_s`;
- fetches over IPv4 only (one address family to check); IPv6-only sites are judged by name.

## Hostnames vs registrable domain

**Decision.** The LLM judges, and the cache stores, the **full hostname**, up to
`MAX_HOSTNAMES_PER_DOMAIN` (10, in `classifier.py`) distinct hostnames per registrable domain
per verdict TTL. Beyond that, further hostnames share one verdict stored as `*.<registrable>`,
judged on the registrable domain's own name and homepage. A hostname's own verdict always
wins over the shared one.

**Why per hostname.** Site builders missing from the PSL private section collapse to one
registrable domain: a fake AT&T Mail login at `<random>.weeblysite.com` was judged as
`weeblysite.com` (Weebly's front page) and allowed, and every Weebly site would have shared
that verdict. See [case studies](case-studies.md).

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
- Full hostnames reach the LLM provider (see [threat model, A2](threat-model.md#in-scope)).
- An attacker with many registrable domains still costs one budget each; per-client rate
  limits are under discussion.
- The budget is counted in memory: it resets on restart.
