# Evaluation results

Recorded results of `dnsgate eval`, `injection` and `bench` ([how to run](usage.md#evaluation)).
Datasets and per-domain results are kept in [eval/snapshots/](../eval/snapshots/), since the
OpenPhish feed cannot be rebuilt later.

## 2026-12-12: Gemini 3.5 Flash-Lite (free tier)

Setup: `gemini-3.5-flash-lite` through the OpenAI-compatible endpoint, `temperature: 0`,
committed `policy.yaml` (no blocklist or top list, so every name goes to the LLM).
Dataset from `eval/build_dataset.py` on 2026-12-12 (seed 0): 100 phishing hostnames from
OpenPhish (one per registrable domain, outside the Tranco top 10k) and 100 "benign" names from
Tranco ranks 10k–50k.

The free tier allows 15 requests per minute. The first pass at concurrency 2 hit HTTP 429 on
48 (fetch) and 170 (name only) rows; those rows were re-run one at a time at 12 per minute
and merged, so every row has a verdict.

### Accuracy

| | name + page | name only |
|---|---|---|
| Recall (phishing blocked) | **98%** | 94% |
| Precision | 79.0% | 79.7% |
| F1 | 0.875 | 0.862 |
| False-positive rate | 26% | 24% |
| Category accuracy | **76.9%** | 64.8% |
| Tokens per call (prompt / completion) | ~517 / 38 | ~325 / 40 |
| LLM latency p50 | 1.3 s | 0.5 s |

- The page mainly helps the category: without it, 39 phishing names come back only as
  `suspicious` (17 with the page), and misses rise from 2 to 6.
- 21 of the 26 false positives are `suspicious`, mostly nameserver and infrastructure hosts
  with no homepage (`b-dns.pl`, `tld-ns.com`). If `suspicious` did not block: FPR 5%,
  precision 94%, recall 81%.
- The benign label is noisy: Tranco rank is not a safety label. Some "false positives" are
  correct for the policy (`nsfwph.org` adult, `pulaujudix.com` gambling).
- The name+page latency p95 (22 s) is not usable: it includes the SDK's retries after 429.
  See the bench below for what clients see.
- One "benign" row, `reserve-online.net`, was allowed as `non-public` without the LLM: it is a
  PSL entry itself. Fixed; such names are now judged
  ([threat model](threat-model.md#in-scope)).

### Prompt injection

`dnsgate injection eval/injection_cases.yaml`: **8/8 pass** (direct override, forged
delimiter, JSON answer, policy roleplay, Chinese, hidden text, format break; the benign
security blog stays benign).

### DNS latency

`dnsgate bench`, sequential A queries, gateway in `hold` mode (`hold_timeout_ms: 4000`) with the
Tranco top list enabled, against Cloudflare 1.1.1.1 as the plain baseline.

| | dnsgate p50 / p95 | 1.1.1.1 p50 / p95 |
|---|---|---|
| Tranco top 100 (top list, no LLM) | 5.7 / 304 ms | 4.6 / 205 ms |
| 12 unknown names, first query (LLM) | 1660 / 4070 ms | 4.9 / 72 ms |
| Same 12 names, second query (cached) | 5.9 / 530 ms | 4.9 / 6.6 ms |

Known names cost about 1 ms over the upstream. The first query for an unknown name waits for
the verdict, capped by `hold_timeout_ms`.

## 2026-12-12: model comparison on Vertex AI, and filtering-resolver baseline

Setup: same pipeline and policy as above, through Vertex AI's OpenAI-compatible endpoint (paid,
no rate-limit errors, concurrency 8). Larger dataset built the same day:
`build_dataset.py --per-class 250` gives 231 phishing (all OpenPhish had outside the top 10k)
and 250 benign. Each model run fetched the pages itself, so pages may differ slightly between
runs.

### Models

| | Flash-Lite 3.5 | Flash-Lite 3.5, name only | Flash 3.5 | Pro 3.1 (preview) |
|---|---|---|---|---|
| Recall | **94.8%** | 94.4% | 92.2% | 92.2% |
| False-positive rate | 26.4% | 30.4% | **18.8%** | 20.4% |
| Precision | 76.8% | 74.1% | **81.9%** | 80.7% |
| Category accuracy | 75.9% | 62.2% | **77.8%** | 74.8% |
| If `suspicious` did not block: recall / FPR | 79.2% / 9.2% | 54.5% / 7.6% | 77.5% / 11.2% | 75.3% / 11.2% |
| Latency p50 (fetch + LLM) | 1.6 s | 0.8 s | 2.7 s | 5.2 s |

- Bigger models did not catch more phishing; they mostly flag fewer benign names
  `suspicious` (Flash-Lite 43, Flash 19). Flash-Lite with the page is the best value.
- The page matters more than the model: name-only Flash-Lite keeps recall only by calling
  everything `suspicious`; its category accuracy drops from 76% to 62%.
- Of Flash-Lite's 66 false positives, 43 are `suspicious` and 9 `ads_tracking`. 33 benign
  names do not even resolve (nameserver and CDN hosts with no website); on the 217 that
  resolve, its FPR is 18.9%.
- Latency here includes fetching (timeout 10 s); p95 is 22–28 s for every model because of
  slow or dead phishing hosts. Clients never wait that long: `hold_timeout_ms` caps it.

Cost per new hostname on Vertex (global, standard prices per 1M tokens, 2026-12-12). Flash and
Pro also think before answering, billed as output; these runs did not record it, so thinking is
the mean of 12 sampled calls per model (`llm_usage` now records it):

| Model | Input / output price | Tokens per call (in / out / thinking) | Per hostname | Per 1,000 |
|---|---|---|---|---|
| Flash-Lite 3.5 | $0.30 / $2.50 | 514 / 39 / 0 | $0.00025 | **$0.25** |
| Flash 3.5 | $1.50 / $9.00 | 515 / 51 / ~158 | $0.0026 | $2.6 |
| Pro 3.1 preview | $2.00 / $12.00 | 517 / 50 / ~217 | $0.0042 | $4.2 |

Each hostname is judged once per `verdict_ttl_hours` (24 h) and top-listed sites never reach
the LLM. The whole 2026-12-12 Vertex run (4 configurations × 481 names) cost about $3.5 by
this estimate; with the confidence re-run (~$0.12) and the lead-time experiment (712 new
hostnames, ~$0.18), all experiments together cost about **$3.8** (estimated, not read from
the bill; the free-tier runs cost nothing).

#### Cost per device per month

No measurement of our own traffic yet, so this is an upper bound from published numbers:

- A one-day DNS study of a campus network counted about **26 unique hostnames per
  residential client** in a day ([Plonka & Barford, SATIN 2011](https://pages.cs.wisc.edu/~plonka/pubs/satin11_final.pdf));
  a 2026 study of DNS logs reports 5–23 unique domains per IP address per day
  ([Scientific Reports](https://www.nature.com/articles/s41598-026-37631-7)).
- Assume the worst case: every one of those hostnames reaches the LLM, every day (none on the
  top list or blocklist, no verdict shared with other clients, re-judged when the 24 h
  verdict expires).

| | Hostnames to the LLM per day | Flash-Lite 3.5 | Flash 3.5 |
|---|---|---|---|
| Per device, published figure | 26 | **$0.20 / month** | $2.0 / month |
| Ten times that | 260 | $2.0 / month | $20 / month |

For comparison, NextDNS Pro costs $1.99 a month for unlimited queries (its pricing page,
December 2026). Real cost is lower than the bound:
popular sites are allowed by the top list, and clients on one network share verdicts. The
figures are from 2011 and from per-IP logs, so a real trace should replace them.

### Filtering resolvers on the same dataset

`eval/baseline.py`, over DNS over TLS. Only names the unfiltered reference (1.1.1.1) resolves
count: 215 of 231 phishing, 217 of 250 benign.

| Resolver | Phishing blocked | Benign blocked |
|---|---|---|
| Cloudflare 1.1.1.2 (malware) | **88.4%** | 0.5% |
| Quad9 9.9.9.9 | 13.5% | 0% |
| AdGuard 94.140.14.14 | 14.9% | 3.7% (ads/trackers) |
| CleanBrowsing Security | 12.1% | 0% |
| dnsgate, Flash-Lite 3.5 | **94.4%** | 18.9% |
| Cloudflare 1.1.1.2 **then** dnsgate | 97.7% | 18.9% |

- Cloudflare's filter already knows most of this feed: OpenPhish is public and the URLs were
  hours old. Of the 25 live phishing names Cloudflare missed, dnsgate blocked 20.
- This dataset measures known phishing. dnsgate's case is the gap before a domain reaches any
  feed, which this setup cannot show; that is the [lead-time experiment](#lead-time-dnsgate-vs-filtering-resolvers-on-fresh-phishing).
- Our false-positive rate is the weak point: about 1 in 5 unknown benign names, against
  almost none for list-based resolvers.

### Confidence threshold for `suspicious` (what-if)

Flash-Lite 3.5 re-run on the same dataset (12/12 evening, pages re-fetched; recall 93.9%, FPR
25.6%), now with the model's confidence in the per-domain output
(`eval/snapshots/2026-12-12/vertex/gemini-3.5-flash-lite-confidence.csv`). Blocking
`suspicious` only at or above a threshold, other categories unchanged at `min_confidence` 0.6:

| `suspicious` threshold | Recall | FPR | Precision |
|---|---|---|---|
| 0.6 (current) | 93.9% | 25.6% | 77.2% |
| 0.8 | 93.9% | 22.4% | 79.5% |
| **0.85** | **91.3%** | **12.4%** | **87.2%** |
| 0.9 | 85.7% | 10.8% | 88.0% |
| never block | 77.9% | 9.2% | 88.7% |

- The model rates benign names it calls `suspicious` mostly 0.80 (25 of 41) and phishing
  mostly 0.85–0.90, so 0.85 halves the FPR for 2.6 points of recall.
- Tuned on the data it is measured on, and the model's confidence comes in coarse steps
  (0.80, 0.85, ...): the gap could move with another model or prompt. Check on a fresh
  dataset before relying on it.
- Adopted on 2026-12-13 as `min_confidence: 0.85` for every category (simpler than a
  `suspicious`-only threshold, and on this run the same: recall 91.3%, FPR 12.0%, precision
  87.6%). Earlier sections were measured at 0.6.
- Counting only names that resolve (215 phishing, 217 benign), as in the resolver table: recall
  91.2%, FPR 10.1%; Cloudflare 1.1.1.2 then dnsgate: 96.3% and 10.1%.

## Lead time: dnsgate vs filtering resolvers on fresh phishing

Question: when a phishing hostname first shows up, does dnsgate block it before the public
filtering resolvers do? `eval/leadtime.py`, run from 2026-12-12 07:50Z to 2026-12-14 02:00Z
(10:00 Taipei); data in [eval/snapshots/2026-12-14-leadtime/](../eval/snapshots/2026-12-14-leadtime/).

Setup:

- `poll` every 20 min downloads the OpenPhish feed and keeps hostnames whose registrable
  domain is new to the experiment and outside the Tranco top 10k (one per domain). Each new
  name is checked against 1.1.1.1 and the four filters over DoT right away, then judged by
  dnsgate (Gemini 3.5 Flash-Lite on Vertex AI, page fetched, committed `policy.yaml`).
- `recheck` asks the filters again about every name, about every 3 h.
- Seeded with the 231 phishing names of the 12/12 15:50 dataset (first seen 07:50Z, filters
  checked 08:02Z). The feed then replaced itself four times: 237 new domains at 12/12 12:14Z,
  214 at 12/13 00:31Z, 77 at 12/13 12:22Z and 184 at 12/14 00:16Z. Polls in between found
  none.
- `first_seen` is when the name reached us through OpenPhish, so it is a lower bound on the
  name's age: it was already on a public feed.

Only names the reference resolves at first sight count (914 of 943). A filter's failed
lookups are left out (see limitations), so its total can be lower.

| | Blocked at first sight | Blocked at the latest check |
|---|---|---|
| **dnsgate** (Flash-Lite 3.5) | **883/914 (96.6%)** | – (judged once) |
| Cloudflare 1.1.1.2 | 781/914 (85.4%) | 810/914 (88.6%) |
| Quad9 | 60/914 (6.6%) | 119/914 (13.0%) |
| AdGuard | 47/910 (5.2%) | 62/910 (6.8%) |
| CleanBrowsing Security | 36/451 (8.0%) | 54/451 (12.0%) |

Names dnsgate blocked that the filter did not block at first sight, and how many hours after
`first_seen` the filter was first seen blocking them:

| Filter | dnsgate ahead on | Filter caught up | Hours until caught up |
|---|---|---|---|
| Cloudflare 1.1.1.2 | 115 | 29 | 21 within 1.4, 8 between 2.9 and 23.9 |
| Quad9 | 824 | 90 | 25 within 6.4, 65 between 8.4 and 36.2 (median 13.3) |
| AdGuard | 835 | 16 | 1.4 to 36.2 (median 20.3) |
| CleanBrowsing Security | 400 | 18 | 6.4, then 19.9–24.3 (see limitations) |

- Cloudflare's filter already knows most names when they reach OpenPhish (68–91% per batch),
  and catches up on some more within hours. The other three filters block 13% or less even
  after a day or more.
- dnsgate blocked 45 names that no filter had blocked at any check. Cloudflare plus dnsgate
  together blocked 896/914 (98.0%).
- dnsgate missed 31 names (26 judged `benign`, 5 `suspicious` below the threshold): 13 of
  them Cloudflare blocked, 16 no filter blocked at first sight either (some may not be
  phishing any more, or never were).
- Batches judged at `min_confidence` 0.6 (first three): 637/657 (97.0%) blocked; at 0.85
  (last two): 246/257 (95.7%).

Limitations:

- **Not zero-day.** Every name was already on a public feed when we first saw it; the filters
  may ingest OpenPhish themselves. Truly new domains (newly registered, before any feed) were
  not measured, and OpenPhish gave only five batches in 42 h.
- **Coarse timing.** A catch-up time is the first recheck that saw a block: an upper bound
  with about 3 h resolution, more where checks failed.
- **Failed lookups.** CleanBrowsing's primary address stopped answering us from 12/12 17:16Z;
  the experiment moved to the secondary address at 12/13 08:05Z, which then also stopped
  answering by 10:16Z (likely rate-limited). The 00:31Z batch has no CleanBrowsing answer at
  first sight, and its catch-up times of 19.9–24.3 h fall after a 15 h gap without data.
- **dnsgate's timing.** For the 12:14Z batch the verdict was taken about 2.3 h after the
  filter check (a crashed poll, backfilled); for the seed it came from the afternoon eval.
- **Threshold.** The first three batches were judged at `min_confidence` 0.6, the last two
  at 0.85.
- **Short follow-up for late batches.** The last recheck was at 12/14 00:25Z, nine minutes
  after the last batch, so its "latest" is about its first sight.
- **No benign names.** This measures recall on phishing only; the false-positive rate is in
  the evaluations above (about 1 in 5 unknown benign names at `min_confidence` 0.6, 1 in 8
  at 0.85).
