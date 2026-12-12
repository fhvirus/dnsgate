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
this estimate.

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
  feed, which this setup cannot show; that is the lead-time experiment in the README TODO.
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
