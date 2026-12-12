# Evaluation results

Recorded results of `dnsgate eval`, `injection` and `bench` ([how to run](usage.md#evaluation)).
Raw per-domain CSVs stay in the git-ignored `eval/results/`.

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
