# Snapshot 2026-12-12

Inputs and per-domain outputs behind [docs/results.md](../../../docs/results.md). OpenPhish
changes hourly, so these datasets cannot be rebuilt; re-run against them instead, e.g.
`dnsgate eval eval/snapshots/2026-12-12/vertex/dataset.csv` (pages will have changed).

| Path | What |
|---|---|
| `free-tier/dataset.csv` | 100 phishing + 100 benign, `build_dataset.py` (seed 0) |
| `free-tier/{fetch,nofetch}.{csv,json}` | Gemini 3.5 Flash-Lite on the AI Studio free tier, with and without the page. Rows that hit HTTP 429 were re-run with `retry_errors.py` and merged; the JSON keeps the original run's tokens apart |
| `vertex/dataset.csv` | 231 phishing + 250 benign, `build_dataset.py --per-class 250` |
| `vertex/<model>.{csv,json}` | `dnsgate eval` on Vertex AI, concurrency 8. Token counts in the JSON leave out thinking tokens (fixed later) |
| `vertex/baseline.csv` | `eval/baseline.py`: answers from 1.1.1.1 and four filtering resolvers |
| `vertex/gemini-3.5-flash-lite-confidence.{csv,json}` | Flash-Lite re-run in the evening with the model's confidence per domain, for threshold what-ifs |
