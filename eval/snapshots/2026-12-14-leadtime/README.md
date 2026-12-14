# Snapshot 2026-12-14: lead time

Data behind the [lead-time section](../../../docs/results.md#lead-time-dnsgate-vs-filtering-resolvers-on-fresh-phishing)
of the results: the whole run, 2026-12-12 07:50Z to 2026-12-14 02:00Z. `report` runs on these
files if they are copied to `eval/data/leadtime/`.

| File | What |
|---|---|
| `hosts.csv` | 943 hostnames from OpenPhish with `first_seen` and dnsgate's verdict (Gemini 3.5 Flash-Lite on Vertex AI, page fetched) |
| `checks.csv` | Answers from 1.1.1.1 and the four filtering resolvers over DoT, one row per host per check; `err` means the lookup failed |
