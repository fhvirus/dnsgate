# Snapshot 2026-12-13: lead time

Data behind the [lead-time section](../../../docs/results.md#lead-time-dnsgate-vs-filtering-resolvers-on-fresh-phishing)
of the results, as of the 2026-12-13 12:00Z recheck (20:00 Taipei). `report` runs on these
files if they are copied to `eval/data/leadtime/`.

| File | What |
|---|---|
| `hosts.csv` | 682 hostnames from OpenPhish with `first_seen` and dnsgate's verdict (Gemini 3.5 Flash-Lite on Vertex AI, page fetched) |
| `checks.csv` | Answers from 1.1.1.1 and the four filtering resolvers over DoT, one row per host per check; `err` means the lookup failed |

The loop kept running until 2026-12-14 10:00 +0800; a fourth batch first seen at 12:22Z is
left out because no recheck had followed it yet.
