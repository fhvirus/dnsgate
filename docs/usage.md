# Usage

Setting up and running dnsgate. The [README](../README.md#getting-started) has the short
version.

## Setup

```sh
uv sync
cp dnsgate.example.yaml dnsgate.yaml   # this machine's settings
$EDITOR dnsgate.yaml                   # set llm.model (and base_url, api_key_env), admin.password
echo 'OPENAI_API_KEY=...' > .env       # the variable llm.api_key_env names
chmod 600 .env                         # the repo folder is shared with the group
uv run python eval/build_dataset.py    # optional: Tranco top list, OISD blocklist, eval set
$EDITOR policy.yaml                    # optional: lists, mode, categories, block_categories
uv run --env-file .env dnsgate serve
dig @127.0.0.1 -p 5300 example.com
```

The admin page is at http://127.0.0.1:8053/ (any username, the password from
`admin.password`). The **Queries** tab (`/`) shows recent queries, whether each was allowed
or blocked and why, and the LLM's confidence and explanation. The **Policy** tab (`/policy`)
lets the admin customize `system_prompt`, `categories`, `block_categories`, and
`min_confidence` live; changes are saved in `dnsgate.db` (overriding `policy.yaml`), clear
cached verdicts automatically, and can be reset back to `policy.yaml` defaults from the same
page.

### Block page and unblock requests

A blocked site otherwise just fails to load, and the user can't tell why. With
`block_page.listen` set in `dnsgate.yaml` (an IPv4 address of this machine that clients
reach, normally port 80, which like port 53 needs root or `CAP_NET_BIND_SERVICE`):

- blocked A queries are answered with that address and AAAA with NODATA, so opening a blocked
  **http://** site shows a page saying it was blocked and why (the category, not the LLM's
  explanation), with a form to ask for access;
- **https://** sites can't show it (the certificate would not match; the browser reports a
  connection error), so tell users the page's own address, e.g. http://192.168.1.2/, where
  they can look up a site and send the same request;
- requests appear under "Unblock requests" on the admin page. To grant one, add the name to
  `allow` in the policy file and restart dnsgate.

Anyone on the network can use the page without a password. A device can request only names
dnsgate blocked, each once, at most 20 in all.

To use the downloaded lists, set in `policy.yaml`:

```yaml
blocklists: [lists/oisd_small.txt]
top_list: lists/tranco.csv
```

## Pointing clients at dnsgate

Give clients dnsgate as their **only** DNS server, and keep `hold_timeout_ms` under their
DNS timeout (glibc gives up on a server after 5 s, Windows after about 1 s). A client that
times out moves on to its next DNS server, so a second, unfiltered resolver (DHCP often hands
out two) would answer exactly the domains still being checked.

## Configuration files

| File | In git | Holds |
|---|---|---|
| `dnsgate.yaml` | no (copy of `dnsgate.example.yaml`) | **deployment**, i.e. this machine: `listen`, `upstream`, `db`, `llm` (endpoint, model, key variable), `fetch`, `admin` (address, password), `block_page` (address), and `policy:`, the path of the policy file |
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

Free-tier prompts may be used by the provider; see the [threat model](threat-model.md) (A2).

Paid Gemini through Vertex AI (no 15 requests/min cap), with gcloud Application Default
Credentials. The access token expires after an hour, so this suits `eval` runs, not a
long-running `serve`:

```yaml
llm:
  model: google/gemini-3.5-flash-lite
  base_url: https://aiplatform.googleapis.com/v1/projects/<project>/locations/global/endpoints/openapi
  api_key_env: VERTEX_TOKEN
```

```sh
export VERTEX_TOKEN=$(gcloud auth application-default print-access-token)
```

## Commands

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

## Clearing the cache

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

## Evaluation

`eval/` holds the inputs; the code is in `src/dnsgate/evaluate.py`.

1. **Build the dataset:** `uv run python eval/build_dataset.py` downloads Tranco, OISD and
   the OpenPhish feed, and writes `eval/data/dataset.csv`: phishing hostnames (one per
   registrable domain, outside the top 10k) and benign sites ranked 10k–50k, 100 of each.
2. **Accuracy and cost:** `uv run --env-file .env dnsgate eval eval/data/dataset.csv` runs
   every row through the real decision order with fresh LLM calls (no cache). It writes
   per-domain rows to `eval/results/results.csv` and a summary (confusion matrix, precision,
   recall, false-positive rate, LLM latency, tokens per call) to `results.json`.
3. **Prompt injection:** `uv run --env-file .env dnsgate injection eval/injection_cases.yaml`
   judges 8 hand-written pages that try to manipulate the verdict (plus one honest page as a
   control) and prints PASS/FAIL per case.
4. **Baseline:** `uv run python eval/baseline.py` asks public filtering resolvers (Cloudflare
   1.1.1.2, Quad9, AdGuard, CleanBrowsing Security) about the same dataset over DNS over TLS
   and writes `eval/results/baseline.csv`. Plain DNS is not used: on our network answers for
   some phishing names were dropped on the way, which looks like "not blocked".
5. **Lead time:** `eval/leadtime.py` checks whether dnsgate blocks fresh phishing before
   the filtering resolvers do. `poll` takes domains new to the OpenPhish feed and records
   dnsgate's verdict and the filters' answers at once; `recheck` asks the filters again; `report`
   prints how many hours each filter took to catch up. The feed adds only a few domains an
   hour, so run `poll` every 20 minutes and `recheck` every few hours for a day or two.
6. **Latency:** with `serve` running, `uv run dnsgate bench eval/data/dataset.csv --server
   127.0.0.1:5300`, and again with `--server 1.1.1.1:53`, to compare against the upstream.
7. **Fetch behaviour:** `uv run python eval/fetch_behavior.py eval/data/dataset.csv` visits the
   dataset's live phishing sites as a browser and as a bot and counts CAPTCHAs, blank pages
   and decoys. No LLM calls.

Before quoting numbers:

- Only phishing vs benign is labelled; ads, adult and gambling are not measured yet.
- OpenPhish pages are often taken down within hours. Run `eval` soon after building the
  dataset, or many fetches fail and the LLM judges names only.
- `eval` shows neither caching nor `hold` timeouts; `bench` and a real trace do.
- On a free tier, use `--concurrency 1`: failed calls count as `errors` and are left out of
  precision and recall.
