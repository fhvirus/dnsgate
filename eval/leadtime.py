"""Lead time: does dnsgate block fresh phishing before the public filtering resolvers do?

`poll` downloads the OpenPhish feed and, for every registrable domain not seen before (and
outside the Tranco top 10k), records dnsgate's verdict and the filters' answers right away.
`recheck` asks the filters again about every recorded hostname. Run `poll` often (the feed
adds only a few domains per hour) and `recheck` every few hours; `report` then shows how long
after we first saw a name each filter started blocking it.

Files (git-ignored): eval/data/leadtime/hosts.csv (one row per hostname, dnsgate verdict at
first sight) and eval/data/leadtime/checks.csv (one row per filter check).

Usage:
  uv run --env-file .env python eval/leadtime.py poll [-c dnsgate.yaml]
  uv run python eval/leadtime.py recheck
  uv run python eval/leadtime.py report
"""

import argparse
import asyncio
import csv
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from baseline import FILTERS, blocked, query_all

from dnsgate import evaluate
from dnsgate.config import Config
from dnsgate.policy import load_top_list, registrable
from dnsgate.store import Store

OPENPHISH_URL = "https://openphish.com/feed.txt"
ROOT = Path(__file__).resolve().parent.parent
DIR = ROOT / "eval/data/leadtime"
HOSTS = DIR / "hosts.csv"
CHECKS = DIR / "checks.csv"
HOST_FIELDS = ["host", "first_seen", "dnsgate_action", "dnsgate_category"]
CHECK_FIELDS = ["ts", "host", "reference", *FILTERS]


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def read(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def append(path: Path, fields: list[str], rows: list[dict[str, str]]) -> None:
    DIR.mkdir(parents=True, exist_ok=True)
    new = not path.exists()
    with path.open("a", newline="") as f:
        writer = csv.DictWriter(f, fields)
        if new:
            writer.writeheader()
        writer.writerows(rows)


def check(hosts: list[str]) -> None:
    ts = now()
    answers = asyncio.run(query_all(hosts))
    append(
        CHECKS,
        CHECK_FIELDS,
        [{"ts": ts, "host": h, **a} for h, a in zip(hosts, answers, strict=True)],
    )


def poll(config: Path) -> None:
    request = urllib.request.Request(OPENPHISH_URL, headers={"User-Agent": "dnsgate-eval"})
    with urllib.request.urlopen(request, timeout=60) as resp:
        urls = resp.read().decode().split()
    top = load_top_list(ROOT / "lists/tranco.csv", 10_000)
    seen = {registrable(r["host"]) for r in read(HOSTS)}
    fresh: dict[str, str] = {}
    for url in urls:
        host = (urlsplit(url).hostname or "").lower()
        reg = registrable(host)
        if reg and reg not in top and reg not in seen:
            fresh.setdefault(reg, host)  # one hostname per registrable domain, as in eval
    hosts = sorted(fresh.values())
    print(f"{now()} {len(urls)} URLs, {len(hosts)} new domains", flush=True)
    if not hosts:
        return
    first_seen = now()
    check(hosts)  # filters first: the LLM call takes longer and the lists update continuously
    cfg = Config.load(config)
    store = Store()
    results = asyncio.run(
        evaluate.run_eval(
            [(h, "phishing") for h in hosts],
            cfg.build_policy(store),
            cfg.build_classifier(store),
            concurrency=4,
        )
    )
    append(
        HOSTS,
        HOST_FIELDS,
        [
            {
                "host": h,
                "first_seen": first_seen,
                "dnsgate_action": r.action,
                "dnsgate_category": r.category or r.reason,
            }
            for h, r in zip(hosts, results, strict=True)
        ],
    )


def report() -> None:
    hosts = read(HOSTS)
    checks: dict[str, list[dict[str, str]]] = {}
    for row in read(CHECKS):
        checks.setdefault(row["host"], []).append(row)
    live = [h for h in hosts if checks[h["host"]][0]["reference"] not in ("nx", "err")]
    ours = sum(h["dnsgate_action"] == "block" for h in live)
    print(f"{len(hosts)} hostnames, {len(live)} resolving at first sight")
    print(f"  dnsgate blocks at first sight: {ours}/{len(live)}")
    for name in FILTERS:
        # A failed lookup ('err') says nothing about blocking: judge each filter only on the
        # names it answered at first sight, and take its latest answer that is not an error.
        seen = [h for h in live if checks[h["host"]][0][name] != "err"]
        answered = {h["host"]: [c for c in checks[h["host"]] if c[name] != "err"] for h in seen}
        first = sum(blocked(answered[h["host"]][0][name]) for h in seen)
        last = sum(blocked(answered[h["host"]][-1][name]) for h in seen)
        # Names dnsgate blocked that this filter did not block at first sight, and when (if
        # ever) the filter caught up.
        ahead = [
            h
            for h in seen
            if h["dnsgate_action"] == "block" and not blocked(answered[h["host"]][0][name])
        ]
        delays = []
        for h in ahead:
            t0 = datetime.fromisoformat(h["first_seen"])
            hit = next((c for c in answered[h["host"]] if blocked(c[name])), None)
            if hit is not None:
                delays.append((datetime.fromisoformat(hit["ts"]) - t0).total_seconds() / 3600)
        caught = ", ".join(f"{d:.1f}" for d in sorted(delays)) or "-"
        print(
            f"  {name:24} first sight {first}/{len(seen)}, latest {last}/{len(seen)}; "
            f"dnsgate ahead on {len(ahead)}, filter caught up on {len(delays)} after (h): {caught}"
        )


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("poll").add_argument("-c", "--config", type=Path, default=Path("dnsgate.yaml"))
    sub.add_parser("recheck")
    sub.add_parser("report")
    args = parser.parse_args()
    if args.cmd == "poll":
        poll(args.config)
    elif args.cmd == "recheck":
        check([r["host"] for r in read(HOSTS)])
    else:
        report()


if __name__ == "__main__":
    main()
