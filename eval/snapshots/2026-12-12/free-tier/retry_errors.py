"""Re-run errored eval rows one at a time under the Gemini free-tier RPM limit, then merge.

Usage: python retry_errors.py CONFIG RESULTS_CSV
Writes RESULTS_CSV (merged, in place) and RESULTS.json (summary over merged rows; tokens and
latency cover only the calls made by this script plus the original run's tokens).
"""

import asyncio
import csv
import json
import sys
import time
from pathlib import Path

from dnsgate import evaluate
from dnsgate.config import Config
from dnsgate.evaluate import Result
from dnsgate.store import Store

INTERVAL_S = 5.0  # 12 requests/min, under the 15 RPM free-tier limit


async def main(config: Path, path: Path) -> None:
    cfg = Config.load(config)
    store = Store()
    policy = cfg.build_policy(store)
    classifier = cfg.build_classifier(store)
    with path.open(newline="") as f:
        rows = [
            Result(
                r["domain"],
                r["label"],
                r["action"],
                r["reason"],
                r["category"],
                float(r["latency_ms"]),
            )
            for r in csv.DictReader(f)
        ]
    todo = [i for i, r in enumerate(rows) if r.action == "error"]
    print(f"retrying {len(todo)} rows", flush=True)
    for n, i in enumerate(todo):
        for _ in range(3):
            started = time.monotonic()
            [res] = await evaluate.run_eval(
                [(rows[i].domain, rows[i].label)], policy, classifier, 1
            )
            await asyncio.sleep(max(0.0, INTERVAL_S - (time.monotonic() - started)))
            if "RateLimit" not in res.reason:
                break
            await asyncio.sleep(30)
        rows[i] = res
        print(
            f"{n + 1}/{len(todo)} {res.domain} {res.action} {res.category or res.reason[:60]}",
            flush=True,
        )
    evaluate.write_results(rows, path)
    summary = evaluate.summarize(rows, set(cfg.block_categories), store)
    old = json.loads(path.with_suffix(".json").read_text())
    summary["retry_tokens"] = summary.pop("tokens")
    summary["original_tokens"] = old.get("tokens", old.get("original_tokens"))
    path.with_suffix(".json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


asyncio.run(main(Path(sys.argv[1]), Path(sys.argv[2])))
