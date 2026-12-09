"""Download public lists and build a labelled evaluation set.

Outputs (paths relative to the repo root):
  lists/tranco.csv        Tranco top-1M "rank,domain" (use as `top_list`)
  lists/oisd_small.txt    OISD small blocklist (use under `blocklists`)
  eval/data/dataset.csv   `domain,label` rows: phishing hostnames from OpenPhish (one per
                          registrable domain; the gateway judges hostnames), benign from
                          Tranco ranks just below the top-list cutoff (so the LLM judges them)

Usage: uv run python eval/build_dataset.py [--per-class 100] [--top-size 10000]
"""

import argparse
import csv
import io
import random
import urllib.request
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

from dnsgate.policy import registrable

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
OISD_URL = "https://small.oisd.nl/domainswild2"
OPENPHISH_URL = "https://openphish.com/feed.txt"

ROOT = Path(__file__).resolve().parent.parent


def download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "dnsgate-eval"})
    with urllib.request.urlopen(request, timeout=60) as resp:
        return resp.read()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--per-class", type=int, default=100)
    parser.add_argument("--top-size", type=int, default=10_000, help="match config top_list_size")
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()
    rng = random.Random(args.seed)
    (ROOT / "lists").mkdir(exist_ok=True)
    (ROOT / "eval/data").mkdir(parents=True, exist_ok=True)

    print("downloading Tranco ...")
    with zipfile.ZipFile(io.BytesIO(download(TRANCO_URL))) as z:
        tranco = z.read(z.namelist()[0]).decode()
    (ROOT / "lists/tranco.csv").write_text(tranco)
    ranked = [line.split(",", 1)[1].strip() for line in tranco.splitlines() if "," in line]
    top = set(ranked[: args.top_size])

    print("downloading OISD small ...")
    (ROOT / "lists/oisd_small.txt").write_bytes(download(OISD_URL))

    print("downloading OpenPhish feed ...")
    phish_by_reg: dict[str, str] = {}
    for url in download(OPENPHISH_URL).decode().split():
        host = (urlsplit(url).hostname or "").lower()
        reg = registrable(host)
        # Phishing hosted under popular registrable domains is allowed by the top list
        # by design; keep only domains the LLM would actually see. The full hostname, since
        # that is what the gateway judges (x.weeblysite.com, not weeblysite.com); one per
        # registrable domain so a single campaign cannot fill the sample.
        if reg and reg not in top:
            phish_by_reg.setdefault(reg, host)
    phish = set(phish_by_reg.values())

    benign_pool = [d for d in ranked[args.top_size : args.top_size * 5] if d not in phish_by_reg]
    rows = [(d, "phishing") for d in rng.sample(sorted(phish), min(args.per_class, len(phish)))]
    rows += [(d, "benign") for d in rng.sample(benign_pool, args.per_class)]
    rng.shuffle(rows)

    with (ROOT / "eval/data/dataset.csv").open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["domain", "label"])
        writer.writerows(rows)
    print(f"wrote {len(rows)} rows to eval/data/dataset.csv ({len(phish)} phishing available)")


if __name__ == "__main__":
    main()
