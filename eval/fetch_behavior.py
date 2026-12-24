"""What does the fetcher get back, and does its User-Agent change it?

Fetches every phishing hostname of a dataset with dnsgate's own fetcher, once with the browser
User-Agent it normally sends and once with an honest bot one, and labels the text the LLM
would see: `text`, `little-text` (under 80 characters), `challenge` (CAPTCHA or browser
check) or `failed`. No LLM call is made.

Needs the dataset and lists/tranco.csv from build_dataset.py. Visits live phishing
sites, as the gateway does.

Usage: uv run python eval/fetch_behavior.py eval/data/dataset.csv [-o OUTPUT.csv]
"""

import argparse
import asyncio
import csv
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from build_dataset import ROOT

from dnsgate import fetch
from dnsgate.policy import load_top_list, registrable

AGENTS = {"browser": fetch.USER_AGENT, "bot": "dnsgate-eval"}
# shortcut: wording of common challenge pages only, a custom CAPTCHA counts as text; extend
# when one turns up.
CHALLENGE = re.compile(
    r"just a moment|checking your browser|verify(ing)? (that )?you are (a )?human|captcha"
    r"|enable javascript and cookies|attention required|security check|not a robot",
    re.IGNORECASE,
)


def label(page: str | None) -> str:
    if page is None:
        return "failed"
    text = page.partition("\n")[2].strip()  # the first line is the final URL
    if CHALLENGE.search(text):
        return "challenge"
    return "text" if len(text) >= 80 else "little-text"


async def run(hosts: list[str]) -> list[dict[str, str]]:
    fetcher = fetch.Fetcher(("1.1.1.1", 53), timeout_s=10.0)
    limit = asyncio.Semaphore(16)
    rows = [{"domain": h} for h in hosts]

    async def one(row: dict[str, str], agent: str) -> None:
        async with limit:
            page = await fetcher.fetch(row["domain"])
        row[agent] = label(page)
        row[f"{agent}_chars"] = str(len(page or ""))
        final = (page or "").partition("\n")[0].removeprefix("Final URL: ")
        row[f"{agent}_final_host"] = urlsplit(final).hostname or ""

    for agent, value in AGENTS.items():  # one agent at a time: the fetcher reads a global
        fetch.USER_AGENT = value
        await asyncio.gather(*(one(r, agent) for r in rows))
    return rows


def main() -> None:
    assert label(None) == "failed" and label("Final URL: x\nTitle: Just a moment...") == "challenge"
    assert label("Final URL: x\nhi") == "little-text" and label("u\n" + "word " * 30) == "text"
    parser = argparse.ArgumentParser()
    parser.add_argument("dataset", type=Path)
    parser.add_argument(
        "-o", "--output", type=Path, default=ROOT / "eval/results/fetch_behavior.csv"
    )
    args = parser.parse_args()
    with args.dataset.open(newline="") as f:
        hosts = [r["domain"] for r in csv.DictReader(f) if r["label"] == "phishing"]
    rows = asyncio.run(run(hosts))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="") as f:
        writer = csv.DictWriter(f, rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    print(len(rows), "hosts")
    for agent in AGENTS:
        print(agent, dict(Counter(r[agent] for r in rows)))
    top = load_top_list(ROOT / "lists/tranco.csv", 10_000)
    decoys = [r["domain"] for r in rows if registrable(r["browser_final_host"]) in top]
    print("redirected to a top-10k site:", len(decoys), decoys)
    print("browser -> bot", dict(Counter((r["browser"], r["bot"]) for r in rows)))


if __name__ == "__main__":
    main()
