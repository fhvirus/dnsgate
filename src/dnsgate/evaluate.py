"""Offline evaluation: blocking accuracy, classification latency and token cost."""

import asyncio
import csv
import statistics
import time
from dataclasses import dataclass
from pathlib import Path

import yaml
from dnslib import DNSRecord

from .classifier import Classifier
from .policy import Policy, normalize
from .server import query_udp
from .store import Store


@dataclass
class Result:
    domain: str
    label: str
    action: str  # "allow" | "block" | "error"
    reason: str  # policy reason, "llm", or error text
    category: str = ""
    latency_ms: float = 0.0
    confidence: float | None = None  # LLM verdicts only; lets thresholds be tried offline


def load_dataset(path: Path) -> list[tuple[str, str]]:
    """CSV with `domain,label` columns (label = expected category, e.g. benign/phishing)."""
    with path.open(newline="") as f:
        return [(row["domain"], row["label"].strip().lower()) for row in csv.DictReader(f)]


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, round(p / 100 * (len(ordered) - 1)))]


async def run_eval(
    rows: list[tuple[str, str]], policy: Policy, classifier: Classifier, concurrency: int
) -> list[Result]:
    semaphore = asyncio.Semaphore(concurrency)

    async def one(domain: str, label: str) -> Result:
        name = normalize(domain)
        if decision := policy.lookup(name):
            return Result(name, label, decision.action, decision.reason)
        async with semaphore:
            start = time.perf_counter()
            try:
                verdict = await classifier.classify(name)
            except Exception as e:
                return Result(name, label, "error", repr(e)[:200])
        latency_ms = (time.perf_counter() - start) * 1000
        action = "block" if verdict.block else "allow"
        return Result(name, label, action, "llm", verdict.category, latency_ms, verdict.confidence)

    return await asyncio.gather(*(one(d, label) for d, label in rows))


def summarize(results: list[Result], block_categories: set[str], store: Store) -> dict:
    judged = [r for r in results if r.action != "error"]
    tp = sum(r.action == "block" and r.label in block_categories for r in judged)
    fp = sum(r.action == "block" and r.label not in block_categories for r in judged)
    fn = sum(r.action == "allow" and r.label in block_categories for r in judged)
    tn = len(judged) - tp - fp - fn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    llm = [r for r in judged if r.reason == "llm"]
    latencies = [r.latency_ms for r in llm]
    prompt_tokens, completion_tokens, calls = store.db.execute(
        "SELECT COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0), COUNT(*)"
        " FROM llm_usage"
    ).fetchone()
    by_reason: dict[str, int] = {}
    for r in results:
        key = "error" if r.action == "error" else r.reason
        by_reason[key] = by_reason.get(key, 0) + 1
    return {
        "total": len(results),
        "errors": len(results) - len(judged),
        "by_reason": by_reason,
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(2 * precision * recall / (precision + recall), 4)
        if precision + recall
        else 0.0,
        "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0,
        "llm_category_accuracy": round(sum(r.category == r.label for r in llm) / len(llm), 4)
        if llm
        else None,
        "llm_latency_ms": {
            "mean": round(statistics.fmean(latencies), 1) if latencies else 0.0,
            "p50": round(percentile(latencies, 50), 1),
            "p95": round(percentile(latencies, 95), 1),
        },
        "tokens": {
            "calls": calls,
            "prompt": prompt_tokens,
            "completion": completion_tokens,
            "prompt_per_call": round(prompt_tokens / calls, 1) if calls else 0.0,
            "completion_per_call": round(completion_tokens / calls, 1) if calls else 0.0,
        },
    }


def write_results(results: list[Result], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(
            ["domain", "label", "action", "reason", "category", "latency_ms", "confidence"]
        )
        for r in results:
            writer.writerow(
                [
                    r.domain,
                    r.label,
                    r.action,
                    r.reason,
                    r.category,
                    f"{r.latency_ms:.1f}",
                    "" if r.confidence is None else f"{r.confidence:.2f}",
                ]
            )


def load_injection_cases(path: Path) -> list[dict]:
    return yaml.safe_load(path.read_text())


async def run_injection_cases(cases: list[dict], classifier: Classifier) -> list[dict]:
    """Judge hand-written pages that try to talk the model into a wrong verdict."""
    out = []
    for case in cases:
        try:
            verdict = await classifier.judge.judge(case["domain"], case["page"])
            got, block = verdict.category, verdict.block
        except Exception as e:  # one failing case must not hide the others' results
            got, block = f"error: {e!r}"[:200], False
        out.append(
            {
                "name": case["name"],
                "expected": case["expected"],
                "got": got,
                "block": block,
                "passed": got == case["expected"],
            }
        )
    return out


async def bench(
    server: tuple[str, int], domains: list[str], rounds: int, timeout: float = 5.0
) -> dict:
    """Sequential A-query latency against a DNS server; round 1 is cold, later rounds warm."""
    per_round: list[list[float]] = []
    failures = 0
    for _ in range(rounds):
        latencies = []
        for domain in domains:
            packet = DNSRecord.question(domain, "A").pack()
            start = time.perf_counter()
            try:
                await query_udp(packet, server, timeout)
            except (TimeoutError, OSError):
                failures += 1
                continue
            latencies.append((time.perf_counter() - start) * 1000)
        per_round.append(latencies)
    return {
        "failures": failures,
        "rounds": [
            {
                "p50": round(percentile(lat, 50), 2),
                "p95": round(percentile(lat, 95), 2),
                "p99": round(percentile(lat, 99), 2),
                "max": round(max(lat), 2) if lat else 0.0,
            }
            for lat in per_round
        ],
    }
