"""Background classification of unknown domains with in-flight deduplication."""

import asyncio
import logging
import sqlite3
import time
from collections.abc import Awaitable, Callable
from dataclasses import replace
from typing import Protocol

from .llm import INVALID_REPLY
from .policy import registrable
from .store import Store, Verdict

INVALID_REPLY_TTL_S = 3600.0
# Hostnames under one registrable domain classified on their own per verdict TTL; after
# that, one shared verdict for `*.<registrable>` (see README, "Hostnames vs registrable").
MAX_HOSTNAMES_PER_DOMAIN = 10

log = logging.getLogger(__name__)


class Judge(Protocol):
    async def judge(self, domain: str, page: str | None) -> Verdict: ...


class Classifier:
    def __init__(
        self,
        judge: Judge,
        store: Store,
        ttl_s: float,
        max_concurrency: int = 4,
        fetch: Callable[[str], Awaitable[str | None]] | None = None,
        retry_after_s: float = 60.0,
        max_hostnames: int = MAX_HOSTNAMES_PER_DOMAIN,
    ):
        self.judge = judge
        self.store = store
        self.ttl_s = ttl_s
        self.fetch = fetch
        self.retry_after_s = retry_after_s
        self.semaphore = asyncio.Semaphore(max_concurrency)
        self.inflight: dict[str, asyncio.Task[Verdict | None]] = {}
        self.failed_until: dict[str, float] = {}
        self.max_hostnames = max_hostnames
        self.hostnames_seen: dict[str, list[float]] = {}  # registrable -> submit times

    def submit(self, domain: str) -> asyncio.Task[Verdict | None] | None:
        """Start (or join) classification of `domain`; None while in failure backoff."""
        if task := self.inflight.get(domain):
            return task
        key = self._key(domain)
        if task := self.inflight.get(key):
            return task
        if self.failed_until.get(key, 0) > time.monotonic():
            return None
        task = asyncio.create_task(self._run(key))
        self.inflight[key] = task
        task.add_done_callback(lambda _: self.inflight.pop(key, None))
        return task

    def _key(self, domain: str) -> str:
        """`domain` itself, or `*.<registrable>` once that domain used up its hostname budget.

        Caps LLM calls per registrable domain: random subdomains (r1.evil.com, r2.evil.com,
        ...) from one page would otherwise each cost a fetch and a paid call.
        """
        reg = registrable(domain)
        if reg is None or domain == reg:
            return domain
        now = time.monotonic()
        if len(self.hostnames_seen) > 10_000:  # keep memory bounded on long runs
            self.hostnames_seen = {
                r: ts for r, ts in self.hostnames_seen.items() if ts[-1] > now - self.ttl_s
            }
        recent = [t for t in self.hostnames_seen.get(reg, []) if t > now - self.ttl_s]
        if len(recent) >= self.max_hostnames:
            return f"*.{reg}"
        self.hostnames_seen[reg] = [*recent, now]
        return domain

    async def classify(self, domain: str) -> Verdict | None:
        """Classify now, bypassing the cache, without storing the result."""
        page = await self.fetch(domain) if self.fetch else None
        return await self.judge.judge(domain, page)

    def _back_off(self, domain: str) -> None:
        now = time.monotonic()
        # Drop expired backoffs so the dict only holds the last retry_after_s of failures.
        self.failed_until = {d: t for d, t in self.failed_until.items() if t > now}
        self.failed_until[domain] = now + self.retry_after_s

    async def _run(self, domain: str) -> Verdict | None:
        async with self.semaphore:
            try:
                # `*.evil.com` is judged on evil.com's name and page, stored under the wildcard.
                verdict = replace(await self.classify(domain.removeprefix("*.")), domain=domain)
            except Exception as e:
                log.warning("classification failed for %s: %r", domain, e)
                self._back_off(domain)
                return None
        ttl_s = self.ttl_s
        if verdict.category == INVALID_REPLY:
            # Also hit by model refusals and cut-off replies, not only attacks: block, but
            # retry within the hour instead of keeping a legitimate site blocked all day.
            ttl_s = min(ttl_s, INVALID_REPLY_TTL_S)
            log.warning("invalid LLM reply for %s, blocked for %.0f s", domain, ttl_s)
        try:
            self.store.put_verdict(verdict, ttl_s)
        except sqlite3.Error as e:
            # Still answer with the verdict; the backoff stops a paid LLM call on every query
            # while the database cannot be written (read-only file, locked, disk full).
            log.warning("could not store verdict for %s: %r", domain, e)
            self._back_off(domain)
        log.info(
            "verdict %s: %s block=%s conf=%.2f (%s)",
            domain,
            verdict.category,
            verdict.block,
            verdict.confidence,
            verdict.reason,
        )
        return verdict
