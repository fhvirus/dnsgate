"""SQLite persistence: verdicts, query log, LLM usage, unblock requests, policy overrides."""

import json
import sqlite3
import time
from dataclasses import dataclass

SCHEMA = """
CREATE TABLE IF NOT EXISTS verdict (
    domain TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    block INTEGER NOT NULL,
    confidence REAL NOT NULL,
    reason TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS query_log (
    ts REAL NOT NULL,
    client TEXT NOT NULL,
    domain TEXT NOT NULL,
    qtype TEXT NOT NULL,
    action TEXT NOT NULL,
    reason TEXT NOT NULL,
    latency_ms REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS llm_usage (
    ts REAL NOT NULL,
    domain TEXT NOT NULL,
    model TEXT NOT NULL,
    prompt_tokens INTEGER NOT NULL,
    completion_tokens INTEGER NOT NULL,
    latency_ms REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS unblock_request (
    ts REAL NOT NULL,
    client TEXT NOT NULL,
    domain TEXT NOT NULL,
    note TEXT NOT NULL,
    PRIMARY KEY (client, domain)
);
CREATE TABLE IF NOT EXISTS policy_override (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    system_prompt TEXT NOT NULL,
    categories_json TEXT NOT NULL,
    block_categories_json TEXT NOT NULL,
    min_confidence REAL NOT NULL,
    updated_at REAL NOT NULL
);
"""


@dataclass(frozen=True)
class Verdict:
    domain: str
    category: str
    block: bool
    confidence: float
    reason: str


@dataclass(frozen=True)
class PolicySettings:
    system_prompt: str
    categories: dict[str, str]
    block_categories: list[str]
    min_confidence: float


class Store:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)

    def get_verdict(self, domain: str) -> Verdict | None:
        row = self.db.execute(
            "SELECT domain, category, block, confidence, reason FROM verdict"
            " WHERE domain = ? AND expires_at > ?",
            (domain, time.time()),
        ).fetchone()
        if row is None:
            return None
        return Verdict(row[0], row[1], bool(row[2]), row[3], row[4])

    def put_verdict(self, v: Verdict, ttl_s: float) -> None:
        now = time.time()
        self.db.execute(
            "INSERT OR REPLACE INTO verdict VALUES (?, ?, ?, ?, ?, ?, ?)",
            (v.domain, v.category, int(v.block), v.confidence, v.reason, now, now + ttl_s),
        )

    def log_query(
        self, client: str, domain: str, qtype: str, action: str, reason: str, latency_ms: float
    ) -> None:
        self.db.execute(
            "INSERT INTO query_log VALUES (?, ?, ?, ?, ?, ?, ?)",
            (time.time(), client, domain, qtype, action, reason, latency_ms),
        )

    def log_usage(
        self, domain: str, model: str, prompt_tokens: int, completion_tokens: int, latency_ms: float
    ) -> None:
        self.db.execute(
            "INSERT INTO llm_usage VALUES (?, ?, ?, ?, ?, ?)",
            (time.time(), domain, model, prompt_tokens, completion_tokens, latency_ms),
        )

    def request_unblock(self, client: str, domain: str, note: str) -> bool:
        """Record a client's request; False if that client already asked for this domain."""
        cur = self.db.execute(
            "INSERT OR IGNORE INTO unblock_request VALUES (?, ?, ?, ?)",
            (time.time(), client, domain, note),
        )
        return cur.rowcount == 1

    def clear_verdicts(self) -> None:
        self.db.execute("DELETE FROM verdict")

    def get_policy_override(self) -> PolicySettings | None:
        row = self.db.execute(
            "SELECT system_prompt, categories_json, block_categories_json, min_confidence"
            " FROM policy_override WHERE id = 1"
        ).fetchone()
        if row is None:
            return None
        return PolicySettings(row[0], json.loads(row[1]), json.loads(row[2]), float(row[3]))

    def put_policy_override(self, policy: PolicySettings) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO policy_override VALUES (1, ?, ?, ?, ?, ?)",
            (
                policy.system_prompt,
                json.dumps(policy.categories),
                json.dumps(policy.block_categories),
                policy.min_confidence,
                time.time(),
            ),
        )

    def delete_policy_override(self) -> None:
        self.db.execute("DELETE FROM policy_override WHERE id = 1")
