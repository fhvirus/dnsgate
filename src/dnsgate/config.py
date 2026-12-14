import ipaddress
import logging
import math
import os
import re
from pathlib import Path
from typing import Any, Literal

import openai
import yaml
from pydantic import BaseModel, Field, model_validator

from .classifier import Classifier
from .fetch import Fetcher
from .llm import INVALID_REPLY, LLMJudge
from .policy import Policy, load_list, load_top_list
from .store import PolicySettings, Store

log = logging.getLogger(__name__)

_CATEGORY_KEY_RE = re.compile(r"^[a-z0-9_-]+$")

# Keys of the policy file (what gets blocked); everything else is deployment (this machine).
POLICY_KEYS = {
    "allow",
    "block",
    "blocklists",
    "top_list",
    "top_list_size",
    "mode",
    "hold_timeout_ms",
    "verdict_ttl_hours",
    "system_prompt",
    "categories",
    "block_categories",
    "min_confidence",
}

DEFAULT_CATEGORIES = {
    "benign": "legitimate site with no harmful content",
    "phishing": "credential or payment harvesting, brand impersonation, scams, fake shops",
    "malware": "malware distribution, command-and-control, cryptojacking, exploit kits",
    "ads_tracking": "advertising, analytics, telemetry or user tracking services",
    "adult": "pornography or sexually explicit content",
    "gambling": "online casinos, sports betting, lotteries",
    "suspicious": "no clear content but signs of abuse (random-looking name, parked, cloaked)",
}

DEFAULT_SYSTEM_PROMPT = """You are a DNS security filter for a home and campus network.
Given a domain name and, when available, text from its homepage, decide what kind of
site it is. Be conservative: well-known legitimate services are benign.
A name that merely resembles a brand is suspicious; call it phishing only when the
page imitates that brand or asks for credentials or payment."""


def validate_policy_settings(
    system_prompt: str,
    categories: dict[str, str],
    block_categories: list[str],
    min_confidence: float,
) -> PolicySettings:
    """Validate and normalize the LLM policy fields shared by config loading and the admin UI."""
    prompt = system_prompt.strip()
    if not prompt:
        raise ValueError("system_prompt must not be empty")
    if not categories:
        raise ValueError("categories must contain at least one entry")
    cleaned_cats: dict[str, str] = {}
    for raw_key, raw_desc in categories.items():
        key = raw_key.strip().lower()
        desc = raw_desc.strip()
        if not key:
            raise ValueError("category key must not be empty")
        if not _CATEGORY_KEY_RE.match(key):
            raise ValueError(f"invalid category key {raw_key!r}: use letters, digits, '_' or '-'")
        if key == INVALID_REPLY:
            raise ValueError(f"category key {INVALID_REPLY!r} is reserved")
        if key in cleaned_cats:
            raise ValueError(f"duplicate category key {key!r}")
        if not desc:
            raise ValueError(f"category {key!r} description must not be empty")
        cleaned_cats[key] = desc

    cleaned_blocks: list[str] = []
    seen_blocks: set[str] = set()
    for raw_block in block_categories:
        key = raw_block.strip().lower()
        if key and key not in seen_blocks:
            seen_blocks.add(key)
            cleaned_blocks.append(key)
    if unknown := set(cleaned_blocks) - set(cleaned_cats):
        raise ValueError(f"block_categories not in categories: {sorted(unknown)}")

    if not math.isfinite(min_confidence) or not (0.0 <= min_confidence <= 1.0):
        raise ValueError("min_confidence must be between 0.0 and 1.0")

    return PolicySettings(prompt, cleaned_cats, cleaned_blocks, float(min_confidence))


def parse_addr(value: str, default_port: int = 53) -> tuple[str, int]:
    """`host`, `host:port`, `[v6]` or `[v6]:port`; a bare IPv6 address has no port."""
    if value.startswith("["):
        host, _, port = value[1:].partition("]")
        return host, int(port.removeprefix(":") or default_port)
    if value.count(":") != 1:
        return value, default_port
    host, _, port = value.partition(":")
    return host, int(port)


class LLMConfig(BaseModel):
    model: str | None = None  # unset disables classification
    base_url: str | None = None  # None uses the SDK default / OPENAI_BASE_URL
    api_key_env: str = "OPENAI_API_KEY"
    timeout_s: float = 15.0
    max_concurrency: int = 4
    params: dict[str, Any] = {"temperature": 0, "response_format": {"type": "json_object"}}


class FetchConfig(BaseModel):
    enabled: bool = True
    timeout_s: float = 3.0
    max_bytes: int = 200_000
    max_chars: int = 2000


class AdminConfig(BaseModel):
    listen: str = "127.0.0.1:8053"
    password: str | None = None  # unset disables the admin page


class BlockPageConfig(BaseModel):
    listen: str | None = None  # e.g. 192.168.1.2:80; unset disables the page

    @model_validator(mode="after")
    def _routable_ipv4(self) -> "BlockPageConfig":
        # Blocked A queries are answered with this address, so clients must be able to reach it.
        if self.listen:
            ip = ipaddress.ip_address(parse_addr(self.listen, 80)[0])  # ValueError if not an IP
            if ip.version != 4 or ip.is_unspecified:
                raise ValueError(f"block_page.listen needs the IPv4 address clients reach: {ip}")
        return self


class Config(BaseModel):
    listen: str = "127.0.0.1:5300"  # not 5353: that is mDNS (avahi, browsers)
    upstream: str = "1.1.1.1:53"
    upstream_timeout_s: float = 3.0
    db: str = "dnsgate.db"

    allow: list[str] = []
    block: list[str] = []
    blocklists: list[Path] = []
    top_list: Path | None = None
    top_list_size: int = 10_000
    verdict_ttl_hours: float = 24.0

    mode: Literal["open", "hold", "closed"] = "hold"
    hold_timeout_ms: int = 1500
    llm: LLMConfig = LLMConfig()
    fetch: FetchConfig = FetchConfig()
    admin: AdminConfig = AdminConfig()
    block_page: BlockPageConfig = BlockPageConfig()
    system_prompt: str = DEFAULT_SYSTEM_PROMPT
    categories: dict[str, str] = DEFAULT_CATEGORIES
    block_categories: list[str] = ["phishing", "malware", "ads_tracking", "adult", "gambling"]
    min_confidence: float = Field(default=0.6, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_policy(self) -> "Config":
        # A typo in block_categories would silently disable blocking for that category.
        validated = validate_policy_settings(
            self.system_prompt, self.categories, self.block_categories, self.min_confidence
        )
        self.categories = validated.categories
        self.block_categories = validated.block_categories
        return self

    def policy_settings(self) -> PolicySettings:
        return PolicySettings(
            self.system_prompt,
            dict(self.categories),
            list(self.block_categories),
            self.min_confidence,
        )

    def apply_policy_settings(self, settings: PolicySettings) -> "Config":
        return self.model_copy(
            update={
                "system_prompt": settings.system_prompt,
                "categories": dict(settings.categories),
                "block_categories": list(settings.block_categories),
                "min_confidence": settings.min_confidence,
            }
        )

    @classmethod
    def load(cls, path: Path) -> "Config":
        """Deployment file, plus the policy file its `policy:` key names (relative to it).

        Without `policy:` the file holds everything (the old single-file layout).
        """
        data = yaml.safe_load(path.read_text()) or {}
        if policy_file := data.pop("policy", None):
            policy_path = path.parent / policy_file
            policy = yaml.safe_load(policy_path.read_text()) or {}
            if misplaced := sorted(set(data) & POLICY_KEYS):
                raise ValueError(f"{path}: policy keys {misplaced} belong in {policy_path}")
            if unknown := sorted(set(policy) - POLICY_KEYS):
                raise ValueError(f"{policy_path}: not policy keys: {unknown}")
            data |= policy
        return cls.model_validate(data)

    def build_policy(self, store: Store) -> Policy:
        blocklist: set[str] = set()
        for path in self.blocklists:
            blocklist |= load_list(path)
        top = load_top_list(self.top_list, self.top_list_size) if self.top_list else set()
        return Policy(store, set(self.allow), set(self.block), blocklist, top)

    def setup_warnings(self) -> list[str]:
        """Setup problems that leave unknown domains unclassified (logged and shown in admin)."""
        if not self.llm.model:
            return ["llm.model is not set: unknown domains are allowed without classification"]
        if not os.environ.get(self.llm.api_key_env):
            return [
                f"{self.llm.api_key_env} is not set: unless your endpoint needs no key, LLM calls"
                " will fail and unknown domains go unclassified"
            ]
        return []

    def build_classifier(self, store: Store) -> Classifier | None:
        for warning in self.setup_warnings():
            log.warning(warning)
        if not self.llm.model:
            return None
        api_key = os.environ.get(self.llm.api_key_env)
        client = openai.AsyncOpenAI(
            api_key=api_key or "unused",
            base_url=self.llm.base_url,
            timeout=self.llm.timeout_s,
            max_retries=1,
        )
        judge = LLMJudge(
            client,
            self.llm.model,
            store,
            self.system_prompt,
            self.categories,
            set(self.block_categories),
            self.min_confidence,
            self.llm.params,
        )
        fetcher = None
        if self.fetch.enabled:
            fetcher = Fetcher(
                parse_addr(self.upstream),
                self.fetch.timeout_s,
                self.fetch.max_bytes,
                self.fetch.max_chars,
            )
        return Classifier(
            judge,
            store,
            self.verdict_ttl_hours * 3600,
            self.llm.max_concurrency,
            fetcher.fetch if fetcher else None,
        )
