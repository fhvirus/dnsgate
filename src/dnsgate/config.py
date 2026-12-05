from pathlib import Path

import yaml
from pydantic import BaseModel

from .policy import Policy, load_list, load_top_list
from .store import Store


def parse_addr(value: str, default_port: int = 53) -> tuple[str, int]:
    host, _, port = value.rpartition(":")
    if not host:
        return value, default_port
    return host, int(port)


class Config(BaseModel):
    listen: str = "127.0.0.1:5353"
    upstream: str = "1.1.1.1:53"
    upstream_timeout_s: float = 3.0
    db: str = "dnsgate.db"

    allow: list[str] = []
    block: list[str] = []
    blocklists: list[Path] = []
    top_list: Path | None = None
    top_list_size: int = 10_000
    verdict_ttl_hours: float = 24.0

    @classmethod
    def load(cls, path: Path) -> "Config":
        data = yaml.safe_load(path.read_text()) or {}
        return cls.model_validate(data)

    def build_policy(self, store: Store) -> Policy:
        blocklist: set[str] = set()
        for path in self.blocklists:
            blocklist |= load_list(path)
        top = load_top_list(self.top_list, self.top_list_size) if self.top_list else set()
        return Policy(store, set(self.allow), set(self.block), blocklist, top)
