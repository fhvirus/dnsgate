from pathlib import Path

import yaml
from pydantic import BaseModel


def parse_addr(value: str, default_port: int = 53) -> tuple[str, int]:
    host, _, port = value.rpartition(":")
    if not host:
        return value, default_port
    return host, int(port)


class Config(BaseModel):
    listen: str = "127.0.0.1:5353"
    upstream: str = "1.1.1.1:53"
    upstream_timeout_s: float = 3.0

    @classmethod
    def load(cls, path: Path) -> "Config":
        data = yaml.safe_load(path.read_text()) or {}
        return cls.model_validate(data)
