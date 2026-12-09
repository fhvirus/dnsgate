import pytest
from pydantic import ValidationError

from dnsgate.config import Config, parse_addr


def test_unknown_block_category_is_rejected():
    with pytest.raises(ValidationError, match="phising"):
        Config(block_categories=["phising"])


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("1.1.1.1", ("1.1.1.1", 53)),
        ("127.0.0.1:5353", ("127.0.0.1", 5353)),
        ("::1", ("::1", 53)),
        ("2606:4700:4700::1111", ("2606:4700:4700::1111", 53)),
        ("[::1]", ("::1", 53)),
        ("[::1]:5353", ("::1", 5353)),
    ],
)
def test_parse_addr(value, expected):
    assert parse_addr(value) == expected


def test_setup_warnings(monkeypatch):
    assert "llm.model" in Config().setup_warnings()[0]
    monkeypatch.delenv("TEST_KEY", raising=False)
    cfg = Config(llm={"model": "m", "api_key_env": "TEST_KEY"})
    assert "TEST_KEY is not set" in cfg.setup_warnings()[0]
    monkeypatch.setenv("TEST_KEY", "k")
    assert cfg.setup_warnings() == []
