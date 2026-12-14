from pathlib import Path

import pytest
from pydantic import ValidationError

from dnsgate.config import Config, parse_addr, validate_policy_settings
from dnsgate.store import PolicySettings, Store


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


REPO = Path(__file__).resolve().parent.parent


def test_shipped_example_and_policy_load_together():
    cfg = Config.load(REPO / "dnsgate.example.yaml")
    assert cfg.listen == "127.0.0.1:5300"  # from the deployment file
    assert "suspicious" in cfg.block_categories  # from policy.yaml


def test_policy_path_is_relative_to_the_deployment_file(tmp_path):
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules/family.yaml").write_text("block: [casino.example]\nmode: closed\n")
    (tmp_path / "dnsgate.yaml").write_text("policy: rules/family.yaml\nlisten: 0.0.0.0:53\n")
    cfg = Config.load(tmp_path / "dnsgate.yaml")
    assert (cfg.block, cfg.mode, cfg.listen) == (["casino.example"], "closed", "0.0.0.0:53")


@pytest.mark.parametrize(
    ("deployment", "policy", "error"),
    [
        ("policy: p.yaml\nmode: open\n", "", "belong in"),  # policy key in deployment file
        ("policy: p.yaml\n", "listen: 0.0.0.0:53\n", "not policy keys"),
    ],
)
def test_keys_in_the_wrong_file_are_rejected(tmp_path, deployment, policy, error):
    (tmp_path / "p.yaml").write_text(policy)
    (tmp_path / "d.yaml").write_text(deployment)
    with pytest.raises(ValueError, match=error):
        Config.load(tmp_path / "d.yaml")


@pytest.mark.parametrize("listen", ["0.0.0.0:80", "[::1]:80", "gateway.lan:80"])
def test_block_page_needs_a_reachable_ipv4_address(listen):
    with pytest.raises(ValidationError):
        Config(block_page={"listen": listen})
    assert Config(block_page={"listen": "192.168.1.2:80"}).block_page.listen


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"system_prompt": "   "}, "system_prompt"),
        ({"categories": {}}, "at least one"),
        ({"categories": {"bad key": "desc"}}, "invalid category key"),
        ({"categories": {"invalid_reply": "desc"}}, "reserved"),
        ({"categories": {"benign": "  "}}, "description"),
        ({"block_categories": ["missing"]}, "block_categories not in categories"),
        ({"min_confidence": -0.1}, "min_confidence"),
        ({"min_confidence": 1.1}, "min_confidence"),
        ({"min_confidence": float("nan")}, "min_confidence"),
    ],
)
def test_validate_policy_settings_rejects_invalid(kwargs, match):
    base = {
        "system_prompt": "Filter sites.",
        "categories": {"benign": "safe", "phishing": "scam"},
        "block_categories": ["phishing"],
        "min_confidence": 0.6,
    }
    base.update(kwargs)
    with pytest.raises(ValueError, match=match):
        validate_policy_settings(**base)


def test_store_policy_override_roundtrip_and_apply():
    store = Store()
    assert store.get_policy_override() is None
    override = PolicySettings(
        "Custom prompt",
        {"benign": "safe", "social": "social networks"},
        ["social"],
        0.75,
    )
    store.put_policy_override(override)
    loaded = store.get_policy_override()
    assert loaded == override

    cfg = Config().apply_policy_settings(loaded)
    assert cfg.system_prompt == "Custom prompt"
    assert cfg.categories == {"benign": "safe", "social": "social networks"}
    assert cfg.block_categories == ["social"]
    assert cfg.min_confidence == 0.75

    store.delete_policy_override()
    assert store.get_policy_override() is None
