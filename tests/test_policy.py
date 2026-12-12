import pytest

from dnsgate.policy import Policy, load_top_list, parse_list_line, registrable, suffix_match
from dnsgate.store import Store, Verdict


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("ads.example.com", "ads.example.com"),
        ("Ads.Example.COM.", "ads.example.com"),
        ("0.0.0.0 tracker.net", "tracker.net"),
        ("127.0.0.1 localhost", None),
        ("||doubleclick.net^", "doubleclick.net"),
        ("*.casino.bet", "casino.bet"),
        ("# comment", None),
        ("! adblock comment", None),
        ("bad.com # trailing", "bad.com"),
        ("", None),
        ("http://example.com/path", None),
    ],
)
def test_parse_list_line(line, expected):
    assert parse_list_line(line) == expected


def test_suffix_match():
    entries = {"example.com"}
    assert suffix_match("example.com", entries) == "example.com"
    assert suffix_match("a.b.example.com", entries) == "example.com"
    assert suffix_match("notexample.com", entries) is None


@pytest.mark.parametrize(
    ("domain", "expected"),
    [
        ("a.b.example.co.uk", "example.co.uk"),
        ("evil.github.io", "evil.github.io"),
        ("printer.lan", None),
        ("1.0.0.127.in-addr.arpa", None),
        # Names that are themselves public suffixes still host sites: judge them, not allow.
        ("reserve-online.net", "reserve-online.net"),
        ("ec2-1-2-3-4.compute-1.amazonaws.com", "ec2-1-2-3-4.compute-1.amazonaws.com"),
        ("com", None),
    ],
)
def test_registrable(domain, expected):
    assert registrable(domain) == expected


def test_load_top_list(tmp_path):
    path = tmp_path / "top.csv"
    path.write_text("1,google.com\n2,Facebook.com\n3,third.com\n")
    assert load_top_list(path, 2) == {"google.com", "facebook.com"}


@pytest.fixture
def store():
    return Store()


def test_lookup_order(store):
    policy = Policy(
        store,
        allow={"good.ads.com"},
        block={"bad.com"},
        blocklist={"ads.com", "doubleclick.net"},
        top={"doubleclick.net", "google.com"},
    )
    assert policy.lookup("good.ads.com").reason == "manual-allow"
    assert policy.lookup("x.bad.com").reason == "manual-block"
    assert policy.lookup("ads.com").reason == "blocklist"
    # Blocklist beats the top list.
    assert policy.lookup("doubleclick.net").reason == "blocklist"
    assert policy.lookup("mail.google.com").reason == "top-list"
    assert policy.lookup("nas.lan").reason == "non-public"
    assert policy.lookup("168.30.112.140.in-addr.arpa").reason == "reverse-lookup"
    assert policy.lookup("unknown.org") is None
    assert policy.lookup("ec2-1-2-3-4.compute-1.amazonaws.com") is None  # goes to the LLM


def test_lookup_uses_cached_verdict_by_hostname(store):
    store.put_verdict(Verdict("casino.bet", "gambling", True, 0.9, "slots"), ttl_s=60)
    decision = Policy(store).lookup("casino.bet")
    assert decision.blocked
    assert decision.reason == "cache:gambling"
    # Another hostname under it is its own site (x.weeblysite.com is not weeblysite.com).
    assert Policy(store).lookup("www.casino.bet") is None


def test_expired_verdict_is_ignored(store):
    store.put_verdict(Verdict("old.com", "phishing", True, 0.9, ""), ttl_s=-1)
    assert Policy(store).lookup("old.com") is None
    # Re-classification can overwrite the expired row (no unique-constraint failure).
    store.put_verdict(Verdict("old.com", "benign", False, 0.9, ""), ttl_s=60)
    assert not Policy(store).lookup("old.com").blocked
