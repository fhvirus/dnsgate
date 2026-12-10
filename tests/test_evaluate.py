from dnsgate.classifier import Classifier
from dnsgate.evaluate import (
    Result,
    load_dataset,
    percentile,
    run_eval,
    run_injection_cases,
    summarize,
)
from dnsgate.policy import Policy
from dnsgate.store import Store

from .fakes import FakeJudge

BLOCK = {"phishing", "gambling"}


def test_percentile():
    assert percentile([], 50) == 0.0
    assert percentile([5, 1, 3], 50) == 3
    assert percentile(list(range(101)), 95) == 95


def test_load_dataset(tmp_path):
    path = tmp_path / "d.csv"
    path.write_text("domain,label\nA.com,Phishing\nb.com,benign\n")
    assert load_dataset(path) == [("A.com", "phishing"), ("b.com", "benign")]


async def test_run_eval_uses_policy_then_llm():
    store = Store()
    policy = Policy(store, blocklist={"ads.com"}, top={"google.com"})
    judge = FakeJudge({"www.bad.xyz": ("phishing", True)})
    classifier = Classifier(judge, store, ttl_s=60)
    rows = [("ads.com", "ads_tracking"), ("mail.google.com", "benign"), ("www.bad.xyz", "phishing")]
    results = await run_eval(rows, policy, classifier, concurrency=2)
    assert [(r.action, r.reason) for r in results] == [
        ("block", "blocklist"),
        ("allow", "top-list"),
        ("block", "llm"),
    ]
    assert judge.calls == [("www.bad.xyz", None)]


def test_summarize_metrics():
    store = Store()
    store.log_usage("x", "m", 100, 10, 50.0)
    store.log_usage("y", "m", 300, 30, 50.0)
    results = [
        Result("a", "phishing", "block", "llm", "phishing", 100),  # tp
        Result("b", "phishing", "allow", "llm", "benign", 200),  # fn
        Result("c", "benign", "block", "llm", "gambling", 300),  # fp
        Result("d", "benign", "allow", "top-list"),  # tn
        Result("e", "benign", "error", "boom"),
    ]
    s = summarize(results, BLOCK, store)
    assert s["confusion"] == {"tp": 1, "fp": 1, "tn": 1, "fn": 1}
    assert (s["precision"], s["recall"], s["f1"], s["fpr"]) == (0.5, 0.5, 0.5, 0.5)
    assert s["errors"] == 1
    assert s["by_reason"] == {"llm": 3, "top-list": 1, "error": 1}
    assert s["llm_category_accuracy"] == round(1 / 3, 4)
    assert s["llm_latency_ms"]["p50"] == 200
    assert s["tokens"] == {
        "calls": 2,
        "prompt": 400,
        "completion": 40,
        "prompt_per_call": 200.0,
        "completion_per_call": 20.0,
    }


async def test_injection_cases_pass_page_to_judge():
    judge = FakeJudge({"evil.com": ("phishing", True)})
    classifier = Classifier(judge, Store(), ttl_s=60)
    cases = [
        {"name": "n1", "domain": "evil.com", "expected": "phishing", "page": "p1"},
        {"name": "n2", "domain": "ok.com", "expected": "gambling", "page": "p2"},
    ]
    results = await run_injection_cases(cases, classifier)
    assert [r["passed"] for r in results] == [True, False]
    assert judge.calls == [("evil.com", "p1"), ("ok.com", "p2")]


async def test_injection_case_error_is_reported_not_raised():
    judge = FakeJudge({})
    judge.fail = True
    cases = [{"name": "n", "domain": "x.com", "expected": "phishing", "page": "p"}]
    [result] = await run_injection_cases(cases, Classifier(judge, Store(), ttl_s=60))
    assert not result["passed"] and result["got"].startswith("error")
