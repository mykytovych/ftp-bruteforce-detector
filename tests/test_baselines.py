import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "evaluation"))
import baselines  # noqa: E402

from tests.helpers import fail  # noqa: E402


def test_naive_ignores_credential_diversity():
    same_pw = [fail(i, pw="x") for i in range(10)]  # one wrong password retried: harmless script
    assert baselines.naive_sources(same_pw, 10, 60) == {"1.2.3.4"}


def test_naive_respects_the_window():
    slow = [fail(i * 10, pw=f"p{i}") for i in range(10)]  # 10 failures over 90 s
    assert baselines.naive_sources(slow, 10, 60) == set()
    assert baselines.naive_sources(slow, 10, 100) == {"1.2.3.4"}


def test_naive_counts_per_ip_and_only_failures():
    mixed = [fail(i, ip=f"9.9.9.{i % 2}") for i in range(10)] + [fail(i, ok=True) for i in range(20)]
    assert baselines.naive_sources(mixed, 10, 60) == set()


def test_legacy_has_no_time_window():
    spread = [fail(i * 86400, pw=f"p{i}") for i in range(5)]  # one failure per day
    assert baselines.legacy_sources(spread) == {"1.2.3.4"}
    assert baselines.legacy_sources(spread[:4]) == set()


def test_binary_confusion_and_summary():
    verd = [
        {"scenario": "a", "hard": False, "attack": True, **dict.fromkeys(baselines.ALL_METHODS, True)},
        {"scenario": "b", "hard": False, "attack": False, **dict.fromkeys(baselines.ALL_METHODS, True)},
    ]
    c = baselines.confusion_by_method(verd)["full"]
    assert (c["TP"], c["FP"], c["FN"], c["TN"]) == (1, 1, 0, 0) and c["precision"] == 0.5
    sets = {r["set"] for r in baselines.summary_rows(verd)}
    assert sets == {"basic"}  # no hard rows -> neither "hard" nor a duplicate "all"
