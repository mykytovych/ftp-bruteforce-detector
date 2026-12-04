import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "evaluation"))
from evaluate import confusion, metrics, summarise  # noqa: E402


def test_confusion_counts_all_four_types():
    assert confusion({"brute_force"}, {"brute_force"}) == {"TP": 1, "FP": 0, "FN": 0, "TN": 3}
    assert confusion(set(), {"distributed"}) == {"TP": 0, "FP": 1, "FN": 0, "TN": 3}
    assert confusion({"low_and_slow"}, set()) == {"TP": 0, "FP": 0, "FN": 1, "TN": 3}


def test_metrics():
    m = metrics({"TP": 6, "FP": 2, "FN": 2, "TN": 10})
    assert (m["precision"], m["recall"]) == (0.75, 0.75) and abs(m["f1"] - 0.75) < 1e-12
    assert metrics({"TP": 0, "FP": 0, "FN": 0, "TN": 5})["f1"] == 1.0


def _row(volume, hard, **kw):
    base = {"volume": volume, "hard": hard, "TP": 0, "FP": 0, "FN": 0, "TN": 4, "pcap_packets": 10,
            "ftp_packets": 5, "compromise_expected": False, "compromise_detected": False,
            "tshark_s": 1.0, "analyze_s": 1.0, "e2e_s": 1.0}
    return {**base, **kw}


def test_summary_is_split_into_basic_hard_and_all():
    rows = [_row(100, False, TP=1, TN=3), _row(100, True, FP=1, FN=1, TN=2)]
    out = {(s["volume"], s["set"]): s for s in summarise(rows)}
    assert set(out) == {(100, "basic"), (100, "hard"), (100, "all"), ("all", "basic"), ("all", "hard"),
                        ("all", "all")}
    assert out[(100, "basic")]["f1"] == 1.0
    assert out[(100, "hard")]["precision"] == 0.0 and out[(100, "all")]["TP"] == 1


def test_summary_has_no_duplicate_all_row_for_a_single_set():
    assert {s["set"] for s in summarise([_row(100, False)])} == {"basic"}
