import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "evaluation"))
from evaluate import confusion, metrics  # noqa: E402


def test_confusion_counts_all_four_types():
    assert confusion({"brute_force"}, {"brute_force"}) == {"TP": 1, "FP": 0, "FN": 0, "TN": 3}
    assert confusion(set(), {"distributed"}) == {"TP": 0, "FP": 1, "FN": 0, "TN": 3}
    assert confusion({"low_and_slow"}, set()) == {"TP": 0, "FP": 0, "FN": 1, "TN": 3}


def test_metrics():
    m = metrics({"TP": 6, "FP": 2, "FN": 2, "TN": 10})
    assert (m["precision"], m["recall"]) == (0.75, 0.75) and abs(m["f1"] - 0.75) < 1e-12
    assert metrics({"TP": 0, "FP": 0, "FN": 0, "TN": 5})["f1"] == 1.0
