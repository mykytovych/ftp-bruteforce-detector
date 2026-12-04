import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "evaluation"))
import real  # noqa: E402

from ftpbf.analyzer import analyze_events  # noqa: E402
from tests.helpers import login_events  # noqa: E402

ATTACKER = "9.9.9.9"


def _events(client=ATTACKER, n=30, distinct=True, t0=100.0, success_at_end=False):
    out = []
    for i in range(n):
        out += login_events(t0 + i * 0.5, i, "admin", f"pw{i}" if distinct else "same", False, client)
    if success_at_end:
        out += login_events(t0 + n * 0.5, n, "admin", "right", True, client)
    return out


def _labels(sources=(ATTACKER,), start=100.0, end=115.0, kind="brute_force", compromised=False):
    return {"name": "t", "ports": None, "attacks": [
        {"type": kind, "sources": list(sources), "start": start, "end": end, "compromised": compromised}]}


def test_matching_detection_is_a_true_positive():
    rep = real.evaluate_labels(analyze_events(_events()), _labels())
    a = rep["attacks"][0]
    assert a["detected"] and a["type_correct"] and rep["false_alarms"] == []
    assert rep["summary"]["recall"] == 1.0 and rep["summary"]["detection_precision"] == 1.0


def test_detection_from_an_unlabelled_source_is_a_false_alarm_and_the_attack_is_missed():
    rep = real.evaluate_labels(analyze_events(_events()), _labels(sources=["8.8.8.8"]))
    assert not rep["attacks"][0]["detected"]
    assert [f["sources"] for f in rep["false_alarms"]] == [[ATTACKER]]
    assert rep["summary"]["recall"] == 0.0 and rep["summary"]["detection_precision"] == 0.0


def test_detection_outside_the_labelled_window_is_a_false_alarm():
    rep = real.evaluate_labels(analyze_events(_events(t0=10_000.0)), _labels(start=100, end=115))
    assert not rep["attacks"][0]["detected"] and len(rep["false_alarms"]) == 1


def test_slack_tolerates_a_slightly_off_label():
    det = analyze_events(_events(t0=100.0))  # detection spans ~100..114.5
    late = _labels(start=140.0, end=200.0)  # label starts 25 s after the detection ended
    assert real.evaluate_labels(det, late, slack=60.0)["attacks"][0]["detected"]
    assert not real.evaluate_labels(det, late, slack=0.0)["attacks"][0]["detected"]


def test_wrong_type_is_detected_but_not_type_correct():
    a = real.evaluate_labels(analyze_events(_events()), _labels(kind="low_and_slow"))["attacks"][0]
    assert a["detected"] and not a["type_correct"] and a["detected_types"] == ["brute_force"]


def test_compromise_is_compared_with_the_label():
    ok = real.evaluate_labels(analyze_events(_events(success_at_end=True)), _labels(compromised=True))
    assert ok["attacks"][0]["compromise_detected"] and ok["summary"]["compromise_correct"] == 1
    bad = real.evaluate_labels(analyze_events(_events()), _labels(compromised=True))
    assert bad["summary"]["compromise_correct"] == 0


def test_attacker_ignored_for_missing_diversity_is_reported():
    rep = real.evaluate_labels(analyze_events(_events(distinct=False)), _labels())
    assert not rep["attacks"][0]["detected"]
    assert rep["suppressed_attack_sources"][0]["source"] == ATTACKER


def test_no_attacks_labelled_means_every_detection_is_false():
    rep = real.evaluate_labels(analyze_events(_events()), {"name": "t", "ports": None, "attacks": []})
    assert rep["summary"]["recall"] is None and rep["summary"]["false_alarms"] == 1


def test_time_parsing():
    assert real.parse_time(5) == 5.0
    assert real.parse_time("1970-01-01T00:01:00Z") == 60.0
    assert real.parse_time("1970-01-01T02:00:00+02:00") == 0.0
    assert real.parse_time("1970-01-01T00:00:10") == 10.0  # naive = UTC


@pytest.mark.parametrize("attack, message", [
    ({"type": "nope", "sources": ["1.1.1.1"], "start": 0, "end": 1}, "type"),
    ({"type": "brute_force", "sources": [], "start": 0, "end": 1}, "sources"),
    ({"type": "brute_force", "sources": ["1.1.1.1"], "start": 5, "end": 1}, "before"),
])
def test_label_validation(tmp_path, attack, message):
    f = tmp_path / "l.json"
    f.write_text(json.dumps({"attacks": [attack]}), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        real.load_labels(str(f))


def test_cli_end_to_end_on_a_tsv(tmp_path, monkeypatch, capsys):
    rows = []
    for i in range(30):
        for ts, text, seq in ((100 + i * 0.5, "USER admin\r\n", 1000),
                              (100.1 + i * 0.5, "331 Password required.\r\n", 5000)):
            direction_client = text.startswith("USER")
            sport, dport = ("40000", "21") if direction_client else ("21", "40000")
            src, dst = (ATTACKER, "10.0.0.21") if direction_client else ("10.0.0.21", ATTACKER)
            rows.append("\t".join([str(ts), src, dst, "", "", sport, dport, str(i), text.encode().hex(), str(seq)]))
        rows.append("\t".join([str(100.2 + i * 0.5), ATTACKER, "10.0.0.21", "", "", "40000", "21", str(i),
                               f"PASS pw{i}\r\n".encode().hex(), "1012"]))
        rows.append("\t".join([str(100.3 + i * 0.5), "10.0.0.21", ATTACKER, "", "", "21", "40000", str(i),
                               b"530 Login incorrect.\r\n".hex(), "5024"]))
    tsv = tmp_path / "x.tsv"
    tsv.write_text("\n".join(rows) + "\n", encoding="utf-8")
    labels = tmp_path / "labels.json"
    labels.write_text(json.dumps({"name": "e2e", "attacks": [
        {"type": "brute_force", "sources": [ATTACKER], "start": 100, "end": 116}]}), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["real.py", "--tsv", str(tsv), "--labels", str(labels), "--out", str(tmp_path)])
    assert real.main() == 0
    assert "Розмічених атак: 1; виявлено: 1" in capsys.readouterr().out
    assert json.loads((tmp_path / "e2e.json").read_text(encoding="utf-8"))["summary"]["recall"] == 1.0


def test_unknown_compromise_is_not_scored(tmp_path):
    f = tmp_path / "l.json"
    f.write_text(json.dumps({"attacks": [{"type": "brute_force", "sources": [ATTACKER], "start": 100, "end": 115,
                                          "compromised": None, "note": "source: dataset docs"}]}),
                 encoding="utf-8")
    rep = real.evaluate_labels(analyze_events(_events()), real.load_labels(str(f)))
    assert rep["summary"]["compromise_scored"] == 0 and rep["summary"]["compromise_correct"] == 0
    assert "?/ні" in real.render(rep)
