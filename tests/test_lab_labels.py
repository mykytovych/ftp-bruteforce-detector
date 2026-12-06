import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "lab"))
import make_labels  # noqa: E402


def _run(tmp_path, name, window=None):
    (tmp_path / f"{name}.pcap").write_bytes(b"")
    if window:
        (tmp_path / f"{name}.window").write_text(window, encoding="utf-8")


def test_attack_run_gets_a_labelled_window(tmp_path):
    _run(tmp_path, "hydra_hit", "attack_start 1700000000.5\nattack_end 1700000090.25\n")
    labels = make_labels.build("hydra_hit", str(tmp_path), "172.28.0.20")
    assert labels["attacks"] == [{"type": "brute_force", "sources": ["172.28.0.20"], "start": 1700000000.5,
                                  "end": 1700000090.25, "compromised": True}]


def test_run_without_attack_has_no_labelled_attacks(tmp_path):
    _run(tmp_path, "legit_office")
    assert make_labels.build("legit_office", str(tmp_path), "172.28.0.20")["attacks"] == []


def test_missing_capture_or_window_is_skipped(tmp_path):
    assert make_labels.build("spray", str(tmp_path), "x") is None  # no pcap
    _run(tmp_path, "spray")
    assert make_labels.build("spray", str(tmp_path), "x") is None  # attack run without recorded window


def test_main_writes_label_files_that_real_py_accepts(tmp_path, monkeypatch):
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "evaluation"))
    import real
    _run(tmp_path, "spray", "attack_start 10\nattack_end 20\n")
    monkeypatch.setattr(sys, "argv", ["make_labels.py", str(tmp_path)])
    assert make_labels.main() == 0
    labels = real.load_labels(str(tmp_path / "spray.labels.json"))
    assert labels["attacks"][0]["type"] == "password_spraying" and labels["attacks"][0]["end"] == 20.0
    assert json.loads((tmp_path / "spray.labels.json").read_text(encoding="utf-8"))["ports"] == [21]
