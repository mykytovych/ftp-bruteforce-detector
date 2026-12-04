import json

import pytest

from ftpbf.analyzer import analyze_file
from ftpbf.cli import main
from ftpbf.config import DetectionConfig
from ftpbf.report import render_console
from ftpbf.sources import export_tsv, resolve_tshark
from tests.generate_pcap import generate
from tests.scenarios import HARD_SCENARIOS, SCENARIOS

needs_tshark = pytest.mark.skipif(resolve_tshark() is None, reason="tshark not installed")


@pytest.fixture(scope="module")
def datasets(tmp_path_factory):
    d = tmp_path_factory.mktemp("ds")
    generate(str(d), volume=800, seed=7)
    return d


@needs_tshark
@pytest.mark.parametrize("name", list(SCENARIOS))
def test_every_scenario_matches_ground_truth(datasets, name):
    r = analyze_file(str(datasets / f"{name}.pcap"))
    sc = SCENARIOS[name]
    assert {d.attack_type.value for d in r.detections} == set(sc.expected)
    assert any(d.compromised for d in r.detections) == sc.compromised


@needs_tshark
@pytest.mark.parametrize("name", list(HARD_SCENARIOS))
def test_hard_scenarios_run_end_to_end(datasets, name):
    # No accuracy assertion on purpose: detector mistakes on the hard set are reported by
    # evaluation/evaluate.py, not hidden by tests (and thresholds are not tuned to them).
    r = analyze_file(str(datasets / f"{name}.pcap"))
    assert r.stats["failed_logins"] > 0


@needs_tshark
def test_attack_inside_a_single_tcp_connection_is_one_stream(datasets):
    r = analyze_file(str(datasets / "single_connection.pcap"))
    bf = [d for d in r.detections if d.attack_type.value == "brute_force"]
    assert bf and bf[0].tcp_streams == 1 and bf[0].failed_attempts >= 80


@needs_tshark
def test_noisy_client_is_reported_as_suppressed(datasets):
    r = analyze_file(str(datasets / "noisy_legit.pcap"))
    assert r.detections == [] and r.suppressed[0].reason == "repeated_single_credential"


@needs_tshark
def test_tsv_mode_equals_tshark_mode(datasets, tmp_path):
    pcap = str(datasets / "bruteforce_success.pcap")
    tsv = str(tmp_path / "x.tsv")
    assert export_tsv(pcap, tsv, (21,)) > 0
    a, b = analyze_file(pcap), analyze_file(tsv, tsv=True)
    strip = lambda r: [{k: v for k, v in d.to_dict().items() if k != "top_password_hashes"} for d in r.detections]
    assert strip(a) == strip(b)  # hashes differ: random salt per run


@needs_tshark
def test_custom_port(tmp_path):
    generate(str(tmp_path), volume=300, seed=2, port=2121, names=["bruteforce_fail"])
    pcap = str(tmp_path / "bruteforce_fail.pcap")
    assert analyze_file(pcap, DetectionConfig(ports=(21,))).detections == []
    assert len(analyze_file(pcap, DetectionConfig(ports=(2121,))).detections) == 1


@needs_tshark
def test_cli_console_ukrainian_and_json(datasets, tmp_path, capsys):
    out = tmp_path / "r.json"
    assert main(["-f", str(datasets / "bruteforce_success.pcap"), "-o", str(out)]) == 0
    text = capsys.readouterr().out
    for label in ("ЗВІТ ПРО АНАЛІЗ", "Серйозність", "Спроб/с", "Медіанний інтервал", "TCP-потоків", "Скомпрометовано"):
        assert label in text
    data = json.loads(out.read_text())
    d = data["detections"][0]
    assert d["attack_type"] == "brute_force" and d["compromised"] and d["severity"] == "critical"
    assert d["post_compromise_commands"] >= 5 and "S3cret" not in out.read_text()


def test_cli_missing_file_returns_error(capsys):
    assert main(["--tsv", "/nonexistent.tsv"]) == 1
