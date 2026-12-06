"""Command-line behaviour that does not depend on tshark (inputs are hand-made TSV files)."""

import io
import json

import pytest

from ftpbf.cli import main
from ftpbf.sources import export_tsv, resolve_tshark

from .generate_pcap import generate
from .helpers import failed_logins_tsv

needs_tshark = pytest.mark.skipif(resolve_tshark() is None, reason="tshark not installed")


@pytest.fixture
def tsv(tmp_path):
    path = tmp_path / "attack.tsv"
    path.write_text(failed_logins_tsv(30), encoding="utf-8")
    return str(path)


def attack_types(report: dict) -> list[str]:
    return [d["attack_type"] for d in report["detections"]]


def test_json_flag_prints_only_json(tsv, capsys):
    assert main(["--tsv", tsv, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)  # fails if the console report leaks into stdout
    assert report["summary"]["failed_logins"] == 30
    assert attack_types(report) == ["brute_force"]


def test_output_file_is_written_and_stdout_stays_json(tsv, tmp_path, capsys):
    out = tmp_path / "report.json"
    assert main(["--tsv", tsv, "--json", "-o", str(out)]) == 0
    assert json.loads(capsys.readouterr().out) == json.loads(out.read_text(encoding="utf-8"))


def test_console_report_mentions_the_saved_json(tsv, tmp_path, capsys):
    out = tmp_path / "report.json"
    assert main(["--tsv", tsv, "-o", str(out)]) == 0
    text = capsys.readouterr().out
    assert "ЗВІТ ПРО АНАЛІЗ" in text and str(out) in text


def test_config_file_overrides_thresholds(tsv, tmp_path, capsys):
    cfg = tmp_path / "strict.json"
    cfg.write_text(json.dumps({"bf_min_failures": 100, "ls_min_failures": 100}), encoding="utf-8")
    assert main(["--tsv", tsv, "--json"]) == 0
    assert "brute_force" in attack_types(json.loads(capsys.readouterr().out))
    assert main(["--tsv", tsv, "--json", "--config", str(cfg)]) == 0
    assert "brute_force" not in attack_types(json.loads(capsys.readouterr().out))


@pytest.mark.parametrize("content", [
    '{"bf_min_failure": 5}',  # misspelt key
    "{not json",
    "[1, 2]",  # valid JSON, but not an object
    '{"bf_window": "abc"}',  # would fail later inside a detector
    '{"bf_min_failures": 1.5}',
    '{"bf_min_failures": true}',
    '{"dedup_retransmissions": "no"}',
    '{"ports": 21}',
    '{"ports": ["21"]}',
])
def test_bad_config_is_reported_not_a_traceback(tsv, tmp_path, capsys, content):
    cfg = tmp_path / "bad.json"
    cfg.write_text(content, encoding="utf-8")
    assert main(["--tsv", tsv, "--config", str(cfg)]) == 1
    assert "Помилка" in capsys.readouterr().err


def test_missing_config_file_is_reported(tsv, tmp_path, capsys):
    assert main(["--tsv", tsv, "--config", str(tmp_path / "nope.json")]) == 1
    assert "Помилка" in capsys.readouterr().err


def test_port_option_selects_the_ftp_port(tmp_path, capsys):
    path = tmp_path / "ftp2121.tsv"
    path.write_text(failed_logins_tsv(30, port=2121), encoding="utf-8")
    assert main(["--tsv", str(path), "--json"]) == 0  # default port 21: the traffic is not FTP
    assert json.loads(capsys.readouterr().out)["summary"]["login_attempts"] == 0
    assert main(["--tsv", str(path), "--json", "--port", "2121"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["failed_logins"] == 30
    assert main(["--tsv", str(path), "--json", "--port", "21", "--port", "2121,2222"]) == 0  # repeatable, lists
    assert json.loads(capsys.readouterr().out)["summary"]["failed_logins"] == 30


def test_invalid_port_list_is_an_argument_error(tsv, capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--tsv", tsv, "--port", "21,abc"])
    assert exc.value.code == 2 and "invalid port list" in capsys.readouterr().err


def test_tsv_from_stdin(tsv, monkeypatch, capsys):
    with open(tsv, encoding="utf-8") as fh:
        monkeypatch.setattr("sys.stdin", io.StringIO(fh.read()))
    assert main(["--tsv", "-", "--json"]) == 0
    assert attack_types(json.loads(capsys.readouterr().out)) == ["brute_force"]


def test_retransmissions_are_dropped_unless_asked_otherwise(tmp_path, capsys):
    path = tmp_path / "retrans.tsv"
    path.write_text(failed_logins_tsv(30, duplicate_pass=True), encoding="utf-8")
    assert main(["--tsv", str(path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["retransmissions_dropped"] == 30
    assert main(["--tsv", str(path), "--json", "--keep-retransmissions"]) == 0
    kept = json.loads(capsys.readouterr().out)["summary"]
    assert kept.get("retransmissions_dropped") in (None, 0)  # None: the filter is off


def test_tsv_and_file_are_mutually_exclusive_and_one_is_required(tsv, capsys):
    for argv in (["--tsv", tsv, "-f", "x.pcap"], []):
        with pytest.raises(SystemExit) as exc:
            main(argv)
        assert exc.value.code == 2
    capsys.readouterr()


def test_export_tsv_needs_a_pcap(tsv, tmp_path, capsys):
    out = tmp_path / "out.tsv"
    assert main(["--tsv", tsv, "--export-tsv", str(out)]) == 1
    assert "--export-tsv requires" in capsys.readouterr().err and not out.exists()


@needs_tshark
def test_export_tsv_then_analyse_gives_the_same_verdict(tmp_path, capsys):
    generate(str(tmp_path), volume=300, seed=3, names=["bruteforce_fail"])
    pcap, out = str(tmp_path / "bruteforce_fail.pcap"), tmp_path / "fields.tsv"
    assert main(["-f", pcap, "--export-tsv", str(out)]) == 0
    message = capsys.readouterr().out
    rows = out.read_text(encoding="utf-8").count("\n")
    assert rows > 0 and str(rows) in message and "ЗВІТ" not in message  # exports and exits, no analysis
    assert main(["-f", pcap, "--json"]) == 0
    direct = json.loads(capsys.readouterr().out)
    assert main(["--tsv", str(out), "--json"]) == 0
    exported = json.loads(capsys.readouterr().out)
    assert attack_types(direct) == attack_types(exported) == ["brute_force"]
    assert direct["summary"]["login_attempts"] == exported["summary"]["login_attempts"]
    assert export_tsv(pcap, str(tmp_path / "again.tsv"), (21,)) == rows


def test_int_thresholds_may_be_written_as_floats_only_where_a_float_is_expected(tsv, tmp_path, capsys):
    cfg = tmp_path / "ok.json"
    cfg.write_text(json.dumps({"bf_window": 30, "spray_window": 600.5, "ports": [21, 2121],
                               "dedup_retransmissions": False}), encoding="utf-8")
    assert main(["--tsv", tsv, "--json", "--config", str(cfg)]) == 0
    assert "brute_force" in attack_types(json.loads(capsys.readouterr().out))
