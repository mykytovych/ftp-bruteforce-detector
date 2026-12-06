"""What happens when tshark is missing, fails, or is given a file that is not (or not fully) a capture."""

import struct
import sys

import pytest

from ftpbf.analyzer import analyze_file
from ftpbf.cli import main
from ftpbf.sources import TsharkError, iter_tshark_rows, resolve_tshark

from .generate_pcap import generate

needs_tshark = pytest.mark.skipif(resolve_tshark() is None, reason="tshark not installed")

# classic libpcap global header (Ethernet), no packets
EMPTY_PCAP = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def test_failing_tshark_reports_exit_code_and_stderr():
    # the Python interpreter stands in for a "tshark" that rejects the options and exits with code 2
    with pytest.raises(TsharkError, match=r"exited with code 2: .+"):
        list(iter_tshark_rows("any.pcap", (21,), sys.executable))


def test_cli_turns_a_failing_tshark_into_exit_code_1(capsys):
    assert main(["-f", "any.pcap", "--tshark", sys.executable]) == 1
    assert capsys.readouterr().err.startswith("Помилка: tshark exited with code")


def test_cli_missing_tshark_binary_names_the_remedies(capsys):
    assert main(["-f", "any.pcap", "--tshark", "definitely-not-a-binary-xyz"]) == 1
    err = capsys.readouterr().err
    assert "not found" in err and "--tshark" in err and "FTPBF_TSHARK" in err and "--tsv" in err


def test_export_tsv_with_failing_tshark_is_an_error(tmp_path, capsys):
    assert main(["-f", "any.pcap", "--tshark", sys.executable, "--export-tsv", str(tmp_path / "o.tsv")]) == 1
    assert "Помилка" in capsys.readouterr().err


@needs_tshark
def test_file_that_is_not_a_capture(tmp_path, capsys):
    bad = tmp_path / "notes.pcap"
    bad.write_text("this is not a capture file\n", encoding="utf-8")
    with pytest.raises(TsharkError, match="exited with code"):
        analyze_file(str(bad))
    assert main(["-f", str(bad)]) == 1
    assert "Помилка" in capsys.readouterr().err


@needs_tshark
def test_missing_pcap_file(tmp_path, capsys):
    assert main(["-f", str(tmp_path / "missing.pcap")]) == 1
    assert "Помилка" in capsys.readouterr().err


@needs_tshark
def test_capture_without_packets_is_a_clean_empty_report(tmp_path, capsys):
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(EMPTY_PCAP)
    result = analyze_file(str(empty))
    assert result.detections == [] and result.stats["login_attempts"] == 0
    assert main(["-f", str(empty)]) == 0
    assert "ЗВІТ ПРО АНАЛІЗ" in capsys.readouterr().out


@needs_tshark
def test_truncated_capture_is_an_error_not_a_silent_partial_report(tmp_path, capsys):
    generate(str(tmp_path), volume=200, seed=4, names=["bruteforce_fail"])
    full = (tmp_path / "bruteforce_fail.pcap").read_bytes()
    cut = tmp_path / "cut.pcap"
    cut.write_bytes(full[: len(full) // 2 + 7])  # ends in the middle of a packet
    assert main(["-f", str(cut)]) == 1
    err = capsys.readouterr().err
    assert "Помилка: tshark exited with code" in err and "cut short" in err
