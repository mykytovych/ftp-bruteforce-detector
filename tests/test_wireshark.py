"""Wireshark display filters: the strings themselves, then what real tshark selects with them."""

import json
import subprocess

import pytest
from scapy.layers.inet import TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from ftpbf.analyzer import analyze_file
from ftpbf.cli import main
from ftpbf.models import AttackType, Compromise, Detection, Suppressed
from ftpbf.report import render_console
from ftpbf.sources import resolve_tshark
from ftpbf.wireshark import PAD_S, display_filters

from .generate_pcap import generate
from .scenarios import write_pcap

needs_tshark = pytest.mark.skipif(resolve_tshark() is None, reason="tshark not installed")


# ---------------------------------------------------------------- the strings
def test_single_ipv4_source():
    f = display_filters(["1.2.3.4"], "10.0.0.21", 21, 1000.0, 1010.0)
    assert f["all"] == ("ip.addr == 1.2.3.4 && ip.addr == 10.0.0.21 && tcp.port == 21 && "
                        "frame.time_epoch >= 995.000 && frame.time_epoch <= 1015.000")
    assert f["failed_logins"] == f["all"] + " && ftp.response.code == 530"
    assert f["successful_logins"] == f["all"] + " && ftp.response.code == 230"


def test_many_sources_are_or_ed_in_sorted_order_without_set_syntax():
    f = display_filters(["9.9.9.9", "1.1.1.1", "5.5.5.5"], "10.0.0.21", 2121, 0, 1)
    assert f["all"].startswith("(ip.addr == 1.1.1.1 || ip.addr == 5.5.5.5 || ip.addr == 9.9.9.9) && "
                               "ip.addr == 10.0.0.21 && tcp.port == 2121")
    assert " in " not in f["all"]  # `in {a b}` is rejected by Wireshark 4.6, which wants commas


def test_ipv6_uses_ipv6_addr():
    f = display_filters(["2001:db8::2", "2001:db8::1"], "2001:db8::21", 21, 0, 1)["all"]
    assert f.startswith("(ipv6.addr == 2001:db8::1 || ipv6.addr == 2001:db8::2) && ipv6.addr == 2001:db8::21")
    assert "ip.addr" not in f


def test_mixed_families_are_or_ed_and_parenthesised():
    f = display_filters(["1.2.3.4", "2001:db8::1"], "10.0.0.21", 21, 0, 1)["all"]
    assert f.startswith("(ip.addr == 1.2.3.4 || ipv6.addr == 2001:db8::1) && ip.addr == 10.0.0.21")


def test_padding_is_applied_on_both_sides_and_is_configurable():
    f = display_filters(["1.2.3.4"], "10.0.0.21", 21, 100.0, 200.0, pad=1.5)["all"]
    assert "frame.time_epoch >= 98.500" in f and "frame.time_epoch <= 201.500" in f
    assert PAD_S == 5.0


def _detection(compromise=None):
    return Detection(AttackType.BRUTE_FORCE, "10.0.0.21", 21, ["1.2.3.4"], 1000.0, 1010.0, 30, 3.0, 0.3, 30,
                     3, 30, ["a"], [], compromise=compromise)


def test_window_reaches_a_successful_login_after_the_attack():
    plain = _detection().wireshark_filters()["all"]
    late = _detection(Compromise(successful_logins=[{"time": "x"}], last_success_ts=1500.0)).wireshark_filters()["all"]
    assert "frame.time_epoch <= 1015.000" in plain
    assert "frame.time_epoch <= 1505.000" in late and "frame.time_epoch >= 995.000" in late


def test_filters_are_part_of_the_json_and_the_console_report():
    det = _detection()
    sup = Suppressed("1.2.3.4", "10.0.0.21", 21, 1000.0, 1010.0, 30, 1, 30, "repeated_single_credential")
    assert det.to_dict()["wireshark_filters"] == det.wireshark_filters()
    assert sup.to_dict()["wireshark_filters"]["all"].startswith("ip.addr == 1.2.3.4")
    from ftpbf.models import AnalysisResult
    text = render_console(AnalysisResult([det], [sup], _STATS, {}))
    assert text.count("Фільтри Wireshark") == 2
    assert det.wireshark_filters()["failed_logins"] in text
    assert det.wireshark_filters()["successful_logins"] not in text  # not compromised: no 230 filter
    assert sup.wireshark_filters()["all"] in text


_STATS = {"ftp_events": 1, "tcp_streams": 1, "login_attempts": 1, "failed_logins": 1, "successful_logins": 0,
          "analysis_time_s": 0.0}


# ------------------------------------------------------- what tshark selects
def tshark_lines(pcap, display_filter, *fields):
    cmd = [resolve_tshark(), "-r", pcap, "-Y", display_filter]
    for f in fields:
        cmd += ["-T", "fields", "-e", f] if f == fields[0] else ["-e", f]
    run = subprocess.run(cmd, capture_output=True, text=True, check=True)  # check: the filter must be valid
    return [ln for ln in run.stdout.splitlines() if ln]


@pytest.fixture(scope="module")
def datasets(tmp_path_factory):
    d = tmp_path_factory.mktemp("wsds")
    generate(str(d), volume=800, seed=7)
    return d


@needs_tshark
@pytest.mark.parametrize("name", ["bruteforce_fail", "bruteforce_success", "spraying", "low_and_slow", "distributed"])
def test_failed_login_filter_selects_exactly_the_failed_attempts(datasets, name):
    pcap = str(datasets / f"{name}.pcap")
    detections = analyze_file(pcap).detections
    assert detections
    for det in detections:
        f = det.wireshark_filters()
        assert len(tshark_lines(pcap, f["failed_logins"], "frame.number")) == det.failed_attempts


@needs_tshark
@pytest.mark.parametrize("name", ["bruteforce_fail", "distributed"])
def test_filters_select_only_the_attack_sources_and_the_server(datasets, name):
    pcap = str(datasets / f"{name}.pcap")
    for det in analyze_file(pcap).detections:
        allowed = {*det.sources, det.server_ip}
        rows = tshark_lines(pcap, det.wireshark_filters()["all"], "ip.src", "ip.dst")
        assert rows
        assert {a for row in rows for a in row.split("\t")} <= allowed


@needs_tshark
def test_successful_login_filter_finds_the_intruders_login(datasets):
    pcap = str(datasets / "bruteforce_success.pcap")
    det = analyze_file(pcap).detections[0]
    assert det.compromised
    rows = tshark_lines(pcap, det.wireshark_filters()["successful_logins"], "ip.dst")
    assert len(rows) == len(det.compromise.successful_logins) >= 1
    assert set(rows) <= set(det.sources)


@needs_tshark
def test_suppressed_activity_can_be_inspected_too(datasets):
    pcap = str(datasets / "noisy_legit.pcap")
    result = analyze_file(pcap)
    assert result.detections == [] and result.suppressed
    sup = result.suppressed[0]
    assert len(tshark_lines(pcap, sup.wireshark_filters()["failed_logins"], "frame.number")) == sup.failed_attempts


ATTACKER6, SERVER6 = "2001:db8::bad", "2001:db8::21"


@pytest.fixture(scope="module")
def ipv6_pcap(tmp_path_factory):
    """30 failed logins from one IPv6 client, one per connection, plus an unrelated IPv6 client."""
    packets, t = [], 1_700_000_000.0

    def send(client, sport, seqs, to_server, text):
        nonlocal t
        t += 0.01
        src, dst, sp, dp = (client, SERVER6, sport, 21) if to_server else (SERVER6, client, 21, sport)
        key = "c" if to_server else "s"
        pkt = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IPv6(src=src, dst=dst)
               / TCP(sport=sp, dport=dp, seq=seqs[key], ack=seqs["s" if to_server else "c"], flags="PA")
               / Raw(text.encode()))
        packets.append((t, bytes(pkt)))
        seqs[key] += len(text)

    for client, n in ((ATTACKER6, 30), ("2001:db8::77", 1)):
        for i in range(n):
            seqs = {"c": 1000, "s": 5000}
            for text, to_server in ((f"USER user{i % 3}\r\n", True), ("331 Password required.\r\n", False),
                                    (f"PASS guess{i}\r\n", True), ("530 Login incorrect.\r\n", False)):
                send(client, 40000 + i, seqs, to_server, text)
    path = tmp_path_factory.mktemp("v6") / "v6.pcap"
    write_pcap(str(path), packets)
    return str(path)


@needs_tshark
def test_ipv6_filters_select_ipv6_packets(ipv6_pcap):
    det = analyze_file(ipv6_pcap).detections[0]
    assert det.sources == [ATTACKER6] and det.server_ip == SERVER6
    f = det.wireshark_filters()
    assert len(tshark_lines(ipv6_pcap, f["failed_logins"], "frame.number")) == 30
    rows = tshark_lines(ipv6_pcap, f["all"], "ipv6.src", "ipv6.dst")
    assert len(rows) == 30 * 4 and {a for row in rows for a in row.split("\t")} == {ATTACKER6, SERVER6}


@needs_tshark
def test_filters_in_the_cli_json_are_usable_as_they_are(datasets, tmp_path, capsys):
    pcap = str(datasets / "bruteforce_fail.pcap")
    assert main(["-f", pcap, "--json"]) == 0
    det = json.loads(capsys.readouterr().out)["detections"][0]
    assert len(tshark_lines(pcap, det["wireshark_filters"]["failed_logins"], "frame.number")) == det["failed_attempts"]
