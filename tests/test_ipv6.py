"""IPv6: parser columns, then the whole path PCAP -> tshark -> detectors -> report."""

import json

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from ftpbf.analyzer import analyze_file
from ftpbf.cli import main
from ftpbf.parser import parse_row
from ftpbf.sources import export_tsv, resolve_tshark

from .scenarios import write_pcap

needs_tshark = pytest.mark.skipif(resolve_tshark() is None, reason="tshark not installed")

SERVER6, SERVER4 = "2001:db8::21", "10.0.0.21"
ATTACKER6, ATTACKER6_WINS = "2001:db8::bad", "2001:db8::bad2"
ATTACKER4, USER6 = "198.51.100.7", "2001:db8::77"
T0 = 1_700_000_000.0


# ------------------------------------------------------------------ parser
def row(src4="", dst4="", src6="", dst6="", sport=40000, dport=21, payload=b"USER bob\r\n"):
    return ["1700000000.5", src4, dst4, src6, dst6, str(sport), str(dport), "3", payload.hex(), ""]


def test_ipv6_client_to_server_row():
    ev = parse_row(row(src6="2001:db8::1", dst6="2001:db8::21"), (21,))
    assert (ev.client_ip, ev.server_ip, ev.direction, ev.server_port) == ("2001:db8::1", "2001:db8::21", "c2s", 21)


def test_ipv6_server_to_client_row():
    ev = parse_row(row(src6="2001:db8::21", dst6="2001:db8::1", sport=21, dport=40000, payload=b"530 no\r\n"), (21,))
    assert (ev.client_ip, ev.server_ip, ev.direction) == ("2001:db8::1", "2001:db8::21", "s2c")


def test_ipv4_columns_win_for_ipv4_and_ipv6_columns_are_ignored_when_empty():
    ev = parse_row(row(src4="1.2.3.4", dst4="10.0.0.21"), (21,))
    assert (ev.client_ip, ev.server_ip) == ("1.2.3.4", "10.0.0.21")


def test_tunnelled_row_with_both_families_uses_the_outer_ipv4_pair():
    # IPv6-in-IPv4 (6in4): tshark fills ip.* and ipv6.* for the same packet; the first non-empty one is used
    ev = parse_row(row(src4="203.0.113.1", dst4="203.0.113.2", src6="2001:db8::1", dst6="2001:db8::21"), (21,))
    assert ev is not None and ev.client_ip == "203.0.113.1"


# ----------------------------------------------------------- packet builder
class Flow:
    """One TCP connection over IPv4 or IPv6 (decided by the client address) with valid seq/ack numbers."""

    def __init__(self, packets, t, client, server, sport):
        self.packets, self.t, self.client, self.server, self.sport = packets, t, client, server, sport
        self.cseq, self.sseq = 1000, 5000
        self._emit(True, "S")
        self._emit(False, "SA")
        self._emit(True, "A")

    def _ip(self, src, dst):
        return IPv6(src=src, dst=dst, hlim=64) if ":" in src else IP(src=src, dst=dst, ttl=64)

    def _emit(self, from_client, flags, payload=b""):
        self.t += 0.001
        src, dst, sp, dp, seq, ack = ((self.client, self.server, self.sport, 21, self.cseq, self.sseq) if from_client
                                      else (self.server, self.client, 21, self.sport, self.sseq, self.cseq))
        pkt = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / self._ip(src, dst) / TCP(
            sport=sp, dport=dp, seq=seq, ack=0 if flags == "S" else ack, flags=flags, window=65535)
        if payload:
            pkt = pkt / Raw(payload)
        self.packets.append((self.t, bytes(pkt)))
        grow = len(payload) + (1 if "S" in flags else 0)
        if from_client:
            self.cseq += grow
        else:
            self.sseq += grow

    def say(self, from_client, text):
        self._emit(from_client, "PA", text.encode())
        self._emit(not from_client, "A")

    def login(self, user, pw, ok):
        self.say(True, f"USER {user}\r\n")
        self.say(False, "331 Please specify the password.\r\n")
        self.say(True, f"PASS {pw}\r\n")
        self.say(False, "230 Login successful.\r\n" if ok else "530 Login incorrect.\r\n")


def guessing(packets, client, server, n, t0, success_at=None):
    """n logins from one client, one per connection, with distinct passwords and a few usernames."""
    for i in range(n):
        flow = Flow(packets, t0 + i * 0.4, client, server, 40000 + i)
        flow.say(False, "220 (vsFTPd 3.0.5)\r\n")
        ok = success_at is not None and i == success_at
        flow.login(f"user{i % 3}", f"guess-{i}", ok)
        if ok:
            for cmd, reply in (("LIST", "226 Directory send OK."), ("RETR secret.txt", "226 Transfer complete."),
                               ("STOR shell.php", "226 Transfer complete."), ("DELE shell.php", "250 Deleted.")):
                flow.say(True, cmd + "\r\n")
                flow.say(False, reply + "\r\n")


@pytest.fixture(scope="module")
def mixed_pcap(tmp_path_factory):
    packets = []
    guessing(packets, ATTACKER6, SERVER6, 30, T0)  # IPv6 brute force, fails
    guessing(packets, ATTACKER6_WINS, SERVER6, 14, T0 + 100, success_at=13)  # IPv6 brute force, then in
    guessing(packets, ATTACKER4, SERVER4, 30, T0 + 200)  # IPv4 brute force against an IPv4 server
    for i, ok in enumerate((False, True)):  # a legitimate IPv6 user: one typo, then fine
        flow = Flow(packets, T0 + 300 + i * 20, USER6, SERVER6, 50000 + i)
        flow.say(False, "220 (vsFTPd 3.0.5)\r\n")
        flow.login("alice", "right" if ok else "rihgt", ok)
    packets.sort(key=lambda p: p[0])
    path = tmp_path_factory.mktemp("v6") / "mixed.pcap"
    write_pcap(str(path), packets)
    return str(path)


@needs_tshark
def test_ipv6_attacks_are_detected_with_ipv6_addresses(mixed_pcap):
    result = analyze_file(mixed_pcap)
    by_source = {tuple(d.sources): d for d in result.detections}
    assert set(by_source) == {(ATTACKER6,), (ATTACKER6_WINS,), (ATTACKER4,)}
    failed = by_source[(ATTACKER6,)]
    assert failed.attack_type.value == "brute_force" and failed.server_ip == SERVER6
    assert failed.failed_attempts == 30 and not failed.compromised
    assert by_source[(ATTACKER4,)].server_ip == SERVER4
    assert result.stats["login_attempts"] == 30 + 14 + 30 + 2


@needs_tshark
def test_ipv6_compromise_and_post_compromise_commands(mixed_pcap):
    wins = next(d for d in analyze_file(mixed_pcap).detections if d.sources == [ATTACKER6_WINS])
    assert wins.compromised and wins.severity.value == "critical"
    assert wins.compromise.post_compromise_commands == 4
    assert wins.compromise.successful_logins[0]["username"] == "user1"  # attempt 13 -> user13 % 3


@needs_tshark
def test_legitimate_ipv6_user_is_not_reported(mixed_pcap):
    sources = {s for d in analyze_file(mixed_pcap).detections for s in d.sources}
    assert USER6 not in sources


@needs_tshark
def test_ipv6_addresses_reach_the_console_report_and_the_json(mixed_pcap, tmp_path, capsys):
    out = tmp_path / "r.json"
    assert main(["-f", mixed_pcap, "-o", str(out)]) == 0
    text = capsys.readouterr().out
    assert ATTACKER6 in text and SERVER6 in text
    report = json.loads(out.read_text(encoding="utf-8"))
    assert {tuple(d["sources"]) for d in report["detections"]} == {(ATTACKER6,), (ATTACKER6_WINS,), (ATTACKER4,)}


@needs_tshark
def test_ipv6_survives_the_tsv_round_trip(mixed_pcap, tmp_path):
    tsv = str(tmp_path / "v6.tsv")
    assert export_tsv(mixed_pcap, tsv, (21,)) > 0
    lines = [ln.split("\t") for ln in open(tsv, encoding="utf-8").read().splitlines()]
    assert any(c[1] == "" and c[3] == ATTACKER6 for c in lines)  # ip.src empty, ipv6.src filled
    direct, exported = analyze_file(mixed_pcap), analyze_file(tsv, tsv=True)
    key = lambda r: sorted((tuple(d.sources), d.attack_type.value, d.failed_attempts, d.compromised)  # noqa: E731
                           for d in r.detections)
    assert key(direct) == key(exported)
