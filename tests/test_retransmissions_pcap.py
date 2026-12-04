"""End to end: PCAPs with real TCP retransmissions (identical segments, same sequence number)."""

import pytest
from scapy.layers.inet import TCP
from scapy.layers.l2 import Ether

from ftpbf.analyzer import analyze_file
from ftpbf.config import DetectionConfig
from ftpbf.sources import resolve_tshark
from tests.scenarios import build_background, build_scenario, write_pcap

needs_tshark = pytest.mark.skipif(resolve_tshark() is None, reason="tshark not installed")


def _payload_key(raw):
    tcp = Ether(raw)[TCP]
    return (raw, bool(bytes(tcp.payload)))


def _without_duplicate_segments(packets):
    seen, out = set(), []
    for ts, raw in packets:
        k, has_payload = _payload_key(raw)
        if has_payload and k in seen:
            continue
        seen.add(k)
        out.append((ts, raw))
    return out


def test_generator_is_unchanged_without_retransmissions():
    bg = build_background(300, 1)
    assert build_scenario("spraying", bg, 1) == build_scenario("spraying", bg, 1, retrans_prob=0.0)


def test_generator_adds_identical_late_copies():
    plain = build_scenario("bruteforce_fail", build_background(300, 1), 1)
    lossy = build_scenario("bruteforce_fail", build_background(300, 1, retrans_prob=0.2), 1, retrans_prob=0.2)
    assert len(lossy) > len(plain) * 1.05
    assert len(_without_duplicate_segments(lossy)) < len(lossy)


def _summary(r):
    return (r.stats["failed_logins"], r.stats["successful_logins"],
            [(d.attack_type.value, d.failed_attempts, d.compromised) for d in r.detections])


@needs_tshark
@pytest.mark.parametrize("name", ["bruteforce_success", "noisy_legit", "distributed"])
def test_dedup_makes_a_lossy_capture_equivalent_to_a_clean_one(tmp_path, name):
    packets = build_scenario(name, build_background(500, 3, retrans_prob=0.15), 3, retrans_prob=0.15)
    clean = _without_duplicate_segments(packets)
    assert len(clean) < len(packets)
    lossy_pcap, clean_pcap = str(tmp_path / "lossy.pcap"), str(tmp_path / "clean.pcap")
    write_pcap(lossy_pcap, packets)
    write_pcap(clean_pcap, clean)

    a, b = analyze_file(lossy_pcap), analyze_file(clean_pcap)
    assert _summary(a) == _summary(b)
    assert a.stats["retransmissions_dropped"] == len(packets) - len(clean)  # no segment was trimmed or missed
    assert b.stats["retransmissions_dropped"] == 0


@needs_tshark
def test_without_the_filter_the_counters_stay_empty(tmp_path):
    pcap = str(tmp_path / "x.pcap")
    write_pcap(pcap, build_scenario("bruteforce_fail", build_background(300, 1, retrans_prob=0.2), 1,
                                    retrans_prob=0.2))
    r = analyze_file(pcap, DetectionConfig(dedup_retransmissions=False))
    assert r.stats["retransmissions_dropped"] is None
