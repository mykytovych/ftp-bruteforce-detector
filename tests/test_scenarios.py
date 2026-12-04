"""Structure of the scenario catalogue. Deliberately says nothing about what the detector
finds in the hard scenarios: their ground truth is a labelling of the traffic, and the
detector's mistakes on them are results, not test failures."""

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

from tests.scenarios import (
    ALL_SCENARIOS,
    ATTACK_TYPES,
    HARD_SCENARIOS,
    NAT_IP,
    SCENARIO_SETS,
    SCENARIOS,
    build_scenario,
)


def test_sets_are_disjoint_and_complete():
    assert not set(SCENARIOS) & set(HARD_SCENARIOS)
    assert set(ALL_SCENARIOS) == set(SCENARIOS) | set(HARD_SCENARIOS)
    assert set(SCENARIO_SETS) == {"basic", "hard", "all"}
    assert not any(s.hard for s in SCENARIOS.values()) and all(s.hard for s in HARD_SCENARIOS.values())


@pytest.mark.parametrize("name", list(ALL_SCENARIOS))
def test_labels_use_known_attack_types(name):
    assert set(ALL_SCENARIOS[name].expected) <= set(ATTACK_TYPES)


@pytest.mark.parametrize("name", list(HARD_SCENARIOS))
def test_hard_scenario_builds_sorted_and_deterministic(name):
    a, b = build_scenario(name, [], 3), build_scenario(name, [], 3)
    assert a == b and len(a) > 100
    assert [t for t, _ in a] == sorted(t for t, _ in a)
    assert a != build_scenario(name, [], 4)


def _syns(packets, src=None):
    out = []
    for _, raw in packets:
        ip, tcp = Ether(raw)[IP], Ether(raw)[TCP]
        if tcp.flags == "S" and (src is None or ip.src == src):
            out.append(ip.src)
    return out


def test_nat_scenarios_share_a_single_source_ip():
    for name in ("nat_brute_force", "nat_legit_burst"):
        assert set(_syns(build_scenario(name, [], 1))) == {NAT_IP}


def test_single_connection_scenario_opens_exactly_one_connection():
    assert _syns(build_scenario("single_connection", [], 1)) == ["203.0.113.60"]


def test_slow_spraying_scenarios_are_slower_than_their_windows():
    # ground truth is spraying, but the rate is designed to sit below the default windows
    for name, max_per_600s in (("spray_slow", 7), ("spray_stealth", 2)):
        ts = [t for t, raw in build_scenario(name, [], 1) if Ether(raw)[TCP].flags == "S"]
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        assert min(gaps) >= 600 / (max_per_600s + 1) - 1
