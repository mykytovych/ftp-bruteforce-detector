"""Generate the labelled PCAP datasets.

    python tests/generate_pcap.py --out datasets --volume 10000 --seed 1
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.scenarios import ALL_SCENARIOS, build_background, build_scenario, write_pcap  # noqa: E402


def generate(out: str, volume: int, seed: int, port: int = 21, names=None, retrans_prob: float = 0.0) -> dict:
    os.makedirs(out, exist_ok=True)
    bg = build_background(volume, seed, port, retrans_prob)
    labels = {}
    for name in names or ALL_SCENARIOS:
        pkts = build_scenario(name, bg, seed, port, retrans_prob)
        path = os.path.join(out, f"{name}.pcap")
        write_pcap(path, pkts)
        sc = ALL_SCENARIOS[name]
        labels[name] = {"file": path, "packets": len(pkts), "description": sc.description,
                        "expected_attack_types": sorted(sc.expected), "compromised": sc.compromised,
                        "hard": sc.hard, "retrans_prob": retrans_prob}
    with open(os.path.join(out, "labels.json"), "w", encoding="utf-8") as fh:
        json.dump(labels, fh, indent=2)
    return labels


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="datasets")
    ap.add_argument("--volume", type=int, default=10_000, help="approx. background packets")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--port", type=int, default=21)
    ap.add_argument("--retrans-prob", type=float, default=0.0,
                    help="probability that a payload segment is retransmitted (default 0)")
    ap.add_argument("--scenario", action="append", choices=list(ALL_SCENARIOS))
    a = ap.parse_args()
    for name, info in generate(a.out, a.volume, a.seed, a.port, a.scenario, a.retrans_prob).items():
        print(f"[*] {info['file']}: {info['packets']} packets  expected={info['expected_attack_types'] or '-'}")


if __name__ == "__main__":
    main()
