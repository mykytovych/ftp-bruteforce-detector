"""Write <run>.labels.json for every lab capture, from the attack windows recorded in the lab.

    python lab/make_labels.py lab/captures

The ground truth is known by construction: the attacker container has a fixed address and
scenario.sh records the start and end of the attack with the clock that stamps the capture.
Runs that contain no attack get an empty `attacks` list: any detection in them is a false alarm.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

# run name -> (attack type, intruder logged in successfully) or None for a run without attack
RUNS: dict[str, tuple[str, bool] | None] = {
    "hydra_miss": ("brute_force", False),
    "hydra_hit": ("brute_force", True),
    "medusa_miss": ("brute_force", False),
    "spray": ("password_spraying", False),
    "slow": ("low_and_slow", False),
    "mixed": ("brute_force", False),  # hydra_miss while three clients work normally
    "legit_office": None,
    "noisy_cron": None,
}
ATTACKER = "172.28.0.20"


def read_window(path: str) -> tuple[float, float]:
    marks = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            key, _, value = line.partition(" ")
            marks[key] = float(value)
    return marks["attack_start"], marks["attack_end"]


def build(run: str, directory: str, attacker: str) -> dict | None:
    if not os.path.exists(os.path.join(directory, f"{run}.pcap")):
        return None
    spec = RUNS[run]
    attacks = []
    if spec is not None:
        window = os.path.join(directory, f"{run}.window")
        if not os.path.exists(window):
            return None
        start, end = read_window(window)
        attacks.append({"type": spec[0], "sources": [attacker], "start": start, "end": end,
                        "compromised": spec[1]})
    return {"name": run, "ports": [21], "attacks": attacks}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("directory", help="lab capture directory (contains <run>.pcap and <run>.window)")
    ap.add_argument("--attacker", default=ATTACKER)
    args = ap.parse_args()
    written = 0
    for run in RUNS:
        labels = build(run, args.directory, args.attacker)
        if labels is None:
            continue
        with open(os.path.join(args.directory, f"{run}.labels.json"), "w", encoding="utf-8") as fh:
            json.dump(labels, fh, indent=2)
        written += 1
        print(f"{run}: {len(labels['attacks'])} attack(s) labelled")
    if not written:
        print("no captures found", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
