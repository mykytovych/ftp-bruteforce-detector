"""Baselines for comparison with the full detector.

    python evaluation/baselines.py --volume 10000 --repeats 3
    python evaluation/baselines.py --legacy-python path\\to\\venv\\Scripts\\python.exe --timing-volumes 1000,10000

Detection quality (all methods see exactly the same parsed login attempts):
  full          the ftpbf detector (sliding windows + credential-diversity guards)
  naive_60s     alarm if one IP gets >= 10 failed logins (530) in 60 s - no diversity check
  naive_1h      alarm if one IP gets >= 12 failed logins in 1 h        - no diversity check
  naive_any     naive_60s or naive_1h
  legacy_total  logic of the first version (git history, before the rewrite): one IP with >= 5
                failed logins anywhere in the capture. Re-implemented here on the common parser;
                the real legacy script is only used for timing (--legacy-python).

The naive methods cannot name an attack type, so the comparison is binary per scenario:
"is there an attack in this capture?" (TP/FP/FN/TN over scenarios). Thresholds of the naive
methods deliberately equal the corresponding defaults of the full detector.

Timing (optional): the original pyshark script from git history vs. the current pipeline.
"""

from __future__ import annotations

import argparse
import csv
import os
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from collections.abc import Callable

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from evaluate import metrics  # noqa: E402
from sensitivity import prepare  # noqa: E402

from ftpbf.analyzer import analyze_events, analyze_file, extract_attempts  # noqa: E402
from ftpbf.config import DetectionConfig  # noqa: E402
from ftpbf.dedup import RetransmissionFilter  # noqa: E402
from ftpbf.hashing import PasswordHasher  # noqa: E402
from ftpbf.models import LoginAttempt  # noqa: E402
from ftpbf.sources import resolve_tshark  # noqa: E402
from tests.scenarios import ALL_SCENARIOS, SCENARIO_SETS, build_background, build_scenario, write_pcap  # noqa: E402

LEGACY_COMMIT = "92c70f3"  # last commit with the pyshark script (before the rewrite)


# ----------------------------------------------------------------- baselines
def naive_sources(attempts: list[LoginAttempt], n: int, window: float) -> set[str]:
    """IPs with >= n failed logins inside any `window` seconds. No credential-diversity check."""
    by_ip: dict[str, list[float]] = defaultdict(list)
    for a in attempts:
        if not a.success:
            by_ip[a.client_ip].append(a.ts)
    out = set()
    for ip, ts in by_ip.items():
        ts.sort()
        if any(ts[i + n - 1] - ts[i] <= window for i in range(len(ts) - n + 1)):
            out.add(ip)
    return out


def legacy_sources(attempts: list[LoginAttempt], threshold: int = 5) -> set[str]:
    """First version: failed logins per IP over the whole capture, no time window."""
    return {ip for ip, n in Counter(a.client_ip for a in attempts if not a.success).items() if n >= threshold}


METHODS: dict[str, Callable[[list[LoginAttempt]], set[str]]] = {
    "naive_60s": lambda a: naive_sources(a, 10, 60.0),
    "naive_1h": lambda a: naive_sources(a, 12, 3600.0),
    "naive_any": lambda a: naive_sources(a, 10, 60.0) | naive_sources(a, 12, 3600.0),
    "legacy_total": legacy_sources,
}
ALL_METHODS = ("full", *METHODS)


def verdicts(data, cfg: DetectionConfig) -> list[dict]:
    """Per dataset: did each method raise an alarm?"""
    out = []
    for name, hard, events in data:
        attempts, _, _, _ = extract_attempts(events, PasswordHasher(length=cfg.hash_length),
                                          RetransmissionFilter() if cfg.dedup_retransmissions else None)
        alarms = {"full": bool(analyze_events(events, cfg).detections)}
        alarms.update({m: bool(f(attempts)) for m, f in METHODS.items()})
        out.append({"scenario": name, "hard": hard, "attack": bool(ALL_SCENARIOS[name].expected), **alarms})
    return out


def confusion_by_method(rows: list[dict]) -> dict[str, dict]:
    res = {}
    for m in ALL_METHODS:
        c = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
        for r in rows:
            c[("T" if r["attack"] == r[m] else "F") + ("P" if r[m] else "N")] += 1
        res[m] = {**c, **metrics(c)}
    return res


def summary_rows(verd: list[dict]) -> list[dict]:
    out = []
    sets = {"basic": [r for r in verd if not r["hard"]], "hard": [r for r in verd if r["hard"]], "all": verd}
    for set_name, rows in sets.items():
        if not rows or (set_name == "all" and (not sets["basic"] or not sets["hard"])):
            continue
        for m, c in confusion_by_method(rows).items():
            out.append({"set": set_name, "method": m, "datasets": len(rows), **c})
    return out


def summary_table(rows: list[dict]) -> str:
    head = ("Набір", "Метод", "Датасетів", "TP", "FP", "FN", "TN", "Precision", "Recall", "F1")
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for r in rows:
        lines.append(f"| {r['set']} | {r['method']} | {r['datasets']} | {r['TP']} | {r['FP']} | {r['FN']} | "
                     f"{r['TN']} | {r['precision']:.3f} | {r['recall']:.3f} | {r['f1']:.3f} |")
    return "\n".join(lines)


def scenario_matrix(verd: list[dict]) -> str:
    """Per scenario: in how many runs each method raised an alarm (expected attack: yes/no)."""
    lines = ["| Сценарій | Атака є | " + " | ".join(ALL_METHODS) + " |", "|" + "---|" * (2 + len(ALL_METHODS))]
    for name in dict.fromkeys(r["scenario"] for r in verd):
        rows = [r for r in verd if r["scenario"] == name]
        cells = [f"{sum(r[m] for r in rows)}/{len(rows)}" for m in ALL_METHODS]
        lines.append(f"| {name} | {'так' if rows[0]['attack'] else 'ні'} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


# -------------------------------------------------------------------- timing
def legacy_script(tmp: str) -> str:
    code = subprocess.run(["git", "-C", ROOT, "show", f"{LEGACY_COMMIT}:main.py"], capture_output=True,
                          check=True).stdout
    path = os.path.join(tmp, "legacy_main.py")
    with open(path, "wb") as fh:
        fh.write(code)
    return path


def timing(volumes: list[int], seed: int, python: str, tshark: str, timeout: float) -> list[dict]:
    rows = []
    with tempfile.TemporaryDirectory(prefix="ftpbf-legacy-") as tmp:
        script = legacy_script(tmp)
        for vol in volumes:
            pcap = os.path.join(tmp, "x.pcap")
            pkts = build_scenario("bruteforce_success", build_background(vol, seed), seed)
            write_pcap(pcap, pkts)
            t = time.perf_counter()
            analyze_file(pcap, tshark=tshark)
            cur = time.perf_counter() - t
            t = time.perf_counter()
            try:
                p = subprocess.run([python, script, "-f", pcap], capture_output=True, text=True, timeout=timeout,
                                   encoding="utf-8", errors="replace", env={**os.environ, "PYTHONUTF8": "1"})
                old = time.perf_counter() - t
                found = len(re.findall(r"BRUTE-FORCE DETECTED", p.stdout))
                ok = p.returncode == 0
            except subprocess.TimeoutExpired:
                old, found, ok = float("nan"), 0, False
            os.remove(pcap)
            rows.append({"volume": vol, "pcap_packets": len(pkts), "legacy_pyshark_s": old, "current_s": cur,
                         "speedup": old / cur if ok else float("nan"), "legacy_ok": ok, "legacy_alarms": found})
            print(f"  timing vol={vol}: legacy={old:.1f}s current={cur:.2f}s", flush=True)
    return rows


def timing_table(rows: list[dict]) -> str:
    head = ("Обсяг", "Пакетів", "pyshark (стара версія), с", "Поточна версія, с", "Прискорення")
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for r in rows:
        lines.append(f"| {r['volume']} | {r['pcap_packets']} | {r['legacy_pyshark_s']:.2f} | {r['current_s']:.2f} | "
                     f"×{r['speedup']:.0f} |")
    return "\n".join(lines)


def write_csv(path: str, rows: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows({k: (round(v, 4) if isinstance(v, float) else v) for k, v in r.items()} for r in rows)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--volume", type=int, default=10_000)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--set", choices=list(SCENARIO_SETS), default="all", dest="scenario_set")
    ap.add_argument("--out", default="results")
    ap.add_argument("--tshark", default="tshark", help="path to the tshark binary")
    ap.add_argument("--legacy-python", help="python.exe of a venv with pyshark==0.6 -> also time the old script")
    ap.add_argument("--timing-volumes", default="1000,10000")
    ap.add_argument("--legacy-timeout", type=float, default=1800)
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    cfg = DetectionConfig()
    print(f"Базові лінії: обсяг={args.volume}, повторів={args.repeats}")
    data = prepare(args.volume, args.repeats, SCENARIO_SETS[args.scenario_set], cfg.ports, args.tshark)
    verd = verdicts(data, cfg)
    rows = summary_rows(verd)
    write_csv(os.path.join(args.out, "baselines.csv"), rows)
    text = ("## Порівняння з базовими лініями (бінарно: чи є атака у захопленні)\n\n" + summary_table(rows)
            + "\n\n## Спрацьовування за сценаріями (запусків з тривогою / усього)\n\n" + scenario_matrix(verd) + "\n")
    if args.legacy_python:
        if resolve_tshark(args.tshark) is None:
            print("tshark не знайдено: вимірювання часу пропущено")
        else:
            trows = timing([int(v) for v in args.timing_volumes.split(",")], 1, args.legacy_python, args.tshark,
                           args.legacy_timeout)
            write_csv(os.path.join(args.out, "baselines_timing.csv"), trows)
            text += "\n## Час: стара версія (pyshark) проти поточної\n\n" + timing_table(trows) + "\n"
    with open(os.path.join(args.out, "baselines.md"), "w", encoding="utf-8") as f:
        f.write(text)
    print("\n" + text)
    print(f"Результати збережено у {args.out}/ (baselines.md, baselines.csv)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
