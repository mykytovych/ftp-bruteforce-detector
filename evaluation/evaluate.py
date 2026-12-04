"""Evaluate the detector against all labelled scenarios at several traffic volumes.

    python evaluation/evaluate.py --volumes 1000,10000,100000 --repeats 3

Unit of evaluation: scenario x attack type. For each of the 4 attack types in
each scenario the verdict is TP (expected & detected), FP (detected, not
expected), FN (expected, missed) or TN. Timing per dataset:
  tshark_s   tshark field extraction to a TSV file
  analyze_s  analyzer on the TSV (parsing + state machine + detectors)
  e2e_s      full pipeline streaming straight from the PCAP
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import sys
import tempfile
import time
from collections import Counter
from statistics import mean

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ftpbf.analyzer import analyze_file  # noqa: E402
from ftpbf.config import DetectionConfig  # noqa: E402
from ftpbf.sources import export_tsv  # noqa: E402
from tests.scenarios import ALL_SCENARIOS, ATTACK_TYPES, SCENARIO_SETS, build_background, build_scenario, write_pcap  # noqa: E402


def confusion(expected: set, detected: set) -> dict:
    c = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    for t in ATTACK_TYPES:
        key = ("T" if (t in expected) == (t in detected) else "F") + \
              ("P" if t in detected else "N")
        c[key] += 1
    return c


def metrics(c: dict) -> dict:
    tp, fp, fn = c["TP"], c["FP"], c["FN"]
    p = tp / (tp + fp) if tp + fp else 1.0  # no positive predictions -> no false alarms
    r = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return {"precision": p, "recall": r, "f1": f1}


def run_dataset(path: str, name: str, cfg: DetectionConfig, tmp: str, tshark: str = "tshark") -> dict:
    sc = ALL_SCENARIOS[name]
    tsv = os.path.join(tmp, "x.tsv")
    t = time.perf_counter()
    rows = export_tsv(path, tsv, cfg.ports, tshark)
    t_tshark = time.perf_counter() - t
    t = time.perf_counter()
    r = analyze_file(tsv, cfg, tsv=True)
    t_analyze = time.perf_counter() - t
    t = time.perf_counter()
    analyze_file(path, cfg, tshark=tshark)
    t_e2e = time.perf_counter() - t
    os.remove(tsv)
    detected = {d.attack_type.value for d in r.detections}
    return {
        "scenario": name, "hard": sc.hard, "expected": sorted(sc.expected), "detected": sorted(detected),
        "compromise_expected": sc.compromised, "compromise_detected": any(d.compromised for d in r.detections),
        "ftp_packets": rows, "tshark_s": t_tshark, "analyze_s": t_analyze, "e2e_s": t_e2e,
        **confusion(set(sc.expected), detected),
    }


def evaluate(volumes, repeats, cfg, keep=None, tshark: str = "tshark", scenarios=None,
             retrans_prob: float = 0.0) -> list[dict]:
    scenarios = scenarios or ALL_SCENARIOS
    details = []
    for vol in volumes:
        for seed in range(1, repeats + 1):
            work = keep or tempfile.mkdtemp(prefix="ftpbf-eval-")
            os.makedirs(work, exist_ok=True)
            bg = build_background(vol, seed, cfg.ports[0], retrans_prob)
            for name in scenarios:
                pkts = build_scenario(name, bg, seed, cfg.ports[0], retrans_prob)
                path = os.path.join(work, f"v{vol}_s{seed}_{name}.pcap")
                write_pcap(path, pkts)
                row = run_dataset(path, name, cfg, work, tshark)
                row.update(volume=vol, seed=seed, pcap_packets=len(pkts),
                           pcap_mb=os.path.getsize(path) / 1e6)
                details.append(row)
                if not keep:
                    os.remove(path)
                print(f"  vol={vol:<7} seed={seed} {name:<19} pkts={len(pkts):<7} "
                      f"detected={row['detected'] or '-'}  analyze={row['analyze_s']:.2f}s", flush=True)
            if not keep:
                shutil.rmtree(work, ignore_errors=True)
    return details


def summarise(details: list[dict]) -> list[dict]:
    """One row per volume x scenario set (basic / hard / all), plus the totals over all volumes."""
    out = []
    sets = {"basic": lambda r: not r["hard"], "hard": lambda r: r["hard"], "all": lambda r: True}
    for vol in [*sorted({d["volume"] for d in details}), "all"]:
        for set_name, pick in sets.items():
            rows = [d for d in details if (vol == "all" or d["volume"] == vol) and pick(d)]
            if not rows or (set_name == "all" and len({r["hard"] for r in rows}) < 2):
                continue  # "all" would only repeat the single non-empty set
            c = {k: sum(r[k] for r in rows) for k in ("TP", "FP", "FN", "TN")}
            ct = {"TP": 0, "FP": 0, "FN": 0}
            for r in rows:
                ct["TP"] += r["compromise_expected"] and r["compromise_detected"]
                ct["FN"] += r["compromise_expected"] and not r["compromise_detected"]
                ct["FP"] += (not r["compromise_expected"]) and r["compromise_detected"]
            out.append({
                "volume": vol, "set": set_name, "datasets": len(rows),
                "avg_pcap_packets": mean(r["pcap_packets"] for r in rows),
                "avg_ftp_packets": mean(r["ftp_packets"] for r in rows),
                **c, **metrics(c),
                "compromise_TP": ct["TP"], "compromise_FP": ct["FP"], "compromise_FN": ct["FN"],
                "avg_tshark_s": mean(r["tshark_s"] for r in rows),
                "avg_analyze_s": mean(r["analyze_s"] for r in rows),
                "avg_e2e_s": mean(r["e2e_s"] for r in rows),
                "pkts_per_s_analyze": sum(r["ftp_packets"] for r in rows)
                / max(sum(r["analyze_s"] for r in rows), 1e-9),
                "pkts_per_s_e2e": sum(r["pcap_packets"] for r in rows) / max(sum(r["e2e_s"] for r in rows), 1e-9),
            })
    return out


def table(summary: list[dict]) -> str:
    head = ("Обсяг", "Набір", "Датасетів", "Пакетів(сер.)", "TP", "FP", "FN", "TN", "Precision", "Recall", "F1",
            "Компрометація TP/FP/FN", "tshark,с", "Аналіз,с", "Повний цикл,с", "пак/с (повний)")
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for s in summary:
        lines.append("| " + " | ".join(map(str, (
            s["volume"], s["set"], s["datasets"], f"{s['avg_pcap_packets']:.0f}", s["TP"], s["FP"], s["FN"], s["TN"],
            f"{s['precision']:.3f}", f"{s['recall']:.3f}", f"{s['f1']:.3f}",
            f"{s['compromise_TP']}/{s['compromise_FP']}/{s['compromise_FN']}",
            f"{s['avg_tshark_s']:.2f}", f"{s['avg_analyze_s']:.2f}", f"{s['avg_e2e_s']:.2f}",
            f"{s['pkts_per_s_e2e']:.0f}"))) + " |")
    return "\n".join(lines)


def scenario_table(details: list[dict]) -> str:
    """Per scenario: expected vs. what was actually detected (all variants over all runs)."""
    lines = ["| Сценарій | Набір | Очікується | Виявлено (кількість запусків) | Збіг | Компрометація (очік./виявл.) |",
             "|---|---|---|---|---|---|"]
    for name in dict.fromkeys(d["scenario"] for d in details):
        rows = [d for d in details if d["scenario"] == name]
        ok = sum(d["expected"] == d["detected"] for d in rows)
        seen = Counter(", ".join(d["detected"]) or "—" for d in rows)
        comp = Counter(f"{'так' if d['compromise_expected'] else 'ні'}/"
                       f"{'так' if d['compromise_detected'] else 'ні'}" for d in rows)
        lines.append(f"| {name} | {'складний' if rows[0]['hard'] else 'базовий'} "
                     f"| {', '.join(rows[0]['expected']) or '—'} "
                     f"| {'; '.join(f'{k} ×{n}' for k, n in seen.most_common())} | {ok}/{len(rows)} "
                     f"| {'; '.join(f'{k} ×{n}' for k, n in comp.most_common())} |")
    return "\n".join(lines)


def save(out: str, details, summary, args) -> None:
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "evaluation.json"), "w", encoding="utf-8") as f:
        json.dump({"settings": vars(args), "summary": summary, "details": details}, f, indent=2, ensure_ascii=False)
    for fname, rows in (("evaluation_summary.csv", summary), ("evaluation_details.csv", details)):
        with open(os.path.join(out, fname), "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            for r in rows:
                w.writerow({k: (";".join(v) if isinstance(v, list) else v) for k, v in r.items()})
    with open(os.path.join(out, "evaluation.md"), "w", encoding="utf-8") as f:
        f.write("## Підсумкові метрики\n\n" + table(summary)
                + "\n\n## За сценаріями\n\n" + scenario_table(details) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--volumes", default="1000,10000,100000", help="comma-separated background packet counts")
    ap.add_argument("--repeats", type=int, default=3, help="datasets per volume (different seeds)")
    ap.add_argument("--out", default="results")
    ap.add_argument("--tshark", default="tshark", help="path to the tshark binary")
    ap.add_argument("--retrans-prob", type=float, default=0.0,
                    help="probability that a payload segment is retransmitted in the generated PCAPs")
    ap.add_argument("--keep-retransmissions", action="store_true",
                    help="analyse WITHOUT dropping TCP retransmissions (to measure what the filter fixes)")
    ap.add_argument("--set", choices=list(SCENARIO_SETS), default="all", dest="scenario_set",
                    help="scenario set: basic (original 7), hard (new, honest FP/FN) or all")
    ap.add_argument("--keep", metavar="DIR", help="keep generated PCAPs in DIR (default: delete)")
    args = ap.parse_args()
    cfg = DetectionConfig(dedup_retransmissions=not args.keep_retransmissions)
    scenarios = SCENARIO_SETS[args.scenario_set]
    volumes = [int(v) for v in args.volumes.split(",")]
    print(f"Оцінювання: обсяги={volumes}, повторів={args.repeats}, сценаріїв={len(scenarios)}")
    details = evaluate(volumes, args.repeats, cfg, args.keep, args.tshark, scenarios, args.retrans_prob)
    summary = summarise(details)
    save(args.out, details, summary, args)
    print("\n" + table(summary) + "\n\n" + scenario_table(details))
    print(f"\nРезультати збережено у {args.out}/ (evaluation.json, evaluation.md, *.csv)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
