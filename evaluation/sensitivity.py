"""Threshold sensitivity analysis: how Precision/Recall change when ONE threshold is varied.

    python evaluation/sensitivity.py --volume 10000 --repeats 3

For every dataset tshark runs once; the parsed events are kept in memory and the
analyzer is re-run for each threshold value (all other thresholds stay at their
defaults). Unit of evaluation is the same as in evaluate.py: scenario x attack type.

Outputs (in --out): sensitivity.csv and sensitivity_{basic,hard,all}.png (PNG needs matplotlib).
The default values are NOT chosen from these curves; the sweep only shows how fragile
or robust each default is.
"""

from __future__ import annotations

import argparse
import csv
import os
import shutil
import sys
import tempfile
from dataclasses import replace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from evaluate import confusion, metrics  # noqa: E402

from ftpbf.analyzer import analyze_events  # noqa: E402
from ftpbf.config import DetectionConfig  # noqa: E402
from ftpbf.sources import export_tsv, iter_events  # noqa: E402
from tests.scenarios import ALL_SCENARIOS, SCENARIO_SETS, build_background, build_scenario, write_pcap  # noqa: E402

# Value grids per threshold. The default is added automatically if it is not listed.
GRIDS: dict[str, list[float]] = {
    "bf_min_failures": [3, 5, 8, 10, 15, 20, 30, 50],
    "bf_window": [10, 20, 30, 60, 120, 300, 600],
    "bf_min_unique_credentials": [1, 2, 3, 5, 8, 10],
    "spray_min_users": [3, 5, 8, 12, 20, 30],
    "spray_window": [120, 300, 600, 1200, 3600],
    "spray_max_attempts_per_user": [1, 2, 3, 5],
    "ls_min_failures": [6, 8, 10, 12, 16, 24, 36],
    "ls_window": [600, 1800, 3600, 7200, 10800],
    "ls_min_unique_credentials": [2, 4, 6, 8, 12, 16],
    "dist_min_sources": [2, 3, 4, 5, 8, 12, 20],
    "dist_min_failures_per_source": [1, 2, 3, 4],
    "dist_min_failures": [10, 15, 25, 40, 60],
    "dist_min_unique_credentials": [4, 6, 10, 15, 20],
    "dist_window": [120, 300, 600, 1200, 3600],
}
SETS = ("basic", "hard", "all")
COLORS = {"precision": "#257de0", "recall": "#f47230"}  # reference palette slots 1-2 (blue, orange)


def prepare(volume: int, repeats: int, scenarios: dict, ports, tshark: str):
    """tshark once per dataset -> [(scenario name, hard, events)]. PCAP/TSV files are deleted."""
    data = []
    work = tempfile.mkdtemp(prefix="ftpbf-sens-")
    try:
        for seed in range(1, repeats + 1):
            bg = build_background(volume, seed, ports[0])
            for name in scenarios:
                pcap, tsv = os.path.join(work, "x.pcap"), os.path.join(work, "x.tsv")
                write_pcap(pcap, build_scenario(name, bg, seed, ports[0]))
                export_tsv(pcap, tsv, ports, tshark)
                data.append((name, ALL_SCENARIOS[name].hard, list(iter_events(tsv, ports, tsv=True))))
                os.remove(pcap)
                os.remove(tsv)
            print(f"  datasets prepared: seed {seed}/{repeats}", flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return data


def evaluate_config(data, cfg: DetectionConfig) -> dict[str, dict]:
    """Aggregate confusion counts per scenario set for one configuration."""
    acc = {s: {"datasets": 0, "TP": 0, "FP": 0, "FN": 0, "TN": 0, "comp_FP": 0, "comp_FN": 0} for s in SETS}
    for name, hard, events in data:
        sc = ALL_SCENARIOS[name]
        r = analyze_events(events, cfg)
        detected = {d.attack_type.value for d in r.detections}
        comp = any(d.compromised for d in r.detections)
        c = confusion(set(sc.expected), detected)
        for s in ("hard" if hard else "basic", "all"):
            acc[s]["datasets"] += 1
            for k, v in c.items():
                acc[s][k] += v
            acc[s]["comp_FP"] += (not sc.compromised) and comp
            acc[s]["comp_FN"] += sc.compromised and not comp
    return acc


def sweep(data, params: list[str]) -> list[dict]:
    default = DetectionConfig()
    rows = []
    for param in params:
        dv = getattr(default, param)
        for value in sorted({*GRIDS[param], dv}):
            acc = evaluate_config(data, replace(default, **{param: value}))
            present = [s for s in SETS if acc[s]["datasets"]]
            if len(present) == 2:  # only one real set was run: "all" would just repeat it
                present.remove("all")
            for s in present:
                rows.append({"param": param, "value": value, "is_default": value == dv, "set": s,
                             **acc[s], **metrics(acc[s])})
        print(f"  {param}: {len(GRIDS[param])} values", flush=True)
    return rows


def save_csv(path: str, rows: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows({k: (round(v, 4) if isinstance(v, float) else v) for k, v in r.items()} for r in rows)


def plot(rows: list[dict], set_name: str, path: str, volume: int, repeats: int) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import NullFormatter, ScalarFormatter

    params = list(dict.fromkeys(r["param"] for r in rows))
    ncols = 4
    nrows = -(-len(params) // ncols)
    fig, axes = plt.subplots(nrows, ncols, figsize=(4.0 * ncols, 2.7 * nrows), squeeze=False,
                             sharey=True, constrained_layout=True)
    for ax in axes.flat[len(params):]:
        ax.set_visible(False)
    for ax, param in zip(axes.flat, params):
        pts = sorted((r for r in rows if r["param"] == param and r["set"] == set_name), key=lambda r: r["value"])
        xs = [r["value"] for r in pts]
        for key, marker, style in (("precision", "o", "-"), ("recall", "s", "--")):  # not colour-only
            ax.plot(xs, [r[key] for r in pts], style, marker=marker, ms=5, lw=1.6, color=COLORS[key],
                    label=key.capitalize(), markeredgecolor="white", markeredgewidth=0.8)
        d = next(r["value"] for r in pts if r["is_default"])
        ax.axvline(d, color="#666666", lw=1, ls=":")
        if min(xs) > 0 and max(xs) / min(xs) >= 20:
            ax.set_xscale("log")
        ax.set_xticks(xs)  # tick exactly at the tested values
        ax.xaxis.set_major_formatter(ScalarFormatter())
        ax.xaxis.set_minor_formatter(NullFormatter())
        ax.minorticks_off()
        ax.set_title(f"{param}  (default {d:g})", fontsize=8.5, color="#191919")
        ax.set_ylim(-0.03, 1.05)
        ax.grid(axis="y", color="#e5e5e5", lw=0.6)
        ax.tick_params(labelsize=7.5, colors="#666666")
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        for side in ("left", "bottom"):
            ax.spines[side].set_color("#cccccc")
    for ax in axes[:, 0]:
        ax.set_ylabel("score", fontsize=8, color="#666666")
    h, lb = axes[0, 0].get_legend_handles_labels()
    fig.legend(h, lb, loc="outside upper right", ncol=2, frameon=False, fontsize=9)
    fig.suptitle(f"Threshold sensitivity - {set_name} scenarios (volume {volume}, {repeats} seeds); "
                 "dotted line = default", fontsize=10, x=0.01, ha="left", color="#191919")
    fig.savefig(path, dpi=140, facecolor="white")
    plt.close(fig)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--volume", type=int, default=10_000, help="background packets per dataset")
    ap.add_argument("--repeats", type=int, default=3, help="seeds per scenario")
    ap.add_argument("--set", choices=list(SCENARIO_SETS), default="all", dest="scenario_set")
    ap.add_argument("--param", action="append", choices=list(GRIDS), help="only these thresholds (repeatable)")
    ap.add_argument("--out", default="results")
    ap.add_argument("--tshark", default="tshark", help="path to the tshark binary")
    ap.add_argument("--no-plot", action="store_true")
    args = ap.parse_args()

    cfg = DetectionConfig()
    scenarios = SCENARIO_SETS[args.scenario_set]
    print(f"Чутливість порогів: обсяг={args.volume}, повторів={args.repeats}, сценаріїв={len(scenarios)}")
    data = prepare(args.volume, args.repeats, scenarios, cfg.ports, args.tshark)
    rows = sweep(data, args.param or list(GRIDS))
    os.makedirs(args.out, exist_ok=True)
    save_csv(os.path.join(args.out, "sensitivity.csv"), rows)
    print(f"Збережено {os.path.join(args.out, 'sensitivity.csv')}")
    if not args.no_plot:
        try:
            for s in dict.fromkeys(r["set"] for r in rows):
                plot(rows, s, os.path.join(args.out, f"sensitivity_{s}.png"), args.volume, args.repeats)
            print(f"Графіки збережено у {args.out}/ (sensitivity_*.png)")
        except ImportError:
            print("matplotlib не встановлено: графіки пропущено (pip install -r requirements.txt)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
