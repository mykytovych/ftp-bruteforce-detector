"""Score the detector on a real capture that comes with a ground-truth label file.

    python evaluation/real.py -f lab/captures/hydra_fast.pcap --labels lab/captures/hydra_fast.labels.json
    python evaluation/real.py --tsv fields.tsv --labels labels.json --out results/real

Label file (JSON). Times are epoch seconds or ISO 8601 strings (with offset or "Z"):

    {
      "name": "hydra_fast",
      "ports": [21],
      "attacks": [
        {"type": "brute_force", "sources": ["172.28.0.20"],
         "start": "2026-12-05T10:00:03Z", "end": "2026-12-05T10:00:41Z", "compromised": false}
      ]
    }

"compromised": null means "unknown" (not scored); "note" is free text.
Matching rule: a detection belongs to a labelled attack when it shares a source IP with it and
its time span touches [start - slack, end + slack]. A detection that belongs to no attack is a
false alarm (anything not listed as an attack is legitimate by definition). Reported per attack:
detected?, correct type?, compromise right?; overall: recall, detection precision, type accuracy.
Thresholds are never tuned from these results.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ftpbf.analyzer import analyze_file  # noqa: E402
from ftpbf.config import DetectionConfig  # noqa: E402
from ftpbf.models import AnalysisResult, iso  # noqa: E402

ATTACK_TYPES = ("brute_force", "password_spraying", "low_and_slow", "distributed")


def parse_time(value) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def load_labels(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    attacks = []
    for i, a in enumerate(data.get("attacks", [])):
        if a.get("type") not in ATTACK_TYPES:
            raise ValueError(f"attack #{i}: 'type' must be one of {', '.join(ATTACK_TYPES)}")
        if not a.get("sources"):
            raise ValueError(f"attack #{i}: 'sources' is required")
        start, end = parse_time(a["start"]), parse_time(a["end"])
        if end < start:
            raise ValueError(f"attack #{i}: 'end' is before 'start'")
        attacks.append({"type": a["type"], "sources": list(a["sources"]), "start": start, "end": end,
                        "compromised": None if a.get("compromised", False) is None
                        else bool(a.get("compromised", False)),
                        "note": a.get("note", "")})
    return {"name": data.get("name", os.path.basename(path)), "ports": data.get("ports"), "attacks": attacks}


def _belongs(det, attack: dict, slack: float) -> bool:
    return (bool(set(det.sources) & set(attack["sources"]))
            and det.end_ts >= attack["start"] - slack and det.start_ts <= attack["end"] + slack)


def evaluate_labels(result: AnalysisResult, labels: dict, slack: float = 60.0) -> dict:
    attacks_out = []
    matched_ids: set[int] = set()
    for a in labels["attacks"]:
        hits = [d for d in result.detections if _belongs(d, a, slack)]
        matched_ids.update(id(d) for d in hits)
        found_types = sorted({d.attack_type.value for d in hits})
        attacks_out.append({
            "type": a["type"], "sources": a["sources"], "start": iso(a["start"]), "end": iso(a["end"]),
            "detected": bool(hits), "detected_types": found_types, "type_correct": a["type"] in found_types,
            "compromise_expected": a["compromised"],  # None = unknown, not scored
            "compromise_detected": any(d.compromised for d in hits),
            "failed_attempts_in_detections": sum(d.failed_attempts for d in hits),
        })
    false_alarms = [{
        "type": d.attack_type.value, "sources": d.sources, "start": iso(d.start_ts), "end": iso(d.end_ts),
        "failed_attempts": d.failed_attempts,
    } for d in result.detections if id(d) not in matched_ids]
    attack_sources = {s for a in labels["attacks"] for s in a["sources"]}
    ignored_attackers = [{"source": s.client_ip, "reason": s.reason, "failed_attempts": s.failed_attempts}
                         for s in result.suppressed if s.client_ip in attack_sources]
    n = len(attacks_out)
    n_det = len(result.detections)
    return {
        "name": labels["name"], "slack_s": slack, "attacks": attacks_out, "false_alarms": false_alarms,
        "suppressed_attack_sources": ignored_attackers,
        "summary": {
            "attacks_labelled": n,
            "attacks_detected": sum(a["detected"] for a in attacks_out),
            "type_correct": sum(a["type_correct"] for a in attacks_out),
            "compromise_correct": sum(a["compromise_expected"] == a["compromise_detected"]
                                      for a in attacks_out if a["compromise_expected"] is not None),
            "compromise_scored": sum(a["compromise_expected"] is not None for a in attacks_out),
            "detections": n_det,
            "false_alarms": len(false_alarms),
            "recall": (sum(a["detected"] for a in attacks_out) / n) if n else None,
            "detection_precision": ((n_det - len(false_alarms)) / n_det) if n_det else None,
        },
    }


def _yn(v) -> str:
    return "?" if v is None else "так" if v else "ні"


def render(rep: dict) -> str:
    s = rep["summary"]
    pct = lambda v: "—" if v is None else f"{v:.3f}"  # noqa: E731
    lines = [f"## {rep['name']}", "",
             f"Розмічених атак: {s['attacks_labelled']}; виявлено: {s['attacks_detected']}; "
             f"правильний тип: {s['type_correct']}; "
             f"компрометація вірна: {s['compromise_correct']} з {s['compromise_scored']} оцінених",
             f"Спрацьовувань: {s['detections']}; хибних: {s['false_alarms']}; "
             f"Recall: {pct(s['recall'])}; Precision (за спрацьовуваннями): {pct(s['detection_precision'])}", ""]
    if rep["attacks"]:
        lines += ["| Атака | Джерела | Виявлено | Тип виявленого | Тип вірний | Компрометація (очік./виявл.) |",
                  "|---|---|---|---|---|---|"]
        for a in rep["attacks"]:
            lines.append(f"| {a['type']} | {', '.join(a['sources'][:3])}{'…' if len(a['sources']) > 3 else ''} "
                         f"| {'так' if a['detected'] else 'НІ'} | {', '.join(a['detected_types']) or '—'} "
                         f"| {'так' if a['type_correct'] else 'ні'} "
                         f"| {_yn(a['compromise_expected'])}/"
                         f"{'так' if a['compromise_detected'] else 'ні'} |")
        lines.append("")
    for f in rep["false_alarms"]:
        lines.append(f"- ХИБНЕ СПРАЦЮВАННЯ: {f['type']} від {', '.join(f['sources'][:3])} "
                     f"({f['start']} – {f['end']}, невдач: {f['failed_attempts']})")
    for f in rep["suppressed_attack_sources"]:
        lines.append(f"- Джерело атаки проігноровано: {f['source']} ({f['reason']}, невдач: {f['failed_attempts']})")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("-f", "--file", help="PCAP/PCAPNG file")
    src.add_argument("--tsv", help="pre-exported tshark TSV file")
    ap.add_argument("--labels", required=True, help="ground-truth JSON")
    ap.add_argument("--slack", type=float, default=60.0, help="seconds of tolerance around the attack window")
    ap.add_argument("--port", action="append", type=int,
                    help="FTP control port (repeatable; default: from labels or 21)")
    ap.add_argument("--config", help="JSON file overriding detection thresholds")
    ap.add_argument("--tshark", default="tshark", help="path to the tshark binary")
    ap.add_argument("--keep-retransmissions", action="store_true")
    ap.add_argument("--out", help="directory for <name>.json and <name>.md")
    args = ap.parse_args()

    labels = load_labels(args.labels)
    cfg = DetectionConfig.from_file(args.config) if args.config else DetectionConfig()
    ports = args.port or labels["ports"]
    if ports:
        cfg.ports = tuple(int(p) for p in ports)
    cfg.dedup_retransmissions = not args.keep_retransmissions
    result = analyze_file(args.file or args.tsv, cfg, tsv=bool(args.tsv), tshark=args.tshark)
    rep = evaluate_labels(result, labels, args.slack)
    text = render(rep)
    print(text)
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        base = os.path.join(args.out, rep["name"])
        with open(base + ".json", "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=2, ensure_ascii=False)
        with open(base + ".md", "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
