"""Command-line interface."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .analyzer import analyze_file
from .config import DetectionConfig
from .report import render_console, render_json, save_json
from .sources import TsharkError, export_tsv


def _ports(value: str) -> list[int]:
    try:
        return [int(p) for p in value.split(",") if p.strip()]
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid port list: {value!r}") from exc


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ftpbf", description="FTP brute-force detector (tshark based)")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("-f", "--file", help="PCAP/PCAPNG file (analysed through tshark)")
    src.add_argument("--tsv", help="pre-exported tshark TSV file ('-' = stdin)")
    p.add_argument("--port", action="append", type=_ports, metavar="PORT[,PORT]",
                   help="FTP control port(s); repeatable (default: 21)")
    p.add_argument("-o", "--output", help="save the JSON report to this file")
    p.add_argument("--json", action="store_true", help="print JSON to stdout instead of the console report")
    p.add_argument("--config", help="JSON file overriding detection thresholds")
    p.add_argument("--tshark", default="tshark", help="path to the tshark binary")
    p.add_argument("--keep-retransmissions", action="store_true",
                   help="do not drop TCP retransmitted segments (default: drop them)")
    p.add_argument("--export-tsv", metavar="PATH",
                   help="only run tshark and save the extracted fields to PATH, then exit")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = DetectionConfig.from_file(args.config) if args.config else DetectionConfig()
        if args.keep_retransmissions:
            cfg.dedup_retransmissions = False
        if args.port:
            cfg.ports = tuple(p for group in args.port for p in group)

        if args.export_tsv:
            if not args.file:
                print("--export-tsv requires -f/--file", file=sys.stderr)
                return 1
            n = export_tsv(args.file, args.export_tsv, cfg.ports, args.tshark)
            print(f"Збережено {n} рядків у {args.export_tsv}")
            return 0

        result = analyze_file(args.file or args.tsv, cfg, tsv=bool(args.tsv), tshark=args.tshark)
    except (TsharkError, OSError, ValueError) as exc:
        print(f"Помилка: {exc}", file=sys.stderr)
        return 1

    print(render_json(result) if args.json else render_console(result))
    if args.output:
        save_json(result, args.output)
        if not args.json:
            print(f"\nJSON-звіт збережено: {args.output}")
    return 0
