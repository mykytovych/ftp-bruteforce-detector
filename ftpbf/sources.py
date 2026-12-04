"""Packet sources: live tshark field streaming or a pre-exported TSV file."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from collections.abc import Collection, Iterator

from .models import FtpEvent
from .parser import FIELDS, parse_row


class TsharkError(RuntimeError):
    pass


def display_filter(ports: Collection[int]) -> str:
    return "tcp.len > 0 && (" + " || ".join(f"tcp.port == {p}" for p in ports) + ")"


def tshark_command(pcap: str, ports: Collection[int], tshark: str = "tshark") -> list[str]:
    cmd = [
        tshark, "-r", pcap, "-n",
        # per-segment payloads: no reassembly needed and much faster
        "-o", "tcp.desegment_tcp_streams:FALSE",
        "-Y", display_filter(ports),
        "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f",
    ]
    for f in FIELDS:
        cmd += ["-e", f]
    return cmd


def iter_tshark_rows(pcap: str, ports: Collection[int], tshark: str = "tshark") -> Iterator[list[str]]:
    """Stream tshark's field output line by line (no intermediate file)."""
    if shutil.which(tshark) is None:
        raise TsharkError(f"'{tshark}' not found. Install Wireshark/tshark or use --tsv.")
    with tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(
            tshark_command(pcap, ports, tshark),
            stdout=subprocess.PIPE, stderr=err,
            text=True, encoding="utf-8", errors="replace", bufsize=1 << 20,
        )
        completed = False
        try:
            for line in proc.stdout:
                yield line.rstrip("\r\n").split("\t")
            completed = True
        finally:
            if not completed:
                proc.kill()
            proc.stdout.close()
            rc = proc.wait()
        if rc != 0:
            err.seek(0)
            msg = err.read().decode("utf-8", "replace").strip()
            raise TsharkError(f"tshark exited with code {rc}: {msg}")


def iter_tsv_rows(path: str) -> Iterator[list[str]]:
    fh = sys.stdin if path == "-" else open(path, encoding="utf-8", errors="replace")
    try:
        for line in fh:
            yield line.rstrip("\r\n").split("\t")
    finally:
        if fh is not sys.stdin:
            fh.close()


def export_tsv(pcap: str, out_path: str, ports: Collection[int], tshark: str = "tshark") -> int:
    """Run tshark once and save its output; returns the number of rows."""
    n = 0
    with open(out_path, "w", encoding="utf-8") as out:
        for cols in iter_tshark_rows(pcap, ports, tshark):
            out.write("\t".join(cols) + "\n")
            n += 1
    return n


def iter_events(path: str, ports: Collection[int], tsv: bool = False, tshark: str = "tshark") -> Iterator[FtpEvent]:
    rows = iter_tsv_rows(path) if tsv else iter_tshark_rows(path, ports, tshark)
    for cols in rows:
        ev = parse_row(cols, ports)
        if ev is not None:
            yield ev
