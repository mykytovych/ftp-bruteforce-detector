"""Packet sources: live tshark field streaming or a pre-exported TSV file."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Collection, Iterator

from .models import FtpEvent
from .parser import FIELDS, parse_row


class TsharkError(RuntimeError):
    pass


_WINDOWS_TSHARK = (
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
)


def resolve_tshark(tshark: str = "tshark") -> str | None:
    """Find the tshark executable, or return None.

    An explicit path or name is honoured as is. The default name "tshark" is
    looked up in PATH, then in the FTPBF_TSHARK environment variable, then in
    the standard Wireshark install folders on Windows (the installer does not
    add them to PATH).
    """
    found = shutil.which(tshark)
    if found or tshark != "tshark":
        return found
    env = os.environ.get("FTPBF_TSHARK")
    if env and shutil.which(env):
        return shutil.which(env)
    return next((p for p in _WINDOWS_TSHARK if os.path.isfile(p)), None)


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
    exe = resolve_tshark(tshark)
    if exe is None:
        raise TsharkError(f"'{tshark}' not found. Install Wireshark/tshark, pass --tshark PATH, "
                          "set FTPBF_TSHARK or use --tsv.")
    with tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(
            tshark_command(pcap, ports, exe),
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
    fh = sys.stdin if path == "-" else open(path, encoding="utf-8-sig", errors="replace")  # -sig: PowerShell adds a BOM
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
