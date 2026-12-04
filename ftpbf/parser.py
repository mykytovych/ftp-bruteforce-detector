"""tshark field row -> FtpEvent."""

from __future__ import annotations

from collections.abc import Collection

from .models import FtpEvent

# Column order shared by the tshark invocation and exported TSV files.
FIELDS = (
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.stream",
    "tcp.payload",
)


def parse_row(cols: list[str], ports: Collection[int]) -> FtpEvent | None:
    """Return an event, or None for headers, empty payloads and foreign ports."""
    if len(cols) < len(FIELDS) or not cols[8]:
        return None
    try:
        ts = float(cols[0])
        sport, dport, stream = int(cols[5]), int(cols[6]), int(cols[7])
        data = bytes.fromhex(cols[8].replace(":", ""))
    except ValueError:
        return None  # header line or malformed row
    src = cols[1] or cols[3]
    dst = cols[2] or cols[4]
    if dport in ports:
        return FtpEvent(ts, src, dst, dport, stream, "c2s", data)
    if sport in ports:
        return FtpEvent(ts, dst, src, sport, stream, "s2c", data)
    return None
