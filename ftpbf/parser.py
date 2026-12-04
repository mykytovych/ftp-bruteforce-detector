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
    "tcp.seq_raw",  # last: TSV files exported before retransmission handling lack this column
)
_REQUIRED_COLUMNS = 9


def parse_row(cols: list[str], ports: Collection[int]) -> FtpEvent | None:
    """Return an event, or None for headers, empty payloads and foreign ports."""
    if len(cols) < _REQUIRED_COLUMNS or not cols[8]:
        return None
    try:
        ts = float(cols[0])
        sport, dport, stream = int(cols[5]), int(cols[6]), int(cols[7])
        data = bytes.fromhex(cols[8].replace(":", ""))
        seq = int(cols[9]) if len(cols) > 9 and cols[9] else None
    except ValueError:
        return None  # header line or malformed row
    src = cols[1] or cols[3]
    dst = cols[2] or cols[4]
    if dport in ports:
        return FtpEvent(ts, src, dst, dport, stream, "c2s", data, seq)
    if sport in ports:
        return FtpEvent(ts, dst, src, sport, stream, "s2c", data, seq)
    return None
