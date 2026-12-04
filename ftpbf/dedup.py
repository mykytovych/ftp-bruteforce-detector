"""TCP retransmission filter.

A retransmitted segment carries bytes that were already seen. Fed to the FTP state
machine twice, a repeated `USER`/`PASS` leaves a ghost entry in the pending queue (the
next reply is then matched to a stale user/hash/time), and a repeated `530` can create a
phantom failed attempt when the next attempt is already queued.

Per (tcp stream, direction) the filter keeps the merged byte ranges already seen, using
the raw TCP sequence number, and passes on only bytes that are new:

* a segment fully inside seen ranges (exact retransmission, keep-alive probe) is dropped;
* a segment that partly overlaps seen ranges is trimmed to its new bytes;
* a segment that is merely late (out of order) is *not* a retransmission and is kept.

Sequence numbers are compared modulo 2**32 relative to the first segment of the
direction, so wrap-around is harmless. Events without a sequence number (TSV files
exported by older versions) pass through unchanged. Lost packets are not recovered: a gap
in the capture stays a gap. At most `_MAX_RANGES` disjoint ranges are kept per direction,
the oldest are forgotten first (only matters for captures with massive loss).
"""

from __future__ import annotations

from dataclasses import replace

from .models import FtpEvent

_MAX_RANGES = 256
_MOD = 1 << 32


class _Direction:
    __slots__ = ("base", "ranges")

    def __init__(self, base: int) -> None:
        self.base = base
        self.ranges: list[list[int]] = []  # sorted, disjoint, non-touching [start, end)


class RetransmissionFilter:
    def __init__(self) -> None:
        self._dirs: dict[tuple[int, str], _Direction] = {}
        self.dropped = 0        # segments dropped completely
        self.trimmed = 0        # segments that partly overlapped and were shortened
        self.dropped_bytes = 0  # payload bytes discarded in total

    def filter(self, ev: FtpEvent) -> FtpEvent | None:
        if ev.seq is None:
            return ev
        key = (ev.stream, ev.direction)
        d = self._dirs.get(key)
        if d is None:
            d = self._dirs[key] = _Direction(ev.seq)
        start = ((ev.seq - d.base + _MOD // 2) % _MOD) - _MOD // 2  # signed offset from the base
        end = start + len(ev.data)
        rs = d.ranges

        if not rs or start >= rs[-1][1]:  # in order (the overwhelmingly common case)
            if rs and start == rs[-1][1]:
                rs[-1][1] = end
            else:
                rs.append([start, end])
                if len(rs) > _MAX_RANGES:
                    del rs[0]
            return ev

        new = self._uncovered(rs, start, end)
        self._add(rs, start, end)
        if len(rs) > _MAX_RANGES:
            del rs[0]
        if not new:
            self.dropped += 1
            self.dropped_bytes += len(ev.data)
            return None
        if new == [(start, end)]:
            return ev  # late but entirely new (reordering)
        data = b"".join(ev.data[a - start:b - start] for a, b in new)
        self.trimmed += 1
        self.dropped_bytes += len(ev.data) - len(data)
        return replace(ev, data=data, seq=(d.base + new[0][0]) % _MOD)

    @staticmethod
    def _uncovered(rs: list[list[int]], start: int, end: int) -> list[tuple[int, int]]:
        out: list[tuple[int, int]] = []
        cur = start
        for a, b in rs:
            if b <= cur:
                continue
            if a >= end:
                break
            if a > cur:
                out.append((cur, a))
            cur = max(cur, b)
            if cur >= end:
                break
        if cur < end:
            out.append((cur, end))
        return out

    @staticmethod
    def _add(rs: list[list[int]], start: int, end: int) -> None:
        merged: list[list[int]] = []
        placed = False
        for a, b in rs:
            if b < start:
                merged.append([a, b])
            elif a > end:
                if not placed:
                    merged.append([start, end])
                    placed = True
                merged.append([a, b])
            else:  # overlaps or touches: absorb
                start, end = min(start, a), max(end, b)
        if not placed:
            merged.append([start, end])
        rs[:] = merged
