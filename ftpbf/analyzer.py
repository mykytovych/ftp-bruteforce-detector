"""Pipeline: events -> sessions -> detectors -> post-compromise -> result."""

from __future__ import annotations

import time
from collections.abc import Iterable

from .config import DetectionConfig
from .dedup import RetransmissionFilter
from .detectors import assign_severity, run_detectors
from .hashing import PasswordHasher
from .models import AnalysisResult, CommandEvent, FtpEvent, LoginAttempt
from .postcompromise import attach_compromise
from .sessions import SessionTracker
from .sources import iter_events


def extract_attempts(events: Iterable[FtpEvent], hasher: PasswordHasher,
                     dedup: RetransmissionFilter | None = None
                     ) -> tuple[list[LoginAttempt], list[CommandEvent], SessionTracker, int]:
    """Run the per-stream state machine; returns (attempts, commands, tracker, number of events).

    With `dedup`, TCP retransmitted bytes are removed before the state machine sees them.
    """
    tracker = SessionTracker(hasher)
    attempts: list[LoginAttempt] = []
    commands: list[CommandEvent] = []
    n_events = 0
    for ev in events:
        n_events += 1
        if dedup is not None:
            ev = dedup.filter(ev)
            if ev is None:
                continue
        for item in tracker.feed(ev):
            (commands if isinstance(item, CommandEvent) else attempts).append(item)
    return attempts, commands, tracker, n_events


def analyze_events(events: Iterable[FtpEvent], cfg: DetectionConfig | None = None,
                   hasher: PasswordHasher | None = None, meta: dict | None = None) -> AnalysisResult:
    cfg = cfg or DetectionConfig()
    hasher = hasher or PasswordHasher(length=cfg.hash_length)
    t0 = time.perf_counter()
    dedup = RetransmissionFilter() if cfg.dedup_retransmissions else None
    attempts, commands, tracker, n_events = extract_attempts(events, hasher, dedup)

    detections, suppressed = run_detectors(attempts, cfg)
    attach_compromise(detections, attempts, commands, cfg)
    for d in detections:
        d.severity = assign_severity(d)

    failed = sum(1 for a in attempts if not a.success)
    stats = {
        "ftp_events": n_events,
        "tcp_streams": tracker.stream_count,
        "login_attempts": len(attempts),
        "failed_logins": failed,
        "successful_logins": len(attempts) - failed,
        "retransmissions_dropped": dedup.dropped + dedup.trimmed if dedup else None,
        "retransmitted_bytes": dedup.dropped_bytes if dedup else None,
        "analysis_time_s": round(time.perf_counter() - t0, 4),
    }
    return AnalysisResult(detections, suppressed, stats, meta or {})


def analyze_file(path: str, cfg: DetectionConfig | None = None, tsv: bool = False,
                 tshark: str = "tshark", hasher: PasswordHasher | None = None) -> AnalysisResult:
    cfg = cfg or DetectionConfig()
    meta = {"file": path, "format": "tsv" if tsv else "pcap", "ports": list(cfg.ports)}
    return analyze_events(iter_events(path, cfg.ports, tsv, tshark), cfg, hasher, meta)
