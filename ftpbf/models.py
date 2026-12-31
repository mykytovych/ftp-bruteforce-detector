"""Plain data structures shared by all modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from .wireshark import display_filters


class AttackType(str, Enum):
    BRUTE_FORCE = "brute_force"
    PASSWORD_SPRAYING = "password_spraying"
    LOW_AND_SLOW = "low_and_slow"
    DISTRIBUTED = "distributed"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(slots=True)
class FtpEvent:
    """One TCP segment with payload on the FTP control channel."""

    ts: float
    client_ip: str
    server_ip: str
    server_port: int
    stream: int
    direction: str  # "c2s" (client -> server) or "s2c"
    data: bytes
    seq: int | None = None  # raw TCP sequence number of data[0]; None for TSV files without it


@dataclass(slots=True)
class LoginAttempt:
    """One USER/PASS exchange resolved by a 230/530 reply.

    The password is never kept: only a truncated salted SHA-256 digest.
    """

    id: int
    ts: float
    client_ip: str
    server_ip: str
    server_port: int
    stream: int
    username: str
    pw_hash: str
    success: bool
    code: int


@dataclass(slots=True)
class CommandEvent:
    """A file-related FTP command issued inside an authenticated session."""

    ts: float
    stream: int
    attempt_id: int
    verb: str


@dataclass
class Compromise:
    successful_logins: list[dict[str, Any]] = field(default_factory=list)
    post_compromise_commands: int = 0
    commands_by_type: dict[str, int] = field(default_factory=dict)
    last_success_ts: float | None = None  # epoch of the latest 230 (it can come after the attack ended)


@dataclass
class Detection:
    attack_type: AttackType
    server_ip: str
    server_port: int
    sources: list[str]
    start_ts: float
    end_ts: float
    failed_attempts: int
    attempts_per_sec: float
    median_gap_s: float
    tcp_streams: int
    unique_users: int
    unique_password_hashes: int
    targeted_users: list[str]
    top_password_hashes: list[tuple[str, int]]
    severity: Severity = Severity.MEDIUM
    compromise: Compromise | None = None

    @property
    def compromised(self) -> bool:
        return self.compromise is not None and bool(self.compromise.successful_logins)

    @property
    def duration_s(self) -> float:
        return self.end_ts - self.start_ts

    def wireshark_filters(self) -> dict[str, str]:
        """Display filters for this attack; the window reaches the successful login, if any."""
        end = self.end_ts
        if self.compromise is not None and self.compromise.last_success_ts is not None:
            end = max(end, self.compromise.last_success_ts)
        return display_filters(self.sources, self.server_ip, self.server_port, self.start_ts, end)

    def to_dict(self) -> dict[str, Any]:
        comp = self.compromise or Compromise()
        return {
            "attack_type": self.attack_type.value,
            "severity": self.severity.value,
            "server_ip": self.server_ip,
            "server_port": self.server_port,
            "sources": self.sources,
            "start_time": iso(self.start_ts),
            "end_time": iso(self.end_ts),
            "duration_s": round(self.duration_s, 3),
            "failed_attempts": self.failed_attempts,
            "attempts_per_sec": round(self.attempts_per_sec, 3),
            "median_inter_attempt_gap_s": round(self.median_gap_s, 3),
            "tcp_streams": self.tcp_streams,
            "unique_users": self.unique_users,
            "unique_password_hashes": self.unique_password_hashes,
            "targeted_users": self.targeted_users,
            "top_password_hashes": [
                {"hash": h, "count": c} for h, c in self.top_password_hashes
            ],
            "compromised": self.compromised,
            "successful_logins": comp.successful_logins,
            "post_compromise_commands": comp.post_compromise_commands,
            "post_compromise_commands_by_type": comp.commands_by_type,
            "wireshark_filters": self.wireshark_filters(),
        }


@dataclass
class Suppressed:
    """Activity that looked like an attack but lacked credential diversity."""

    client_ip: str
    server_ip: str
    server_port: int
    start_ts: float
    end_ts: float
    failed_attempts: int
    unique_credentials: int
    tcp_streams: int
    reason: str

    def wireshark_filters(self) -> dict[str, str]:
        return display_filters([self.client_ip], self.server_ip, self.server_port, self.start_ts, self.end_ts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_ip": self.client_ip,
            "server_ip": self.server_ip,
            "server_port": self.server_port,
            "start_time": iso(self.start_ts),
            "end_time": iso(self.end_ts),
            "failed_attempts": self.failed_attempts,
            "unique_credentials": self.unique_credentials,
            "tcp_streams": self.tcp_streams,
            "reason": self.reason,
            "wireshark_filters": self.wireshark_filters(),
        }


@dataclass
class AnalysisResult:
    detections: list[Detection]
    suppressed: list[Suppressed]
    stats: dict[str, Any]
    meta: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        from . import __version__

        return {
            "tool": "ftpbf",
            "version": __version__,
            "input": self.meta,
            "summary": {
                **self.stats,
                "attacks_detected": len(self.detections),
                "compromised": any(d.compromised for d in self.detections),
            },
            "detections": [d.to_dict() for d in self.detections],
            "suppressed_false_positives": [s.to_dict() for s in self.suppressed],
        }


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
