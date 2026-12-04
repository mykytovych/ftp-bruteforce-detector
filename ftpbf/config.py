"""Detection thresholds. Every value can be overridden with --config file.json."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, fields
from typing import Any


@dataclass
class DetectionConfig:
    ports: tuple[int, ...] = (21,)
    hash_length: int = 12  # hex chars kept from SHA-256
    dedup_retransmissions: bool = True  # drop TCP retransmitted bytes (needs the seq column)

    # brute_force: high rate of failures with diverse credentials
    bf_window: float = 60.0
    bf_min_failures: int = 10
    bf_min_unique_credentials: int = 5  # false-positive guard

    # password_spraying: many usernames, few attempts per username
    spray_window: float = 600.0
    spray_min_users: int = 8
    spray_max_attempts_per_user: float = 3.0

    # low_and_slow: sustained guessing over a long window, below brute-force rate
    ls_window: float = 3600.0
    ls_min_failures: int = 12
    ls_min_unique_credentials: int = 8

    # distributed: many sources against one server
    dist_window: float = 600.0
    dist_min_sources: int = 5
    dist_min_failures_per_source: int = 2
    dist_min_failures: int = 25
    dist_min_unique_credentials: int = 10

    # post-compromise
    compromise_min_failures: int = 3
    compromise_grace: float = 600.0  # a 230 this long after the episode still counts

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DetectionConfig":
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"unknown config keys: {', '.join(sorted(unknown))}")
        data = dict(data)
        if "ports" in data:
            data["ports"] = tuple(int(p) for p in data["ports"])
        return cls(**data)

    @classmethod
    def from_file(cls, path: str) -> "DetectionConfig":
        with open(path, encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["ports"] = list(self.ports)
        return d
