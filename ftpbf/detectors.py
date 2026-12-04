"""Sliding-window detectors over failed login attempts.

Per source IP (and target server) the precedence is
    password_spraying > brute_force > low_and_slow
and overlapping episodes of a lower-precedence type are dropped, so one piece
of activity is reported under one type. `distributed` is evaluated per target
server first; its members are not additionally reported as low_and_slow.

False-positive mitigation: every detector demands credential diversity
(unique username+password-hash pairs). A client that keeps retrying a single
wrong password is reported as `suppressed`, not as an attack.
"""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from collections.abc import Callable

from .config import DetectionConfig
from .models import AttackType, Detection, LoginAttempt, Severity, Suppressed

Target = tuple[str, int]  # (server_ip, server_port)


class _Window:
    """Incrementally maintained counters for the attempts inside a window."""

    __slots__ = ("n", "users", "creds", "srcs", "active", "_k")

    def __init__(self, active_threshold: int = 2) -> None:
        self.n = 0
        self.users: Counter = Counter()
        self.creds: Counter = Counter()
        self.srcs: Counter = Counter()
        self.active = 0  # sources with >= active_threshold failures
        self._k = active_threshold

    def add(self, a: LoginAttempt) -> None:
        self.n += 1
        self.users[a.username] += 1
        self.creds[(a.username, a.pw_hash)] += 1
        self.srcs[a.client_ip] += 1
        if self.srcs[a.client_ip] == self._k:
            self.active += 1

    def remove(self, a: LoginAttempt) -> None:
        self.n -= 1
        _dec(self.users, a.username)
        _dec(self.creds, (a.username, a.pw_hash))
        if self.srcs[a.client_ip] == self._k:
            self.active -= 1
        _dec(self.srcs, a.client_ip)


def _dec(c: Counter, key) -> None:
    c[key] -= 1
    if c[key] <= 0:
        del c[key]


Predicate = Callable[[_Window], bool]
Episode = tuple[int, int]  # inclusive index range into the failure list


def find_episodes(items: list[LoginAttempt], window: float, pred: Predicate,
                  active_threshold: int = 2) -> list[Episode]:
    """Slide a time window over `items` (sorted by ts); merge qualifying windows."""
    w = _Window(active_threshold)
    lo = 0
    episodes: list[Episode] = []
    for hi, a in enumerate(items):
        w.add(a)
        while items[lo].ts < a.ts - window:
            w.remove(items[lo])
            lo += 1
        if pred(w):
            if episodes and lo <= episodes[-1][1]:
                episodes[-1] = (episodes[-1][0], hi)
            else:
                episodes.append((lo, hi))
    return episodes


def _overlaps(span: tuple[float, float], spans: list[tuple[float, float]]) -> bool:
    return any(span[0] <= e and s <= span[1] for s, e in spans)


def _build(kind: AttackType, target: Target, items: list[LoginAttempt]) -> Detection:
    start, end = items[0].ts, items[-1].ts
    gaps = [b.ts - a.ts for a, b in zip(items, items[1:])]
    users = Counter(a.username for a in items)
    hashes = Counter(a.pw_hash for a in items)
    return Detection(
        attack_type=kind,
        server_ip=target[0],
        server_port=target[1],
        sources=sorted({a.client_ip for a in items}),
        start_ts=start,
        end_ts=end,
        failed_attempts=len(items),
        attempts_per_sec=len(items) / max(end - start, 1.0),
        median_gap_s=statistics.median(gaps) if gaps else 0.0,
        tcp_streams=len({a.stream for a in items}),
        unique_users=len(users),
        unique_password_hashes=len(hashes),
        targeted_users=[u for u, _ in users.most_common(20)],
        top_password_hashes=hashes.most_common(3),
    )


def _distributed_members_only(ep: list[LoginAttempt], cfg: DetectionConfig) -> list[LoginAttempt] | None:
    """Keep only failures of sources that really take part in the campaign.

    A member has >= dist_min_failures_per_source failures with at least two
    distinct credentials; a legitimate client repeating one mistyped password
    (or failing once) in the same window is not swept into the attack, so its
    later successful login is not mistaken for a compromise. The thresholds
    are re-checked on the filtered set.
    """
    per_src: dict[str, list[LoginAttempt]] = defaultdict(list)
    for a in ep:
        per_src[a.client_ip].append(a)
    members = {ip for ip, xs in per_src.items()
               if len(xs) >= cfg.dist_min_failures_per_source
               and len({(a.username, a.pw_hash) for a in xs}) >= 2}
    kept = [a for a in ep if a.client_ip in members]
    if (len(members) < cfg.dist_min_sources or len(kept) < cfg.dist_min_failures
            or len({(a.username, a.pw_hash) for a in kept}) < cfg.dist_min_unique_credentials):
        return None
    return kept


def assign_severity(d: Detection) -> Severity:
    if d.compromised:
        return Severity.CRITICAL
    t = d.attack_type
    if t is AttackType.BRUTE_FORCE:
        return Severity.HIGH if d.attempts_per_sec >= 2 or d.failed_attempts >= 50 else Severity.MEDIUM
    if t is AttackType.PASSWORD_SPRAYING:
        return Severity.HIGH if d.unique_users >= 20 else Severity.MEDIUM
    if t is AttackType.DISTRIBUTED:
        return Severity.HIGH if len(d.sources) >= 10 or d.failed_attempts >= 100 else Severity.MEDIUM
    return Severity.HIGH if d.failed_attempts >= 50 else Severity.MEDIUM  # low_and_slow


def run_detectors(attempts: list[LoginAttempt], cfg: DetectionConfig) -> tuple[list[Detection], list[Suppressed]]:
    by_target: dict[Target, list[LoginAttempt]] = defaultdict(list)
    by_client: dict[tuple[str, Target], list[LoginAttempt]] = defaultdict(list)
    for a in attempts:
        if not a.success:
            t = (a.server_ip, a.server_port)
            by_target[t].append(a)
            by_client[(a.client_ip, t)].append(a)
    for lst in list(by_target.values()) + list(by_client.values()):
        lst.sort(key=lambda a: a.ts)

    detections: list[Detection] = []
    covered: set[tuple[str, Target]] = set()

    # --- distributed (per target) ---
    dist_pred = lambda w: (w.n >= cfg.dist_min_failures
                           and w.active >= cfg.dist_min_sources
                           and len(w.creds) >= cfg.dist_min_unique_credentials)
    dist_spans: dict[Target, list[tuple[float, float]]] = defaultdict(list)
    for target, items in by_target.items():
        for lo, hi in find_episodes(items, cfg.dist_window, dist_pred, cfg.dist_min_failures_per_source):
            ep = _distributed_members_only(items[lo:hi + 1], cfg)
            if ep is None:
                continue
            det = _build(AttackType.DISTRIBUTED, target, ep)
            detections.append(det)
            dist_spans[target].append((det.start_ts, det.end_ts))
            covered.update((ip, target) for ip in det.sources)

    # --- per-source detectors ---
    bf_pred = lambda w: w.n >= cfg.bf_min_failures and len(w.creds) >= cfg.bf_min_unique_credentials
    spray_pred = lambda w: (len(w.users) >= cfg.spray_min_users
                            and w.n / len(w.users) <= cfg.spray_max_attempts_per_user)
    ls_pred = lambda w: w.n >= cfg.ls_min_failures and len(w.creds) >= cfg.ls_min_unique_credentials

    suppressed: list[Suppressed] = []
    for (client, target), items in by_client.items():
        taken: list[tuple[float, float]] = []
        found = False
        steps = (
            (AttackType.PASSWORD_SPRAYING, cfg.spray_window, spray_pred),
            (AttackType.BRUTE_FORCE, cfg.bf_window, bf_pred),
            (AttackType.LOW_AND_SLOW, cfg.ls_window, ls_pred),
        )
        for kind, window, pred in steps:
            if kind is AttackType.LOW_AND_SLOW and (client, target) in covered:
                continue  # already part of a distributed campaign
            for lo, hi in find_episodes(items, window, pred):
                ep = items[lo:hi + 1]
                span = (ep[0].ts, ep[-1].ts)
                if _overlaps(span, taken):
                    continue
                taken.append(span)
                detections.append(_build(kind, target, ep))
                found = True
        if found or (client, target) in covered:
            continue

        # Looks like an attack by volume alone, but credentials are not diverse.
        noise = (
            (cfg.bf_window, lambda w: w.n >= cfg.bf_min_failures),
            (cfg.ls_window, lambda w: w.n >= cfg.ls_min_failures),
        )
        for window, pred in noise:
            eps = find_episodes(items, window, pred)
            if eps:
                lo, hi = max(eps, key=lambda e: e[1] - e[0])
                ep = items[lo:hi + 1]
                uniq = len({(a.username, a.pw_hash) for a in ep})
                suppressed.append(Suppressed(
                    client_ip=client, server_ip=target[0], server_port=target[1],
                    start_ts=ep[0].ts, end_ts=ep[-1].ts, failed_attempts=len(ep),
                    unique_credentials=uniq, tcp_streams=len({a.stream for a in ep}),
                    reason="repeated_single_credential" if uniq == 1 else "insufficient_credential_diversity",
                ))
                break

    detections.sort(key=lambda d: d.start_ts)
    return detections, suppressed
