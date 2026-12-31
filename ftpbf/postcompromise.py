"""Post-compromise analysis: a 230 after a series of failures + what happens next."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict

from .config import DetectionConfig
from .models import AttackType, CommandEvent, Compromise, Detection, LoginAttempt, iso

_WINDOW_ATTR = {
    AttackType.BRUTE_FORCE: "bf_window",
    AttackType.PASSWORD_SPRAYING: "spray_window",
    AttackType.LOW_AND_SLOW: "ls_window",
    AttackType.DISTRIBUTED: "dist_window",
}


def attach_compromise(detections: list[Detection], attempts: list[LoginAttempt],
                      commands: list[CommandEvent], cfg: DetectionConfig) -> None:
    """Fill `Detection.compromise` in place.

    A successful login only counts when it belongs to a detected attack: it must
    come from one of the attack's sources, between the attack start and its end
    plus a grace period, after >= compromise_min_failures failures of that
    source inside the attack. A lone user who mistypes a password a few times
    and then logs in is therefore never flagged.
    """
    successes: dict[tuple, list[LoginAttempt]] = defaultdict(list)
    fail_ts: dict[tuple, list[float]] = defaultdict(list)
    for a in attempts:
        key = (a.client_ip, a.server_ip, a.server_port)
        (successes if a.success else fail_ts)[key].append(a if a.success else a.ts)
    for lst in fail_ts.values():
        lst.sort()

    cmds: dict[int, Counter] = defaultdict(Counter)
    for c in commands:
        cmds[c.attempt_id][c.verb] += 1

    for det in detections:
        grace = max(cfg.compromise_grace, getattr(cfg, _WINDOW_ATTR[det.attack_type]))
        info = Compromise()
        total: Counter = Counter()
        for ip in det.sources:
            key = (ip, det.server_ip, det.server_port)
            ts_list = fail_ts.get(key, [])
            for s in successes.get(key, []):
                if not det.start_ts <= s.ts <= det.end_ts + grace:
                    continue
                prior = bisect_right(ts_list, s.ts) - bisect_left(ts_list, det.start_ts)
                if prior < cfg.compromise_min_failures:
                    continue
                c = cmds.get(s.id, Counter())
                total.update(c)
                info.last_success_ts = max(s.ts, info.last_success_ts or s.ts)
                info.successful_logins.append({
                    "time": iso(s.ts), "source_ip": ip, "username": s.username,
                    "tcp_stream": s.stream, "failures_before": prior,
                    "commands_after_login": sum(c.values()),
                })
        info.post_compromise_commands = sum(total.values())
        info.commands_by_type = dict(sorted(total.items()))
        det.compromise = info
