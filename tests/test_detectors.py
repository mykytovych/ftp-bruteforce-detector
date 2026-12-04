from ftpbf.analyzer import analyze_events
from ftpbf.config import DetectionConfig
from ftpbf.detectors import assign_severity, run_detectors
from ftpbf.models import AttackType, Severity
from ftpbf.postcompromise import attach_compromise

from .helpers import HASHER, fail, ev, login_events

CFG = DetectionConfig()
types = lambda dets: [d.attack_type for d in dets]


def test_brute_force_detected_with_metrics():
    a = [fail(i * 0.5, user="admin", pw=f"p{i}", stream=i % 4) for i in range(30)]
    dets, sup = run_detectors(a, CFG)
    assert types(dets) == [AttackType.BRUTE_FORCE] and not sup
    d = dets[0]
    assert d.failed_attempts == 30 and d.tcp_streams == 4
    assert abs(d.median_gap_s - 0.5) < 1e-9 and d.attempts_per_sec > 2
    assert d.unique_password_hashes == 30


def test_single_wrong_password_is_not_an_attack():
    a = [fail(i * 2.0, user="job", pw="old") for i in range(40)]
    dets, sup = run_detectors(a, CFG)
    assert dets == [] and len(sup) == 1 and sup[0].reason == "repeated_single_credential"


def test_below_threshold_is_quiet():
    assert run_detectors([fail(i, pw=f"p{i}") for i in range(9)], CFG) == ([], [])


def test_spraying_not_reported_as_brute_force():
    a = [fail(i * 1.0, user=f"u{i % 30}", pw=f"Winter{i // 30}") for i in range(90)]
    dets, _ = run_detectors(a, CFG)
    assert types(dets) == [AttackType.PASSWORD_SPRAYING] and dets[0].unique_users == 30


def test_low_and_slow():
    a = [fail(i * 200.0, user="admin", pw=f"p{i}") for i in range(30)]
    dets, _ = run_detectors(a, CFG)
    assert types(dets) == [AttackType.LOW_AND_SLOW]


def test_low_and_slow_needs_diversity():
    a = [fail(i * 200.0, user="admin", pw="same") for i in range(30)]
    dets, sup = run_detectors(a, CFG)
    assert dets == [] and sup


def test_distributed_members_not_double_reported():
    a = [fail(s * 3.0 + j * 20.0, ip=f"9.9.9.{s}", user="admin", pw=f"p{s}-{j}", stream=s * 10 + j)
         for s in range(12) for j in range(5)]
    dets, _ = run_detectors(a, CFG)
    assert types(dets) == [AttackType.DISTRIBUTED]
    assert len(dets[0].sources) == 12 and assign_severity(dets[0]) is Severity.HIGH


def test_many_clients_one_failure_each_is_not_distributed():
    a = [fail(i, ip=f"9.9.9.{i}", pw=f"p{i}") for i in range(60)]
    assert run_detectors(a, CFG)[0] == []


def test_window_expiry():
    # 10 fails but spread over 10 minutes: never 10 inside 60 s
    a = [fail(i * 60.0, pw=f"p{i}") for i in range(10)]
    assert run_detectors(a, CFG)[0] == []


def _attack_with_success(extra_ts=1.0, ok_user="admin"):
    a = [fail(i * 0.5, pw=f"p{i}") for i in range(20)]
    s = fail(10 + extra_ts, user=ok_user, pw="right", stream=77, ok=True)
    return a + [s], s


def test_compromise_flagged_and_commands_counted():
    evs = []
    for i in range(20):
        evs += login_events(i * 0.5, i, "admin", f"p{i}", False)
    evs += login_events(11, 77, "admin", "right", True)
    evs.append(ev(12, 77, "c2s", "LIST\r\nRETR a\r\nRETR b\r\nSTOR c\r\nDELE d\r\nPWD\r\n"))
    r = analyze_events(evs, CFG, HASHER)
    d = r.detections[0]
    assert d.compromised and d.severity is Severity.CRITICAL
    assert d.compromise.post_compromise_commands == 5
    assert d.compromise.commands_by_type == {"DELE": 1, "LIST": 1, "RETR": 2, "STOR": 1}


def test_success_without_attack_is_not_compromise():
    # user fails 4 times then logs in: no detection at all
    a = [fail(i, pw=f"p{i}") for i in range(4)] + [fail(10, pw="ok", ok=True)]
    dets, _ = run_detectors(a, CFG)
    assert dets == []


def test_success_long_after_attack_not_linked():
    a, s = _attack_with_success(extra_ts=5000)
    dets, _ = run_detectors(a, CFG)
    attach_compromise(dets, a, [], CFG)
    assert not dets[0].compromised


def test_report_has_no_plaintext_password():
    evs = []
    for i in range(15):
        evs += login_events(i * 0.5, i, "admin", f"SuperSecret{i}", False)
    r = analyze_events(evs, CFG, HASHER)
    from ftpbf.report import render_console, render_json
    blob = render_json(r) + render_console(r)
    assert "SuperSecret" not in blob and r.detections


def test_legit_typos_are_not_swept_into_distributed_attack():
    attack = [fail(s * 3.0 + j * 20.0, ip=f"9.9.9.{s}", pw=f"p{s}-{j}", stream=s * 10 + j)
              for s in range(8) for j in range(5)]
    # legitimate client repeats one mistyped password 3x, then logs in
    legit = [fail(100 + i, ip="192.168.1.5", user="emp1", pw="typo", stream=900 + i) for i in range(3)]
    ok = fail(130, ip="192.168.1.5", user="emp1", pw="right", stream=950, ok=True)
    allp = attack + legit + [ok]
    dets, _ = run_detectors(allp, CFG)
    attach_compromise(dets, allp, [], CFG)
    assert types(dets) == [AttackType.DISTRIBUTED]
    assert "192.168.1.5" not in dets[0].sources and dets[0].failed_attempts == 40
    assert not dets[0].compromised
