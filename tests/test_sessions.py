from ftpbf.models import CommandEvent, LoginAttempt
from ftpbf.sessions import SessionTracker

from .helpers import HASHER, ev, login_events


def run(events):
    t = SessionTracker(HASHER)
    out = [x for e in events for x in t.feed(e)]
    return ([x for x in out if isinstance(x, LoginAttempt)], [x for x in out if isinstance(x, CommandEvent)])


def test_fail_and_success():
    a, _ = run(login_events(0, 1, "bob", "bad", False) + login_events(1, 1, "bob", "good", True))
    assert [x.success for x in a] == [False, True] and a[0].username == "bob"
    assert a[0].pw_hash != a[1].pw_hash and "bad" not in a[0].pw_hash


def test_fragmented_commands_and_replies():
    events = [
        ev(0, 1, "c2s", "US"), ev(.1, 1, "c2s", "ER bob\r"), ev(.2, 1, "c2s", "\nPA"),
        ev(.3, 1, "c2s", "SS secret\r\n"),
        ev(.4, 1, "s2c", "53"), ev(.5, 1, "s2c", "0 Login inc"), ev(.6, 1, "s2c", "orrect.\r\n"),
    ]
    a, _ = run(events)
    assert len(a) == 1 and a[0].username == "bob" and not a[0].success


def test_concurrent_streams_do_not_mix():
    e1 = login_events(0, 1, "alice", "p1", False)
    e2 = login_events(0, 2, "mallory", "p2", True)
    inter = [x for pair in zip(e1, e2) for x in pair]
    a, _ = run(inter)
    got = {x.stream: (x.username, x.success) for x in a}
    assert got == {1: ("alice", False), 2: ("mallory", True)}


def test_several_attempts_in_one_stream():
    evs = []
    for i in range(3):
        evs += login_events(i, 1, "root", f"pw{i}", i == 2)
    a, _ = run(evs)
    assert [x.success for x in a] == [False, False, True] and len({x.pw_hash for x in a}) == 3


def test_pipelined_attempts():
    evs = [ev(0, 1, "c2s", "USER a\r\nPASS 1\r\nUSER b\r\nPASS 2\r\n"),
           ev(1, 1, "s2c", "331 ok\r\n530 no\r\n331 ok\r\n230 yes\r\n")]
    a, _ = run(evs)
    assert [(x.username, x.success) for x in a] == [("a", False), ("b", True)]


def test_multiline_reply_and_unrelated_codes():
    evs = login_events(0, 1, "a", "b", False)[:3] + [
        ev(1, 1, "s2c", "230-Welcome\r\n 530 this is banner text\r\n230 Login ok\r\n"),
        ev(2, 1, "s2c", "226 Transfer complete\r\n")]
    a, _ = run(evs)
    assert len(a) == 1 and a[0].success


def test_commands_counted_only_after_auth():
    evs = [ev(0, 1, "c2s", "LIST\r\n")] + login_events(1, 1, "a", "b", True) + [
        ev(2, 1, "c2s", "LIST\r\nRETR x\r\nPWD\r\nSTOR y\r\n")]
    a, c = run(evs)
    assert [x.verb for x in c] == ["LIST", "RETR", "STOR"] and all(x.attempt_id == a[0].id for x in c)


def test_no_commands_after_failed_login():
    _, c = run(login_events(0, 1, "a", "b", False) + [ev(1, 1, "c2s", "LIST\r\n")])
    assert c == []


# --- memory limits: a hostile or broken client must not make the tracker grow without bound
def _flood_without_newline(t, stream=1):
    for i in range(300):  # 300 x 1 KB with no line break: far above the 64 KB limit
        t.feed(ev(i * 0.001, stream, "c2s", b"A" * 1024))
        assert len(t._streams[stream].cbuf) <= 64 * 1024 + 1024  # the buffer is reset, it never grows past this


def test_line_without_newline_is_bounded_and_a_terminated_junk_line_is_harmless():
    t = SessionTracker(HASHER)
    _flood_without_newline(t)
    t.feed(ev(1, 1, "c2s", "\r\n"))  # the junk line ends: it is parsed as an unknown command and ignored
    out = [x for e in login_events(2, 1, "bob", "pw", False) for x in t.feed(e)]
    assert [(x.username, x.success) for x in out if isinstance(x, LoginAttempt)] == [("bob", False)]


def test_junk_glued_to_the_next_command_loses_the_username_but_not_the_attempt():
    # Documents a limitation: what is left of the junk is glued to the next command, "AAAAUSER bob" is not
    # a USER command, so the PASS has no username. The server's verdict is still counted as an attempt.
    t = SessionTracker(HASHER)
    _flood_without_newline(t)
    out = [x for e in login_events(2, 1, "bob", "pw", False) for x in t.feed(e)]
    assert [(x.username, x.success) for x in out if isinstance(x, LoginAttempt)] == [("", False)]


def test_oversized_single_segment_is_dropped_too():
    t = SessionTracker(HASHER)
    t.feed(ev(0, 1, "s2c", b"2" * 100_000))
    assert t._streams[1].sbuf == b""
    out = [x for e in login_events(1, 1, "bob", "pw", True) for x in t.feed(e)]
    assert [x.success for x in out if isinstance(x, LoginAttempt)] == [True]


def test_pending_usernames_are_capped_at_64():
    t = SessionTracker(HASHER)
    for i in range(200):  # USER without PASS, never answered
        t.feed(ev(i * 0.01, 1, "c2s", f"USER u{i}\r\n"))
    assert len(t._streams[1].pending) == 64
    out = t.feed(ev(5, 1, "c2s", "PASS x\r\n")) + t.feed(ev(5.1, 1, "s2c", "530 no\r\n"))
    attempts = [x for x in out if isinstance(x, LoginAttempt)]
    assert [x.username for x in attempts] == ["u0"]  # the oldest USER gets the verdict; later ones were ignored


def test_unanswered_pipelined_attempts_do_not_grow_state_and_later_replies_still_resolve():
    t = SessionTracker(HASHER)
    for i in range(100):  # 100 USER/PASS pairs sent before any reply
        t.feed(ev(i * 0.01, 1, "c2s", f"USER u{i}\r\nPASS p{i}\r\n"))
    assert len(t._streams[1].pending) == 64
    out = []
    for i in range(100):
        out += t.feed(ev(10 + i * 0.01, 1, "s2c", "530 no\r\n"))
    attempts = [x for x in out if isinstance(x, LoginAttempt)]
    assert len(attempts) == 64 and attempts[0].username == "u0" and t._streams[1].pending == []
