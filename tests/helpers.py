"""Builders for synthetic events/attempts used by the unit tests."""

from __future__ import annotations

from ftpbf.hashing import PasswordHasher
from ftpbf.models import FtpEvent, LoginAttempt

SERVER = "10.0.0.21"
HASHER = PasswordHasher(salt=b"test-salt")
_ids = iter(range(10**9))


def ev(ts, stream, direction, text, client="1.2.3.4", port=21) -> FtpEvent:
    data = text if isinstance(text, bytes) else text.encode()
    return FtpEvent(ts, client, SERVER, port, stream, direction, data)


def fail(ts, ip="1.2.3.4", user="admin", pw="x", stream=1, ok=False) -> LoginAttempt:
    return LoginAttempt(next(_ids), ts, ip, SERVER, 21, stream, user,
                        HASHER.digest(pw.encode()), ok, 230 if ok else 530)


def login_events(ts, stream, user, pw, ok, client="1.2.3.4"):
    """USER/331/PASS/230|530 as four events."""
    return [
        ev(ts, stream, "c2s", f"USER {user}\r\n", client),
        ev(ts + .01, stream, "s2c", "331 Password required.\r\n", client),
        ev(ts + .02, stream, "c2s", f"PASS {pw}\r\n", client),
        ev(ts + .03, stream, "s2c", "230 OK.\r\n" if ok else "530 Login incorrect.\r\n", client),
    ]
