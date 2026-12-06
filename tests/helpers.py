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


def tsv_row(ts, client, server, cport, port, stream, data, seq=None, to_server=True) -> str:
    """One line of the tshark field export (see ftpbf.parser.FIELDS) for an IPv4 FTP segment."""
    payload = data.encode() if isinstance(data, str) else data
    src, dst, sport, dport = (client, server, cport, port) if to_server else (server, client, port, cport)
    return "\t".join([f"{ts:.6f}", src, dst, "", "", str(sport), str(dport), str(stream),
                      payload.hex(), "" if seq is None else str(seq)])


def failed_logins_tsv(n, client="203.0.113.5", server=SERVER, port=21, t0=1_700_000_000.0,
                      step=0.2, duplicate_pass=False) -> str:
    """TSV text with n failed logins from one client, each on its own TCP stream and with its own
    password: a brute force by the default thresholds once n >= 10. Sequence numbers are valid.
    duplicate_pass repeats every PASS segment exactly (a TCP retransmission)."""
    rows = []
    for i in range(n):
        ts, cseq, sseq, cport = t0 + i * step, 1000, 5000, 40000 + i
        for text, to_server in ((f"USER user{i % 3}\r\n", True), ("331 Password required.\r\n", False),
                                (f"PASS guess{i}\r\n", True), ("530 Login incorrect.\r\n", False)):
            seq = cseq if to_server else sseq
            rows.append(tsv_row(ts, client, server, cport, port, i, text, seq, to_server))
            if duplicate_pass and text.startswith("PASS"):
                rows.append(tsv_row(ts + 0.5, client, server, cport, port, i, text, seq, to_server))
            if to_server:
                cseq += len(text)
            else:
                sseq += len(text)
            ts += 0.01
    return "\n".join(rows) + "\n"
