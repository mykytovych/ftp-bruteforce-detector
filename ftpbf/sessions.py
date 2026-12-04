"""Per-TCP-stream FTP control-channel state machine.

Correlates USER/PASS commands with 230/530 replies. Each stream keeps its own
byte buffers (so commands split across segments are reassembled) and its own
queue of pending credentials (so several connections - and even pipelined
attempts in one connection - never get mixed up).

    IDLE --USER--> USER_SENT --PASS--> PASS_SENT --230--> AUTHENTICATED
                                           |--530--> failed attempt (back to IDLE)
"""

from __future__ import annotations

from .hashing import PasswordHasher
from .models import CommandEvent, FtpEvent, LoginAttempt

FILE_COMMANDS = frozenset({
    "LIST", "NLST", "MLSD", "MLST", "RETR", "STOR", "STOU", "APPE",
    "DELE", "RMD", "MKD", "RNFR", "RNTO",
})

_MAX_BUFFER = 64 * 1024
_MAX_PENDING = 64


class _Pending:
    __slots__ = ("user", "ts", "pw_hash")

    def __init__(self, user: str, ts: float) -> None:
        self.user = user
        self.ts = ts
        self.pw_hash: str | None = None


class _Stream:
    __slots__ = ("cbuf", "sbuf", "pending", "multiline", "auth_id")

    def __init__(self) -> None:
        self.cbuf = b""
        self.sbuf = b""
        self.pending: list[_Pending] = []
        self.multiline: bytes | None = None
        self.auth_id: int | None = None  # attempt id of the active login


class SessionTracker:
    def __init__(self, hasher: PasswordHasher) -> None:
        self._hasher = hasher
        self._streams: dict[int, _Stream] = {}
        self._next_id = 0

    @property
    def stream_count(self) -> int:
        return len(self._streams)

    def feed(self, ev: FtpEvent) -> list[LoginAttempt | CommandEvent]:
        st = self._streams.get(ev.stream)
        if st is None:
            st = self._streams[ev.stream] = _Stream()
        out: list[LoginAttempt | CommandEvent] = []
        if ev.direction == "c2s":
            st.cbuf = self._lines(st.cbuf + ev.data, lambda ln: self._client_line(st, ev, ln, out))
        else:
            st.sbuf = self._lines(st.sbuf + ev.data, lambda ln: self._server_line(st, ev, ln, out))
        return out

    @staticmethod
    def _lines(buf: bytes, handler) -> bytes:
        while True:
            i = buf.find(b"\n")
            if i < 0:
                return b"" if len(buf) > _MAX_BUFFER else buf
            handler(buf[:i].rstrip(b"\r"))
            buf = buf[i + 1:]

    def _client_line(self, st: _Stream, ev: FtpEvent, line: bytes, out: list) -> None:
        cmd, _, arg = line.partition(b" ")
        cmd = cmd.upper().decode("ascii", "replace")
        if cmd == "USER":
            st.auth_id = None  # a new USER always starts a fresh login
            if len(st.pending) < _MAX_PENDING:
                st.pending.append(_Pending(arg.decode("utf-8", "replace"), ev.ts))
        elif cmd == "PASS":
            target = next((p for p in st.pending if p.pw_hash is None), None)
            if target is None:  # PASS without USER
                if len(st.pending) >= _MAX_PENDING:
                    return
                target = _Pending("", ev.ts)
                st.pending.append(target)
            target.pw_hash = self._hasher.digest(arg)
            target.ts = ev.ts
        elif st.auth_id is not None and cmd in FILE_COMMANDS:
            out.append(CommandEvent(ev.ts, ev.stream, st.auth_id, cmd))

    def _server_line(self, st: _Stream, ev: FtpEvent, line: bytes, out: list) -> None:
        if st.multiline is not None:
            if not line.startswith(st.multiline + b" "):
                return
            st.multiline = None
        elif len(line) >= 4 and line[:3].isdigit() and line[3:4] == b"-":
            st.multiline = line[:3]
            return
        if len(line) < 3 or not line[:3].isdigit():
            return
        code = int(line[:3])
        if code not in (230, 530) or not st.pending:
            return  # 331, 1xx, 2xx for other commands, ... carry no verdict
        idx = next((i for i, p in enumerate(st.pending) if p.pw_hash is not None), 0)
        p = st.pending.pop(idx)
        success = code == 230
        attempt = LoginAttempt(
            id=self._next_id, ts=p.ts, client_ip=ev.client_ip, server_ip=ev.server_ip,
            server_port=ev.server_port, stream=ev.stream, username=p.user,
            pw_hash=p.pw_hash or "", success=success, code=code,
        )
        self._next_id += 1
        if success:
            st.auth_id = attempt.id
        out.append(attempt)
