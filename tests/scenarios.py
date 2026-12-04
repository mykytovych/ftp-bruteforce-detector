"""Realistic FTP traffic scenarios with ground-truth labels (built with Scapy).

Every scenario is the same legitimate background traffic plus (optionally) one
attack on top, so the detector is always evaluated against realistic noise.
Packets are collected as (timestamp, raw bytes) and written to a classic
libpcap file directly - Scapy is used for building frames only, which keeps
large datasets fast.
"""

from __future__ import annotations

import random
import struct
from collections.abc import Callable
from dataclasses import dataclass

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

BASE_TS = 1_700_000_000.0
SERVER_IP = "10.0.0.21"
BACKGROUND_SPAN = 3 * 3600.0
ATTACK_TYPES = ("brute_force", "password_spraying", "low_and_slow", "distributed")

Packets = list[tuple[float, bytes]]


@dataclass(frozen=True)
class Scenario:
    name: str
    description: str
    expected: frozenset  # expected attack types
    compromised: bool
    build: Callable  # (cap, rng, port) -> None


# --------------------------------------------------------------- packet layer
class Capture:
    def __init__(self) -> None:
        self.packets: Packets = []
        self._ports: dict[str, int] = {}

    def next_port(self, ip: str) -> int:
        p = self._ports.get(ip, 32768)
        self._ports[ip] = p + 1 if p < 60999 else 32768
        return p


def _mac(ip: str) -> str:
    return "02:00:" + ":".join(f"{int(o):02x}" for o in ip.split("."))


class Conn:
    """One TCP connection to the FTP server with valid seq/ack numbers."""

    def __init__(self, cap: Capture, t: float, client: str, rng: random.Random,
                 port: int = 21, server: str = SERVER_IP, frag_prob: float = 0.0) -> None:
        self.cap, self.t, self.rng = cap, t, rng
        self.client, self.server, self.dport = client, server, port
        self.sport = cap.next_port(client)
        self.cseq = rng.randrange(1, 2**31)
        self.sseq = rng.randrange(1, 2**31)
        self.frag_prob = frag_prob
        self._handshake()

    def _tick(self) -> None:
        self.t += self.rng.uniform(0.0002, 0.002)

    def _emit(self, from_client: bool, flags: str, payload: bytes = b"") -> None:
        self._tick()
        if from_client:
            src, dst, sp, dp, seq, ack = self.client, self.server, self.sport, self.dport, self.cseq, self.sseq
        else:
            src, dst, sp, dp, seq, ack = self.server, self.client, self.dport, self.sport, self.sseq, self.cseq
        pkt = Ether(src=_mac(src), dst=_mac(dst)) / IP(src=src, dst=dst, ttl=64) / TCP(
            sport=sp, dport=dp, seq=seq, ack=0 if flags == "S" else ack, flags=flags, window=65535)
        if payload:
            pkt = pkt / Raw(payload)
        self.cap.packets.append((self.t, bytes(pkt)))
        if from_client:
            self.cseq += len(payload) + (1 if "S" in flags or "F" in flags else 0)
        else:
            self.sseq += len(payload) + (1 if "S" in flags or "F" in flags else 0)

    def _handshake(self) -> None:
        self._emit(True, "S")
        self._emit(False, "SA")
        self._emit(True, "A")

    def say(self, from_client: bool, text: str, think: float = 0.0) -> None:
        self.t += think
        data = text.encode()
        parts = [data]
        if from_client and len(data) > 4 and self.rng.random() < self.frag_prob:
            cut = self.rng.randrange(2, len(data) - 1)  # command split over two segments
            parts = [data[:cut], data[cut:]]
        for part in parts:
            self._emit(from_client, "PA", part)
            self._emit(not from_client, "A")

    def banner(self) -> None:
        self.say(False, "220 (vsFTPd 3.0.5)\r\n", think=0.001)

    def login(self, user: str, pw: str, ok: bool, think: float = 0.02) -> None:
        self.say(True, f"USER {user}\r\n", think)
        self.say(False, "331 Please specify the password.\r\n")
        self.say(True, f"PASS {pw}\r\n", think)
        self.say(False, "230 Login successful.\r\n" if ok else "530 Login incorrect.\r\n")

    def command(self, line: str, reply: str, think: float = 0.5) -> None:
        self.say(True, line + "\r\n", think)
        self.say(False, reply + "\r\n")

    def close(self) -> float:
        self.say(True, "QUIT\r\n", 0.05)
        self.say(False, "221 Goodbye.\r\n")
        self._emit(True, "FA")
        self._emit(False, "FA")
        self._emit(True, "A")
        return self.t


# ------------------------------------------------------------ legit background
_FILE_CMDS = [
    ("LIST", "226 Directory send OK."),
    ("RETR report.pdf", "226 Transfer complete."),
    ("STOR upload.csv", "226 Transfer complete."),
    ("CWD /pub", "250 Directory successfully changed."),
    ("PWD", '257 "/" is the current directory'),
]


def background(cap: Capture, rng: random.Random, volume: int, port: int) -> None:
    """Legitimate sessions until ~`volume` packets exist. ~4 % mistype once."""
    sessions = max(1, volume // 33)
    n_clients = max(20, sessions // 50)  # keep per-client load constant with volume
    clients = [(f"192.168.{1 + i // 200}.{1 + i % 200}", f"emp{i:04d}", f"pw-{rng.getrandbits(40):x}")
               for i in range(n_clients)]
    while len(cap.packets) < volume:
        ip, user, pw = rng.choice(clients)
        c = Conn(cap, BASE_TS + rng.uniform(0, BACKGROUND_SPAN), ip, rng, port)
        c.banner()
        if rng.random() < 0.04:
            c.login(user, pw[::-1], False, think=rng.uniform(1, 4))
        c.login(user, pw, True, think=rng.uniform(1, 4))
        for line, reply in rng.sample(_FILE_CMDS, rng.randint(1, 4)):
            c.command(line, reply, think=rng.uniform(0.5, 5))
        c.close()


# ------------------------------------------------------------------ attackers
_PASSWORDS = ["123456", "password", "qwerty", "letmein", "admin", "welcome", "monkey", "dragon",
              "Winter2024!", "Passw0rd", "iloveyou", "abc123", "football", "master", "shadow"]


def wordlist(n: int, offset: int = 0) -> list[str]:
    return [_PASSWORDS[(i + offset) % len(_PASSWORDS)] + ("" if (i + offset) < len(_PASSWORDS) else str(i + offset))
            for i in range(n)]


def guesser(cap, rng, port, client, t0, creds, per_conn, gap, reconnect=(0.1, 0.4),
            frag_prob=0.05, finale=None) -> float:
    """Sequential credential guesser; opens a new connection every `per_conn` tries.

    `creds` is a list of (user, password, ok). `finale` = FTP commands to run
    after the last (successful) login on the final connection.
    """
    t = t0
    for i in range(0, len(creds), per_conn):
        chunk = creds[i:i + per_conn]
        c = Conn(cap, t, client, rng, port, frag_prob=frag_prob)
        c.banner()
        for user, pw, ok in chunk:
            c.login(user, pw, ok, think=rng.uniform(*gap))
        if finale and chunk[-1][2]:
            for line in finale:
                c.command(line, "226 Transfer complete." if line.split()[0] in ("LIST", "RETR", "STOR")
                          else "250 Operation successful.", think=rng.uniform(0.3, 1.5))
        t = c.close() + rng.uniform(*reconnect)
    return t


_LOOT = ["LIST", "RETR passwords.txt", "RETR backup.sql", "RETR id_rsa", "STOR webshell.php", "DELE access.log"]


def _bruteforce(cap, rng, port, success: bool) -> None:
    attacker, users = "203.0.113.50", ["admin", "root", "ftp"]
    words = wordlist(160)
    creds = [(users[i % 3], words[i], False) for i in range(len(words))]
    ends = [guesser(cap, rng, port, attacker, BASE_TS + 4000 + w * 0.15, creds[w::4], 3, (0.3, 0.9))
            for w in range(4)]  # four concurrent worker connections
    if success:
        guesser(cap, rng, port, attacker, max(ends) + 1.0, [("admin", "S3cret!Admin", True)], 1,
                (0.5, 1.5), finale=_LOOT)


def _spraying(cap, rng, port) -> None:
    attacker = "203.0.113.77"
    users = [f"svc{i:02d}" for i in range(40)]
    t = BASE_TS + 5000
    for rnd, pw in enumerate(["Winter2024!", "Welcome1", "Company2024"]):
        t = guesser(cap, rng, port, attacker, t, [(u, pw, False) for u in users], 5, (0.4, 1.0))
        t += 20  # pause between rounds to stay under lockout counters


def _low_and_slow(cap, rng, port) -> None:
    attacker, t = "198.51.100.7", BASE_TS + 1500
    words = wordlist(36)
    for i, pw in enumerate(words):
        t = guesser(cap, rng, port, attacker, t, [(("admin", "backup")[i % 2], pw, False)], 1, (0.5, 1.5))
        t += rng.uniform(150, 230)


def _distributed(cap, rng, port) -> None:
    words = wordlist(120)
    for i in range(20):
        ip = f"198.51.100.{100 + i}"
        creds = [(("admin", "root", "ftp", "test")[(i + j) % 4], words[i * 6 + j], False) for j in range(6)]
        t = BASE_TS + 6000 + rng.uniform(0, 60)
        for k in range(0, 6, 3):
            t = guesser(cap, rng, port, ip, t, creds[k:k + 3], 3, (3, 12)) + rng.uniform(20, 50)


def _noisy_legit(cap, rng, port) -> None:
    """Broken cron job: same wrong password every ~2 s, fixed later."""
    client, t = "192.168.1.250", BASE_TS + 3000
    for _ in range(30):
        t = guesser(cap, rng, port, client, t, [("backupjob", "OldPassw0rd", False)], 1,
                    (0.2, 0.4), frag_prob=0.0) + rng.uniform(1.0, 1.6)
    guesser(cap, rng, port, client, t + 30, [("backupjob", "NewPassw0rd!", True)], 1, (0.2, 0.4),
            finale=["LIST", "STOR nightly.tar.gz"])


SCENARIOS: dict[str, Scenario] = {s.name: s for s in [
    Scenario("normal", "Legitimate users only (incl. rare single typos)", frozenset(), False,
             lambda cap, rng, port: None),
    Scenario("noisy_legit", "Broken script repeats ONE wrong password, later succeeds", frozenset(), False,
             _noisy_legit),
    Scenario("bruteforce_fail", "4 concurrent workers, ~160 guesses, no success",
             frozenset({"brute_force"}), False, lambda c, r, p: _bruteforce(c, r, p, False)),
    Scenario("bruteforce_success", "Brute force that finds the password and loots files",
             frozenset({"brute_force"}), True, lambda c, r, p: _bruteforce(c, r, p, True)),
    Scenario("spraying", "3 passwords over 40 usernames", frozenset({"password_spraying"}), False, _spraying),
    Scenario("low_and_slow", "36 guesses over ~2 h, one every ~3 min", frozenset({"low_and_slow"}), False,
             _low_and_slow),
    Scenario("distributed", "20 sources x 6 guesses against one server", frozenset({"distributed"}), False,
             _distributed),
]}


# ------------------------------------------------------------------- building
def build_background(volume: int, seed: int, port: int = 21) -> Packets:
    cap = Capture()
    background(cap, random.Random(f"bg-{seed}-{volume}"), volume, port)
    return cap.packets


def build_scenario(name: str, bg: Packets, seed: int, port: int = 21) -> Packets:
    cap = Capture()
    SCENARIOS[name].build(cap, random.Random(f"{name}-{seed}"), port)
    return sorted(bg + cap.packets, key=lambda p: p[0])


def write_pcap(path: str, packets: Packets) -> None:
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, raw in packets:
            sec = int(ts)
            fh.write(struct.pack("<IIII", sec, int((ts - sec) * 1_000_000), len(raw), len(raw)) + raw)
