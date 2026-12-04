"""What retransmitted segments do to the FTP state machine, and that the pipeline removes it."""

import json

from ftpbf.analyzer import analyze_events
from ftpbf.cli import main
from ftpbf.config import DetectionConfig
from ftpbf.models import FtpEvent


def seg(ts, direction, text, seq, stream=1):
    return FtpEvent(ts, "1.2.3.4", "10.0.0.21", 21, stream, direction, text.encode(), seq)


NO_DEDUP = DetectionConfig(dedup_retransmissions=False)


def _pipelined_with_retransmitted_530():
    """Three pipelined attempts; replies 530, 530, 230; the first 530 is retransmitted."""
    r530 = "530 Login incorrect.\r\n"
    return [
        seg(0.00, "c2s", "USER a\r\nPASS x\r\n", 1000),
        seg(0.01, "c2s", "USER b\r\nPASS y\r\n", 1016),
        seg(0.02, "c2s", "USER c\r\nPASS z\r\n", 1032),
        seg(0.10, "s2c", r530, 5000),
        seg(0.35, "s2c", r530, 5000),  # retransmission (RTO)
        seg(0.36, "s2c", r530, 5000 + len(r530)),
        seg(0.37, "s2c", "230 Login successful.\r\n", 5000 + 2 * len(r530)),
    ]


def test_retransmitted_530_loses_a_successful_login_without_dedup():
    r = analyze_events(_pipelined_with_retransmitted_530(), NO_DEDUP)
    assert r.stats["successful_logins"] == 0  # the 230 found an empty queue: the success is lost
    assert r.stats["failed_logins"] == 3  # ... and the third attempt is shown as a failure


def test_dedup_restores_the_real_outcome():
    r = analyze_events(_pipelined_with_retransmitted_530())
    assert (r.stats["failed_logins"], r.stats["successful_logins"]) == (2, 1)
    assert r.stats["retransmissions_dropped"] == 1


def _retransmitted_pass():
    return [
        seg(0.0, "c2s", "USER a\r\n", 1000),
        seg(0.1, "s2c", "331 Password required.\r\n", 5000),
        seg(0.2, "c2s", "PASS x\r\n", 1008),
        seg(0.45, "c2s", "PASS x\r\n", 1008),  # retransmission
        seg(0.5, "s2c", "530 Login incorrect.\r\n", 5024),
        seg(1.0, "c2s", "USER b\r\n", 1016),
        seg(1.1, "s2c", "331 Password required.\r\n", 5046),
        seg(1.2, "c2s", "PASS y\r\n", 1024),
        seg(1.3, "s2c", "530 Login incorrect.\r\n", 5070),
    ]


def _attempts(events, cfg):
    from ftpbf.analyzer import extract_attempts
    from ftpbf.dedup import RetransmissionFilter
    from ftpbf.hashing import PasswordHasher
    dedup = RetransmissionFilter() if cfg.dedup_retransmissions else None
    return extract_attempts(events, PasswordHasher(b"s"), dedup)[0]


def test_retransmitted_pass_leaves_a_ghost_that_misattributes_the_next_failure():
    ghosted = _attempts(_retransmitted_pass(), NO_DEDUP)
    assert [a.username for a in ghosted] == ["a", ""]  # second failure carries the ghost's identity
    assert ghosted[1].pw_hash == ghosted[0].pw_hash  # ... and the first password's hash


def test_dedup_keeps_each_failure_attributed_to_the_right_credentials():
    clean = _attempts(_retransmitted_pass(), DetectionConfig())
    assert [a.username for a in clean] == ["a", "b"]
    assert clean[0].pw_hash != clean[1].pw_hash


def _tsv(path, rows):
    # frame.time_epoch, ip.src, ip.dst, ipv6.src, ipv6.dst, sport, dport, stream, payload, tcp.seq_raw
    lines = ["\t".join([str(ts), "1.2.3.4", "10.0.0.21", "", "", "40000", "21", "0", text.encode().hex(), str(seq)])
             for ts, text, seq in rows]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_cli_reports_dropped_retransmissions_and_flag_keeps_them(tmp_path, capsys):
    f = tmp_path / "x.tsv"
    _tsv(f, [(0, "USER a\r\n", 1000), (0.2, "PASS x\r\n", 1008), (0.4, "PASS x\r\n", 1008)])
    assert main(["--tsv", str(f)]) == 0
    assert "Відкинуто ретрансмісій TCP" in capsys.readouterr().out
    assert main(["--tsv", str(f), "--keep-retransmissions"]) == 0
    assert "Відкинуто ретрансмісій TCP" not in capsys.readouterr().out


def test_json_stats_carry_the_counters(tmp_path, capsys):
    f = tmp_path / "x.tsv"
    _tsv(f, [(0, "USER a\r\n", 1000), (0.4, "USER a\r\n", 1000)])
    assert main(["--tsv", str(f), "--json"]) == 0
    stats = json.loads(capsys.readouterr().out)["summary"]
    assert stats["retransmissions_dropped"] == 1 and stats["retransmitted_bytes"] == 8


def test_old_nine_column_tsv_is_still_analysed(tmp_path, capsys):
    f = tmp_path / "old.tsv"
    f.write_text("\t".join(["0", "1.2.3.4", "10.0.0.21", "", "", "40000", "21", "0", b"USER a\r\n".hex()]) + "\n",
                 encoding="utf-8")
    assert main(["--tsv", str(f), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["retransmissions_dropped"] == 0
