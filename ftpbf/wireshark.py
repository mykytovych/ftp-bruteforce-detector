"""Wireshark display filters that select the packets behind a detection.

Open the PCAP in Wireshark, paste a filter into the display filter bar and the packets of that
attack are all that remains. The same string works with `tshark -r file.pcap -Y "<filter>"`.

Times are written as `frame.time_epoch`, so the filter does not depend on the time zone of the
machine that opens it. The window is widened by PAD_S seconds on both sides because a
detection is stamped with the moment of the PASS command: the TCP handshake and USER come
a little earlier, the 530/230 reply a little later.
"""

from __future__ import annotations

from collections.abc import Sequence

PAD_S = 5.0


def _address_clause(addresses: Sequence[str]) -> str:
    """ip.addr / ipv6.addr test for one or many addresses.

    Many addresses are written as `a == x || a == y`, not as a set `in {x y}`: the separator inside
    the braces changed between Wireshark versions (whitespace, then commas), `||` works in all.
    """
    tests = [f"{'ipv6.addr' if ':' in a else 'ip.addr'} == {a}" for a in sorted(addresses)]
    return tests[0] if len(tests) == 1 else "(" + " || ".join(tests) + ")"


def display_filters(sources: Sequence[str], server_ip: str, server_port: int,
                    start_ts: float, end_ts: float, pad: float = PAD_S) -> dict[str, str]:
    """Three filters for one detection:

    all                FTP control traffic between the sources and the server in the window
    failed_logins      ... only the 530 replies (one per failed login attempt)
    successful_logins  ... only the 230 replies
    """
    base = " && ".join([
        _address_clause(sources),
        _address_clause([server_ip]),
        f"tcp.port == {server_port}",
        f"frame.time_epoch >= {start_ts - pad:.3f}",
        f"frame.time_epoch <= {end_ts + pad:.3f}",
    ])
    return {
        "all": base,
        "failed_logins": f"{base} && ftp.response.code == 530",
        "successful_logins": f"{base} && ftp.response.code == 230",
    }
