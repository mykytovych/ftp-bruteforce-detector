from ftpbf.dedup import RetransmissionFilter
from ftpbf.models import FtpEvent


def seg(seq, data=b"x" * 10, stream=1, direction="c2s"):
    return FtpEvent(0.0, "1.1.1.1", "2.2.2.2", 21, stream, direction, data, seq)


def test_exact_retransmission_is_dropped():
    f = RetransmissionFilter()
    assert f.filter(seg(1000)) is not None
    assert f.filter(seg(1000)) is None
    assert (f.dropped, f.trimmed, f.dropped_bytes) == (1, 0, 10)


def test_in_order_stream_is_untouched():
    f = RetransmissionFilter()
    assert all(f.filter(seg(1000 + 10 * i)) is not None for i in range(50))
    assert f.dropped == 0


def test_partial_overlap_is_trimmed_to_new_bytes():
    f = RetransmissionFilter()
    f.filter(seg(100, b"PASS "))
    out = f.filter(seg(100, b"PASS hunter2\r\n"))  # retransmission coalesced with new data
    assert out.data == b"hunter2\r\n" and out.seq == 105
    assert (f.dropped, f.trimmed, f.dropped_bytes) == (0, 1, 5)


def test_late_out_of_order_segment_is_not_a_retransmission():
    f = RetransmissionFilter()
    assert f.filter(seg(110, b"B" * 10)) is not None
    assert f.filter(seg(100, b"A" * 10)).data == b"A" * 10  # arrived late, still new
    assert f.filter(seg(100, b"A" * 10)) is None  # now a real duplicate


def test_gap_fill_keeps_only_the_missing_bytes():
    f = RetransmissionFilter()
    f.filter(seg(0, b"a" * 5))
    f.filter(seg(10, b"c" * 5))
    out = f.filter(seg(0, b"a" * 5 + b"b" * 5 + b"c" * 5))  # spans a hole between two seen ranges
    assert out.data == b"b" * 5 and out.seq == 5


def test_sequence_wraparound():
    f = RetransmissionFilter()
    first = 2**32 - 5
    assert f.filter(seg(first, b"a" * 10)) is not None
    assert f.filter(seg(5, b"b" * 10)) is not None  # first + 10 wrapped to 5
    assert f.filter(seg(5, b"b" * 10)) is None
    assert f.filter(seg(first, b"a" * 10)) is None


def test_keepalive_probe_inside_seen_data_is_dropped():
    f = RetransmissionFilter()
    f.filter(seg(100, b"USER admin\r\n"))
    assert f.filter(seg(111, b"\x00")) is None  # one byte of the last segment


def test_streams_and_directions_are_independent():
    f = RetransmissionFilter()
    assert f.filter(seg(100)) is not None
    assert f.filter(seg(100, stream=2)) is not None
    assert f.filter(seg(100, direction="s2c")) is not None


def test_events_without_sequence_number_pass_through():
    f = RetransmissionFilter()
    ev = FtpEvent(0.0, "1.1.1.1", "2.2.2.2", 21, 1, "c2s", b"x")
    assert f.filter(ev) is ev and f.filter(ev) is ev


def test_state_is_bounded_under_massive_loss():
    f = RetransmissionFilter()
    for i in range(2000):
        f.filter(seg(i * 100))  # every segment leaves a hole
    assert len(f._dirs[(1, "c2s")].ranges) <= 256
