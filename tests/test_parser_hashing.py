from ftpbf.hashing import PasswordHasher
from ftpbf.parser import parse_row

PAYLOAD = "55:53:45:52:20:61:64:6d:69:6e:0d:0a"  # "USER admin\r\n"


def row(src="1.1.1.1", dst="2.2.2.2", sp="40000", dp="21", payload=PAYLOAD, v6=("", "")):
    return ["1700000000.5", src, dst, v6[0], v6[1], sp, dp, "3", payload]


def test_client_to_server():
    e = parse_row(row(), {21})
    assert (e.direction, e.client_ip, e.server_ip, e.server_port, e.stream) == ("c2s", "1.1.1.1", "2.2.2.2", 21, 3)
    assert e.data == b"USER admin\r\n"


def test_server_to_client_and_custom_port():
    e = parse_row(row(sp="2121", dp="40000"), {2121})
    assert (e.direction, e.client_ip, e.server_ip, e.server_port) == ("s2c", "2.2.2.2", "1.1.1.1", 2121)


def test_foreign_port_header_and_empty_payload_skipped():
    assert parse_row(row(dp="80"), {21}) is None
    assert parse_row(["frame.time_epoch"] + ["x"] * 8, {21}) is None
    assert parse_row(row(payload=""), {21}) is None


def test_ipv6():
    e = parse_row(row(src="", dst="", v6=("fe80::1", "fe80::2")), {21})
    assert e.client_ip == "fe80::1" and e.server_ip == "fe80::2"


def test_hash_never_contains_plaintext():
    h = PasswordHasher(salt=b"s", length=12)
    d = h.digest(b"Winter2024!")
    assert len(d) == 12 and "winter" not in d.lower()
    assert d == h.digest(b"Winter2024!") != h.digest(b"Winter2025!")


def test_salt_changes_digest():
    assert PasswordHasher(b"a").digest(b"pw") != PasswordHasher(b"b").digest(b"pw")
    assert PasswordHasher().digest(b"pw") != PasswordHasher().digest(b"pw")  # random salt per run


def test_sequence_number_column_is_optional():
    assert parse_row(row(), {21}).seq is None  # 9-column TSV exported by an older version
    assert parse_row(row() + ["3054196731"], {21}).seq == 3054196731
    assert parse_row(row() + [""], {21}).seq is None


def test_malformed_sequence_number_row_is_skipped():
    assert parse_row(row() + ["abc"], {21}) is None
