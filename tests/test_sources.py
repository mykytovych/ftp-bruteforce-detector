import sys

import pytest

from ftpbf import sources
from ftpbf.sources import TsharkError, iter_tshark_rows, resolve_tshark


def test_explicit_path_is_used_as_is():
    assert resolve_tshark(sys.executable) is not None
    assert resolve_tshark("definitely-not-a-binary-xyz") is None


def test_env_variable_is_used_when_not_in_path(monkeypatch):
    monkeypatch.setattr(sources.shutil, "which", lambda n: n if n == sys.executable else None)
    monkeypatch.setenv("FTPBF_TSHARK", sys.executable)
    assert resolve_tshark() == sys.executable


def test_windows_install_folders_are_a_fallback(monkeypatch, tmp_path):
    fake = tmp_path / "tshark.exe"
    fake.write_text("")
    monkeypatch.setattr(sources.shutil, "which", lambda n: None)
    monkeypatch.delenv("FTPBF_TSHARK", raising=False)
    monkeypatch.setattr(sources, "_WINDOWS_TSHARK", (str(fake),))
    assert resolve_tshark() == str(fake)


def test_missing_tshark_gives_actionable_error(monkeypatch):
    monkeypatch.setattr(sources, "resolve_tshark", lambda name="tshark": None)
    with pytest.raises(TsharkError, match="--tshark"):
        next(iter_tshark_rows("x.pcap", (21,)))
