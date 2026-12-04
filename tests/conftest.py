import os

import pytest

from ftpbf.sources import resolve_tshark


def pytest_sessionstart(session):
    """In CI (FTPBF_REQUIRE_TSHARK=1) a missing tshark is an error, not 30+ silently skipped tests."""
    if os.environ.get("FTPBF_REQUIRE_TSHARK") == "1" and resolve_tshark() is None:
        pytest.exit("FTPBF_REQUIRE_TSHARK=1 but tshark was not found: refusing to skip the integration tests",
                    returncode=2)
