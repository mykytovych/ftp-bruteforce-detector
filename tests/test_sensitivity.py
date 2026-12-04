import csv
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "evaluation"))
import sensitivity  # noqa: E402

from tests.helpers import login_events  # noqa: E402


def _bruteforce_events():
    out = []
    for i in range(30):
        out += login_events(100 + i * 0.5, i, "admin", f"pw{i}", False)
    return out


DATA = [("bruteforce_fail", False, _bruteforce_events()), ("normal", False, [])]


def test_every_grid_names_a_real_threshold():
    from ftpbf.config import DetectionConfig
    assert set(sensitivity.GRIDS) <= set(DetectionConfig().to_dict())


def test_raising_a_threshold_past_the_attack_size_loses_recall():
    rows = sensitivity.sweep(DATA, ["bf_min_failures"])
    by_value = {r["value"]: r for r in rows if r["set"] == "basic"}
    assert by_value[10]["is_default"] and by_value[10]["recall"] == 1.0
    assert by_value[50]["recall"] == 0.0 and by_value[3]["recall"] == 1.0


def test_only_one_set_present_gives_no_duplicate_all_rows():
    rows = sensitivity.sweep(DATA, ["bf_window"])
    assert {r["set"] for r in rows} == {"basic"}


def test_csv_and_plot_are_written(tmp_path):
    rows = sensitivity.sweep(DATA, ["bf_min_failures", "bf_window"])
    sensitivity.save_csv(str(tmp_path / "s.csv"), rows)
    with open(tmp_path / "s.csv", encoding="utf-8") as f:
        assert {r["param"] for r in csv.DictReader(f)} == {"bf_min_failures", "bf_window"}
    pytest.importorskip("matplotlib")
    sensitivity.plot(rows, "basic", str(tmp_path / "p.png"), 100, 1)
    assert (tmp_path / "p.png").stat().st_size > 1000
