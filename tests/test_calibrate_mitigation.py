import csv
import json

from game.game_model import MITIGATION_PROFILES, mitigation_for
from tools.calibrate_mitigation import calibrate, main


def _steps(path, rows):
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["seed", "category", "action", "truth"])
        writer.writeheader()
        writer.writerows(rows)


def test_shrinkage_towards_base(tmp_path):
    steps = tmp_path / "steps.csv"
    _steps(steps, [{"seed": 1, "category": "continuing", "action": "rate_limit", "truth": "traffic_pressure"}] * 6
           + [{"seed": 1, "category": "pre_blocked", "action": "rate_limit", "truth": "traffic_pressure"}] * 5
           + [{"seed": 2, "category": "contained", "action": "observe", "truth": "recon"}])
    result = calibrate([steps], "calibrated_v2", 4.0)
    assert result["evidence"]["rate_limit|traffic_pressure"]["n"] == 6          # pre_blocked/observe skipped
    assert abs(result["table"]["rate_limit"][1] - (4 * 0.85) / 10) < 1e-3
    assert result["table"]["rate_limit"][3] == MITIGATION_PROFILES["calibrated_v2"]["rate_limit"][3]  # no data -> base
    assert result["seeds"] == ["1"]


def test_calibration_split_and_file(tmp_path):
    steps = tmp_path / "steps.csv"
    _steps(steps, [{"seed": 3, "category": "contained", "action": "rotate_address", "truth": "recon"}])
    out = tmp_path / "p.json"
    assert main(["--steps", str(steps), "--seeds", "1", "2", "--out", str(out)]) == 0
    assert json.loads(out.read_text())["evidence"] == {}                      # seed 3 excluded


def test_registered_emulation_profile():
    assert "calibrated_v3_emu" in MITIGATION_PROFILES
    value = mitigation_for({"action": "rate_limit"}, {"action_class": "traffic_pressure", "strategy_id": "A2"}, "calibrated_v3_emu")
    assert value < 0.3
