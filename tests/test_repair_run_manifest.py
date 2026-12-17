import hashlib
import json

from tools.repair_run_manifest import build_manifest, main


def test_rebuilds_truncated_manifest(tmp_path):
    run = tmp_path / "20261126T011721Z-ecf6e3b0"
    (run / "configurations").mkdir(parents=True)
    (run / "raw").mkdir()
    snapshot = run / "configurations" / "strategy_space-abc.json"
    snapshot.write_text('{"x": 1}')
    digest = hashlib.sha256(snapshot.read_bytes()).hexdigest()
    (run / "raw" / "live_stage_history.jsonl").write_text(
        json.dumps({"timing": {"stage_started_at": "2026-11-26T01:18:56Z"}, "binding": {"expected_sha256": digest}}) + "\n")
    (run / "manifest.json").write_text("")
    assert main(["--run-dir", str(run)]) == 0
    manifest = json.loads((run / "manifest.json").read_text())
    assert manifest["run_id"] == run.name and manifest["git_revision"] == "ecf6e3b0"
    assert manifest["strategy_space_snapshot"]["sha256"] == digest
    assert manifest["repaired"]["strategy_snapshot_verified_against_stage_history"] is True
    assert (run / "manifest.json.broken").exists()
    assert main(["--run-dir", str(run)]) == 0  # readable now: no-op
