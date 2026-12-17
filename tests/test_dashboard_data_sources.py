from __future__ import annotations

import os
from pathlib import Path

from dashboard.dashboard_server import (
    dashboard_data_sources,
    discover_latest_run_dir,
    normalize_stage_history_row,
)


def _create_run(outputs: Path, run_id: str, modified_at: int) -> Path:
    run_dir = outputs / "runs" / run_id
    raw_dir = run_dir / "raw"
    raw_dir.mkdir(parents=True)
    (run_dir / "manifest.json").write_text("{}", encoding="utf-8")
    stage_history = raw_dir / "live_stage_history.jsonl"
    stage_history.write_text('{"stage_id": 1}\n', encoding="utf-8")
    (raw_dir / "live_decision_trace.jsonl").write_text('{"stage_id": 1}\n', encoding="utf-8")
    (raw_dir / "stage_summaries.jsonl").write_text('{"stage_id": 1}\n', encoding="utf-8")
    os.utime(stage_history, ns=(modified_at, modified_at))
    return run_dir


def test_dashboard_discovers_most_recent_active_run(tmp_path, monkeypatch):
    monkeypatch.delenv("DASHBOARD_RUN_DIR", raising=False)
    outputs = tmp_path / "outputs"
    _create_run(outputs, "older", 1_000)
    newest = _create_run(outputs, "newest", 2_000)

    assert discover_latest_run_dir(outputs) == newest.resolve()

    sources = dashboard_data_sources(project_root=tmp_path, output_root=outputs)
    assert sources["run_dir"] == newest.resolve()
    assert sources["eval_stage_history"] == newest.resolve() / "raw" / "live_stage_history.jsonl"
    assert sources["eval_decision_trace"] == newest.resolve() / "raw" / "live_decision_trace.jsonl"
    assert sources["eval_summary"] == newest.resolve() / "raw" / "stage_summaries.jsonl"


def test_dashboard_run_override_is_resolved_on_each_request(tmp_path, monkeypatch):
    outputs = tmp_path / "outputs"
    selected = _create_run(outputs, "selected", 1_000)
    _create_run(outputs, "newer", 2_000)
    monkeypatch.setenv("DASHBOARD_RUN_DIR", str(selected))

    sources = dashboard_data_sources(project_root=tmp_path, output_root=outputs)

    assert sources["run_dir"] == selected.resolve()
    assert sources["eval_summary"] == selected.resolve() / "raw" / "stage_summaries.jsonl"


def test_summary_rows_are_normalized_for_dashboard_decision_cards():
    normalized = normalize_stage_history_row({
        "scenario_id": "scenario-a",
        "stage_id": 7,
        "attacker_strategy_id": "A1",
        "defender_strategy_id": "D2",
        "execution": {
            "attacker_status": "dispatched",
            "defender_status": "executed",
            "defender_action": "rate_limit",
            "defender_target": "sensor-1",
        },
    })

    assert normalized["selection"]["attacker"]["id"] == "A1"
    assert normalized["selection"]["defender"]["id"] == "D2"
    assert normalized["execution"]["attacker"]["status"] == "dispatched"
    assert normalized["execution"]["defender"] == {
        "status": "executed",
        "action": "rate_limit",
        "target": "sensor-1",
    }
