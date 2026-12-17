from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from defender.decision.defender_selector import GAME_ONLY_CANDIDATE_KEYS, _build_prompt_payload, _build_prompts
from eval.evidence_contract import (
    EvidenceScope,
    build_event,
    classify_capability_evidence,
    reconcile_events,
)
from eval.experimental_controls import (
    ORACLE_CONDITION,
    build_schedule,
    verify_reset,
)
from eval.metrics.benign_workload import aggregate_request_ledger
from eval.runners.run_stage import (
    _attacker_target_id,
    _read_latest_stage_memory,
    _terminal_empty_operation,
    bind_strategy_space_snapshot,
    resolve_security_outcome,
)
from game.strategy_runtime import _logger_attack_result, observe_attacker_outcome
from tools.audit_experiment_run import audit_run


def _context(**overrides):
    value = {
        "run_id": "run-1", "trial_id": "trial-1", "episode_id": "episode-1",
        "condition_id": "game_plus_llm", "stage_id": "1", "correlation_id": "corr-1",
        "operation_id": "op-1", "capability_id": "cap-1", "target_id": "target-1",
        "authenticated": False,
    }
    value.update(overrides)
    return value


def _event(*, success: bool, event_id: str = "event-1", occurred_at: str = "2026-09-30T00:00:05+00:00", **context):
    return build_event(
        context={**_context(), **context, "event_id": event_id},
        event_type="attack_result",
        observation_phase=context.get("observation_phase", "post_defense"),
        source="protected_service",
        trust="service_observation",
        occurred_at=occurred_at,
        payload={
            "evidence_role": "capability_observation",
            "attempt_observed": True,
            "outcome_observed": True,
            "capability_succeeded": success,
        },
    )


def _scope(**overrides):
    values = {
        **_context(),
        "observation_phase": "post_defense",
        "window_started_at": "2026-09-30T00:00:00+00:00",
        "window_ended_at": "2026-09-30T00:00:10+00:00",
    }
    values.update(overrides)
    values.pop("authenticated", None)
    return EvidenceScope(**values)


def test_finished_empty_operation_is_unknown_not_failure(monkeypatch):
    monkeypatch.setattr("game.strategy_runtime.request_json", lambda *args, **kwargs: {
        "status": 200,
        "json": {"operation_state": "finished", "terminal": True, "chain_summary": {"ability_link_count": 0, "successful_link_count": 0, "failed_link_count": 0}},
    })
    execution = {"status": "dispatched", "operation_id": "op-1", "plan": {"evidence_context": _context()}, "scenario_id": "s"}
    result = observe_attacker_outcome(
        execution, dispatch_url="http://bridge/caldera/dispatch", cloud_logger_url="",
        observation_window_seconds=0, poll_interval_seconds=0.01, timeout=1,
    )
    assert result["attacker_outcome"] == "indeterminate"
    assert result["attempt_status"] == "not_observed"
    assert result["reason"] == "terminal_empty_operation_no_attempt_evidence"
    assert _terminal_empty_operation(result) is True


def test_empty_operation_retry_gate_rejects_real_attempts_and_outcomes():
    terminal_empty = {
        "attacker_outcome": "indeterminate",
        "reason": "terminal_empty_operation_no_attempt_evidence",
        "caldera_operation_state": "finished",
        "ability_link_count": 0,
        "successful_link_count": 0,
    }
    assert _terminal_empty_operation(terminal_empty) is True
    assert _terminal_empty_operation({**terminal_empty, "ability_link_count": 1}) is False
    assert _terminal_empty_operation({**terminal_empty, "attacker_outcome": "verified_failure"}) is False
    assert _terminal_empty_operation({**terminal_empty, "attacker_outcome": "verified_success"}) is False
    assert _terminal_empty_operation({**terminal_empty, "caldera_operation_state": "running"}) is False


def test_evidence_target_comes_from_selected_capability_not_scenario_tail():
    selection = {
        "id": "A1",
        "strategy": {"target_asset": "edge2_gw", "path": ["sen4", "edge2_gw"]},
    }
    assert _attacker_target_id(selection, {"target_asset": "cloud_db"}) == "edge2_gw"
    assert _attacker_target_id(None, {"target_asset": "cloud_db"}) == "cloud_db"


def test_foreign_operation_logger_event_is_rejected(monkeypatch):
    foreign = _event(success=False, operation_id="op-foreign")
    monkeypatch.setattr("game.strategy_runtime.request_json", lambda *args, **kwargs: {"json": {"events": [foreign]}})
    assert _logger_attack_result("http://logger/attack/event", "op-1", 1, evidence_context=_context()) is None


def test_orchestration_result_cannot_mask_capability_result(monkeypatch):
    context = _context(observation_phase="post_defense")
    capability = _event(success=False, observation_phase="post_defense")
    orchestration = build_event(
        context={**context, "event_id": "orchestration-1"},
        event_type="attack_result",
        observation_phase="post_defense",
        source="caldera_dispatch_bridge",
        trust="orchestrator_bound",
        payload={
            "evidence_role": "orchestration_only",
            "attempt_observed": True,
            "outcome_observed": False,
            "capability_succeeded": None,
        },
    )
    monkeypatch.setattr(
        "game.strategy_runtime.request_json",
        lambda *args, **kwargs: {"json": {"events": [capability, orchestration]}},
    )

    selected = _logger_attack_result(
        "http://logger/attack/event", "op-1", 1, evidence_context=context
    )

    assert selected is not None
    assert selected["event_id"] == capability["event_id"]
    assert selected["payload"]["capability_succeeded"] is False


def test_stale_duplicate_out_of_order_and_epoch_events_are_quarantined():
    accepted = _event(success=False, event_id="a", occurred_at="2026-09-30T00:00:05+00:00", mtd_epoch=4)
    duplicate = dict(accepted)
    stale = _event(success=False, event_id="b", occurred_at="2026-09-29T23:59:00+00:00", mtd_epoch=4)
    out_of_order = _event(success=False, event_id="c", occurred_at="2026-09-30T00:00:04+00:00", mtd_epoch=4)
    wrong_epoch = _event(success=False, event_id="d", occurred_at="2026-09-30T00:00:06+00:00", mtd_epoch=5)
    result = reconcile_events([accepted, duplicate, stale, out_of_order, wrong_epoch], _scope(mtd_epoch=4))
    reasons = {reason for item in result["quarantined"] for reason in item["reasons"]}
    assert {"duplicate_event_id", "stale_event", "out_of_order_event", "foreign_mtd_epoch"} <= reasons


def test_documented_parent_child_operation_mapping_is_accepted():
    child = _event(success=True, operation_id="child-op")
    result = reconcile_events([child], _scope(operation_mappings={"op-1": "child-op"}))
    assert result["accepted_count"] == 1


def test_capability_classifier_preserves_failure_continuing_missing_and_conflict():
    failed = classify_capability_evidence([_event(success=False)], dispatch_status="dispatched", operation_state="finished", ability_link_count=1)
    assert failed["observed_attacker_outcome"] == "verified_capability_loss"
    continuing = classify_capability_evidence([_event(success=True)], dispatch_status="dispatched", operation_state="finished", ability_link_count=1)
    assert continuing["observed_attacker_outcome"] == "continuing_attack"
    missing = classify_capability_evidence([], dispatch_status="dispatched", operation_state="finished", ability_link_count=0)
    assert missing["observed_attacker_outcome"] == "unknown"
    conflict = classify_capability_evidence([_event(success=True, event_id="x"), _event(success=False, event_id="y")], dispatch_status="dispatched", operation_state="finished", ability_link_count=2)
    assert conflict["observed_attacker_outcome"] == "invalid"
    assert conflict["conflicting_evidence"] is True


def test_observation_only_does_not_inflate_defense_success():
    outcome = resolve_security_outcome(
        previous_state={"path_stage": 2, "attack_active": True},
        next_state={"path_stage": 2},
        attacker_execution={"outcome_evidence": {"attacker_outcome": "verified_failure", "result_source": "correlated_capability_observation", "confirmation_persisted": True}},
        defender_execution={"status": "observe_only", "payload": {"action": "observe"}},
        effect_validation={"defense_confirmed": False, "effects_confirmed": False},
    )
    assert outcome["observed_attacker_outcome"] == "verified_capability_loss"
    assert outcome["defense_success"] is False


def test_memory_is_rejected_across_condition_and_allowed_within_episode(tmp_path: Path):
    path = tmp_path / "stages.jsonl"
    row = {
        "scenario_id": "s", "stage_id": 1,
        "experimental_identity": {"condition_id": "game_only", "trial_id": "t", "episode_id": "e", "memory_identity": "m"},
        "selection": {"defender": {"id": "D1"}},
        "stage_validation": {"defender_execution_status": "executed", "defense_confirmed": True, "stage_success": False},
        "state_summary": {"defense_success": None, "attack_effect_success": None},
        "execution": {"defender": {"status": "executed"}},
    }
    path.write_text(json.dumps(row) + "\n", encoding="utf-8")
    assert _read_latest_stage_memory(path, "s", condition_id="llm_no_game", trial_id="t", episode_id="e") == {}
    memory = _read_latest_stage_memory(path, "s", condition_id="game_only", trial_id="t", episode_id="e")
    assert memory["previous_stage_id"] == 1
    assert memory["previous_defense_success"] is None


def _prompt(mode: str):
    defenders = [
        {"id": "D0", "name": "Observe", "description": "Observe safely", "action": "observe", "target": "", "base_cost": 0.0},
        {"id": "D1", "name": "Limit", "description": "Bound traffic", "action": "rate_limit", "target": "sen4", "base_cost": 0.2},
    ]
    return _build_prompt_payload(
        live_state={"scenario_id": "s", "entry_node": "sen4", "target_asset": "secret", "current_path": ["sen4", "secret"], "attack_active": True, "path_stage": 1, "qos": {}, "overhead": {}, "defender_observation": {}},
        selected_attacker={"id": "SECRET_ATTACK", "path": ["sen4", "secret"]},
        attacker_execution={"status": "dispatched"}, active_defenders=defenders,
        game_result={"defender_population": {"D0": 0.4, "D1": 0.6}, "defender_utilities": {"D0": 0.1, "D1": 0.7}},
        stage_memory={"previous_defender_strategy_id": "D1", "previous_defense_success": None, "previous_defender_execution_status": "executed"},
        max_candidate_fields=None, prompt_mode="full", information_mode=mode,
    )


def test_masked_prompt_keeps_equal_non_game_fields_and_hides_labels():
    full, masked = _prompt("full"), _prompt("llm_only")
    for full_candidate, masked_candidate in zip(full["active_defender_candidates"], masked["active_defender_candidates"]):
        expected = {k: v for k, v in full_candidate.items() if k not in GAME_ONLY_CANDIDATE_KEYS}
        assert masked_candidate == expected
    blob = json.dumps(masked)
    assert "SECRET_ATTACK" not in blob
    assert '"current_path"' not in blob
    assert "baseline_alignment" not in masked["required_schema"]
    _, serialized = _build_prompts(masked)
    assert '"previous_defense_outcome": "unknown"' in serialized
    assert '"previous_failed_same_action": false' in serialized


def test_schedule_counterbalances_and_labels_oracle_explicitly():
    schedule = build_schedule(study_id="study", scenarios=["s"], seeds=[1, 2], include_oracle=True)
    oracle = [row for row in schedule["rows"] if row["condition_id"] == ORACLE_CONDITION]
    assert oracle and all(row["oracle_extra_information"] for row in oracle)
    assert schedule["oracle_in_primary_comparison"] is False
    assert len({tuple(row["condition_id"] for row in schedule["rows"] if row["seed"] == seed) for seed in (1, 2)}) >= 1


def test_reset_verification_distinguishes_missing_zero_and_mismatch():
    initial = {"active_policy_actions": 0, "flow_rules_installed": 0, "meters_added": 0, "mtd_epoch": 0}
    assert verify_reset(initial, dict(initial))["verified"] is True
    missing = verify_reset(initial, {"active_policy_actions": 0})
    assert "missing_flow_rules_installed" in missing["reasons"]
    mismatch = verify_reset(initial, {**initial, "meters_added": 1})
    assert "mismatch_meters_added" in mismatch["reasons"]


def test_strategy_comparability_is_bound_to_current_run_not_global_history(tmp_path: Path):
    run = tmp_path / "run"
    run.mkdir()
    (run / "manifest.json").write_text(json.dumps({"schema_version": "llm-mtd-run-manifest-v3"}), encoding="utf-8")
    strategy_space = tmp_path / "strategy_space.json"
    strategy_space.write_text('{"schema_version":"test-v1","strategies":[]}', encoding="utf-8")
    # A stale global history file is deliberately present but is not an input
    # to the run-scoped binding.
    (tmp_path / "stage_history.jsonl").write_text(
        json.dumps({"strategy_space_checksum": "stale-checksum"}) + "\n",
        encoding="utf-8",
    )

    first = bind_strategy_space_snapshot(run, strategy_space)
    second = bind_strategy_space_snapshot(run, strategy_space)
    assert first["matches"] is True
    assert second["matches"] is True
    assert first["reference_source"] == "current_run_manifest"
    assert Path(first["snapshot_path"]).is_file()

    strategy_space.write_text('{"schema_version":"test-v2","strategies":[]}', encoding="utf-8")
    changed = bind_strategy_space_snapshot(run, strategy_space)
    assert changed["matches"] is False
    assert changed["reasons"] == ["current_strategy_space_changed_after_run_binding"]


def test_benign_accounting_deduplicates_retries_and_includes_timeouts():
    rows = [
        {"request_id": "a", "attempt": 1, "response_received": False, "response_correct": False, "status": "failed", "latency_ms": 50},
        {"request_id": "a", "attempt": 2, "response_received": True, "response_correct": True, "status": "completed", "latency_ms": 80},
        {"request_id": "b", "attempt": 1, "response_received": False, "response_correct": False, "status": "timed_out", "latency_ms": 1500},
    ]
    result = aggregate_request_ledger(rows, deadline_ms=1000, window_seconds=10)
    assert result["offered"] == 2
    assert result["completed"] == 1
    assert result["deadline_met"] == 1
    assert result["timed_out"] == 1
    assert result["retries"] == 1
    assert result["latency_sample_count"] == 2


def test_independent_audit_detects_deliberately_defective_empty_operation(tmp_path: Path):
    run = tmp_path / "run"
    (run / "raw").mkdir(parents=True)
    (run / "traces").mkdir()
    (run / "manifest.json").write_text(json.dumps({"schema_version": "llm-mtd-run-manifest-v3", "git_worktree": {"clean": True}}), encoding="utf-8")
    schedule = build_schedule(study_id="run", scenarios=["s"], seeds=[1], conditions=["game_only"])
    (run / "schedule.json").write_text(json.dumps(schedule), encoding="utf-8")
    row = schedule["rows"][0]
    stage = {
        "schema_version": "llm-mtd-stage-result-v3", "run_id": "stage_bad", "model_mode": "egt",
        "experimental_identity": {**{k: row[k] for k in ("condition_id", "trial_id", "episode_id")}, "stage_id": "1", "schedule_id": schedule["schedule_hash"]},
        "execution": {"attacker": {"operation_id": "op", "operation_status": "finished", "ability_link_count": 0, "outcome_evidence": {"caldera_operation_state": "finished", "ability_link_count": 0, "attacker_outcome": "verified_failure"}}},
        "stage_validation": {},
    }
    (run / "raw" / "stage_bad.json").write_text(json.dumps(stage), encoding="utf-8")
    report = audit_run(run)
    codes = {item["code"] for item in report["findings"]}
    assert "empty_operation_false_failure" in codes
    assert report["passed"] is False


def test_independent_audit_does_not_call_empty_operation_ids_reused(tmp_path: Path):
    run = tmp_path / "run"
    (run / "raw").mkdir(parents=True)
    (run / "traces").mkdir()
    strategy = run / "configurations" / "strategy.json"
    strategy.parent.mkdir()
    strategy.write_text("{}", encoding="utf-8")
    import hashlib
    digest = hashlib.sha256(strategy.read_bytes()).hexdigest()
    (run / "manifest.json").write_text(json.dumps({
        "schema_version": "llm-mtd-run-manifest-v3",
        "git_worktree": {"clean": True},
        "strategy_space_snapshot": {"sha256": digest, "snapshot_path": "configurations/strategy.json"},
    }), encoding="utf-8")
    schedule = build_schedule(study_id="run", scenarios=["s"], seeds=[1], conditions=["game_only"])
    (run / "schedule.json").write_text(json.dumps(schedule), encoding="utf-8")
    row = schedule["rows"][0]
    stage = {
        "schema_version": "llm-mtd-stage-result-v3",
        "run_id": "stage-empty-ids",
        "strategy_space_checksum": digest[:16],
        "model_mode": "egt",
        "experimental_identity": {
            **{key: row[key] for key in ("condition_id", "trial_id", "episode_id")},
            "stage_id": "1", "schedule_id": schedule["schedule_hash"],
        },
        "execution": {"attacker": {
            "operation_id": "",
            "pre_defense_operation": {"operation_id": ""},
            "outcome_evidence": {"attacker_outcome": "indeterminate"},
        }},
        "stage_validation": {},
    }
    (run / "raw" / "stage_empty_ids.json").write_text(json.dumps(stage), encoding="utf-8")
    codes = {item["code"] for item in audit_run(run)["findings"]}
    assert "precheck_reused_postdefense" not in codes
