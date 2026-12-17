from __future__ import annotations

from pathlib import Path

from defender.decision.defender_selector import select_non_llm_defender_strategy
from eval.runners.run_stage import resolve_security_outcome
from eval.settings import ResolvedConfig
from eval.metrics.qos_metrics import mission_availability, probe_liveness
from game.availability_guard import pre_action_mission_guard
from game.strategy_runtime import observe_attacker_outcome
from eval.evidence_contract import build_event


def _security_outcome(attacker_evidence: dict, *, executed: bool = True) -> dict:
    return resolve_security_outcome(
        previous_state={"path_stage": 2, "attack_active": True},
        next_state={"path_stage": 0, "drop_rules_active": True, "counters_stopped": True},
        attacker_execution={"outcome_evidence": attacker_evidence},
        defender_execution={"status": "executed" if executed else "observe_only", "payload": {"action": "quarantine_sensor"}},
        effect_validation={"defense_confirmed": True, "effects_confirmed": True},
    )


def test_rule_installation_alone_cannot_prove_defense_success() -> None:
    outcome = _security_outcome({"attacker_outcome": "indeterminate", "result_source": "none"})
    assert outcome["defense_success"] is False
    assert outcome["path_regressed"] is False


def test_terminal_failed_links_alone_cannot_prove_primary_containment() -> None:
    outcome = _security_outcome({
        "attacker_outcome": "verified_failure", "failed_link_count": 2,
        "newly_compromised_nodes": [], "target_reached": False,
        "confirmation_persisted": True, "result_source": "caldera_operation",
    })
    assert outcome["defense_success"] is False


def test_indeterminate_attacker_outcome_never_becomes_attack_or_defense_success() -> None:
    outcome = _security_outcome({"attacker_outcome": "indeterminate", "failed_link_count": 0})
    assert outcome["attack_effect_success"] is None
    assert outcome["defense_success"] is False


def test_observer_distinguishes_running_success_failure_and_timeout(monkeypatch) -> None:
    execution = {"status": "dispatched", "operation_id": "op-1", "dispatch_timestamp": "t", "scenario_id": "s", "attacker_id": "a"}
    monkeypatch.setattr("game.strategy_runtime.request_json", lambda *args, **kwargs: {
        "ok": True, "status": 200, "json": {"operation_state": "running", "terminal": False, "chain_summary": {}}, "error": ""
    })
    running = observe_attacker_outcome(execution, dispatch_url="http://bridge/caldera/dispatch", cloud_logger_url="", observation_window_seconds=0, poll_interval_seconds=0.01, timeout=1)
    assert running["attacker_outcome"] == "indeterminate"

    monkeypatch.setattr("game.strategy_runtime.request_json", lambda *args, **kwargs: {
        "ok": True, "status": 200, "json": {"operation_state": "finished", "terminal": True, "chain_summary": {"ability_link_count": 1, "successful_link_count": 1, "failed_link_count": 0}, "links": []}, "error": ""
    })
    success = observe_attacker_outcome(execution, dispatch_url="http://bridge/caldera/dispatch", cloud_logger_url="", observation_window_seconds=0, poll_interval_seconds=0.01, timeout=1)
    assert success["attacker_outcome"] == "indeterminate"
    assert success["reason"] == "terminal_operation_without_independent_capability_result"

    monkeypatch.setattr("game.strategy_runtime.request_json", lambda *args, **kwargs: {
        "ok": True, "status": 200, "json": {"operation_state": "finished", "terminal": True, "chain_summary": {"ability_link_count": 1, "successful_link_count": 0, "failed_link_count": 1}, "links": []}, "error": ""
    })
    failure = observe_attacker_outcome(execution, dispatch_url="http://bridge/caldera/dispatch", cloud_logger_url="", observation_window_seconds=0, poll_interval_seconds=0.01, timeout=1)
    assert failure["attacker_outcome"] == "indeterminate"

    context = {
        "run_id": "r", "trial_id": "t", "episode_id": "e", "condition_id": "c",
        "stage_id": "1", "correlation_id": "corr", "operation_id": "op-1",
        "capability_id": "a", "target_id": "target",
    }
    event = build_event(
        context=context, event_type="attack_result", observation_phase="post_defense",
        source="protected_service", trust="service_observation",
        payload={"evidence_role": "capability_observation", "attempt_observed": True, "outcome_observed": True, "capability_succeeded": True},
    )
    execution["plan"] = {"evidence_context": {**context, "observation_phase": "post_defense"}}
    def logger_result(url, *args, **kwargs):
        if "/events" in url:
            return {"ok": True, "status": 200, "json": {"events": [event]}, "error": ""}
        return {"ok": True, "status": 200, "json": {"operation_state": "running", "terminal": False, "chain_summary": {}}, "error": ""}
    monkeypatch.setattr("game.strategy_runtime.request_json", logger_result)
    logged = observe_attacker_outcome(execution, dispatch_url="http://bridge/caldera/dispatch", cloud_logger_url="http://logger/attack/event", observation_window_seconds=0, poll_interval_seconds=0.01, timeout=1)
    assert logged["attacker_outcome"] == "verified_success"
    assert logged["result_source"] == "correlated_capability_observation"


def test_observer_waits_for_operation_terminal_after_capability_event(monkeypatch) -> None:
    context = {
        "run_id": "r", "trial_id": "t", "episode_id": "e", "condition_id": "c",
        "stage_id": "1", "correlation_id": "corr", "operation_id": "dispatch-corr",
        "capability_id": "a", "target_id": "target", "observation_phase": "post_defense",
    }
    event = build_event(
        context=context,
        event_type="attack_result",
        observation_phase="post_defense",
        source="protected_service",
        trust="service_observation",
        payload={
            "evidence_role": "capability_observation",
            "attempt_observed": True,
            "outcome_observed": True,
            "capability_succeeded": True,
        },
    )
    operation_calls = 0

    def result(url, *args, **kwargs):
        nonlocal operation_calls
        if "/events" in url:
            return {"ok": True, "json": {"events": [event]}}
        operation_calls += 1
        terminal = operation_calls >= 2
        return {
            "ok": True,
            "json": {
                "operation_state": "finished" if terminal else "running",
                "terminal": terminal,
                "chain_summary": {"ability_link_count": 1, "successful_link_count": int(terminal)},
            },
        }

    monkeypatch.setattr("game.strategy_runtime.request_json", result)
    observed = observe_attacker_outcome(
        {
            "status": "dispatched",
            "operation_id": "caldera-op",
            "plan": {"evidence_context": context},
        },
        dispatch_url="http://bridge/caldera/dispatch",
        cloud_logger_url="http://logger/attack/event",
        observation_window_seconds=0.2,
        poll_interval_seconds=0.01,
        timeout=1,
    )
    assert operation_calls >= 2
    assert observed["attacker_outcome"] == "verified_success"
    assert observed["operation_terminal_confirmed"] is True
    assert observed["result_source"] == "correlated_capability_observation"


def test_observer_waits_for_bridge_relay_after_operation_is_terminal(monkeypatch) -> None:
    context = {
        "run_id": "r", "trial_id": "t", "episode_id": "e", "condition_id": "c",
        "stage_id": "1", "correlation_id": "corr", "operation_id": "dispatch-corr",
        "capability_id": "a", "target_id": "target", "observation_phase": "post_defense",
    }
    event = build_event(
        context=context,
        event_type="attack_result",
        observation_phase="post_defense",
        source="caldera_link_result",
        trust="attacker_observation_via_control_channel",
        payload={
            "evidence_role": "capability_observation",
            "attempt_observed": True,
            "outcome_observed": True,
            "capability_succeeded": False,
        },
    )
    logger_calls = 0

    def result(url, *args, **kwargs):
        nonlocal logger_calls
        if "/events" in url:
            logger_calls += 1
            return {
                "ok": True,
                "json": {"events": [event] if logger_calls >= 2 else []},
            }
        return {
            "ok": True,
            "json": {
                "operation_state": "finished",
                "terminal": True,
                "chain_summary": {
                    "ability_link_count": 1,
                    "successful_link_count": 1,
                    "failed_link_count": 0,
                },
            },
        }

    monkeypatch.setattr("game.strategy_runtime.request_json", result)
    observed = observe_attacker_outcome(
        {
            "status": "dispatched",
            "operation_id": "caldera-op",
            "plan": {"evidence_context": context},
        },
        dispatch_url="http://bridge/caldera/dispatch",
        cloud_logger_url="http://logger/attack/event",
        observation_window_seconds=0.2,
        poll_interval_seconds=0.01,
        timeout=1,
    )
    assert logger_calls >= 2
    assert observed["attacker_outcome"] == "verified_failure"
    assert observed["operation_terminal_confirmed"] is True
    assert observed["result_source"] == "correlated_capability_observation"


def test_baselines_do_not_need_an_llm_client() -> None:
    defenders = [
        {"id": "D0", "action": "observe", "name": "Observe"},
        {"id": "D1", "action": "quarantine_sensor", "name": "Quarantine"},
    ]
    result = select_non_llm_defender_strategy(
        mode="rule", live_state={"attack_active": False, "path_stage": 0},
        active_defenders=defenders, game_result={"defender_utilities": {"D0": 0.1, "D1": 0.2}},
    )
    assert result.selection["id"] == "D0"
    assert result.trace.provider == "not_used"


def test_yaml_wins_over_environment_unless_enabled(tmp_path: Path, monkeypatch) -> None:
    config_path = tmp_path / "model.yaml"
    config_path.write_text("model: {name: t, mode: egt_llm}\nllm: {provider: yaml_provider, model_name: yaml_model}\n", encoding="utf-8")
    monkeypatch.setenv("LLM_PROVIDER", "environment_provider")
    config = ResolvedConfig.from_model_config(config_path, output_root=tmp_path / "outputs")
    assert config.llm_config()["provider"] == "yaml_provider"
    assert config.run_dir.parent.name == "runs"


def test_initialized_study_run_can_hold_multiple_configuration_copies(tmp_path: Path) -> None:
    config_path = tmp_path / "model.yaml"
    config_path.write_text("model: {name: t, mode: egt}\n", encoding="utf-8")
    created = ResolvedConfig.from_model_config(config_path, output_root=tmp_path / "outputs")
    reused = ResolvedConfig.from_model_config(config_path, run_dir=created.run_dir)
    assert reused.run_dir == created.run_dir
    assert list((created.run_dir / "configurations").glob("*.yaml"))


def test_probe_liveness_and_mission_guard_protect_critical_flow() -> None:
    assert probe_liveness({"generated_total": 0, "gateway_received": 0, "gateway_forwarded": 0, "worker_requests": 0}, traffic_expected=True)["valid"] is False
    rejected = pre_action_mission_guard({"action": "quarantine_sensor", "target": "sen4"})
    assert rejected["accepted"] is False
    assert pre_action_mission_guard({"action": "quarantine_sensor", "target": "sen4"}, emergency_override=True)["accepted"] is True
    availability = mission_availability([{"flow_id": "critical", "critical": True, "reachable": True, "offered_load": 10, "completed_requests": 9}])
    assert availability["mission_available"] is True
    assert availability["completion_rate"] == 0.9
