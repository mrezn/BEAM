"""Regression tests for the 2026-09 evaluation-correctness fixes.

Covers the reporting/instrumentation issues (baseline reconstruction, QoS
zero-flag key bug, unknown-vs-failed memory) and the harness fixes (true
LLM-only prompt isolation, scenario scoping of the extension defenders).
"""

from __future__ import annotations

import json
from pathlib import Path

from eval.runners.run_stage import _all_qos_deltas_zero
from eval.reports.load_results import _flatten_stage_row
from defender.decision.defender_selector import (
    _previous_defense_outcome,
    _previous_defense_failed_same_action,
    _build_prompt_payload,
)
from game.strategy_manager import StrategyManager

ROOT = Path(__file__).resolve().parents[1]


# ---- QoS zero-flag key bug -------------------------------------------------
def test_qos_zero_flag_false_for_suffixed_nonzero_deltas():
    qos = {
        "sensor_to_edge_latency_ms_delta": 3.36,
        "edge_to_cloud_latency_ms_delta": -5.0,
        "throughput_bytes_per_second_delta": 0.0,
    }
    assert _all_qos_deltas_zero({"qos": {}}, qos) is False


def test_qos_zero_flag_true_only_when_present_and_zero():
    qos = {
        "sensor_to_edge_latency_ms_delta": 0.0,
        "edge_to_cloud_latency_ms_delta": 0.0,
        "throughput_bytes_per_second_delta": 0.0,
    }
    assert _all_qos_deltas_zero({"qos": {}}, qos) is True


def test_qos_zero_flag_false_when_no_delta_keys_present():
    # Missing evidence is not a zero measurement.
    assert _all_qos_deltas_zero({"qos": {}}, {}) is False


# ---- unknown vs failed memory ----------------------------------------------
def test_absent_prior_success_is_unknown_not_failure():
    mem = {"previous_defender_strategy_id": "D1", "previous_defense_success": None,
           "previous_defender_execution_status": "executed"}
    assert _previous_defense_outcome(mem) == "unknown"
    flags = _previous_defense_failed_same_action(
        stage_memory=mem, active_defenders=[{"id": "D1"}])
    assert flags["D1"] is False


def test_explicit_false_with_execution_is_failure():
    mem = {"previous_defender_strategy_id": "D1", "previous_defense_success": False,
           "previous_defender_execution_status": "executed"}
    assert _previous_defense_outcome(mem) == "failure"
    flags = _previous_defense_failed_same_action(
        stage_memory=mem, active_defenders=[{"id": "D1"}, {"id": "D2"}])
    assert flags == {"D1": True, "D2": False}


def test_success_is_not_failure():
    mem = {"previous_defender_strategy_id": "D1", "previous_defense_success": True}
    assert _previous_defense_outcome(mem) == "success"


# ---- baseline reconstruction (report) --------------------------------------
def test_report_prefers_recorded_baseline_over_shortlist():
    row = {
        "model_mode": "egt_llm",
        "scenario_id": "sen4_edge2_clouddb",
        "stage_id": 5,
        "selection": {"defender": {"id": "D2B_rate_limit_sen4_hard"}},
        "raw_llm_selected_defender_strategy_id": "D2B_rate_limit_sen4_hard",
        "final_defender_strategy_id": "D2B_rate_limit_sen4_hard",
        # recorded baseline = the model's pick -> followed
        "baseline_top_defender_strategy_id": "D2B_rate_limit_sen4_hard",
        # a shortlist that would reconstruct a DIFFERENT baseline (would flip to overrode)
        "llm_ranked_candidates": [
            {"strategy_id": "D1_quarantine_sen4", "baseline_utility_prior": 0.9},
            {"strategy_id": "D2B_rate_limit_sen4_hard", "baseline_utility_prior": 0.1},
        ],
    }
    flat = _flatten_stage_row(row, method="llm_defender", trace_index={})
    assert flat["baseline_top_defender_strategy_id"] == "D2B_rate_limit_sen4_hard"
    assert flat["raw_llm_alignment"] == "followed"


def test_report_reconstructs_baseline_only_when_missing():
    row = {
        "model_mode": "egt_llm",
        "scenario_id": "sen4_edge2_clouddb",
        "stage_id": 6,
        "selection": {"defender": {"id": "D1_quarantine_sen4"}},
        "raw_llm_selected_defender_strategy_id": "D1_quarantine_sen4",
        "final_defender_strategy_id": "D1_quarantine_sen4",
        "baseline_top_defender_strategy_id": "",  # nothing recorded
        "llm_ranked_candidates": [
            {"strategy_id": "D2B_rate_limit_sen4_hard", "baseline_utility_prior": 0.9},
        ],
    }
    flat = _flatten_stage_row(row, method="llm_defender", trace_index={})
    assert flat["baseline_top_defender_strategy_id"] == "D2B_rate_limit_sen4_hard"


# ---- true LLM-only prompt isolation ----------------------------------------
def _payload(information_mode):
    defs = [
        {"id": "D0_observe", "action": "observe", "target": ""},
        {"id": "D2_rate_limit_sen4", "action": "rate_limit", "target": "sen4", "base_cost": 0.2},
    ]
    game = {"defender_population": {"D0_observe": 0.5, "D2_rate_limit_sen4": 0.5},
            "defender_utilities": {"D0_observe": 0.3, "D2_rate_limit_sen4": 0.6}}
    state = {"scenario_id": "sen4_edge2_clouddb", "current_path": ["sen4", "edge2_gw"],
             "attack_active": True, "path_stage": 2, "entry_node": "sen4",
             "target_asset": "cloud_db", "qos": {}, "overhead": {}}
    return _build_prompt_payload(
        live_state=state, selected_attacker={"id": "A2"}, attacker_execution={},
        active_defenders=defs, game_result=game, stage_memory=None,
        max_candidate_fields=None, prompt_mode="full", information_mode=information_mode)


def test_llm_only_prompt_withholds_game_information():
    blob = json.dumps(_payload("llm_only"))
    assert "baseline_top_defender" not in blob
    assert "baseline_utility_prior" not in blob
    assert "defender_population_share" not in blob
    payload = _payload("llm_only")
    assert payload.get("game_information_withheld") is True
    cand = payload["active_defender_candidates"][0]
    assert "baseline_utility_prior" not in cand
    assert "defender_population_share" not in cand
    assert {"strategy_id", "action", "target", "description", "declared_cost", "declared_effects"} <= set(cand)


def test_full_prompt_still_carries_game_information():
    payload = _payload("full")
    assert "baseline_top_defender" in payload
    assert any("baseline_utility_prior" in c for c in payload["active_defender_candidates"])


# ---- scenario scoping of extension defenders -------------------------------
def _active_defender_ids(scenario_id, path, path_stage=2):
    mgr = StrategyManager.from_file()
    state = {"scenario_id": scenario_id, "path_stage": path_stage, "raw_path_stage": path_stage,
             "current_path": path, "entry_node": path[0], "target_asset": path[-1],
             "attack_active": True, "attack_effect_success": True,
             "gateway_seen": path_stage >= 1, "worker_seen": path_stage >= 2,
             "cloud_seen": path_stage >= 3,
             "mulval": {"current_path_risk": 0.8, "plausible_paths": [path]}, "path_evidence": {}}
    return set(mgr.active_lists(state, strict_preconditions=False)["defender_ids"])


def test_sen4_rate_limits_do_not_leak_into_sen6_scenario():
    ids = _active_defender_ids("sen6_edge3_clouddb", ["sen6", "edge3_gw", "edge3_vm_s6", "cloud_db"])
    for leaked in ("D2A_rate_limit_sen4_mild", "D2B_rate_limit_sen4_hard",
                   "D10_rotate_edge2_gw_address", "D14_harden_edge2_vm_s4"):
        assert leaked not in ids, f"{leaked} leaked into sen6 scenario"


def test_sen4_rate_limits_present_in_their_own_scenario():
    ids = _active_defender_ids("sen4_edge2_clouddb", ["sen4", "edge2_gw", "edge2_vm_s4", "cloud_db"])
    assert "D2A_rate_limit_sen4_mild" in ids
    assert "D10_rotate_edge2_gw_address" in ids


def test_edge2_gateway_scenario_excludes_self_rotation_of_entry():
    # rotating edge2_gw when it is the attacker's entry is meaningless; scoped out.
    ids = _active_defender_ids("edge2_gateway_clouddb", ["edge2_gw", "edge2_vm_s4", "cloud_db"])
    assert "D10_rotate_edge2_gw_address" not in ids
    assert "D12_rotate_edge2_gw_address_fast" not in ids
