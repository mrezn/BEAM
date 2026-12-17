"""Regressions for the 2026-08-14 run failures.

Covers the three defects that made that study non-paper-valid:
  * an unusable Ollama model degraded every stage instead of failing the run;
  * the mission guard vetoed every containment action on the attack path;
  * report figures blanked whenever the LLM provenance was a fallback.
"""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest

from defender.decision.llm_client import LLMClient
from eval.reports.build_figures import _llm_arm_rows
from eval.reports.load_results import _canonical_alignment_fields
from eval.runners.run_stage import _confirmed_compromised_nodes, enrich_candidate_rankings
from game.availability_guard import pre_action_mission_guard


# --------------------------------------------------------------- LLM preflight
def test_preflight_reports_missing_model_with_actionable_error(monkeypatch):
    client = LLMClient({"provider": "ollama", "model_name": "gemma4:e4b"})
    monkeypatch.setattr(LLMClient, "available_models", lambda self, timeout_seconds=5.0: ["gemma3n:e4b"])
    result = client.preflight()
    assert result["reachable"] is True
    assert result["model_present"] is False
    assert result["ok"] is False
    assert "gemma4:e4b" in result["error"]
    assert "ollama pull" in result["error"]
    assert result["available_models"] == ["gemma3n:e4b"]


def test_preflight_accepts_implicit_latest_tag(monkeypatch):
    client = LLMClient({"provider": "ollama", "model_name": "gemma3n:e4b"})
    monkeypatch.setattr(LLMClient, "available_models", lambda self, timeout_seconds=5.0: ["gemma3n:e4b:latest"])
    assert client.preflight()["ok"] is True


def test_preflight_reports_unreachable_endpoint(monkeypatch):
    def explode(self, timeout_seconds=5.0):
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(LLMClient, "available_models", explode)
    result = LLMClient({"provider": "ollama", "model_name": "any"}).preflight()
    assert result["reachable"] is False
    assert result["ok"] is False
    assert "ConnectionRefusedError" in result["error"]


def test_mock_provider_preflight_is_always_ok():
    assert LLMClient({"provider": "mock"}).preflight()["ok"] is True


# ------------------------------------------------------------- mission guard
def test_guard_allows_containment_of_a_compromised_flow_source():
    payload = {"action": "quarantine_sensor", "target": "sen4"}
    assert pre_action_mission_guard(payload)["accepted"] is False
    allowed = pre_action_mission_guard(payload, compromised_nodes=["sen4"])
    assert allowed["accepted"] is True
    assert allowed["reason"] == "cut_flow_originates_at_compromised_node"
    assert "sen4_to_edge2_gw" in allowed["excused_compromised_flows"]


def test_guard_still_protects_a_shared_node_and_offers_a_substitution():
    rejected = pre_action_mission_guard(
        {"action": "isolate_sensor", "target": "edge2_gw"}, compromised_nodes=["sen4"]
    )
    assert rejected["accepted"] is False
    assert rejected["substitute_payload"] == {"action": "rate_limit", "target": "edge2_gw", "kbps": 64}
    assert rejected["reason"] == "critical_mission_flow_would_be_cut"


def test_guard_never_vetoes_a_degrading_action():
    for action in ("observe", "rate_limit", "reroute_traffic"):
        result = pre_action_mission_guard({"action": action, "target": "edge2_gw"})
        assert result["accepted"] is True, action
        assert result["unreachable_critical_flows"] == []


def test_compromised_nodes_follow_confirmed_evidence():
    state = {
        "entry_node": "sen4",
        "current_path": ["sen4", "edge2_gw", "edge2_vm_s4", "cloud_db"],
        "gateway_seen": True,
        "worker_seen": False,
        "cloud_seen": False,
    }
    assert _confirmed_compromised_nodes(state) == ["sen4", "edge2_gw"]
    state["worker_seen"] = True
    assert _confirmed_compromised_nodes(state) == ["sen4", "edge2_gw", "edge2_vm_s4"]


# --------------------------------------------------------- report robustness
def test_candidate_rankings_fall_back_to_the_system_offered_set():
    active = [
        {"id": "D0_observe", "base_reward": 0.05, "base_cost": 0.02},
        {"id": "D1_quarantine_sen4", "base_reward": 0.75, "base_cost": 0.20},
    ]
    game = {"defender_utilities": {"D0_observe": 0.10, "D1_quarantine_sen4": 0.80}}
    enriched = enrich_candidate_rankings([], active, game)
    assert [row["strategy_id"] for row in enriched] == ["D1_quarantine_sen4", "D0_observe"]
    assert {row["candidate_source"] for row in enriched} == {"system_offered"}
    assert enriched[0]["rank"] == 1


def test_llm_ranked_candidates_keep_their_provenance():
    enriched = enrich_candidate_rankings(
        [{"strategy_id": "D1_quarantine_sen4", "llm_rank": 1}],
        [{"id": "D1_quarantine_sen4", "base_reward": 0.75}],
        {"defender_utilities": {"D1_quarantine_sen4": 0.8}},
    )
    assert enriched[0]["candidate_source"] == "llm_ranked"


def test_failed_request_gets_an_explicit_alignment_label():
    fields = _canonical_alignment_fields(
        baseline_top_defender_strategy_id="D1_quarantine_sen4",
        raw_llm_selected_defender_strategy_id="",
        final_defender_strategy_id="D1_quarantine_sen4",
        llm_request_failed=True,
    )
    assert fields["raw_llm_alignment"] == "llm_request_failed"
    assert fields["final_executed_alignment"] == "followed"


def test_llm_arm_rows_include_fallback_provenance():
    frame = pd.DataFrame(
        [
            {"method": "llm_defender", "decision_source": "system_fallback"},
            {"method": "llm_defender", "decision_source": "llm_defender"},
            {"method": "baseline_game", "decision_source": "egt_baseline"},
        ]
    )
    assert len(_llm_arm_rows(frame)) == 2


def test_llm_arm_rows_tolerate_an_empty_frame():
    assert _llm_arm_rows(pd.DataFrame()).empty
