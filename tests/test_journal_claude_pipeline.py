"""Journal pipeline: Claude CLI provider, decision schema, evidence, belief, game."""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest

from defender.decision.action_semantics import critical_flows_affected, qualitative_counters
from defender.decision.belief import belief_top, keyword_belief, normalize_belief, oracle_belief, parse_hypothesis
from defender.decision.defender_selector import (
    GAME_ONLY_CANDIDATE_KEYS,
    _build_prompt_payload,
    decision_json_schema,
    infer_attack_belief,
    select_defender_strategy,
)
from defender.decision.evidence import build_defender_evidence
from defender.decision.llm_client import LLMClient
from game.game_model import critical_flows_cut, evolutionary_step

FAKE_CLAUDE = r'''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if args[:2] == ["auth", "status"]:
    print(json.dumps({"authMethod": "oauth_token" if os.environ.get("CLAUDE_CODE_OAUTH_TOKEN") else "none"}))
    sys.exit(0)
assert "ANTHROPIC_API_KEY" not in os.environ, "API key must be removed for OAuth billing"
assert args[args.index("--tools") + 1] == ""
stdin = sys.stdin.read()
schema = json.loads(args[args.index("--json-schema") + 1]) if "--json-schema" in args else {}
props = schema.get("properties", {})
if "selected_defender_strategy_id" in props:
    ids = props["selected_defender_strategy_id"]["enum"]
    out = {"attack_hypothesis": {"benign": 0.05, "recon": 0.8, "traffic_pressure": 0.05, "exploit": 0.05, "pivot": 0.05},
           "evidence_cited": ["ET SCAN"], "selected_defender_strategy_id": ids[-1],
           "ranked_candidates": [{"strategy_id": i, "rationale": "x"} for i in ids],
           "reasoning_summary": "recon against gateway", "decision_mode": "reactive_containment",
           "urgency_level": "high", "confidence": 0.8, "baseline_alignment": "overrode", "override_reason": "evidence"}
else:
    out = {"attack_hypothesis": {"benign": 0.1, "recon": 0.1, "traffic_pressure": 0.7, "exploit": 0.05, "pivot": 0.05},
           "evidence_cited": ["req/s"], "reasoning_summary": "pressure"}
print(json.dumps({"type": "result", "is_error": False, "result": "", "structured_output": out,
                  "total_cost_usd": 0.001, "modelUsage": {"claude-test-model": {}}}))
'''


@pytest.fixture()
def fake_claude(tmp_path, monkeypatch):
    path = tmp_path / "claude"
    path.write_text(FAKE_CLAUDE, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "test-token")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "must-be-stripped")
    return str(path)


def test_claude_cli_preflight_and_completion(fake_claude):
    client = LLMClient({"provider": "claude_cli", "model_name": "sonnet", "cli_path": fake_claude,
                        "json_schema": {"type": "object", "properties": {"x": {"type": "string"}}}})
    preflight = client.preflight()
    assert preflight["ok"] is True and preflight["auth_method"] == "oauth_token"
    trace = client.complete_json("system", "{}")
    assert json.loads(trace.raw_text)["attack_hypothesis"]["traffic_pressure"] == 0.7
    assert trace.model_digest == "claude-test-model"
    assert client.last_usage["total_cost_usd"] == 0.001


def test_claude_cli_preflight_requires_token(fake_claude, monkeypatch):
    monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN")
    result = LLMClient({"provider": "claude_cli", "model_name": "sonnet", "cli_path": fake_claude}).preflight()
    assert result["ok"] is False and "CLAUDE_CODE_OAUTH_TOKEN" in result["error"]


def _defenders():
    data = json.loads(Path("game/strategy_space_journal.json").read_text())
    keep = {"D0_observe", "D1_quarantine_sen4", "D2_rate_limit_sen4", "D10_rotate_edge2_gw_address"}
    return [item for item in data["defender_strategies"] if item["id"] in keep]


def test_selector_uses_enum_schema_and_records_hypothesis(fake_claude):
    defenders = _defenders()
    state = {"scenario_id": "sen4_edge2_clouddb", "entry_node": "sen4", "attack_active": True, "path_stage": 1,
             "qos": {}, "overhead": {}, "defender_observation": {},
             "defender_evidence": {"alerts": ["ET SCAN sweep"], "ops_notes": []}}
    game = {"defender_population": {d["id"]: 0.25 for d in defenders},
            "defender_utilities": {d["id"]: 0.1 for d in defenders}}
    result = select_defender_strategy(
        llm_config={"provider": "claude_cli", "model_name": "sonnet", "cli_path": fake_claude},
        live_state=state, selected_attacker={}, active_defenders=defenders, game_result=game,
    )
    assert result.request_success and result.selection["id"] in {d["id"] for d in defenders}
    assert belief_top(result.attack_hypothesis) == "recon"
    assert result.selection["attack_hypothesis"]["recon"] == pytest.approx(0.8)


def test_belief_inference_never_raises(fake_claude):
    ok = infer_attack_belief(llm_config={"provider": "claude_cli", "model_name": "haiku", "cli_path": fake_claude},
                             live_state={"defender_evidence": {"alerts": ["x"]}})
    assert ok["ok"] and belief_top(ok["belief"]) == "traffic_pressure"
    failed = infer_attack_belief(llm_config={"provider": "claude_cli", "model_name": "haiku", "cli_path": "/no/such"},
                                 live_state={})
    assert failed["ok"] is False and abs(sum(failed["belief"].values()) - 1) < 1e-9


def test_schema_ids_are_enumerated_and_game_fields_masked():
    schema = decision_json_schema(["D0_observe", "D2_rate_limit_sen4"], "llm_only")
    assert schema["properties"]["selected_defender_strategy_id"]["enum"] == ["D0_observe", "D2_rate_limit_sen4"]
    assert "baseline_alignment" not in schema["properties"]
    defenders = _defenders()
    payload = _build_prompt_payload(
        live_state={"scenario_id": "s", "qos": {}, "overhead": {}}, selected_attacker={}, attacker_execution={},
        active_defenders=defenders, game_result={}, stage_memory=None, max_candidate_fields=None,
        prompt_mode="full", information_mode="llm_only")
    blob = json.dumps(payload)
    for key in GAME_ONLY_CANDIDATE_KEYS:
        assert f'"{key}"' not in blob
    rotation = next(c for c in payload["active_defender_candidates"] if c["action"] == "rotate_address")
    assert rotation["effectiveness_by_attack_class"]["recon"] == "strong"


def test_action_semantics_follow_game_mitigation():
    assert qualitative_counters("rate_limit")["recon"] == "weak"
    assert qualitative_counters("rate_limit")["traffic_pressure"] == "strong"
    assert critical_flows_affected("isolate_sensor", "edge2_gw")["cut"]
    assert critical_flows_affected("rotate_address", "edge2_gw")["cut"] == []


def test_evidence_is_label_free_and_deterministic():
    strategy = {"id": "A10_subnet_rescan_edge2", "attack_class": "recon", "entry_node": "sen4",
                "target_asset": "edge2_gw", "path": ["sen4", "edge2_gw"], "name": "Rescan"}
    first = build_defender_evidence(live_state={}, attacker_strategy=strategy, attacker_dispatched=True,
                                    seed=7, stage_index=2)
    second = build_defender_evidence(live_state={}, attacker_strategy=strategy, attacker_dispatched=True,
                                     seed=7, stage_index=2)
    assert first == second
    blob = json.dumps(first["evidence"])
    assert "A10" not in blob and "Rescan" not in blob and '"recon"' not in blob
    assert first["ground_truth"]["attack_class"] == "recon"


def test_keyword_and_oracle_beliefs():
    belief = keyword_belief({"alerts": ["ET DOS Excessive HTTP POST rate 300 req/s"], "ops_notes": []})
    assert belief_top(belief) == "traffic_pressure"
    assert belief_top(oracle_belief("exploit")) == "exploit"
    assert belief_top(parse_hypothesis({"attack_hypothesis": {"Reconnaissance": 3, "dos": 1}})) == "recon"
    assert abs(sum(normalize_belief({}).values()) - 1.0) < 1e-9


def test_game_belief_changes_ranking_and_benign_prefers_observe():
    data = json.loads(Path("game/strategy_space_journal.json").read_text())
    scenario = "sen4_edge2_clouddb"
    attackers = [item for item in data["attacker_strategies"] if item["scenario_id"] == scenario]
    defenders = [item for item in data["defender_strategies"]
                 if item["id"] in {"D0_observe", "D1_quarantine_sen4", "D2A_rate_limit_sen4_mild", "D10_rotate_edge2_gw_address"}]
    state = {"scenario_id": scenario, "path_stage": 2, "attack_active": True, "confirmed_compromised_nodes": ["sen4"]}
    params = data["game_parameters"]

    def top(belief):
        game = evolutionary_step(attackers, defenders, state, parameters=params, attack_class_belief=belief)
        return max(game["defender_utilities"].items(), key=lambda kv: kv[1])[0]

    assert top(oracle_belief("benign")) == "D0_observe"
    assert top(oracle_belief("traffic_pressure")).startswith("D2A")
    assert top(oracle_belief("recon")).startswith("D10")
    no_belief = evolutionary_step(attackers, defenders, state, parameters=params)
    assert no_belief["attack_belief"] == {"applied": False}


def test_mission_penalty_discounts_compromised_endpoints():
    quarantine = {"action": "quarantine_sensor", "target": "sen4"}
    assert critical_flows_cut(quarantine) == 1.0
    assert critical_flows_cut(quarantine, ["sen4"], 0.5) == 0.5
    assert critical_flows_cut({"action": "rotate_address", "target": "edge2_gw"}) == 0.0


OLD_CLI = r'''#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
if "--effort" in args:
    print("error: unknown option '--effort'", file=sys.stderr); sys.exit(1)
sys.stdin.read()
print(json.dumps({"is_error": False, "result": "{\"attack_hypothesis\": {\"recon\": 1}}"}))
'''


def test_unsupported_cli_flags_are_dropped(tmp_path, monkeypatch):
    path = tmp_path / "claude"
    path.write_text(OLD_CLI)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    client = LLMClient({"provider": "claude_cli", "model_name": "haiku", "cli_path": str(path), "effort": "low"})
    trace = client.complete_json("s", "{}")
    assert "--effort" in client._dropped_flags
    assert belief_top(parse_hypothesis(json.loads(trace.raw_text))) == "recon"
