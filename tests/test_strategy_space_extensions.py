"""The extended strategy space stays internally consistent and game-loadable."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from game.game_model import MITIGATION, canonical_defense_action
from game.strategy_manager import StrategyManager


ROOT = Path(__file__).resolve().parents[1]
STRATEGY_SPACE = ROOT / "game" / "strategy_space.json"


@pytest.fixture(scope="module")
def space():
    return json.loads(STRATEGY_SPACE.read_text(encoding="utf-8"))


def test_new_defenders_are_present(space):
    ids = {d["id"] for d in space["defender_strategies"]}
    for expected in (
        "D2A_rate_limit_sen4_mild",
        "D2B_rate_limit_sen4_hard",
        "D2C_rate_limit_sen4_near_block",
        "D10_rotate_edge2_gw_address",
        "D11_rotate_edge2_vm_s4_address",
        "D12_rotate_edge2_gw_address_fast",
        "D13_rotate_edge2_gw_address_slow",
        "D14_harden_edge2_vm_s4",
    ):
        assert expected in ids, f"missing defender {expected}"


def test_graded_rate_limits_span_the_meter_range(space):
    by_id = {d["id"]: d for d in space["defender_strategies"]}
    assert by_id["D2A_rate_limit_sen4_mild"]["action_payload"]["kbps"] == 256
    assert by_id["D2B_rate_limit_sen4_hard"]["action_payload"]["kbps"] == 64
    assert by_id["D2C_rate_limit_sen4_near_block"]["action_payload"]["kbps"] == 16


def test_rotation_strategies_span_the_interval_range(space):
    by_id = {d["id"]: d for d in space["defender_strategies"]}
    ttls = {
        "D10_rotate_edge2_gw_address": 30,
        "D12_rotate_edge2_gw_address_fast": 10,
        "D13_rotate_edge2_gw_address_slow": 120,
    }
    for strategy_id, ttl in ttls.items():
        assert by_id[strategy_id]["action_payload"]["ttl_seconds"] == ttl


def test_rotation_has_low_mission_cost_versus_isolation(space):
    """The whole selling point of shuffling: low negative_service_impact."""
    by_id = {d["id"]: d for d in space["defender_strategies"]}
    rotate = by_id["D10_rotate_edge2_gw_address"]["defense_cost"]["negative_service_impact"]
    isolate = by_id["D9_isolate_edge2_gw"]["defense_cost"]["negative_service_impact"]
    assert rotate < 0.2
    assert isolate > 0.6
    assert rotate < isolate


def test_every_defender_action_is_in_the_mitigation_matrix(space):
    for defender in space["defender_strategies"]:
        action = canonical_defense_action(defender["action"])
        assert action in MITIGATION, f"{defender['id']} action {action} not in MITIGATION"


def test_rescan_attacker_is_present_and_recon_classed(space):
    by_id = {a["id"]: a for a in space["attacker_strategies"]}
    rescan = by_id["A10_subnet_rescan_edge2"]
    assert rescan["attack_class"] == "recon"
    assert rescan["live_attack_type"] == "subnet_rescan"
    assert rescan["executor"]["env"]["RESCAN_PROBE_RATE"] == "20"


def test_attackers_reference_registry_vulnerabilities(space):
    registry = json.loads(
        (ROOT / "environment" / "security" / "node_vulnerabilities.json").read_text(encoding="utf-8")
    )
    known_vulns = {
        vuln["vulnerability_id"]
        for node in registry["nodes"]
        for vuln in node.get("vulnerabilities", [])
    }
    referenced = 0
    for attacker in space["attacker_strategies"]:
        vuln_id = attacker.get("vulnerability_id")
        if vuln_id:
            assert vuln_id in known_vulns, f"{attacker['id']} references unknown {vuln_id}"
            referenced += 1
    assert referenced >= 5, "most exploit-bearing attackers should reference a vulnerability"


def test_rotation_is_preferred_early_and_isolation_is_an_escalation(space):
    """QoS-first policy: at a low path stage rotation/rate-limit are available
    but quarantine/isolate are gated out; isolation only unlocks once the
    attacker has advanced (path stage >= 2)."""
    manager = StrategyManager.from_file()

    def active_ids(stage):
        state = {
            "scenario_id": "sen4_edge2_clouddb", "path_stage": stage,
            "entry_node": "sen4", "target_asset": "cloud_db",
            "current_path": ["sen4", "edge2_gw", "edge2_vm_s4", "cloud_db"],
            "operational_constraints": {}, "mulval": {},
        }
        return set(manager.active_lists(state, strict_preconditions=False)["defender_ids"])

    early = active_ids(0)
    # rotation is available as the low-QoS-cost first move ...
    assert any(i.startswith("D10_rotate") or i.startswith("D12_rotate") or i.startswith("D13_rotate") for i in early)
    # ... while blunt quarantine/isolate are NOT first moves
    assert "D1_quarantine_sen4" not in early
    assert "D9_isolate_edge2_gw" not in early
    assert "D5_quarantine_sen6" not in early

    # once the attacker reaches the worker/cloud layer, isolation escalates in
    late = active_ids(2)
    assert ("D9_isolate_edge2_gw" in late) or ("D3_isolate_edge2_gw_for_sen4" in late) or ("D4_isolate_edge2_vm_s4" in late)


def test_escalation_tiers_are_tagged(space):
    by_id = {d["id"]: d for d in space["defender_strategies"]}
    assert by_id["D10_rotate_edge2_gw_address"]["escalation_tier"] == "preferred_stage0"
    for iso in ("D1_quarantine_sen4", "D9_isolate_edge2_gw", "D5_quarantine_sen6"):
        assert by_id[iso]["escalation_tier"] == "containment_stage2"
        assert by_id[iso]["activation"]["min_path_stage"] == 2


def test_strategy_space_still_loads_and_activates(space):
    manager = StrategyManager.from_file()
    state = {
        "scenario_id": "sen4_edge2_clouddb",
        "path_stage": 2,
        "entry_node": "sen4",
        "target_asset": "cloud_db",
        "current_path": ["sen4", "edge2_gw", "edge2_vm_s4", "cloud_db"],
        "operational_constraints": {},
        "mulval": {},
    }
    active = manager.active_lists(state, strict_preconditions=False)
    # the new rotate/harden/graded-rate defenders should be selectable
    active_ids = set(active["defender_ids"])
    assert active_ids & {"D10_rotate_edge2_gw_address", "D14_harden_edge2_vm_s4", "D2B_rate_limit_sen4_hard"}
