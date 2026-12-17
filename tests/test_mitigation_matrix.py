"""The mitigation matrix (extension 2, decision layer).

Reproduces the worked example in ``MTD_EXTENSIONS_DESIGN.md`` section 2.3 and
checks the ranking consequences: the model stops recommending rate limiting
against a recon probe and starts recommending it against traffic pressure.
"""

from __future__ import annotations

import pytest

from game.game_model import (
    action_effectiveness,
    attack_class_of,
    canonical_defense_action,
    defender_utility,
    mitigation_for,
)


A6_RECON = {
    "id": "A6",
    "entry_node": "sen4",
    "path": ["sen4", "edge2_gw", "edge2_vm_s4", "cloud_db"],
    "target_asset": "cloud_db",
    "target_criticality": 0.82,
    "base_reward": 0.82,
    "base_cost": 0.45,
    "live_attack_type": "edge_to_cloud_probe",
}

A2_PRESSURE = {
    "id": "A2",
    "entry_node": "sen4",
    "path": ["sen4", "edge2_gw", "edge2_vm_s4"],
    "target_asset": "edge2_vm_s4",
    "target_criticality": 0.6,
    "base_reward": 0.6,
    "base_cost": 0.2,
    "live_attack_type": "sensor_to_edge_http_abuse",
}


def _defender(strategy_id, action, target, base_reward, base_cost, defense_cost):
    return {
        "id": strategy_id,
        "action": action,
        "target": target,
        "scenario_id": "*",
        "base_reward": base_reward,
        "base_cost": base_cost,
        "defense_cost": defense_cost,
    }


D2 = _defender("D2", "rate_limit", "sen4", 0.55, 0.13,
               {"attack_surface_shifting": 0.12, "negative_service_impact": 0.18, "attack_identification": 0.18})
D3 = _defender("D3", "isolate_sensor", "edge2_gw", 0.82, 0.42,
               {"attack_surface_shifting": 0.46, "negative_service_impact": 0.64, "attack_identification": 0.24})
D4 = _defender("D4", "isolate_sensor", "edge2_vm_s4", 0.74, 0.32,
               {"attack_surface_shifting": 0.34, "negative_service_impact": 0.42, "attack_identification": 0.28})


def _state(path_stage=2):
    return {
        "path_stage": path_stage,
        "attack_active": True,
        "attack_effect_success": False,
        "current_path": ["sen4", "edge2_gw", "edge2_vm_s4", "cloud_db"],
        "entry_node": "sen4",
        "target_asset": "cloud_db",
        "mulval": {"current_path_risk": 0.0},
        "overhead": {},
        "qos": {},
    }


def test_attack_class_inference():
    assert attack_class_of(A6_RECON) == "recon"
    assert attack_class_of(A2_PRESSURE) == "traffic_pressure"
    assert attack_class_of({"live_attack_type": "edge_gateway_service_probe"}) == "recon"
    assert attack_class_of({"live_attack_type": "worker_request_pressure"}) == "traffic_pressure"
    assert attack_class_of({"attack_class": "exploit"}) == "exploit"
    assert attack_class_of({"live_attack_type": "subnet_rescan"}) == "recon"
    # A bare vulnerability reference implies an exploit attempt.
    assert attack_class_of({"vulnerability_id": "CVE-2021-44228"}) == "exploit"


def test_rate_limit_is_worthless_against_recon_and_strong_against_pressure():
    assert mitigation_for(D2, A6_RECON) == 0.05
    assert mitigation_for(D2, A2_PRESSURE) == 0.85


def test_worked_example_effectiveness_drops_for_recon():
    """Design doc 2.3: eff(D2 vs A6) falls from 0.6345 under the matrix.

    The doc prints 0.4880, but that is an arithmetic slip: with base_reward
    0.55, target-match 0.80 and the stage bonus 0.08, only the action-bonus term
    changes (0.42 -> 0.05), so the exact value is
    0.45*0.55 + 0.35*0.05 + 0.20*0.80 + 0.08 = 0.505.  The qualitative claim
    (a large drop that reorders the ranking) is what matters and is asserted
    below.
    """
    eff = action_effectiveness(D2, A6_RECON, _state())
    assert eff == pytest.approx(0.505, abs=1e-3)
    assert eff < 0.6345


def test_rate_limit_effectiveness_rises_against_traffic_pressure():
    eff = action_effectiveness(D2, A2_PRESSURE, _state())
    assert eff > 0.6345  # rate limiting is now the right tool for pressure


def test_rate_limit_drops_below_isolation_against_a_recon_probe():
    """The model must stop recommending rate limiting against recon."""
    state = _state()
    u_d2 = defender_utility(A6_RECON, D2, state)
    u_d3 = defender_utility(A6_RECON, D3, state)
    u_d4 = defender_utility(A6_RECON, D4, state)
    assert u_d2 < u_d3
    assert u_d2 < u_d4


def test_rate_limit_wins_against_traffic_pressure():
    """...and start recommending it against pressure, where isolation is overkill."""
    state = _state()
    u_d2 = defender_utility(A2_PRESSURE, D2, state)
    u_d3 = defender_utility(A2_PRESSURE, D3, state)
    # Against traffic pressure the cheap, targeted meter should beat the
    # expensive gateway isolation on net defender utility.
    assert u_d2 > u_d3


def test_canonical_defense_action_aliases():
    assert canonical_defense_action("rate_limit_sensor") == "rate_limit"
    assert canonical_defense_action("quarantine_node") == "quarantine_sensor"
    assert canonical_defense_action("ip_hop") == "rotate_address"
    assert canonical_defense_action("observe") == "observe"


def test_rotate_address_is_a_credible_recon_mitigation():
    rotate = _defender("D10", "rotate_address", "edge2_gw", 0.70, 0.18,
                       {"attack_surface_shifting": 0.55, "negative_service_impact": 0.08, "attack_identification": 0.30})
    # Rotation blunts recon (0.82) far better than rate limiting (0.05) does,
    # at a fraction of isolation's mission cost.
    assert mitigation_for(rotate, A6_RECON) == 0.82
    state = _state()
    assert defender_utility(A6_RECON, rotate, state) > defender_utility(A6_RECON, D2, state)


def test_unknown_action_degrades_to_a_neutral_constant():
    weird = _defender("DX", "teleport", "sen4", 0.5, 0.1, {})
    assert mitigation_for(weird, A6_RECON) == 0.25


def test_class_inference_uses_word_boundaries_not_substrings():
    """Regression: 'load' in 'payload', 'recon' in 'reconfigure' must not
    misclassify. Only used as a fallback -- shipped strategies set attack_class
    explicitly -- but it must be robust for ad-hoc strategies."""
    assert attack_class_of({"live_attack_type": "benign_payload_upload"}) == "recon"
    assert attack_class_of({"name": "service_reconfigure"}) == "recon"
    # genuine tokens still classify
    assert attack_class_of({"live_attack_type": "http_abuse"}) == "traffic_pressure"
    assert attack_class_of({"live_attack_type": "lateral_pivot"}) == "pivot"
    # a vulnerability reference on a probe stays recon, not exploit
    assert attack_class_of({"live_attack_type": "subnet_rescan", "vulnerability_id": "X"}) == "recon"
