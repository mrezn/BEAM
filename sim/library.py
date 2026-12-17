"""Strategy libraries and attacker classes for the analytical simulator.

Strategies use the same schema as ``game/strategy_space.json`` so that the
game-model functions apply unchanged.  Node names follow the testbed so the
mission-flow registry (``environment/security/mission_flows.json``) applies.
"""

from __future__ import annotations

from typing import Any

PATHS = {
    "P1": ["sen4", "edge2_gw", "edge2_vm_s4", "cloud_db"],      # sensor-layer entry
    "P2": ["cloud_policy", "cloud_db"],                           # cloud-layer entry (phished credential)
}

ATTACK_TEMPLATES = {
    # id: (name, class, base_cost, base_reward, criticality, attack_cost components)
    "GA1": ("Overflow / API abuse", "traffic_pressure", 0.25, 0.60, 0.55),
    "GA2": ("DestroyData", "exploit", 0.50, 0.85, 0.90),
    # Reconnaissance carries little immediate loss but enables the later
    # stages (lateral spread xi), so its target value reflects that role.
    "GA3": ("Recon + Lateral", "recon", 0.15, 0.55, 0.70),
    "GA4": ("Pivot via edge worker", "pivot", 0.40, 0.70, 0.70),
}

#: Attacker classes of the old paper (Table "attacker classes", A1-A4):
#: capability pi, bounded rationality omega_A, exploration rho_A,
#: best-response temperature tau, switching cost C_switch.
ATTACKER_CLASSES: dict[str, dict[str, float]] = {
    "A1": {"pi": 0.80, "omega": 0.70, "rho": 0.20, "tau": 3.0, "switch_cost": 1.0},
    "A2": {"pi": 0.70, "omega": 0.60, "rho": 0.10, "tau": 4.0, "switch_cost": 1.5},
    "A3": {"pi": 0.90, "omega": 0.90, "rho": 0.40, "tau": 2.5, "switch_cost": 0.5},
    "A4": {"pi": 0.85, "omega": 0.80, "rho": 0.50, "tau": 2.0, "switch_cost": 0.8},
}


def attacker_library(include_novel: bool = True) -> list[dict[str, Any]]:
    strategies: list[dict[str, Any]] = []
    for path_id, path in PATHS.items():
        for gid, (name, attack_class, base_cost, base_reward, criticality) in ATTACK_TEMPLATES.items():
            if path_id == "P2" and attack_class == "pivot":
                continue  # no lateral pivot from the cloud entry in this model
            strategies.append({
                "id": f"{gid}_{path_id}",
                "name": f"{name} ({path_id})",
                "scenario_id": "sim",
                "attack_class": attack_class,
                "entry_node": path[0],
                "target_asset": path[-1] if attack_class in {"exploit", "pivot"} else path[min(1, len(path) - 1)],
                "path": list(path),
                "base_cost": base_cost,
                "base_reward": base_reward,
                "target_criticality": criticality,
                "attack_cost": {"time": base_cost, "resource": base_cost * 0.8, "knowledge": base_cost * 1.1,
                                "risk": 0.1 + base_cost * 0.3, "detectability": 0.1 + base_cost * 0.2},
                "regulatory_beta": 0.18,
                "path_id": path_id,
                "template": gid,
            })
    if include_novel:
        strategies.append({
            "id": "GA5_P1",
            "name": "Novel service exploit (P1)",
            "scenario_id": "sim",
            "attack_class": "exploit",
            "entry_node": "sen4",
            "target_asset": "edge2_vm_s4",
            "path": list(PATHS["P1"]),
            "base_cost": 0.35,
            "base_reward": 0.90,
            "target_criticality": 0.95,
            "attack_cost": {"time": 0.3, "resource": 0.25, "knowledge": 0.4, "risk": 0.2, "detectability": 0.15},
            "regulatory_beta": 0.18,
            "exploit_class": "remote_exploit_emulation",
            "path_id": "P1",
            "template": "GA5",
            "novel": True,
        })
    return strategies


def _defender(sid, name, action, target, base_cost, base_reward, assc, nc, aic, description, effects=()):
    return {
        "id": sid, "name": name, "scenario_id": "*", "action": action, "target": target,
        "base_cost": base_cost, "base_reward": base_reward,
        "defense_cost": {"attack_surface_shifting": assc, "negative_service_impact": nc, "attack_identification": aic},
        "description": description, "expected_effects": list(effects),
        "action_payload": {"action": action, "target": target},
    }


def defender_library() -> list[dict[str, Any]]:
    """GD0-GD8 of the old paper, mapped onto canonical controller actions."""
    return [
        _defender("GD0_Observe", "Observe", "observe", "", 0.02, 0.05, 0.0, 0.0, 0.08,
                  "Collect evidence without reconfiguration."),
        _defender("GD1_IPHop", "IP hopping of edge gateway", "rotate_address", "edge2_gw", 0.18, 0.74, 0.55, 0.08, 0.30,
                  "Rotate the gateway's virtual IP every 30 s.", ["address_rotated"]),
        _defender("GD2_IPProtoHop", "Coordinated IP + protocol hopping", "rotate_address", "edge2_vm_s4", 0.26, 0.80, 0.65, 0.14, 0.32,
                  "Rotate address and transport binding of the ingest worker.", ["address_rotated", "port_rotated"]),
        _defender("GD3_TimeRand", "Time-randomized reconfiguration", "rotate_address", "edge2_gw", 0.14, 0.66, 0.45, 0.06, 0.28,
                  "Randomize rotation timing (mean 120 s).", ["address_rotated"]),
        _defender("GD4_MicroSeg", "Dynamic micro-segmentation", "reroute_traffic", "edge2_vm_s4", 0.24, 0.70, 0.32, 0.22, 0.24,
                  "Restrict east-west edges of the worker to the primary path.", ["lateral_edges_removed"]),
        _defender("GD5_Decoy", "Decoy services", "deploy_decoy", "edge2_gw", 0.22, 0.64, 0.40, 0.05, 0.40,
                  "Deploy decoy microservices and honey data on the edge segment.", ["decoy_contacts"]),
        _defender("GD6_RateLimit", "Adaptive rate limiting", "rate_limit", "sen4", 0.13, 0.55, 0.12, 0.18, 0.18,
                  "Meter the entry sensor at 128 kbps.", ["throttled_traffic"]),
        _defender("GD7_CredRotate", "Credential/token rotation and hardening", "harden_node", "edge2_vm_s4", 0.16, 0.66, 0.20, 0.05, 0.10,
                  "Rotate service credentials and patch the ingest service.", ["attack_cost_raised"]),
        _defender("GD8_EdgeFailover", "Edge failover / isolation", "isolate_sensor", "edge2_gw", 0.42, 0.82, 0.46, 0.64, 0.24,
                  "Fail over and isolate the edge gateway segment.", ["drop_rules_active"]),
    ]


INITIAL_ACTIVE = ("GD0_Observe", "GD6_RateLimit", "GD8_EdgeFailover")
