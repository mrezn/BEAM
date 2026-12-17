#!/usr/bin/env python3
"""One-shot updater: add the MTD-extension strategies to strategy_space.json.

Run once from the repo root.  Idempotent -- re-running does not duplicate.
Adds:
  * vulnerability_id / exploit_target / attack_class to attackers that end on an
    exploitable node;
  * A10_subnet_rescan_edge2 (the rescan counter-move);
  * graded rate limits D2A/D2B/D2C (256 / 64 / 16 kbps);
  * rotate_address defenders D10..D13 (default / fast / slow / worker);
  * D14_harden_edge2_vm_s4.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "game" / "strategy_space.json"

# attacker id -> (vulnerability_id, exploit_target, attack_class)
ATTACKER_VULN = {
    "A2_sensor_http_abuse_sen4": ("CVE-2021-44228", "edge2_vm_s4", "traffic_pressure"),
    "A6_sen4_edge_to_cloud_probe": ("LLMMTD-DB-EXFIL-2026", "cloud_db", "recon"),
    "A3_dual_homed_http_abuse_sen6": ("CVE-2022-22965", "edge3_vm_s6", "traffic_pressure"),
    "A7_edge3_path_pressure_sen6": ("LLMMTD-DB-EXFIL-2026", "cloud_db", "traffic_pressure"),
    "A8_sen6_alternate_edge2_probe": ("CVE-2022-22965", "edge2_vm_s6", "recon"),
    "A4_edge2_gateway_cloud_probe": ("LLMMTD-DB-EXFIL-2026", "cloud_db", "recon"),
    "A5_edge2_gateway_service_abuse": ("CVE-2021-44228", "edge2_vm_s4", "exploit"),
    "A9_edge2_worker_request_pressure": ("LLMMTD-DB-EXFIL-2026", "cloud_db", "traffic_pressure"),
    "A1_sensor_probe_sen4": (None, "edge2_gw", "recon"),
}

RESCAN_ATTACKER = {
    "id": "A10_subnet_rescan_edge2",
    "name": "Rescan Edge 2 subnet for a rotated service",
    "scenario_id": "sen4_edge2_clouddb",
    "entry_node": "sen4",
    "path": ["sen4", "edge2_gw"],
    "target_asset": "edge2_gw",
    "live_attack_type": "subnet_rescan",
    "attack_class": "recon",
    "layer": "sensor_edge",
    "executor": {
        "type": "caldera_adversary",
        "name": "rescan_and_abuse",
        "adversary_file": "attacker/adversaries/rescan_and_abuse.yml",
        "adversary_yaml_id": "5f2b7c8d-9e1a-4b3c-8d7e-6a5f4c3b2a19",
        "phase_hint": "discovery",
        "env": {
            "RESCAN_SUBNET_PREFIX": "10.0.2",
            "RESCAN_PROBE_RATE": "20",
            "RESCAN_PORT": "8000",
            "RESCAN_PATH": "/health",
            "RESCAN_MATCH": "service"
        }
    },
    "preconditions": ["sen4 agent alive", "edge2_gw address rotated"],
    "activation": {"min_path_stage": 0, "max_path_stage": 3, "blocked_flags": ["counters_stopped"]},
    "expected_effects": ["entry_node_present", "gateway_seen"],
    "attack_cost": {"time": 0.30, "resource": 0.18, "knowledge": 0.24, "risk": 0.22, "detectability": 0.30},
    "base_cost": 0.22,
    "base_reward": 0.34,
    "target_criticality": 0.45,
    "regulatory_beta": 0.14,
    "vulnerability_id": None,
    "exploit_target": "edge2_gw"
}

NEW_DEFENDERS = [
    {
        "id": "D2A_rate_limit_sen4_mild",
        "name": "Rate-limit sen4 (mild, 256 kbps)",
        "scenario_id": "*", "action": "rate_limit", "target": "sen4",
        "layer": "controller_policy", "executor": {"type": "cloud_policy"},
        "preconditions": ["controller reachable"],
        "activation": {"min_path_stage": 0, "max_path_stage": 3},
        "expected_effects": ["throttled_traffic"],
        "defense_cost": {"attack_surface_shifting": 0.10, "negative_service_impact": 0.10, "attack_identification": 0.18},
        "action_payload": {"action": "rate_limit", "target": "sen4", "kbps": 256},
        "base_cost": 0.10, "base_reward": 0.50, "incentive_reward": 0.05
    },
    {
        "id": "D2B_rate_limit_sen4_hard",
        "name": "Rate-limit sen4 (hard, 64 kbps)",
        "scenario_id": "*", "action": "rate_limit", "target": "sen4",
        "layer": "controller_policy", "executor": {"type": "cloud_policy"},
        "preconditions": ["controller reachable"],
        "activation": {"min_path_stage": 0, "max_path_stage": 3},
        "expected_effects": ["throttled_traffic"],
        "defense_cost": {"attack_surface_shifting": 0.14, "negative_service_impact": 0.24, "attack_identification": 0.18},
        "action_payload": {"action": "rate_limit", "target": "sen4", "kbps": 64},
        "base_cost": 0.15, "base_reward": 0.58, "incentive_reward": 0.05
    },
    {
        "id": "D2C_rate_limit_sen4_near_block",
        "name": "Rate-limit sen4 (near-block, 16 kbps)",
        "scenario_id": "*", "action": "rate_limit", "target": "sen4",
        "layer": "controller_policy", "executor": {"type": "cloud_policy"},
        "preconditions": ["controller reachable"],
        "activation": {"min_path_stage": 1, "max_path_stage": 3},
        "expected_effects": ["throttled_traffic"],
        "defense_cost": {"attack_surface_shifting": 0.18, "negative_service_impact": 0.40, "attack_identification": 0.18},
        "action_payload": {"action": "rate_limit", "target": "sen4", "kbps": 16},
        "base_cost": 0.20, "base_reward": 0.62, "incentive_reward": 0.05
    },
    {
        "id": "D10_rotate_edge2_gw_address",
        "name": "Rotate edge2_gw virtual IP (T=30s)",
        "scenario_id": "*", "action": "rotate_address", "target": "edge2_gw",
        "layer": "controller_policy", "executor": {"type": "cloud_policy"},
        "preconditions": ["controller reachable", "address pool has free space"],
        "activation": {"min_path_stage": 0, "max_path_stage": 3},
        "expected_effects": ["address_rotated", "stale_probe_observed"],
        "defense_cost": {"attack_surface_shifting": 0.55, "negative_service_impact": 0.08, "attack_identification": 0.30},
        "action_payload": {"action": "rotate_address", "target": "edge2_gw", "pool": "10.0.2.0/24", "ttl_seconds": 30},
        "base_cost": 0.18, "base_reward": 0.70, "incentive_reward": 0.06
    },
    {
        "id": "D11_rotate_edge2_vm_s4_address",
        "name": "Rotate edge2_vm_s4 virtual IP (T=30s)",
        "scenario_id": "*", "action": "rotate_address", "target": "edge2_vm_s4",
        "layer": "controller_policy", "executor": {"type": "cloud_policy"},
        "preconditions": ["controller reachable", "address pool has free space"],
        "activation": {"min_path_stage": 1, "max_path_stage": 3},
        "expected_effects": ["address_rotated", "stale_probe_observed"],
        "defense_cost": {"attack_surface_shifting": 0.55, "negative_service_impact": 0.10, "attack_identification": 0.30},
        "action_payload": {"action": "rotate_address", "target": "edge2_vm_s4", "pool": "10.0.2.0/24", "ttl_seconds": 30},
        "base_cost": 0.18, "base_reward": 0.72, "incentive_reward": 0.06
    },
    {
        "id": "D12_rotate_edge2_gw_address_fast",
        "name": "Rotate edge2_gw virtual IP (fast, T=10s)",
        "scenario_id": "*", "action": "rotate_address", "target": "edge2_gw",
        "layer": "controller_policy", "executor": {"type": "cloud_policy"},
        "preconditions": ["controller reachable", "address pool has free space"],
        "activation": {"min_path_stage": 0, "max_path_stage": 3},
        "expected_effects": ["address_rotated", "stale_probe_observed"],
        "defense_cost": {"attack_surface_shifting": 0.62, "negative_service_impact": 0.12, "attack_identification": 0.30},
        "action_payload": {"action": "rotate_address", "target": "edge2_gw", "pool": "10.0.2.0/24", "ttl_seconds": 10},
        "base_cost": 0.24, "base_reward": 0.74, "incentive_reward": 0.06
    },
    {
        "id": "D13_rotate_edge2_gw_address_slow",
        "name": "Rotate edge2_gw virtual IP (slow, T=120s)",
        "scenario_id": "*", "action": "rotate_address", "target": "edge2_gw",
        "layer": "controller_policy", "executor": {"type": "cloud_policy"},
        "preconditions": ["controller reachable", "address pool has free space"],
        "activation": {"min_path_stage": 0, "max_path_stage": 3},
        "expected_effects": ["address_rotated"],
        "defense_cost": {"attack_surface_shifting": 0.45, "negative_service_impact": 0.06, "attack_identification": 0.30},
        "action_payload": {"action": "rotate_address", "target": "edge2_gw", "pool": "10.0.2.0/24", "ttl_seconds": 120},
        "base_cost": 0.14, "base_reward": 0.64, "incentive_reward": 0.06
    },
    {
        "id": "D14_harden_edge2_vm_s4",
        "name": "Harden edge2_vm_s4 (patch / relocate service)",
        "scenario_id": "*", "action": "harden_node", "target": "edge2_vm_s4",
        "layer": "service_hardening", "executor": {"type": "cloud_policy"},
        "preconditions": ["controller reachable"],
        "activation": {"min_path_stage": 0, "max_path_stage": 3},
        "expected_effects": ["attack_cost_raised"],
        "defense_cost": {"attack_surface_shifting": 0.20, "negative_service_impact": 0.05, "attack_identification": 0.10},
        "action_payload": {"action": "harden_node", "target": "edge2_vm_s4", "attack_cost_multiplier": 3.0, "vulnerability_id": "CVE-2021-44228"},
        "base_cost": 0.16, "base_reward": 0.66, "incentive_reward": 0.06
    }
]


def main() -> int:
    data = json.loads(PATH.read_text(encoding="utf-8"))

    for attacker in data["attacker_strategies"]:
        wiring = ATTACKER_VULN.get(attacker["id"])
        if not wiring:
            continue
        vuln_id, target, attack_class = wiring
        if vuln_id is not None:
            attacker["vulnerability_id"] = vuln_id
        attacker["exploit_target"] = target
        attacker.setdefault("attack_class", attack_class)

    existing_attackers = {item["id"] for item in data["attacker_strategies"]}
    if RESCAN_ATTACKER["id"] not in existing_attackers:
        data["attacker_strategies"].append(RESCAN_ATTACKER)

    existing_defenders = {item["id"] for item in data["defender_strategies"]}
    for defender in NEW_DEFENDERS:
        if defender["id"] not in existing_defenders:
            data["defender_strategies"].append(defender)

    data["schema_version"] = "llm-mtd-strategy-space-v2"
    data["description"] = (
        "Game-ready attacker and defender strategy registry for the LLM_MTD_emo lab, "
        "extended with IP-shuffling (rotate_address), graded rate limits, node hardening, "
        "and a subnet-rescan counter-move."
    )

    PATH.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(
        f"attackers={len(data['attacker_strategies'])} "
        f"defenders={len(data['defender_strategies'])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
