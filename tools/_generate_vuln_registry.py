#!/usr/bin/env python3
"""Generate node_vulnerabilities.json with self-consistent return_on_attack.

Keeps the planned named-path nodes (host1/2/3, ryu_ctrl, edge2_vm_s3,
edge3_vm_s5) so the model validator still resolves every path node, and adds the
live emulated nodes the game reads at runtime.  ``return_on_attack`` is computed
as ``risk_reward / attack_cost`` so it can never drift out of consistency.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "environment" / "security" / "node_vulnerabilities.json"

# node_id: (layer, role, cia, [(vuln_id, service, port, risk_reward, attack_cost,
#           exploit_class, required_privilege, source_status, rationale)])
VULN = "vulnerable"
TRANSIT = "not_exploitable_transit"
LAB = "lab_estimate_requires_reference_validation"
REF = "requires_reference_validation"

SENSOR_CIA = {"confidentiality": 0.6, "integrity": 0.7, "availability": 0.8}
GW_CIA = {"confidentiality": 0.6, "integrity": 0.8, "availability": 0.9}
VM_CIA = {"confidentiality": 0.7, "integrity": 0.7, "availability": 0.8}

NODES = [
    # --- sensors: seeded footholds, never exploit targets ---
    ("sen1", "sensor", "authorized sensor emulator", "present", SENSOR_CIA, TRANSIT,
     "Initial compromise is a scenario fact.", []),
    ("sen2", "sensor", "authorized sensor emulator", "present", SENSOR_CIA, TRANSIT,
     "Initial compromise is a scenario fact.", []),
    ("sen3", "sensor", "authorized sensor emulator", "present", SENSOR_CIA, TRANSIT,
     "Initial compromise is a scenario fact.", []),
    ("sen4", "sensor", "authorized sensor emulator", "present", SENSOR_CIA, TRANSIT,
     "Initial compromise is a scenario fact; the attacker's seeded foothold.", []),
    ("sen6", "sensor", "authorized dual-homed sensor emulator", "present", SENSOR_CIA, TRANSIT,
     "Initial compromise is a scenario fact; dual-homing gives two gateway paths, not an exploit.", []),
    # --- edge gateways ---
    ("edge1_gw", "edge_gateway", "edge gateway telemetry service", "present", GW_CIA, VULN,
     [("LLMMTD-GW-AUTHZ-2026", "edge_gateway_api", 8000, 14.0, 3.5, "misconfiguration",
       "foothold_on_predecessor", LAB,
       "Unauthenticated telemetry ingress reachable from a compromised sensor.")]),
    ("edge2_gw", "edge_gateway", "edge gateway telemetry service", "present", GW_CIA, VULN,
     [("LLMMTD-GW-AUTHZ-2026", "edge_gateway_api", 8000, 16.0, 3.2, "misconfiguration",
       "foothold_on_predecessor", LAB,
       "Primary attack-path gateway (sen4 -> edge2_gw); on the canonical path to cloud_db.")]),
    ("edge3_gw", "edge_gateway", "edge gateway telemetry service", "present", GW_CIA, VULN,
     [("LLMMTD-GW-AUTHZ-2026", "edge_gateway_api", 8000, 13.5, 3.6, "misconfiguration",
       "foothold_on_predecessor", LAB,
       "Alternate-path gateway reachable from the dual-homed sensor.")]),
    # --- edge workers ---
    ("edge1_vm_s1", "edge_vm", "edge worker API (Tomcat + Spring)", "present", VM_CIA, VULN,
     [("CVE-2022-22965", "edge_worker_api", 8000, 19.0, 3.8, "remote_exploit_emulation",
       "foothold_on_predecessor", REF, "Spring4Shell-class RCE reachable through edge1_gw.")]),
    ("edge2_vm_s4", "edge_vm", "Tomcat+Spring4Shell+Log4j", "present", VM_CIA, VULN,
     [("CVE-2021-44228", "edge_worker_api", 8000, 23.4, 2.0, "remote_exploit_emulation",
       "foothold_on_predecessor", REF,
       "Canonical Log4Shell worker on the primary path; softest, highest-return target and the "
       "reference anchor for the hardening sweep (2.0 -> 6.0).")]),
    ("edge2_vm_s5", "edge_vm", "edge worker API", "present", VM_CIA, VULN,
     [("CVE-2022-22965", "edge_worker_api", 8000, 17.5, 3.5, "remote_exploit_emulation",
       "foothold_on_predecessor", REF, "Secondary edge2 worker off the seeded path.")]),
    ("edge2_vm_s6", "edge_vm", "edge worker API", "present", VM_CIA, VULN,
     [("CVE-2022-22965", "edge_worker_api", 8000, 17.0, 3.4, "remote_exploit_emulation",
       "foothold_on_predecessor", REF, "Dual-homed worker reachable from sen6 via edge2 or edge3.")]),
    ("edge3_vm_s6", "edge_vm", "edge worker API", "present", VM_CIA, VULN,
     [("CVE-2022-22965", "edge_worker_api", 8000, 16.5, 3.3, "remote_exploit_emulation",
       "foothold_on_predecessor", REF, "Edge3 worker on the alternate dual-homed path.")]),
    # --- cloud services ---
    ("cloud_db", "cloud", "cloud telemetry database (objective asset)", "present",
     {"confidentiality": 1.0, "integrity": 1.0, "availability": 1.0}, VULN,
     [("LLMMTD-DB-EXFIL-2026", "cloud_db_api", 8000, 24.0, 5.0, "remote_exploit_emulation",
       "foothold_on_predecessor", LAB,
       "The mission objective; highest reward, higher cost as the deepest hop.")]),
    ("cloud_object", "cloud", "cloud object store", "present",
     {"confidentiality": 0.9, "integrity": 0.8, "availability": 0.8}, VULN,
     [("LLMMTD-OBJ-AUTHZ-2026", "cloud_object_api", 8000, 18.0, 4.5, "misconfiguration",
       "foothold_on_predecessor", LAB, "Secondary cloud asset; valuable but not the objective.")]),
    ("cloud_metrics", "cloud", "cloud metrics aggregator (experiment observation plane)", "present",
     {"confidentiality": 0.7, "integrity": 0.9, "availability": 0.9}, TRANSIT,
     "Part of the experiment's own observation plane; excluded from exploit targeting and rotation.", []),
    ("cloud_policy", "cloud", "cloud policy / decision service", "present",
     {"confidentiality": 0.8, "integrity": 0.9, "availability": 0.9}, TRANSIT,
     "Decision-plane service; excluded from exploit targeting and rotation.", []),
    ("cloud_logger", "cloud", "cloud experiment logger (attack-evidence channel)", "present",
     {"confidentiality": 0.7, "integrity": 0.9, "availability": 0.9}, TRANSIT,
     "Attack-evidence channel; excluded from exploit targeting and rotation.", []),
    # --- planned Phase-1 nodes referenced by the named MulVAL paths ---
    ("edge2_vm_s3", "edge_vm", "planned lateral edge worker", "planned_phase_1", VM_CIA, TRANSIT,
     "Pending the Phase 1 topology migration.", []),
    ("edge3_vm_s5", "edge_vm", "planned Edge 3 worker", "planned_phase_1", VM_CIA, TRANSIT,
     "Pending the Phase 1 topology migration.", []),
    ("ryu_ctrl", "control_plane_decoy", "emulated management-plane decoy", "planned_phase_1",
     {"confidentiality": 0.8, "integrity": 0.9, "availability": 0.9}, TRANSIT,
     "Safe management-plane transition until validated emulation semantics exist.", []),
    ("host1", "cloud", "planned cloud ingress/application service", "planned_phase_1",
     {"confidentiality": 0.8, "integrity": 0.8, "availability": 0.9}, TRANSIT,
     "Only benign transition emulation is permitted.", []),
    ("host2", "cloud", "planned internal analytics/intermediate service", "planned_phase_1",
     {"confidentiality": 0.8, "integrity": 0.9, "availability": 0.8}, TRANSIT,
     "Only benign transition emulation is permitted.", []),
    ("host3", "cloud", "planned target database service (canonical cloud_db successor)", "planned_phase_1",
     {"confidentiality": 1.0, "integrity": 1.0, "availability": 1.0}, TRANSIT,
     "Target confirmation uses benign evidence events; no exploit payload permitted.", []),
]


def build_vuln(entry):
    vuln_id, service, port, rr, ac, exploit_class, privilege, status, rationale = entry
    return {
        "vulnerability_id": vuln_id,
        "service": service,
        "protocol": "tcp",
        "port": port,
        "risk_reward": rr,
        "attack_cost": ac,
        "return_on_attack": round(rr / ac, 6),
        "exploit_class": exploit_class,
        "required_privilege": privilege,
        "source_status": status,
        "rationale": rationale,
    }


def main() -> int:
    nodes = []
    for row in NODES:
        node_id, layer, role, topo, cia, status, reason_or_vulns = row[:7]
        node = {
            "node_id": node_id,
            "layer": layer,
            "role_software": role,
            "profile_status": status,
            "topology_status": topo,
        }
        if status == TRANSIT:
            node["not_exploitable_reason"] = reason_or_vulns
            node["vulnerabilities"] = []
        else:
            node["vulnerabilities"] = [build_vuln(v) for v in reason_or_vulns]
        node["mission_value"] = cia
        nodes.append(node)

    registry = {
        "schema_version": "llm-mtd-node-vulnerabilities-v2",
        "registry_version": "3.0.0",
        "notes": (
            "Populated for the live emulated node ids plus the planned named-path nodes. "
            "attack_cost is on a 0-10 scale (MAX_ATTACK_COST), risk_reward on a 0-25 scale "
            "(MAX_RISK_REWARD); return_on_attack = risk_reward / attack_cost."
        ),
        "normalisation": {"max_attack_cost": 10.0, "max_risk_reward": 25.0},
        "nodes": nodes,
    }
    OUT.write_text(json.dumps(registry, indent=2) + "\n", encoding="utf-8")
    vulnerable = [n["node_id"] for n in nodes if n["profile_status"] == VULN]
    print(f"wrote {len(nodes)} nodes, {len(vulnerable)} vulnerable: {vulnerable}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
