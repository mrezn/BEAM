#!/usr/bin/env python3
"""Cross-registry validation for the phased dynamic MTD model.

This validator uses only the Python standard library so it can run before the
lab's optional dependencies are installed.  JSON Schemas remain the normative
wire contracts; this command adds semantic checks that JSON Schema cannot
express (derived edges/hops, topology consistency, RoA arithmetic, aliases,
and cross-registry references).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from environment.network import network_model  # noqa: E402


EXPECTED_PATHS = {
    "P_main": ["sen4", "edge2_gw", "edge2_vm_s4", "host1", "host2", "host3"],
    "P_ctrl": ["sen4", "edge2_gw", "ryu_ctrl", "edge2_vm_s4", "host1", "host3"],
    "P_shortcut": ["sen4", "edge2_gw", "edge2_vm_s4", "host1", "host3"],
    "P_edge1": ["sen1", "edge1_gw", "edge1_vm_s1", "host1", "host2", "host3"],
    "P_lat_edge": ["sen4", "edge2_gw", "edge2_vm_s3", "edge2_vm_s4", "host1", "host2", "host3"],
    "P_ctrl_direct": ["sen4", "edge2_gw", "ryu_ctrl", "host1", "host2", "host3"],
    "P_edge3": ["sen4", "edge3_gw", "edge3_vm_s5", "host1", "host2", "host3"],
}
REQUIRED_ATTACK_TYPES = {
    "recon_neighbors", "recon_services", "attempt_exploit", "pivot_to_node",
    "traffic_pressure", "probe_target_access", "confirm_objective", "wait",
}
REQUIRED_DEFENSE_TYPES = {
    "observe", "rate_limit_flow", "block_edge", "quarantine_node",
    "reroute_legitimate_flow", "release_policy",
}
KNOWN_PREDICATES = {
    "always", "truthy", "falsy", "nonempty", "exists", "equals",
    "node_in", "edge_in", "all", "any", "not",
}


def require_fields(
    value: dict[str, Any],
    fields: Iterable[str],
    label: str,
    report: "ValidationReport",
) -> None:
    missing = sorted(field for field in fields if field not in value)
    if missing:
        report.error(f"{label} missing required fields: {missing}")


@dataclass
class ValidationReport:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checks: dict[str, Any] = field(default_factory=dict)

    def error(self, message: str) -> None:
        self.errors.append(message)

    def warn(self, message: str) -> None:
        self.warnings.append(message)

    def as_dict(self) -> dict[str, Any]:
        return {
            "valid": not self.errors,
            "errors": self.errors,
            "warnings": self.warnings,
            "checks": self.checks,
        }


def read_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def checksum(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def derived_edges(nodes: Iterable[str]) -> list[list[str]]:
    values = list(nodes)
    return [[values[index], values[index + 1]] for index in range(len(values) - 1)]


def node_for_url(url: str) -> str | None:
    host = urlparse(url).hostname
    if not host:
        return None
    for node in network_model.ARCHITECTURE_NODE_MAP:
        if host in network_model.node_ips(node):
            return node
    return None


def current_directed_edges() -> set[tuple[str, str]]:
    edges: set[tuple[str, str]] = set()
    for sensor, destinations in network_model.SENSOR_DESTINATION_MAP.items():
        for destination in destinations:
            target = node_for_url(destination)
            if target:
                edges.add((sensor, target))
    for gateway, routes in network_model.EDGE_GATEWAY_WORKER_MAP.items():
        for destination in routes.values():
            target = node_for_url(destination)
            if target:
                edges.add((gateway, target))
    for edge_node in network_model.EDGE_NODE_MAP:
        for cloud_node in network_model.CLOUD_NODE_MAP:
            edges.add((edge_node, cloud_node))
    return edges


def validate_paths(data: dict[str, Any], report: ValidationReport, strict_topology: bool) -> dict[str, dict[str, Any]]:
    if data.get("schema_version") != "llm-mtd-attack-paths-v2":
        report.error("attack path registry schema_version is not llm-mtd-attack-paths-v2")
    paths = data.get("paths")
    if not isinstance(paths, list):
        report.error("attack path registry paths must be a list")
        return {}
    index = {str(item.get("path_id")): item for item in paths if isinstance(item, dict)}
    if set(index) != set(EXPECTED_PATHS):
        report.error(f"named path IDs differ from the required seven: {sorted(index)}")

    topology_nodes = set(network_model.ARCHITECTURE_NODE_MAP)
    topology_edges = current_directed_edges()
    pending: list[str] = []
    for path_id, expected_nodes in EXPECTED_PATHS.items():
        item = index.get(path_id)
        if not item:
            continue
        require_fields(
            item,
            {
                "path_id", "nodes", "edges", "entry_node", "target_node",
                "hop_count", "source", "enabled", "topology_validation",
            },
            path_id,
            report,
        )
        nodes = list(item.get("nodes") or [])
        edges = list(item.get("edges") or [])
        if nodes != expected_nodes:
            report.error(f"{path_id} nodes do not match the supplied sequence")
        expected_edges = derived_edges(nodes)
        if edges != expected_edges:
            report.error(f"{path_id} edges are not derived from adjacent nodes")
        if item.get("hop_count") != max(len(nodes) - 1, 0):
            report.error(f"{path_id} hop_count is not len(nodes)-1")
        if item.get("entry_node") != (nodes[0] if nodes else None):
            report.error(f"{path_id} entry_node is inconsistent")
        if item.get("target_node") != (nodes[-1] if nodes else None):
            report.error(f"{path_id} target_node is inconsistent")
        missing_nodes = sorted(set(nodes) - topology_nodes)
        missing_edges = [edge for edge in expected_edges if tuple(edge) not in topology_edges]
        is_valid = not missing_nodes and not missing_edges
        if item.get("enabled") and not is_valid:
            report.error(f"{path_id} is enabled but topology validation fails")
        if not is_valid:
            pending.append(path_id)
            message = f"{path_id} pending topology migration; missing_nodes={missing_nodes}, missing_edges={missing_edges}"
            if strict_topology:
                report.error(message)
            else:
                report.warn(message)
        validation = item.get("topology_validation") or {}
        if sorted(validation.get("missing_nodes") or []) != missing_nodes:
            report.error(f"{path_id} stored missing_nodes result is stale")
        if list(validation.get("missing_edges") or []) != missing_edges:
            report.error(f"{path_id} stored missing_edges result is stale")
    report.checks["path_count"] = len(index)
    report.checks["pending_path_ids"] = pending
    return index


def validate_scenarios(data: dict[str, Any], paths: dict[str, dict[str, Any]], report: ValidationReport) -> None:
    if data.get("schema_version") != "llm-mtd-scenario-v2":
        report.error("scenario registry schema_version is not llm-mtd-scenario-v2")
    scenarios = data.get("scenarios")
    if not isinstance(scenarios, list):
        report.error("scenario registry scenarios must be a list")
        return
    seen: set[str] = set()
    for scenario in scenarios:
        scenario_id = str(scenario.get("scenario_id", ""))
        require_fields(
            scenario,
            {
                "schema_version", "scenario_id", "entry_nodes",
                "initial_compromised_nodes", "target_node", "objective",
                "allowed_path_ids", "mission_flow_profile", "strict_mulval",
                "max_attack_steps", "post_dispatch_observation_seconds",
                "outage_policy",
            },
            scenario_id or "scenario",
            report,
        )
        if not scenario_id or scenario_id in seen:
            report.error(f"invalid or duplicate scenario_id: {scenario_id!r}")
        seen.add(scenario_id)
        allowed_ids = list(scenario.get("allowed_path_ids") or [])
        unknown = [path_id for path_id in allowed_ids if path_id not in paths]
        if unknown:
            report.error(f"{scenario_id} references unknown path IDs: {unknown}")
        entries = set(scenario.get("entry_nodes") or [])
        target = scenario.get("target_node")
        for path_id in allowed_ids:
            path = paths.get(path_id) or {}
            if path and path.get("entry_node") not in entries:
                report.error(f"{scenario_id} path {path_id} has a disallowed entry")
            if path and path.get("target_node") != target:
                report.error(f"{scenario_id} path {path_id} has a different target")
        if target != "host3":
            report.error(f"{scenario_id} target must be host3")
        if set(scenario.get("initial_compromised_nodes") or []) - entries:
            report.error(f"{scenario_id} initial compromise is outside its entry set")
    report.checks["scenario_count"] = len(seen)


def validate_vulnerabilities(
    data: dict[str, Any],
    path_nodes: set[str],
    report: ValidationReport,
    strict_topology: bool,
) -> None:
    if data.get("schema_version") != "llm-mtd-node-vulnerabilities-v2":
        report.error("vulnerability registry schema_version is invalid")
    rows = data.get("nodes")
    if not isinstance(rows, list):
        report.error("vulnerability registry nodes must be a list")
        return
    index: dict[str, dict[str, Any]] = {}
    topology_nodes = set(network_model.ARCHITECTURE_NODE_MAP)
    for row in rows:
        node_id = str(row.get("node_id", ""))
        require_fields(
            row,
            {
                "node_id", "layer", "role_software", "profile_status",
                "topology_status", "vulnerabilities", "mission_value",
            },
            node_id or "vulnerability profile",
            report,
        )
        if not node_id or node_id in index:
            report.error(f"invalid or duplicate vulnerability node: {node_id!r}")
            continue
        index[node_id] = row
        present = node_id in topology_nodes
        declared = row.get("topology_status")
        if present and declared != "present":
            report.error(f"{node_id} exists in topology but is not declared present")
        if not present:
            message = f"vulnerability profile {node_id} is staged for Phase 1 and absent from topology"
            if strict_topology:
                report.error(message)
            else:
                report.warn(message)
        mission = row.get("mission_value") or {}
        for dimension in ("confidentiality", "integrity", "availability"):
            value = mission.get(dimension)
            if not isinstance(value, (int, float)) or isinstance(value, bool) or not 0 <= value <= 1:
                report.error(f"{node_id} mission_value.{dimension} must be in [0,1]")
        vulnerabilities = row.get("vulnerabilities") or []
        if row.get("profile_status") == "not_exploitable_transit" and vulnerabilities:
            report.error(f"{node_id} is transit-only but has vulnerabilities")
        for vulnerability in vulnerabilities:
            cost = vulnerability.get("attack_cost")
            reward = vulnerability.get("risk_reward")
            roa = vulnerability.get("return_on_attack")
            if not isinstance(cost, (int, float)) or cost <= 0:
                report.error(f"{node_id} vulnerability attack_cost must be positive")
                continue
            if not isinstance(reward, (int, float)) or not isinstance(roa, (int, float)):
                report.error(f"{node_id} vulnerability risk/return values must be numeric")
                continue
            if abs((reward / cost) - roa) > 1e-6:
                report.error(f"{node_id} return_on_attack is inconsistent")
            if vulnerability.get("source_status") not in {
                "verified",
                "requires_reference_validation",
                "lab_estimate_requires_reference_validation",
                "excluded_from_publication",
            }:
                report.error(f"{node_id} vulnerability lacks provenance status")
            forbidden = {"command", "payload", "shell", "script"} & set(vulnerability)
            if forbidden:
                report.error(f"{node_id} vulnerability includes forbidden executable fields: {sorted(forbidden)}")
    missing_profiles = sorted(path_nodes - set(index))
    if missing_profiles:
        report.error(f"named-path nodes without vulnerability/profile records: {missing_profiles}")
    report.checks["vulnerability_profile_count"] = len(index)


def iter_preconditions(condition: Any) -> Iterable[dict[str, Any]]:
    if not isinstance(condition, dict):
        return
    yield condition
    for child in condition.get("conditions") or []:
        yield from iter_preconditions(child)
    if isinstance(condition.get("condition"), dict):
        yield from iter_preconditions(condition["condition"])


def validate_actions(data: dict[str, Any], report: ValidationReport) -> None:
    if data.get("schema_version") != "llm-mtd-action-registry-v2":
        report.error("action registry schema_version is invalid")
    attackers = data.get("attacker_actions") or []
    defenders = data.get("defender_actions") or []
    attacker_types = {item.get("action_type") for item in attackers}
    defender_types = {item.get("action_type") for item in defenders}
    if not REQUIRED_ATTACK_TYPES <= attacker_types:
        report.error(f"missing attacker action types: {sorted(REQUIRED_ATTACK_TYPES - attacker_types)}")
    if not REQUIRED_DEFENSE_TYPES <= defender_types:
        report.error(f"missing defender action types: {sorted(REQUIRED_DEFENSE_TYPES - defender_types)}")
    ids = [str(item.get("id", "")) for item in [*attackers, *defenders]]
    if any(not item for item in ids) or len(ids) != len(set(ids)):
        report.error("action IDs must be nonempty and globally unique")
    for action in [*attackers, *defenders]:
        common_fields = {"id", "action_type"}
        attacker_fields = {
            "source", "target", "vulnerability", "prerequisites", "produced_evidence",
            "bandwidth_sensitive", "requires_source_continuity",
            "required_path_edge", "base_cost", "detection_cost",
            "information_cost", "information_reward",
            "prior_success_probability", "executor",
        }
        defender_fields = {
            "enforcement_scope", "effect_classes", "target_position_policy", "preconditions",
            "reversible", "reversal_action", "costs",
            "mission_reachability_precheck", "ryu_payload_template",
        }
        require_fields(
            action,
            common_fields | (attacker_fields if action in attackers else defender_fields),
            str(action.get("id") or "action"),
            report,
        )
        for condition in (action.get("prerequisites") or action.get("preconditions") or []):
            for nested in iter_preconditions(condition):
                predicate = nested.get("predicate")
                if predicate not in KNOWN_PREDICATES:
                    report.error(f"{action.get('id')} uses unknown predicate {predicate!r}")
    aliases = data.get("aliases") or {}
    controllers = aliases.get("controller_entities") or {}
    if controllers.get("ryu_controller") != "trusted_enforcement_process":
        report.error("ryu_controller must identify the trusted enforcement process")
    if controllers.get("ryu_ctrl") != "emulated_management_decoy":
        report.error("ryu_ctrl must identify the emulated decoy")
    if (aliases.get("nodes") or {}).get("ryu_controller") == "ryu_ctrl":
        report.error("trusted Ryu enforcement must never alias to the ryu_ctrl decoy")
    if data.get("dynamic_runtime_enabled"):
        report.error("dynamic_runtime_enabled must remain false until all phase gates pass")
    report.checks["attacker_action_type_count"] = len(attacker_types)
    report.checks["defender_action_type_count"] = len(defender_types)


def validate_model(root: Path, *, strict_topology: bool = False) -> ValidationReport:
    report = ValidationReport()
    files = {
        "paths": root / "attacker/scenarios/attack_paths.json",
        "scenarios": root / "attacker/scenarios/attack_scenarios.json",
        "vulnerabilities": root / "environment/security/node_vulnerabilities.json",
        "actions": root / "game/action_registry.json",
        "mission_flows": root / "environment/security/mission_flows.json",
    }
    schema_files = {
        "path_schema": root / "attacker/scenarios/attack_paths.schema.json",
        "scenario_schema": root / "attacker/scenarios/scenario.schema.json",
        "vulnerability_schema": root / "environment/security/node_vulnerabilities.schema.json",
        "action_schema": root / "game/schemas/action_registry.schema.json",
        "dynamic_state_schema": root / "game/schemas/dynamic_state.schema.json",
    }
    for name, path in {**files, **schema_files}.items():
        if not path.exists():
            report.error(f"missing {name} registry: {path}")
    if report.errors:
        return report

    for name, path in schema_files.items():
        schema = read_json(path)
        if not isinstance(schema, dict) or "$schema" not in schema or "$id" not in schema:
            report.error(f"{name} is not a versioned JSON Schema document")
    report.checks["schema_documents_valid"] = not report.errors

    path_data = read_json(files["paths"])
    paths = validate_paths(path_data, report, strict_topology)
    validate_scenarios(read_json(files["scenarios"]), paths, report)
    path_nodes = {node for item in paths.values() for node in item.get("nodes") or []}
    validate_vulnerabilities(
        read_json(files["vulnerabilities"]), path_nodes, report, strict_topology
    )
    validate_actions(read_json(files["actions"]), report)
    mission_data = read_json(files["mission_flows"])
    if mission_data.get("schema_version") != "llm-mtd-mission-flows-v1":
        report.error("mission flow registry schema_version is invalid")
    checksum_files = {
        **files,
        **schema_files,
        "topology_source": root / "environment/network/network_model.py",
    }
    mulval_policy = root / "attacker/mulval/outputs/campaign_policy.json"
    if mulval_policy.exists():
        checksum_files["mulval_policy"] = mulval_policy
    report.checks["checksums"] = {
        name: checksum(path) for name, path in checksum_files.items()
    }
    report.checks["strict_topology"] = strict_topology
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=PROJECT_ROOT)
    parser.add_argument("--strict-topology", action="store_true")
    parser.add_argument("--output", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = validate_model(args.root.resolve(), strict_topology=args.strict_topology)
    rendered = json.dumps(report.as_dict(), indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if not report.errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
