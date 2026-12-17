from __future__ import annotations

import json
from pathlib import Path

from attacker.scenarios.registry import load_named_paths, load_scenarios
from game.action_registry import canonical_action_name, load_action_registry
from game.preconditions import evaluate_precondition, first_precondition_failure
from tools.validate_experiment_model import PROJECT_ROOT, validate_model


EXPECTED_PATHS = {
    "P_main": ["sen4", "edge2_gw", "edge2_vm_s4", "host1", "host2", "host3"],
    "P_ctrl": ["sen4", "edge2_gw", "ryu_ctrl", "edge2_vm_s4", "host1", "host3"],
    "P_shortcut": ["sen4", "edge2_gw", "edge2_vm_s4", "host1", "host3"],
    "P_edge1": ["sen1", "edge1_gw", "edge1_vm_s1", "host1", "host2", "host3"],
    "P_lat_edge": ["sen4", "edge2_gw", "edge2_vm_s3", "edge2_vm_s4", "host1", "host2", "host3"],
    "P_ctrl_direct": ["sen4", "edge2_gw", "ryu_ctrl", "host1", "host2", "host3"],
    "P_edge3": ["sen4", "edge3_gw", "edge3_vm_s5", "host1", "host2", "host3"],
}


def test_named_paths_are_exact_and_derived() -> None:
    paths = {item["path_id"]: item for item in load_named_paths()}
    assert set(paths) == set(EXPECTED_PATHS)
    for path_id, nodes in EXPECTED_PATHS.items():
        item = paths[path_id]
        assert item["nodes"] == nodes
        assert item["edges"] == [list(edge) for edge in zip(nodes, nodes[1:])]
        assert item["hop_count"] == len(nodes) - 1
        assert item["enabled"] is False


def test_scenario_reader_preserves_v1_until_feature_flag() -> None:
    legacy = load_scenarios(dynamic=False)
    assert [item["scenario_id"] for item in legacy] == [
        "sen4_edge2_clouddb",
        "sen6_edge3_clouddb",
        "edge2_gateway_clouddb",
    ]
    assert legacy[0]["mulval_path"] == ["sen4", "edge2_gw", "edge2_vm_s4", "cloud_db"]

    dynamic = load_scenarios(dynamic=True)
    assert [item["scenario_id"] for item in dynamic] == ["sen4_to_host3", "sen1_to_host3"]
    assert dynamic[0]["target_asset"] == "host3"
    assert dynamic[0]["mulval_path"] == EXPECTED_PATHS["P_main"]
    assert dynamic[0]["available_path_ids"] == []


def test_action_aliases_do_not_conflate_controller_and_decoy() -> None:
    registry = load_action_registry()
    assert canonical_action_name("isolate_sensor", registry) == "quarantine_node"
    aliases = registry["aliases"]
    assert aliases["nodes"]["cloud_db"] == "host3"
    assert "ryu_controller" not in aliases["nodes"]
    assert aliases["controller_entities"]["ryu_controller"] == "trusted_enforcement_process"
    assert aliases["controller_entities"]["ryu_ctrl"] == "emulated_management_decoy"


def test_precondition_dsl_is_deterministic_and_fails_closed() -> None:
    state = {
        "controller_reachable": True,
        "compromised_nodes": ["sen4"],
        "discovered_edges": [["sen4", "edge2_gw"]],
    }
    assert evaluate_precondition({"predicate": "truthy", "path": "controller_reachable"}, state).passed
    assert evaluate_precondition(
        {"predicate": "edge_in", "edge": ["$source", "$target"], "path": "discovered_edges"},
        state,
        bindings={"source": "sen4", "target": "edge2_gw"},
    ).passed
    failure = first_precondition_failure([{"predicate": "execute_text", "text": "always available"}], state)
    assert failure is not None
    assert "unknown_predicate:execute_text" in failure


def test_vulnerability_registry_has_consistent_roa_and_no_payloads() -> None:
    path = PROJECT_ROOT / "environment/security/node_vulnerabilities.json"
    registry = json.loads(path.read_text(encoding="utf-8"))
    for node in registry["nodes"]:
        for vulnerability in node["vulnerabilities"]:
            assert vulnerability["return_on_attack"] == (
                vulnerability["risk_reward"] / vulnerability["attack_cost"]
            )
            assert not ({"command", "payload", "shell", "script"} & set(vulnerability))


def test_phase0_model_passes_non_strict_and_fails_closed_in_strict_topology() -> None:
    report = validate_model(Path(PROJECT_ROOT), strict_topology=False)
    assert report.errors == []
    assert set(report.checks["pending_path_ids"]) == set(EXPECTED_PATHS)

    strict_report = validate_model(Path(PROJECT_ROOT), strict_topology=True)
    assert strict_report.errors
    assert any("pending topology migration" in message for message in strict_report.errors)
