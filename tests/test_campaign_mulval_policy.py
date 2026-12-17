from __future__ import annotations

import json
from pathlib import Path

import yaml

from attacker.mulval.parser import score_path
from attacker.scenarios.registry import load_scenarios
from game.state_builder import (
    current_path_risk_details,
    plausible_candidates_for_scenario,
    strategy_space_candidates_from_mulval,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = PROJECT_ROOT / "attacker/mulval/outputs/campaign_policy.json"
TOPOLOGY_PATH = PROJECT_ROOT / "attacker/mulval/outputs/topology_auto.json"
MODEL_CONFIGS = tuple((PROJECT_ROOT / "eval/configs/models").glob("*.yaml"))


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_every_compatibility_scenario_has_an_exact_campaign_policy_path() -> None:
    scenarios = load_scenarios(dynamic=False)
    policy = _read_json(POLICY_PATH)
    candidates = strategy_space_candidates_from_mulval(policy, scenarios)

    for scenario in scenarios:
        path = scenario["mulval_path"]
        plausible = plausible_candidates_for_scenario(
            candidates,
            scenario["scenario_id"],
            path,
        )
        details = current_path_risk_details(path, plausible)
        assert details["mulval_path_mismatch"] is False, scenario["scenario_id"]
        assert details["mulval_match_type"] == "exact_path"
        assert details["current_path_risk"] == score_path(
            path,
            policy["critical_targets"],
        )


def test_campaign_paths_are_edges_in_the_exported_topology() -> None:
    policy = _read_json(POLICY_PATH)
    topology = _read_json(TOPOLOGY_PATH)
    edges = {
        (edge["src"], edge["dst"])
        for edge in topology["connectivity"]
    }

    for path in policy["attack_paths"]:
        missing = [edge for edge in zip(path, path[1:]) if edge not in edges]
        assert missing == [], {"path": path, "missing_edges": missing}


def test_all_live_model_configs_use_the_campaign_policy() -> None:
    expected = "attacker/mulval/outputs/campaign_policy.json"
    assert MODEL_CONFIGS
    for config_path in MODEL_CONFIGS:
        config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        assert config["data"]["mulval_policy"] == expected, config_path.name
        assert config["trial"]["empty_operation_max_redispatches"] == 1
        assert config["trial"]["empty_operation_redispatch_delay_seconds"] == 2.0
