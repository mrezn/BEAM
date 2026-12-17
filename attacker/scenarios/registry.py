"""Canonical scenario/path readers with a bounded v1 compatibility window.

The dynamic model is deliberately opt-in until the topology and safety gates
are complete.  With ``LLM_MTD_DYNAMIC_MODEL`` disabled, the bundled v2 registry
is read through the frozen v1 compatibility snapshot.  Custom legacy list
registries remain readable.  Enabling the flag materializes v2 scenarios from
named path IDs without copying path definitions into scenario records.
"""

from __future__ import annotations

import json
import os
from copy import deepcopy
from pathlib import Path
from typing import Any, Iterable


SCENARIO_SCHEMA_VERSION = "llm-mtd-scenario-v2"
PATH_SCHEMA_VERSION = "llm-mtd-attack-paths-v2"
DEFAULT_DIRECTORY = Path(__file__).resolve().parent
DEFAULT_SCENARIO_REGISTRY = DEFAULT_DIRECTORY / "attack_scenarios.json"
DEFAULT_PATH_REGISTRY = DEFAULT_DIRECTORY / "attack_paths.json"
DEFAULT_V1_COMPATIBILITY_REGISTRY = DEFAULT_DIRECTORY / "attack_scenarios.v1.compat.json"


def _read_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def dynamic_model_enabled(value: bool | None = None) -> bool:
    if value is not None:
        return bool(value)
    return os.environ.get("LLM_MTD_DYNAMIC_MODEL", "0").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def load_named_paths(path: Path | str = DEFAULT_PATH_REGISTRY) -> list[dict[str, Any]]:
    registry_path = Path(path)
    data = _read_json(registry_path)
    if not isinstance(data, dict) or data.get("schema_version") != PATH_SCHEMA_VERSION:
        raise ValueError(f"unsupported named-path registry: {registry_path}")
    paths = data.get("paths")
    if not isinstance(paths, list):
        raise ValueError(f"paths must be a list: {registry_path}")
    return deepcopy(paths)


def _path_index(paths: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for path in paths:
        path_id = str(path.get("path_id", ""))
        if not path_id:
            raise ValueError("named path is missing path_id")
        if path_id in result:
            raise ValueError(f"duplicate named path id: {path_id}")
        result[path_id] = path
    return result


def _materialize_v2_scenario(
    scenario: dict[str, Any],
    paths_by_id: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Add reporting-only v1 fields at the reader boundary.

    Runtime migration code can therefore consume the v2 registry while older
    report/state readers still see ``entry_node``, ``target_asset`` and a single
    representative ``mulval_path``.  The JSON source remains normalized.
    """

    result = deepcopy(scenario)
    allowed_ids = [str(item) for item in scenario.get("allowed_path_ids", [])]
    allowed_paths = [paths_by_id[path_id] for path_id in allowed_ids if path_id in paths_by_id]
    enabled_paths = [path for path in allowed_paths if bool(path.get("enabled"))]
    representative = (enabled_paths or allowed_paths or [{}])[0]
    entries = [str(item) for item in scenario.get("entry_nodes", [])]

    result.update(
        {
            "entry_node": entries[0] if entries else "",
            "target_asset": str(scenario.get("target_node", "")),
            "mulval_path": list(representative.get("nodes") or []),
            "available_path_ids": [str(path.get("path_id")) for path in enabled_paths],
            "strict_preconditions": bool(scenario.get("strict_mulval", True)),
            "compatibility_view": "v2_materialized",
        }
    )
    return result


def load_scenarios(
    path: Path | str = DEFAULT_SCENARIO_REGISTRY,
    *,
    path_registry_path: Path | str = DEFAULT_PATH_REGISTRY,
    dynamic: bool | None = None,
) -> list[dict[str, Any]]:
    registry_path = Path(path)
    if not registry_path.exists():
        return []
    data = _read_json(registry_path)

    # Custom/repository-old registries stay readable for the migration release.
    if isinstance(data, list):
        return deepcopy([item for item in data if isinstance(item, dict)])

    if not isinstance(data, dict) or data.get("schema_version") != SCENARIO_SCHEMA_VERSION:
        raise ValueError(f"unsupported scenario registry: {registry_path}")

    if not dynamic_model_enabled(dynamic):
        compatibility_path = registry_path.with_name("attack_scenarios.v1.compat.json")
        if compatibility_path.exists():
            compatibility_data = _read_json(compatibility_path)
            if not isinstance(compatibility_data, list):
                raise ValueError(f"v1 compatibility registry must be a list: {compatibility_path}")
            return deepcopy([item for item in compatibility_data if isinstance(item, dict)])

    scenarios = data.get("scenarios")
    if not isinstance(scenarios, list):
        raise ValueError(f"scenarios must be a list: {registry_path}")
    paths_by_id = _path_index(load_named_paths(path_registry_path))
    return [
        _materialize_v2_scenario(scenario, paths_by_id)
        for scenario in scenarios
        if isinstance(scenario, dict)
    ]


def load_scenario(
    scenario_id: str,
    path: Path | str = DEFAULT_SCENARIO_REGISTRY,
    *,
    path_registry_path: Path | str = DEFAULT_PATH_REGISTRY,
    dynamic: bool | None = None,
) -> dict[str, Any]:
    for scenario in load_scenarios(
        path,
        path_registry_path=path_registry_path,
        dynamic=dynamic,
    ):
        if str(scenario.get("scenario_id", "")) == scenario_id:
            return scenario
    return {}
