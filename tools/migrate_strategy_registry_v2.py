#!/usr/bin/env python3
"""Build an auditable v1-to-v2 action mapping without changing runtime files."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from game.action_registry import canonical_action_name, load_action_registry  # noqa: E402


ATTACK_TYPE_MAP = {
    "sensor_to_edge_probe": "recon_neighbors",
    "sensor_to_edge_http_abuse": "traffic_pressure",
    "edge_to_cloud_probe": "probe_target_access",
    "dual_homed_sensor_path_abuse": "traffic_pressure",
    "edge3_path_pressure": "traffic_pressure",
    "dual_homed_alternate_path_probe": "recon_neighbors",
    "edge_gateway_service_probe": "recon_services",
    "edge_gateway_service_abuse": "traffic_pressure",
    "worker_request_pressure": "traffic_pressure",
}


def read_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def build_migration_report(legacy: dict[str, Any], canonical: dict[str, Any]) -> dict[str, Any]:
    attacker_mappings = []
    for strategy in legacy.get("attacker_strategies") or []:
        legacy_type = str(strategy.get("live_attack_type", ""))
        attacker_mappings.append(
            {
                "legacy_id": strategy.get("id"),
                "legacy_action_type": legacy_type,
                "canonical_action_type": ATTACK_TYPE_MAP.get(legacy_type),
                "legacy_base_cost": strategy.get("base_cost"),
                "status": "mapped" if legacy_type in ATTACK_TYPE_MAP else "requires_manual_mapping",
            }
        )

    defender_mappings = []
    for strategy in legacy.get("defender_strategies") or []:
        legacy_action = str(strategy.get("action") or "")
        canonical_action = canonical_action_name(legacy_action, canonical)
        defender_mappings.append(
            {
                "legacy_id": strategy.get("id"),
                "legacy_action": legacy_action,
                "canonical_action_type": canonical_action,
                "legacy_base_cost": strategy.get("base_cost"),
                "status": "mapped",
            }
        )

    return {
        "schema_version": "llm-mtd-action-registry-migration-v1",
        "source_schema_version": legacy.get("schema_version"),
        "target_schema_version": canonical.get("schema_version"),
        "runtime_switch_performed": False,
        "attacker_mappings": attacker_mappings,
        "defender_mappings": defender_mappings,
        "unmapped_count": sum(
            item["status"] != "mapped" for item in [*attacker_mappings, *defender_mappings]
        ),
        "note": "The v1 registries remain the runtime source until the dynamic feature flag passes later phase gates.",
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--legacy", type=Path, default=PROJECT_ROOT / "game/strategy_space.json")
    parser.add_argument("--canonical", type=Path, default=PROJECT_ROOT / "game/action_registry.json")
    parser.add_argument("--output", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = build_migration_report(read_json(args.legacy), load_action_registry(args.canonical))
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if report["unmapped_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
