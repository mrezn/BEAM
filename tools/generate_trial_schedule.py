#!/usr/bin/env python3
"""Generate an immutable, counterbalanced evaluation schedule."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from eval.experimental_controls import PRIMARY_CONDITIONS, build_schedule


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--study-id", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--scenarios", nargs="+", required=True)
    parser.add_argument("--seeds", nargs="+", required=True, type=int)
    parser.add_argument("--conditions", nargs="+", default=list(PRIMARY_CONDITIONS))
    parser.add_argument("--stages-per-episode", type=int, default=1)
    parser.add_argument("--include-oracle", action="store_true")
    parser.add_argument("--workload-config", type=Path)
    parser.add_argument("--attacker-policy-config", type=Path)
    args = parser.parse_args()

    def load(path: Path | None) -> dict:
        if path is None:
            return {}
        return json.loads(path.read_text(encoding="utf-8"))

    schedule = build_schedule(
        study_id=args.study_id,
        scenarios=args.scenarios,
        seeds=args.seeds,
        conditions=args.conditions,
        stages_per_episode=args.stages_per_episode,
        include_oracle=args.include_oracle,
        workload_config=load(args.workload_config),
        attacker_policy_config=load(args.attacker_policy_config),
    )
    output = Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(schedule, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps({"schedule": str(output), "schedule_hash": schedule["schedule_hash"], "rows": len(schedule["rows"])}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
