#!/usr/bin/env python3
"""Write machine-readable offline/live/campaign readiness gates."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
from typing import Any


ROOT = Path(__file__).resolve().parents[1]


def check(command: list[str]) -> dict[str, Any]:
    result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, check=False)
    return {"ok": result.returncode == 0, "exit_code": result.returncode, "output": (result.stdout + result.stderr)[-4000:]}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--pilot-audit", type=Path)
    parser.add_argument("--check-live", action="store_true")
    parser.add_argument("--gate", choices=["offline", "pilot", "campaign"], default="campaign")
    parser.add_argument("--diagnostic", action="store_true")
    args = parser.parse_args()

    git = check(["git", "status", "--porcelain=v1", "--untracked-files=all"])
    git_clean = git["ok"] and not git["output"].strip()
    model = check(["python3", "tools/validate_experiment_model.py"])
    compile_result = check(["python3", "-m", "compileall", "-q", "attacker", "defender", "environment", "eval", "game", "tools"])
    offline_checks = {
        "git_clean": git_clean,
        "model_validation": model["ok"],
        "python_compile": compile_result["ok"],
        "event_schema_present": (ROOT / "docs/schemas/event-result-v3.schema.json").is_file(),
        "pilot_config_present": (ROOT / "eval/configs/experiments/repaired_pilot.json").is_file(),
    }
    live = {"checked": args.check_live, "passed": False, "details": "not checked"}
    if args.check_live:
        health = check(["bash", "scripts/check_stack_health.sh"])
        live = {"checked": True, "passed": health["ok"], "details": health["output"]}

    pilot: dict[str, Any] = {"provided": False, "passed": False}
    if args.pilot_audit:
        try:
            audit = json.loads(args.pilot_audit.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            audit = {}
        pilot = {
            "provided": True,
            "passed": bool((audit.get("readiness") or {}).get("live_pilot_valid")),
            "audit_path": str(args.pilot_audit),
            "blocking_error_count": audit.get("blocking_error_count"),
        }

    offline_ready = all(offline_checks.values())
    campaign_ready = bool(offline_ready and live["passed"] and pilot["passed"])
    report = {
        "schema_version": "llm-mtd-readiness-v1",
        "offline": {"ready": offline_ready, "checks": offline_checks},
        "live_pilot": {"ready": bool(offline_ready and live["passed"]), "stack": live},
        "campaign": {"ready": campaign_ready, "pilot_audit": pilot},
        "diagnostic_override": bool(args.diagnostic),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    selected_ready = {
        "offline": offline_ready,
        "pilot": bool(offline_ready and live["passed"]),
        "campaign": campaign_ready,
    }[args.gate]
    report["selected_gate"] = args.gate
    report["selected_gate_ready"] = selected_ready
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if selected_ready or args.diagnostic else 2


if __name__ == "__main__":
    raise SystemExit(main())
