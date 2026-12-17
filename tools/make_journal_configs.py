#!/usr/bin/env python3
"""Write the model configs for the journal campaign (one YAML per condition).

All conditions share the same trial settings (adaptive attacker, fresh state,
evidence feed, observation windows); only the selector and the LLM differ.

Example:
    python3 tools/make_journal_configs.py --main-model sonnet --evidence-style suricata
"""

from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "eval" / "configs" / "models" / "hybrid_game_llm.yaml"
OUT_DIR = ROOT / "eval" / "configs" / "models" / "journal"


def claude_llm(model: str, effort: str, timeout: float) -> dict:
    return {
        "provider": "claude_cli",
        "model_name": model,
        "effort": effort,
        "temperature": 0.0,
        "timeout_seconds": timeout,
        "llm_timeout_seconds": timeout,
        "max_retries": 1,
        "strict_json": True,
        "stage_summary_llm": False,
    }


def ollama_llm(model: str, base_url: str, timeout: float) -> dict:
    return {
        "provider": "ollama",
        "model_name": model,
        "base_url": base_url,
        "temperature": 0.0,
        "timeout_seconds": timeout,
        "llm_timeout_seconds": timeout,
        "ollama_keep_alive": "30m",
        "max_retries": 1,
        "strict_json": True,
        "stage_summary_llm": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--main-model", default="sonnet", help="Claude model alias or full ID for the main LLM arms")
    parser.add_argument("--ladder-small", default="haiku")
    parser.add_argument("--ladder-large", default="opus")
    parser.add_argument("--local-model", default="gemma4:e4b")
    parser.add_argument("--local-base-url", default="http://127.0.0.1:11434")
    parser.add_argument("--effort", default="low", help="Claude effort level (low keeps decisions fast)")
    parser.add_argument("--llm-timeout", type=float, default=90.0)
    parser.add_argument("--evidence-style", default="suricata", choices=["suricata", "syslog", "zeek_json", "cef", "ecs_json", "netflow"])
    parser.add_argument("--detection-rate", type=float, default=0.9)
    parser.add_argument("--confusion-rate", type=float, default=0.1)
    parser.add_argument("--decoy-rate", type=float, default=0.25)
    parser.add_argument("--false-alert-rate", type=float, default=0.1)
    parser.add_argument("--observation-window", type=float, default=30.0)
    parser.add_argument("--belief-weight", type=float, default=1.0)
    parser.add_argument("--out-dir", default=str(OUT_DIR))
    args = parser.parse_args()

    template = yaml.safe_load(TEMPLATE.read_text(encoding="utf-8"))
    trial = dict(template.get("trial") or {})
    trial.update({
        "attacker_policy": "playbook",
        "refresh_state_after_precheck": True,
        "belief_weight": args.belief_weight,
        "attacker_observation_window_seconds": args.observation_window,
        "precheck_window_seconds": args.observation_window,
        "minimum_paper_valid_rate": 0.0,
        # Defenses persist across the steps of an episode; the campaign script
        # clears all MTD actions only at the start of each episode.
        "pre_stage_reset": False,
        "post_stage_reset": False,
        "evidence": {
            "enabled": True,
            "style": args.evidence_style,
            "detection_rate": args.detection_rate,
            "confusion_rate": args.confusion_rate,
            "decoy_rate": args.decoy_rate,
            "false_alert_rate": args.false_alert_rate,
            "ops_notes": True,
            "cti": True,
        },
    })
    mock = {"provider": "mock", "model_name": "not-used", "temperature": 0.0, "timeout_seconds": 10.0}
    conditions = {
        "no_defense": ("no_defense", "rule", mock, {"execute_defender": False, "require_attack_capability": False}),
        "contextual_rule": ("baseline_rule", "rule", mock, {}),
        "game_only": ("baseline_game", "egt", mock, {}),
        "game_keyword_belief": ("game_keyword_belief", "game_keyword_belief", mock, {}),
        "game_oracle_belief": ("game_oracle_belief", "game_oracle_belief", mock, {}),
        "llm_no_game": ("llm_only", "llm_only", claude_llm(args.main_model, args.effort, args.llm_timeout), {"information_mode": "llm_only"}),
        "game_plus_llm": ("hybrid_game_llm", "egt_llm", claude_llm(args.main_model, args.effort, args.llm_timeout), {}),
        "game_llm_belief": ("game_llm_belief", "game_llm_belief", claude_llm(args.main_model, args.effort, args.llm_timeout), {}),
        "game_llm_belief_haiku": ("game_llm_belief", "game_llm_belief", claude_llm(args.ladder_small, args.effort, args.llm_timeout), {}),
        "game_llm_belief_opus": ("game_llm_belief", "game_llm_belief", claude_llm(args.ladder_large, args.effort, args.llm_timeout), {}),
        "game_llm_belief_local": ("game_llm_belief", "game_llm_belief", ollama_llm(args.local_model, args.local_base_url, 180.0), {}),
    }
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = {}
    for condition, (name, mode, llm, trial_overrides) in conditions.items():
        config = copy.deepcopy(template)
        config["model"] = {"name": name, "mode": mode, "condition_id": condition}
        config["llm"] = llm
        config["trial"] = {**copy.deepcopy(trial), **trial_overrides}
        path = out_dir / f"{condition}.yaml"
        path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
        manifest[condition] = {"path": str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path),
                               "mode": mode, "llm": llm.get("model_name")}
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
