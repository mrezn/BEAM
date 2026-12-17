"""Deterministic schedules and trial/episode state scoping."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import random
from typing import Any, Iterable


SCHEDULE_SCHEMA_VERSION = "llm-mtd-trial-schedule-v1"

PRIMARY_CONDITIONS = (
    "no_defense",
    "contextual_rule",
    "game_only",
    "llm_no_game",
    "game_plus_llm",
)
ORACLE_CONDITION = "oracle_diagnostic"


METHOD_INFORMATION_MATRIX: dict[str, dict[str, Any]] = {
    "no_defense": {"selector": "none", "observable_context": True, "game_priors": False, "llm": False, "oracle": False},
    "contextual_rule": {"selector": "deterministic_contextual", "observable_context": True, "game_priors": False, "llm": False, "oracle": False},
    "game_only": {"selector": "egt", "observable_context": True, "game_priors": True, "llm": False, "oracle": False},
    "llm_no_game": {"selector": "llm", "observable_context": True, "game_priors": False, "llm": True, "oracle": False},
    "game_plus_llm": {"selector": "egt_llm", "observable_context": True, "game_priors": True, "llm": True, "oracle": False},
    ORACLE_CONDITION: {"selector": "diagnostic_only", "observable_context": True, "game_priors": True, "llm": True, "oracle": True},
    # ---- journal campaign (2026-11): evidence-driven attack-class belief ----
    "game_keyword_belief": {"selector": "egt_keyword_belief", "observable_context": True, "game_priors": True, "llm": False, "oracle": False, "belief": "keyword"},
    "game_llm_belief": {"selector": "egt_llm_belief", "observable_context": True, "game_priors": True, "llm": True, "oracle": False, "belief": "llm"},
    "game_llm_belief_haiku": {"selector": "egt_llm_belief", "observable_context": True, "game_priors": True, "llm": True, "oracle": False, "belief": "llm", "model_ladder": "haiku"},
    "game_llm_belief_opus": {"selector": "egt_llm_belief", "observable_context": True, "game_priors": True, "llm": True, "oracle": False, "belief": "llm", "model_ladder": "opus"},
    "game_llm_belief_local": {"selector": "egt_llm_belief", "observable_context": True, "game_priors": True, "llm": True, "oracle": False, "belief": "llm", "model_ladder": "local_ollama"},
    "game_oracle_belief": {"selector": "egt_oracle_belief", "observable_context": True, "game_priors": True, "llm": False, "oracle": True, "belief": "oracle"},
}

#: Primary journal comparison (the model-ladder and oracle arms are secondary).
JOURNAL_CONDITIONS = (
    "no_defense",
    "contextual_rule",
    "game_only",
    "game_keyword_belief",
    "llm_no_game",
    "game_plus_llm",
    "game_llm_belief",
)


def content_hash(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()


def memory_identity(*, run_id: str, condition_id: str, trial_id: str, episode_id: str) -> str:
    return content_hash({
        "run_id": run_id,
        "condition_id": condition_id,
        "trial_id": trial_id,
        "episode_id": episode_id,
    })[:24]


def memory_scope_matches(row: dict[str, Any], *, condition_id: str, trial_id: str, episode_id: str) -> bool:
    identity = row.get("experimental_identity") or {}
    return (
        str(identity.get("condition_id") or row.get("condition_id") or "") == str(condition_id)
        and str(identity.get("trial_id") or row.get("trial_id") or "") == str(trial_id)
        and str(identity.get("episode_id") or row.get("episode_id") or "") == str(episode_id)
    )


def verify_reset(initial: dict[str, Any], observed: dict[str, Any]) -> dict[str, Any]:
    """Verify reset against the declared initial snapshot, preserving missing."""
    reasons: list[str] = []
    for key in ("active_policy_actions", "flow_rules_installed", "meters_added"):
        if key not in initial:
            continue
        if key not in observed:
            reasons.append(f"missing_{key}")
        elif int(observed.get(key) or 0) != int(initial.get(key) or 0):
            reasons.append(f"mismatch_{key}")
    expected_epoch = initial.get("mtd_epoch")
    if expected_epoch is not None:
        if "mtd_epoch" not in observed:
            reasons.append("missing_mtd_epoch")
        elif observed.get("mtd_epoch") != expected_epoch:
            reasons.append("mismatch_mtd_epoch")
    return {
        "verified": not reasons,
        "reasons": reasons,
        "initial_state_hash": content_hash(initial),
        "observed_state_hash": content_hash(observed),
    }


def build_schedule(
    *,
    study_id: str,
    scenarios: Iterable[str],
    seeds: Iterable[int],
    conditions: Iterable[str] = PRIMARY_CONDITIONS,
    stages_per_episode: int = 1,
    include_oracle: bool = False,
    workload_config: dict[str, Any] | None = None,
    attacker_policy_config: dict[str, Any] | None = None,
    initial_state: dict[str, Any] | None = None,
    initial_population: dict[str, Any] | None = None,
) -> dict[str, Any]:
    condition_ids = list(conditions)
    if include_oracle and ORACLE_CONDITION not in condition_ids:
        condition_ids.append(ORACLE_CONDITION)
    unknown = sorted(set(condition_ids) - set(METHOD_INFORMATION_MATRIX))
    if unknown:
        raise ValueError(f"Unknown condition IDs: {unknown}")
    rows: list[dict[str, Any]] = []
    for scenario in scenarios:
        for seed in seeds:
            order = list(condition_ids)
            block_seed = int(hashlib.sha256(f"{study_id}|{scenario}|{seed}".encode()).hexdigest()[:16], 16)
            random.Random(block_seed).shuffle(order)
            for order_index, condition_id in enumerate(order):
                trial_id = f"{scenario}-seed{seed}-{condition_id}"
                episode_id = trial_id
                for stage_index in range(1, int(stages_per_episode) + 1):
                    rows.append({
                        "condition_id": condition_id,
                        "trial_id": trial_id,
                        "episode_id": episode_id,
                        "scenario_id": scenario,
                        "seed": int(seed),
                        "stage_index": stage_index,
                        "condition_order": order_index + 1,
                        "workload_config_hash": content_hash(workload_config or {}),
                        "attacker_policy_config_hash": content_hash(attacker_policy_config or {}),
                        "initial_state_hash": content_hash(initial_state or {}),
                        "initial_population_hash": content_hash(initial_population or {}),
                        "memory_identity": memory_identity(
                            run_id=study_id,
                            condition_id=condition_id,
                            trial_id=trial_id,
                            episode_id=episode_id,
                        ),
                        "information_mode": (
                            "oracle" if condition_id == ORACLE_CONDITION
                            else "llm_only" if condition_id == "llm_no_game"
                            else "full"
                        ),
                        "oracle_extra_information": (
                            ["trusted_future_state"] if condition_id == ORACLE_CONDITION else []
                        ),
                    })
    schedule = {
        "schema_version": SCHEDULE_SCHEMA_VERSION,
        "study_id": study_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "independent_unit": "trial/episode",
        "counterbalancing": "deterministic shuffle within scenario/seed block",
        "primary_condition_ids": list(PRIMARY_CONDITIONS),
        "oracle_in_primary_comparison": False,
        "method_information_matrix": METHOD_INFORMATION_MATRIX,
        "rows": rows,
    }
    schedule["schedule_hash"] = content_hash(schedule)
    return schedule
