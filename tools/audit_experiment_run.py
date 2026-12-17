#!/usr/bin/env python3
"""Independent audit of immutable raw run artifacts.

This command ignores a stage's self-reported ``paper_valid_stage`` when
reconciling identity, prompt, outcome and benign-service evidence.
"""

from __future__ import annotations

import argparse
import gzip
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from eval.evidence_contract import EVENT_SCHEMA_VERSION, validate_event
from eval.experimental_controls import SCHEDULE_SCHEMA_VERSION
from eval.metrics.benign_workload import aggregate_request_ledger


AUDIT_SCHEMA_VERSION = "llm-mtd-independent-audit-v1"
FORBIDDEN_MASKED_PROMPT_KEYS = {
    "baseline_top_defender",
    "baseline_utility_prior",
    "defender_population_share",
    "game_mitigation_coefficients",
    "attack_class_truth",
    "selected_attacker_strategy_id",
    "selected_attacker_path",
    "current_path",
}


def read_json(path: Path) -> dict[str, Any]:
    """Read JSON; falls back to a gzip-compressed copy (<name>.gz)."""
    path = Path(path)
    try:
        if not path.exists() and path.with_name(path.name + ".gz").exists():
            path = path.with_name(path.name + ".gz")
        if path.suffix == ".gz":
            with gzip.open(path, "rt", encoding="utf-8") as handle:
                value = json.load(handle)
        else:
            value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, EOFError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not path.exists():
        return rows
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _finding(code: str, severity: str, message: str, artifact: str = "") -> dict[str, str]:
    return {"code": code, "severity": severity, "message": message, "artifact": artifact}


def _identity(stage: dict[str, Any]) -> dict[str, str]:
    value = stage.get("experimental_identity") or {}
    identity = {
        key: str(value.get(key) or stage.get(key) or "")
        for key in ("condition_id", "trial_id", "episode_id", "stage_id", "schedule_id", "memory_identity")
    }
    identity["stage_id"] = identity["stage_id"] or str((stage.get("transition") or {}).get("stage_id") or "")
    return identity


def _walk_events(value: Any):
    if isinstance(value, dict):
        if value.get("event_type") and (value.get("schema_version") == EVENT_SCHEMA_VERSION or "event_id" in value):
            yield value
        for child in value.values():
            yield from _walk_events(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_events(child)


def audit_run(run_dir: Path, *, campaign_gate: bool = False) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    manifest = read_json(run_dir / "manifest.json")
    schedule = read_json(run_dir / "schedule.json")
    raw_files = sorted(list((run_dir / "raw").glob("stage_*.json")) + list((run_dir / "raw").glob("stage_*.json.gz")))
    stage_artifacts = [(path, read_json(path)) for path in raw_files]
    malformed_files = [path for path, row in stage_artifacts if not row]
    stage_artifacts = [(path, row) for path, row in stage_artifacts if row]
    stages = [row for _, row in stage_artifacts]

    worktree = manifest.get("git_worktree") or {}
    if not manifest:
        findings.append(_finding("manifest_missing", "error", "Run manifest is missing."))
    elif manifest.get("schema_version") != "llm-mtd-run-manifest-v3":
        findings.append(_finding("legacy_manifest", "error", "Run lacks v3 source/worktree provenance.", "manifest.json"))
    elif not worktree.get("clean"):
        findings.append(_finding("dirty_source", "error", "Run was created from a dirty/untracked worktree.", "manifest.json"))

    strategy_snapshot = manifest.get("strategy_space_snapshot") or {}
    expected_strategy_sha256 = str(strategy_snapshot.get("sha256") or "")
    snapshot_name = str(strategy_snapshot.get("snapshot_path") or "")
    snapshot_path = Path(snapshot_name) if snapshot_name else Path()
    if snapshot_name and not snapshot_path.is_absolute():
        snapshot_path = run_dir / snapshot_path
    if not expected_strategy_sha256 or not snapshot_name:
        findings.append(_finding(
            "strategy_snapshot_missing", "error",
            "Run manifest does not bind the study to an immutable strategy-space snapshot.",
            "manifest.json",
        ))
    elif not snapshot_path.is_file():
        findings.append(_finding(
            "strategy_snapshot_file_missing", "error",
            f"Bound strategy snapshot is missing: {snapshot_name}.", "manifest.json",
        ))
    else:
        actual_strategy_sha256 = hashlib.sha256(snapshot_path.read_bytes()).hexdigest()
        if actual_strategy_sha256 != expected_strategy_sha256:
            findings.append(_finding(
                "strategy_snapshot_digest_mismatch", "error",
                "Strategy snapshot does not match the digest bound in the manifest.",
                snapshot_name,
            ))

    for path in malformed_files:
        findings.append(_finding(
            "malformed_stage_artifact", "error", "Stage artifact is not a JSON object.",
            str(path.relative_to(run_dir)),
        ))

    schedule_rows: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    if not schedule or schedule.get("schema_version") != SCHEDULE_SCHEMA_VERSION:
        findings.append(_finding("schedule_missing", "error", "Immutable v1 trial schedule is missing.", "schedule.json"))
    else:
        for row in schedule.get("rows") or []:
            key = (str(row.get("condition_id")), str(row.get("trial_id")), str(row.get("episode_id")))
            schedule_rows[key].append(row)

    if not stages:
        findings.append(_finding("no_stage_artifacts", "error" if campaign_gate else "warning", "No raw stage artifacts found."))

    seen_stage_keys: set[tuple[str, str, str, str]] = set()
    counts: dict[str, Counter] = defaultdict(Counter)
    exclusions: dict[str, Counter] = defaultdict(Counter)
    for path, stage in stage_artifacts:
        artifact = str(path.relative_to(run_dir))
        identity = _identity(stage)
        missing = [key for key in ("condition_id", "trial_id", "episode_id", "stage_id") if not identity[key]]
        if missing:
            findings.append(_finding("missing_experimental_identity", "error", f"Missing {missing}.", artifact))
        if not identity["condition_id"]:
            findings.append(_finding("condition_unidentifiable", "error", "Condition cannot be reconstructed safely from model_mode or execution order.", artifact))
        stage_key = (identity["condition_id"], identity["trial_id"], identity["episode_id"], identity["stage_id"])
        if stage_key in seen_stage_keys:
            findings.append(_finding("duplicate_stage_identity", "error", f"Duplicate identity {stage_key}.", artifact))
        seen_stage_keys.add(stage_key)
        schedule_key = (identity["condition_id"], identity["trial_id"], identity["episode_id"])
        if schedule and schedule_key not in schedule_rows:
            findings.append(_finding("unscheduled_stage", "error", f"Stage identity is absent from schedule: {schedule_key}.", artifact))
        if schedule and identity["schedule_id"] != str(schedule.get("schedule_hash") or ""):
            findings.append(_finding("schedule_hash_mismatch", "error", "Stage schedule_id does not match saved schedule hash.", artifact))

        mode = str(stage.get("model_mode") or "")
        condition = identity["condition_id"] or "unidentified"
        stage_strategy_checksum = str(stage.get("strategy_space_checksum") or "")
        if expected_strategy_sha256 and stage_strategy_checksum != expected_strategy_sha256[:16]:
            findings.append(_finding(
                "stage_strategy_snapshot_mismatch", "error",
                "Stage strategy checksum does not match the run-bound snapshot.", artifact,
            ))
        if condition == "llm_no_game" and mode != "llm_only":
            findings.append(_finding("llm_ablation_merged", "error", f"llm_no_game recorded as model_mode={mode!r}.", artifact))
        if condition == "oracle_diagnostic" and not bool((stage.get("stage_validation") or {}).get("oracle_state")):
            findings.append(_finding("oracle_not_explicit", "error", "Oracle condition lacks explicit oracle state fields.", artifact))

        execution = stage.get("execution") or {}
        reset = stage.get("pre_stage_reset") or {}
        if condition != "no_defense" and not bool((reset.get("snapshot_verification") or {}).get("verified")):
            findings.append(_finding("reset_not_verified", "error", "Independent-trial policy reset was not verified against its initial snapshot.", artifact))
        attacker = execution.get("attacker") or {}
        evidence = attacker.get("outcome_evidence") or {}
        operation_state = str(evidence.get("caldera_operation_state") or attacker.get("operation_status") or "").lower()
        links = int(evidence.get("ability_link_count") or attacker.get("ability_link_count") or 0)
        outcome = str(evidence.get("attacker_outcome") or "indeterminate")
        if operation_state in {"finished", "cleanup"} and links == 0 and outcome == "verified_failure":
            findings.append(_finding("empty_operation_false_failure", "error", "Finished zero-link operation was treated as verified attack failure.", artifact))

        pre = attacker.get("pre_defense_operation") or {}
        pre_op = str(pre.get("operation_id") or "")
        post_op = str(attacker.get("operation_id") or "")
        if pre_op and post_op and pre_op == post_op:
            findings.append(_finding("precheck_reused_postdefense", "error", "Pre-defense operation was reused for post-defense evidence.", artifact))

        logger_result = evidence.get("logger_result") or {}
        if logger_result:
            reasons = validate_event(logger_result)
            if reasons:
                findings.append(_finding("invalid_logger_event_contract", "error", f"Logger event failed contract: {reasons}.", artifact))
            if str(logger_result.get("operation_id") or "") not in {
                post_op,
                str(((attacker.get("plan") or {}).get("evidence_context") or {}).get("operation_id") or ""),
            }:
                findings.append(_finding("foreign_operation_event", "error", "Logger result belongs to another operation.", artifact))

        for event in _walk_events(stage):
            reasons = validate_event(event)
            if reasons:
                findings.append(_finding("invalid_embedded_event", "error", f"Embedded event failed contract: {reasons}.", artifact))

        memory = ((stage.get("llm") or {}).get("stage_memory") or {})
        if memory:
            if not all(str(memory.get(key) or "") for key in ("condition_id", "trial_id", "episode_id")):
                findings.append(_finding("unscoped_memory", "error", "Saved prompt memory has no condition/trial/episode scope.", artifact))
            for key in ("condition_id", "trial_id", "episode_id"):
                remembered = str(memory.get(key) or "")
                if remembered and remembered != identity[key]:
                    findings.append(_finding("cross_scope_memory", "error", f"Memory {key}={remembered!r} crosses current {identity[key]!r}.", artifact))

        validation = stage.get("stage_validation") or {}
        eligibility = validation.get("eligibility") or {}
        containment = eligibility.get("containment") or {}
        normalized_outcome = str(containment.get("outcome") or {
            "verified_success": "continuing_attack",
            "verified_failure": "verified_capability_loss",
            "indeterminate": "unknown",
        }.get(outcome, "invalid"))
        counts[condition]["all_attempted"] += 1
        counts[condition][normalized_outcome] += 1
        independently_observed = str(evidence.get("result_source") or "") == "correlated_capability_observation"
        endpoint_eligible = bool(containment.get("eligible")) or bool(
            condition == "no_defense"
            and independently_observed
            and normalized_outcome in {"verified_capability_loss", "continuing_attack"}
        )
        counts[condition]["eligible_containment"] += int(endpoint_eligible)
        for reason in containment.get("exclusion_reasons") or validation.get("invalidity_reasons") or []:
            exclusions[condition][str(reason)] += 1

        record_id = str(stage.get("run_id") or path.name.split(".json")[0])
        trace = read_json(run_dir / "traces" / f"{record_id}_defender_trace.json")
        trace_payload = trace.get("decision_payload") or {}
        masked_prompt = condition == "llm_no_game" or str(trace_payload.get("information_mode") or "") == "llm_only"
        if masked_prompt:
            prompt_blob = str(trace.get("system_prompt") or "") + "\n" + str(trace.get("prompt_full") or "")
            for forbidden in sorted(FORBIDDEN_MASKED_PROMPT_KEYS):
                if f'"{forbidden}"' in prompt_blob:
                    findings.append(_finding("masked_prompt_leak", "error", f"Masked prompt contains {forbidden}.", str(Path("traces") / f"{record_id}_defender_trace.json")))
        if trace and str(trace.get("provider") or "") not in {"not_used", "baseline"}:
            digest = str(trace.get("model_digest") or "")
            if not digest or digest == str(trace.get("model_name") or ""):
                findings.append(_finding("model_digest_invalid", "error", "Model label was used as a digest or digest is absent.", artifact))

    ledger_rows = read_jsonl(run_dir / "raw" / "benign_request_ledger.jsonl")
    service_summary: dict[str, Any] = {}
    if ledger_rows:
        deadlines = {float(row.get("deadline_ms")) for row in ledger_rows if isinstance(row.get("deadline_ms"), (int, float))}
        if len(deadlines) != 1:
            findings.append(_finding("workload_deadline_changed", "error", f"Expected one predeclared deadline, found {sorted(deadlines)}."))
        else:
            deadline = next(iter(deadlines))
            service_summary = {"by_condition": {}}
            for condition in sorted({str(row.get("condition_id") or "unidentified") for row in ledger_rows}):
                subset = [row for row in ledger_rows if str(row.get("condition_id") or "unidentified") == condition]
                windows_by_trial: dict[str, float] = {}
                for row in subset:
                    trial = str(row.get("trial_id") or "unidentified")
                    windows_by_trial[trial] = max(
                        windows_by_trial.get(trial, 0.0),
                        float(row.get("workload_window_seconds") or 0.0),
                    )
                window = sum(windows_by_trial.values()) or 1.0
                service_summary["by_condition"][condition] = aggregate_request_ledger(
                    subset, deadline_ms=deadline, window_seconds=window
                )
    else:
        findings.append(_finding("benign_ledger_missing", "error" if campaign_gate else "warning", "Independent benign request ledger is missing."))

    errors = [item for item in findings if item["severity"] == "error"]
    stage_counts = {condition: dict(counter) for condition, counter in sorted(counts.items())}
    exclusion_counts = {condition: dict(counter) for condition, counter in sorted(exclusions.items())}
    live_pilot_valid = bool(stages and not errors and all(row.get("eligible_containment", 0) > 0 for row in stage_counts.values()))
    return {
        "schema_version": AUDIT_SCHEMA_VERSION,
        "run_dir": str(run_dir),
        "raw_stage_count": len(stages),
        "findings": findings,
        "blocking_error_count": len(errors),
        "counts_by_condition": stage_counts,
        "exclusions_by_condition": exclusion_counts,
        "service_delivery": service_summary,
        "readiness": {
            "offline_artifact_readable": bool(manifest and raw_files),
            "live_pilot_valid": live_pilot_valid,
            "campaign_ready": bool(campaign_gate and live_pilot_valid and not errors),
        },
        "passed": not errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--campaign-gate", action="store_true")
    parser.add_argument("--diagnostic", action="store_true", help="Write findings but do not return a blocking exit code.")
    args = parser.parse_args()
    report = audit_run(args.run_dir.resolve(), campaign_gate=args.campaign_gate)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["passed"] or args.diagnostic else 2


if __name__ == "__main__":
    raise SystemExit(main())
