"""Versioned evidence contract and conservative stage reconciliation.

The evaluator treats event text as data, not authentication.  Only identifiers
created by the orchestrator and carried end-to-end may join an event to a
stage.  Historical v1/v2 records remain readable, but are never silently
upgraded to trusted v3 evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import uuid
from typing import Any, Iterable


EVENT_SCHEMA_VERSION = "llm-mtd-event-v3"
RESULT_SCHEMA_VERSION = "llm-mtd-stage-result-v3"
CLOCK_TOLERANCE_SECONDS = 2.0

REQUIRED_IDENTIFIERS = (
    "run_id",
    "trial_id",
    "episode_id",
    "condition_id",
    "stage_id",
    "correlation_id",
    "operation_id",
    "capability_id",
    "target_id",
    "event_id",
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_timestamp(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def stable_hash(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_event(
    *,
    context: dict[str, Any],
    event_type: str,
    observation_phase: str,
    source: str,
    trust: str,
    payload: dict[str, Any] | None = None,
    occurred_at: str | None = None,
) -> dict[str, Any]:
    """Build one complete v3 event without accepting IDs from payload text."""
    event = {
        "schema_version": EVENT_SCHEMA_VERSION,
        "event_type": str(event_type),
        "event_id": str(context.get("event_id") or uuid.uuid4().hex),
        "run_id": str(context.get("run_id") or ""),
        "trial_id": str(context.get("trial_id") or ""),
        "episode_id": str(context.get("episode_id") or ""),
        "condition_id": str(context.get("condition_id") or ""),
        "stage_id": str(context.get("stage_id") or ""),
        "correlation_id": str(context.get("correlation_id") or ""),
        "operation_id": str(context.get("operation_id") or ""),
        "capability_id": str(context.get("capability_id") or ""),
        "target_id": str(context.get("target_id") or ""),
        "observation_phase": str(observation_phase),
        "occurred_at": occurred_at or utc_now_iso(),
        "observed_at": utc_now_iso(),
        "controller_epoch": context.get("controller_epoch"),
        "mtd_epoch": context.get("mtd_epoch"),
        "provenance": {
            "source": str(source),
            "trust": str(trust),
            "authenticated": bool(context.get("authenticated", False)),
            "identifier_authority": str(context.get("identifier_authority") or "orchestrator"),
        },
        "payload": dict(payload or {}),
    }
    return event


def validate_event(event: dict[str, Any]) -> list[str]:
    reasons: list[str] = []
    if str(event.get("schema_version") or "") != EVENT_SCHEMA_VERSION:
        reasons.append("unsupported_schema_version")
    for key in REQUIRED_IDENTIFIERS:
        if not str(event.get(key) or "").strip():
            reasons.append(f"missing_{key}")
    if not str(event.get("event_type") or "").strip():
        reasons.append("missing_event_type")
    if not str(event.get("observation_phase") or "").strip():
        reasons.append("missing_observation_phase")
    if parse_timestamp(event.get("occurred_at")) is None:
        reasons.append("invalid_occurred_at")
    if parse_timestamp(event.get("observed_at")) is None:
        reasons.append("invalid_observed_at")
    provenance = event.get("provenance")
    if not isinstance(provenance, dict) or not provenance.get("source"):
        reasons.append("missing_provenance")
    return reasons


@dataclass(frozen=True, slots=True)
class EvidenceScope:
    run_id: str
    trial_id: str
    episode_id: str
    condition_id: str
    stage_id: str
    correlation_id: str
    operation_id: str
    capability_id: str
    target_id: str
    observation_phase: str
    window_started_at: str
    window_ended_at: str
    clock_tolerance_seconds: float = CLOCK_TOLERANCE_SECONDS
    operation_mappings: dict[str, str] = field(default_factory=dict)
    controller_epoch: int | None = None
    mtd_epoch: int | None = None


def reconcile_events(events: Iterable[dict[str, Any]], scope: EvidenceScope) -> dict[str, Any]:
    """Accept only exact, in-window events and quarantine everything else.

    ``operation_mappings`` is the only supported parent/child or redispatch
    equivalence mechanism.  Timestamp/target/scenario similarity is never used.
    """
    accepted: list[dict[str, Any]] = []
    quarantined: list[dict[str, Any]] = []
    seen_event_ids: set[str] = set()
    started = parse_timestamp(scope.window_started_at)
    ended = parse_timestamp(scope.window_ended_at)
    tolerance = float(scope.clock_tolerance_seconds)
    last_occurred: datetime | None = None

    expected = {
        "run_id": scope.run_id,
        "trial_id": scope.trial_id,
        "episode_id": scope.episode_id,
        "condition_id": scope.condition_id,
        "stage_id": scope.stage_id,
        "correlation_id": scope.correlation_id,
        "capability_id": scope.capability_id,
        "target_id": scope.target_id,
        "observation_phase": scope.observation_phase,
    }
    allowed_operations = {scope.operation_id}
    allowed_operations.update(
        child for parent, child in scope.operation_mappings.items() if parent == scope.operation_id
    )

    for raw in events:
        event = dict(raw or {})
        reasons = validate_event(event)
        event_id = str(event.get("event_id") or "")
        if event_id and event_id in seen_event_ids:
            reasons.append("duplicate_event_id")
        if event_id:
            seen_event_ids.add(event_id)
        for key, value in expected.items():
            if str(event.get(key) or "") != str(value):
                reasons.append(f"foreign_{key}")
        operation_id = str(event.get("operation_id") or "")
        if operation_id not in allowed_operations:
            reasons.append("foreign_operation_id")
        occurred = parse_timestamp(event.get("occurred_at"))
        if occurred is not None and last_occurred is not None and occurred < last_occurred:
            reasons.append("out_of_order_event")
        if occurred is not None and started is not None:
            if (started - occurred).total_seconds() > tolerance:
                reasons.append("stale_event")
        if occurred is not None and ended is not None:
            if (occurred - ended).total_seconds() > tolerance:
                reasons.append("out_of_window_event")
        if scope.controller_epoch is not None and event.get("controller_epoch") != scope.controller_epoch:
            reasons.append("foreign_controller_epoch")
        if scope.mtd_epoch is not None and event.get("mtd_epoch") != scope.mtd_epoch:
            reasons.append("foreign_mtd_epoch")
        reasons = sorted(set(reasons))
        if reasons:
            quarantined.append({"event": event, "reasons": reasons})
        else:
            accepted.append(event)
            last_occurred = occurred or last_occurred
    return {
        "schema_version": "llm-mtd-evidence-reconciliation-v1",
        "accepted": accepted,
        "quarantined": quarantined,
        "accepted_count": len(accepted),
        "quarantined_count": len(quarantined),
        "clock": {
            "timestamp_basis": "UTC wall clock for cross-process joins",
            "local_duration_basis": "time.monotonic",
            "tolerance_seconds": tolerance,
        },
    }


def classify_capability_evidence(
    accepted_events: Iterable[dict[str, Any]],
    *,
    dispatch_status: str,
    operation_state: str,
    ability_link_count: int,
) -> dict[str, Any]:
    """Separate attempt, capability outcome, defense attribution, and impact."""
    events = list(accepted_events)
    attempts = [e for e in events if e.get("event_type") in {"attack_attempt", "attack_result"}]
    outcomes = [
        e for e in events
        if e.get("event_type") == "attack_result"
        and (e.get("payload") or {}).get("evidence_role") == "capability_observation"
        and (e.get("payload") or {}).get("attempt_observed") is True
        and (e.get("payload") or {}).get("outcome_observed") is True
    ]
    attempt_status = "not_dispatched"
    if dispatch_status == "dispatched":
        attempt_status = "observed" if attempts or int(ability_link_count or 0) > 0 else "not_observed"
    elif dispatch_status in {"dispatch_indeterminate", "dispatch_failed"}:
        attempt_status = "unknown"

    successes = [e for e in outcomes if (e.get("payload") or {}).get("capability_succeeded") is True]
    failures = [e for e in outcomes if (e.get("payload") or {}).get("capability_succeeded") is False]
    conflict = bool(successes and failures)
    if conflict:
        observed_outcome = "invalid"
        reason = "conflicting_capability_observations"
    elif successes:
        observed_outcome = "continuing_attack"
        reason = "independent_capability_success_observed"
    elif failures:
        observed_outcome = "verified_capability_loss"
        reason = "independent_attempt_and_denial_observed"
    else:
        observed_outcome = "unknown"
        if str(operation_state).lower() in {"finished", "cleanup"} and int(ability_link_count or 0) == 0:
            reason = "terminal_empty_operation_no_attempt_evidence"
        elif attempt_status == "not_observed":
            reason = "no_independent_attempt_evidence"
        else:
            reason = "no_independent_capability_outcome"
    return {
        "attempt_status": attempt_status,
        "observed_attacker_outcome": observed_outcome,
        "defense_attribution": "not_established",
        "service_impact": "separate_ledger_required",
        "conflicting_evidence": conflict,
        "reason": reason,
        "accepted_event_ids": [str(e.get("event_id") or "") for e in events],
    }


def legacy_event_status(event: dict[str, Any]) -> dict[str, Any]:
    """Explicit v1/v2 reader: readable, untrusted, never silently reclassified."""
    return {
        "schema_version": str(event.get("schema_version") or "legacy-unversioned"),
        "legacy_readable": isinstance(event, dict),
        "eligible_for_v3_attribution": False,
        "reason": "historical_event_missing_trusted_v3_contract",
        "raw_hash": stable_hash(event),
    }
