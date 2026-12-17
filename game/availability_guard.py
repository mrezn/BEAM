"""Small, deterministic mission-availability guard for executable actions."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable


DEFAULT_MISSION_FLOWS = Path(__file__).resolve().parents[1] / "environment" / "security" / "mission_flows.json"

# Actions that degrade a flow without cutting it: they never trigger a veto.
# Address rotation preserves the mission by construction -- legitimate clients
# follow the address directory while only the attacker's stale target goes dark
# -- so it is non-cutting, and that low mission cost is the whole point of
# shuffling over blocking.  Hardening is a service-level overlay with no data
# plane effect at all.
NON_CUTTING_ACTIONS = frozenset({
    "observe",
    "rate_limit",
    "rate_limit_flow",
    "rate_limit_sensor",
    "reroute_traffic",
    "reroute_legitimate_flow",
    "reroute_sensor",
    "release_policy",
    "release_sensor",
    "clear_target_policy",
    "rotate_address",
    "shuffle_address",
    "ip_hop",
    "clear_rotation",
    "harden_node",
    "release_hardening",
})

# Least-disruptive substitution offered when a cutting action is vetoed.
SUBSTITUTE_ACTION = "rate_limit"
SUBSTITUTE_KBPS = 64


def load_required_flows(path: Path = DEFAULT_MISSION_FLOWS) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    flows: list[dict[str, Any]] = []
    for profile in data.get("profiles") or []:
        flows.extend(item for item in profile.get("required_flows") or [] if isinstance(item, dict) and item.get("critical"))
    return flows


def _normalise(values: Iterable[Any] | None) -> set[str]:
    return {str(item).strip() for item in (values or []) if str(item).strip()}


def pre_action_mission_guard(
    payload: dict[str, Any] | None,
    *,
    emergency_override: bool = False,
    compromised_nodes: Iterable[str] | None = None,
    mission_flows_path: Path = DEFAULT_MISSION_FLOWS,
    offer_substitution: bool = True,
) -> dict[str, Any]:
    """Reject a block/quarantine that would cut a *trustworthy* critical flow.

    A flow whose source is a confirmed-compromised node is not trustworthy
    mission traffic: the attacker already owns that origin, so containing it
    does not create a new mission outage.  Without this exclusion the guard
    vetoes every containment action on the attack path, because in this
    topology the compromised sensor is also a legitimate telemetry source.

    When a genuinely shared node (a gateway or worker carrying other, still
    trustworthy sources) would be cut, the guard rejects the action but offers
    the least-disruptive substitution instead of leaving the stage undefended.
    """
    payload = dict(payload or {})
    action = str(payload.get("action") or "observe")
    source, target = str(payload.get("source") or ""), str(payload.get("target") or "")
    compromised = _normalise(compromised_nodes)

    affected: list[str] = []
    excused: list[str] = []
    if action not in NON_CUTTING_ACTIONS:
        for flow in load_required_flows(mission_flows_path):
            flow_id = str(flow.get("flow_id") or "")
            flow_source = str(flow.get("source") or "")
            flow_target = str(flow.get("target") or "")
            hits_target = bool(target) and target in {flow_source, flow_target}
            hits_edge = bool(source and target) and source == flow_source and target == flow_target
            if not (hits_target or hits_edge):
                continue
            # The origin of this flow is attacker-controlled: its telemetry is
            # already untrustworthy, so cutting it is not a new outage.
            if flow_source and flow_source in compromised:
                excused.append(flow_id)
                continue
            affected.append(flow_id)

    rejected = bool(affected and not emergency_override)
    substitute: dict[str, Any] | None = None
    if rejected and offer_substitution and target:
        substitute = {"action": SUBSTITUTE_ACTION, "target": target, "kbps": SUBSTITUTE_KBPS}

    if rejected:
        reason = "critical_mission_flow_would_be_cut"
    elif affected:
        reason = "emergency_override"
    elif excused:
        reason = "cut_flow_originates_at_compromised_node"
    else:
        reason = "no_critical_flow_cut_predicted"

    return {
        "accepted": not rejected,
        "emergency_override": bool(emergency_override),
        "unreachable_critical_flows": affected,
        "excused_compromised_flows": excused,
        "compromised_nodes_considered": sorted(compromised),
        "predicted_total_outage": bool(affected),
        "substitute_payload": substitute,
        "reason": reason,
    }
