"""Attack-class-conditional semantics of defender actions.

The previous prompt gave the LLM one hard-coded "security gain" per action
family (e.g. rate_limit=0.58 regardless of the attack), and silently scored
address rotation and hardening at a default 0.2.  That contradicted the game's
own mitigation model (``game.game_model.MITIGATION``) and steered the LLM to
metering against reconnaissance and away from MTD actions.

This module derives every statement about an action from ``MITIGATION`` and
from the declared mission flows, so the game and the LLM read one model:

* ``qualitative_counters``: strong / partial / weak per attack class, given to
  every condition (it is catalogue knowledge, not a game prior);
* ``mitigation_row``: the numeric row, given only when game information is
  allowed (Game+LLM), because it is the game's parameterisation;
* ``critical_flows_affected``: which registered critical flows the action
  would cut or degrade (operational knowledge, given to every condition).
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from game.game_model import ATTACK_CLASSES, canonical_defense_action, mitigation_table

PROJECT_ROOT = Path(__file__).resolve().parents[2]
MISSION_FLOWS_PATH = PROJECT_ROOT / "environment" / "security" / "mission_flows.json"

#: Classes the defender reasons about.  "benign" is a hypothesis about the
#: observations (a flash crowd, maintenance burst) rather than an attack class.
HYPOTHESIS_CLASSES: tuple[str, ...] = ("benign",) + tuple(ATTACK_CLASSES)

ACTION_PURPOSE: dict[str, str] = {
    "observe": "Collect more evidence; no network change and no service impact.",
    "rate_limit": (
        "OpenFlow meter on the target's traffic. Throttles volume (floods, request pressure) while "
        "keeping low-rate telemetry flowing; does not stop low-rate discovery or a single exploit request."
    ),
    "reroute_traffic": (
        "Moves a dual-homed node's traffic to its preferred path and restricts the other path. "
        "Breaks pivots and lateral routes that rely on the restricted path; keeps the node online."
    ),
    "quarantine_sensor": (
        "Drop rules for all traffic of the target node. Stops every attack class from that node, "
        "and also stops the node's legitimate telemetry."
    ),
    "isolate_sensor": (
        "Drop rules isolating the target node from its neighbours. Stops attacks through that node, "
        "and cuts every flow that traverses it."
    ),
    "rotate_address": (
        "Moving-target defense: the target's service address is moved to a new virtual IP (NAT + proxy "
        "ARP) every T seconds. Invalidates addresses learned by reconnaissance and forces re-discovery; "
        "legitimate flows follow the controller's translation, so service continues."
    ),
    "harden_node": (
        "Applies a hardening overlay to the target service (patch/relocation); raises exploit cost. "
        "Blunts exploitation of the known vulnerability; little effect on discovery or volume."
    ),
}

CUTTING_ACTIONS = {"quarantine_sensor", "isolate_sensor"}
DEGRADING_ACTIONS = {"rate_limit"}


def strength_label(value: float) -> str:
    if value >= 0.6:
        return "strong"
    if value >= 0.3:
        return "partial"
    return "weak"


def mitigation_row(action: str, profile: str | None = None) -> dict[str, float]:
    row = mitigation_table(profile).get(canonical_defense_action(action))
    if row is None:
        return {}
    return {attack_class: round(float(value), 3) for attack_class, value in zip(ATTACK_CLASSES, row)}


def qualitative_counters(action: str, profile: str | None = None) -> dict[str, str]:
    row = mitigation_row(action, profile)
    labels = {attack_class: strength_label(value) for attack_class, value in row.items()}
    if labels:
        # For a benign burst, the best action is the one with no service impact.
        labels["benign"] = "appropriate" if canonical_defense_action(action) == "observe" else "unnecessary"
    return labels


@lru_cache(maxsize=1)
def _critical_flows() -> tuple[dict[str, Any], ...]:
    try:
        payload = json.loads(MISSION_FLOWS_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ()
    flows: list[dict[str, Any]] = []
    for profile in payload.get("profiles") or []:
        for flow in profile.get("required_flows") or []:
            if isinstance(flow, dict) and flow.get("critical", False):
                flows.append(flow)
    return tuple(flows)


def critical_flows_affected(action: str, target: str) -> dict[str, list[str]]:
    """Registered critical flows an action would cut or degrade."""
    canonical = canonical_defense_action(action)
    touching = [
        str(flow.get("flow_id") or "")
        for flow in _critical_flows()
        if target and (flow.get("source") == target or flow.get("target") == target)
    ]
    if canonical in CUTTING_ACTIONS:
        return {"cut": touching, "degraded": []}
    if canonical in DEGRADING_ACTIONS:
        return {"cut": [], "degraded": touching}
    return {"cut": [], "degraded": []}


def action_parameters(defender: dict[str, Any]) -> dict[str, Any]:
    payload = dict(defender.get("action_payload") or {})
    keep = ("kbps", "ttl_seconds", "via", "pool", "attack_cost_multiplier", "vulnerability_id")
    return {key: payload[key] for key in keep if key in payload}


def describe_action(defender: dict[str, Any], *, include_mitigation_row: bool, profile: str | None = None) -> dict[str, Any]:
    action = str(defender.get("action") or "")
    target = str(defender.get("target") or "")
    canonical = canonical_defense_action(action)
    record: dict[str, Any] = {
        "purpose": ACTION_PURPOSE.get(canonical, "Registered controller action."),
        "parameters": action_parameters(defender),
        "effectiveness_by_attack_class": qualitative_counters(action, profile),
        "declared_service_impact": (defender.get("defense_cost") or {}).get("negative_service_impact"),
        "critical_flows_affected": critical_flows_affected(action, target),
    }
    if include_mitigation_row:
        record["game_mitigation_coefficients"] = mitigation_row(action, profile)
    return record
