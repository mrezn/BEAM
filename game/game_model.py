#!/usr/bin/env python3
"""Evolutionary attacker-defender game over active strategy lists."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:
    from .strategy_manager import strategy_id
except ImportError:
    from strategy_manager import strategy_id  # script mode fallback


DEFAULT_PARAMETERS = {
    "eta_attacker": 0.18,
    "eta_defender": 0.22,
    "omega_ac": 0.65,
    "omega_gp": 0.25,
    "omega_dc": 0.40,
    "omega_r": 0.25,
    "regulatory_beta": 0.18,
    "population_floor": 0.01,
    # Mission-aware penalty per registered critical flow an action cuts
    # (quarantine/isolation).  0.0 reproduces the pre-journal model exactly.
    "omega_mission": 0.0,
    # Fraction of the mission penalty kept when the cut flow's endpoint is a
    # confirmed attacker foothold (its traffic is untrustworthy but still lost).
    "mission_compromised_discount": 0.5,
}

# ---------------------------------------------------------------------------
# Extension 2/3: attack-class mitigation matrix and vulnerability-driven cost
# ---------------------------------------------------------------------------
#
# The old model scored every defence with a single constant regardless of what
# the attacker was doing, so ``rate_limit`` scored 0.42 even against a
# three-curl discovery probe.  The mitigation matrix keys effectiveness on the
# attacker's *action class*, which is what makes the model recommend rate
# limiting against traffic pressure and stop recommending it against recon.
#
# Columns: (recon, traffic_pressure, exploit, pivot).  Rows are canonical
# defence actions.  Values in ``MTD_EXTENSIONS_DESIGN.md`` section 2.3 are
# reproduced exactly; ``reroute_traffic`` and ``harden_node`` are added
# consistently (route change helps most against pivot/exploit; hardening blunts
# exploits).
ATTACK_CLASSES = ("recon", "traffic_pressure", "exploit", "pivot")

MITIGATION = {
    #  defence            recon  traffic_pressure  exploit  pivot
    "observe":           (0.02,  0.02,             0.02,    0.02),
    "rate_limit":        (0.05,  0.85,             0.10,    0.10),
    "reroute_traffic":   (0.35,  0.30,             0.62,    0.68),
    "quarantine_sensor": (0.90,  0.90,             0.90,    0.90),
    "isolate_sensor":    (0.85,  0.85,             0.85,    0.85),
    # Address shuffling is a strong, low-QoS-cost mitigation: it blunts recon
    # and re-discovery hardest (that is its whole point), and stays competitive
    # against pressure/exploit/pivot.  Raised so the model prefers rotation over
    # blunt isolation when both are on the table.
    "rotate_address":    (0.82,  0.72,             0.72,    0.72),
    "harden_node":       (0.10,  0.10,             0.70,    0.25),
    # Simulation-only library entries (Tier A); not registered on the testbed.
    "deploy_decoy":      (0.60,  0.10,             0.40,    0.50),
}

#: Phase-specific ("calibrated_v2") mitigation profile used by the journal
#: campaign and the Tier A simulator.  Each MTD/hardening action counters the
#: kill-chain phase it is designed for (address rotation invalidates
#: reconnaissance; metering limits volume; hardening blunts exploitation;
#: rerouting/segmentation breaks lateral pivots), while quarantine/isolation
#: stop every class at a mission cost.  Under the legacy profile rotation was
#: >= 0.72 against every class, which makes the attack class nearly irrelevant
#: to the decision.  Select it with game_parameters.mitigation_profile.
MITIGATION_PROFILES: Dict[str, Dict[str, Tuple[float, float, float, float]]] = {
    "legacy": MITIGATION,
    "calibrated_v2": {
        #  defence            recon  traffic_pressure  exploit  pivot
        "observe":           (0.02,  0.02,             0.02,    0.02),
        "rate_limit":        (0.05,  0.85,             0.10,    0.15),
        "reroute_traffic":   (0.30,  0.35,             0.30,    0.75),
        "quarantine_sensor": (0.90,  0.90,             0.90,    0.90),
        "isolate_sensor":    (0.85,  0.85,             0.85,    0.85),
        "rotate_address":    (0.82,  0.30,             0.35,    0.45),
        "harden_node":       (0.10,  0.10,             0.80,    0.30),
        "deploy_decoy":      (0.60,  0.10,             0.40,    0.50),
    },
}


def _load_profile_files() -> None:
    """Register measured profiles from game/mitigation_profiles/*.json.

    Written by tools/calibrate_mitigation.py (testbed-calibrated tables).  A
    file can only add new profile names; built-in profiles are never replaced."""
    import json as _json
    from pathlib import Path as _Path

    folder = _Path(__file__).resolve().parent / "mitigation_profiles"
    if not folder.is_dir():
        return
    for path in sorted(folder.glob("*.json")):
        try:
            payload = _json.loads(path.read_text(encoding="utf-8"))
            name = str(payload["name"])
            columns = tuple(payload.get("columns") or ATTACK_CLASSES)
            if columns != ATTACK_CLASSES or name in MITIGATION_PROFILES:
                continue
            MITIGATION_PROFILES[name] = {
                str(action): tuple(float(v) for v in values) for action, values in payload["table"].items()
            }
        except (OSError, ValueError, KeyError, TypeError):
            continue


_load_profile_files()


def mitigation_table(profile: Optional[str] = None) -> Dict[str, Tuple[float, float, float, float]]:
    return MITIGATION_PROFILES.get(str(profile or "legacy"), MITIGATION)


#: canonical defence-action aliases so the matrix survives naming drift
DEFENSE_ACTION_ALIASES = {
    "rate_limit_sensor": "rate_limit",
    "rate_limit_flow": "rate_limit",
    "reroute_sensor": "reroute_traffic",
    "reroute_legitimate_flow": "reroute_traffic",
    "quarantine_node": "quarantine_sensor",
    "quarantine": "quarantine_sensor",
    "isolate": "isolate_sensor",
    "shuffle_address": "rotate_address",
    "ip_hop": "rotate_address",
    "rotate_ip": "rotate_address",
    "harden": "harden_node",
    "patch_node": "harden_node",
}

#: base success probability by attack class, used when a strategy carries no
#: explicit exploit_class.  Probes/pressure succeed almost deterministically
#: today, exploits do not -- that asymmetry is the point of the extension.
BASE_SUCCESS_PROBABILITY = {
    "recon": 0.95,
    "traffic_pressure": 0.90,
    "exploit": 0.55,
    "pivot": 0.70,
}

#: base success probability by CVE-style exploit class (overrides the class
#: default when the attacker references a registry vulnerability).
EXPLOIT_CLASS_BASE_PROBABILITY = {
    "remote_exploit_emulation": 0.50,
    "local_privilege_escalation": 0.45,
    "credential_reuse": 0.65,
    "misconfiguration": 0.70,
}

#: normalisation constants from MTD_EXTENSIONS_DESIGN.md section 3.2/3.3.
MAX_ATTACK_COST = 10.0
MAX_RISK_REWARD = 25.0


def canonical_defense_action(action: str) -> str:
    action = str(action or "")
    return DEFENSE_ACTION_ALIASES.get(action, action)


def attack_class_of(attacker: Dict[str, Any]) -> str:
    """Map an attacker strategy to one of :data:`ATTACK_CLASSES`.

    Prefers an explicit ``attack_class``; otherwise infers from the strategy's
    ``live_attack_type`` / action-registry ``action_type``.  Falls back to
    ``recon`` (the least mitigated class), so an unknown attacker is never
    over-credited to the defender.
    """
    explicit = str(attacker.get("attack_class") or "").strip().lower()
    if explicit in ATTACK_CLASSES:
        return explicit

    # Tokenise on non-alphanumeric boundaries so a substring like "load" in
    # "payload" or "recon" in "reconfigure" cannot misclassify.  All shipped
    # attacker strategies carry an explicit attack_class, so this heuristic is a
    # fallback for future/ad-hoc strategies only.
    import re

    hint_text = " ".join(
        str(attacker.get(key) or "")
        for key in ("live_attack_type", "action_type", "layer", "name", "id")
    ).lower()
    tokens = set(re.split(r"[^a-z0-9]+", hint_text))

    if attacker.get("vulnerability_id") and "probe" not in tokens and "rescan" not in tokens:
        return "exploit"
    if tokens & {"exploit", "exploitation"}:
        return "exploit"
    if tokens & {"pivot", "lateral"}:
        return "pivot"
    if tokens & {"abuse", "pressure", "flood", "dos", "load", "traffic", "ddos"}:
        return "traffic_pressure"
    if tokens & {"probe", "recon", "scan", "rescan", "discovery", "enumerate"}:
        return "recon"
    return "recon"


def mitigation_for(
    defender: Dict[str, Any],
    attacker: Dict[str, Any],
    profile: Optional[str] = None,
) -> float:
    """Effectiveness of ``defender``'s action against ``attacker``'s class."""
    action = canonical_defense_action(
        defender.get("action") or (defender.get("action_payload") or {}).get("action") or ""
    )
    row = mitigation_table(profile).get(action)
    if row is None:
        # Unknown action: keep the old neutral constant so behaviour degrades
        # gracefully rather than crediting the defender with zero.
        return 0.25
    return row[ATTACK_CLASSES.index(attack_class_of(attacker))]


def lookup_vulnerability(state: Dict[str, Any], attacker: Dict[str, Any]) -> Dict[str, Any]:
    """Return the registry vulnerability an attacker strategy references.

    ``state["vulnerabilities"]`` maps node_id -> list of vulnerability dicts;
    the attacker names one with ``vulnerability_id`` and ``exploit_target``.
    Returns an empty dict when nothing is wired, which keeps the pre-extension
    behaviour intact.
    """
    vuln_id = str(attacker.get("vulnerability_id") or "")
    if not vuln_id:
        return {}
    registry = state.get("vulnerabilities") or {}
    if not isinstance(registry, dict):
        return {}
    target = str(attacker.get("exploit_target") or attacker.get("target_asset") or "")
    candidates = []
    if target and isinstance(registry.get(target), list):
        candidates = registry[target]
    else:
        for entries in registry.values():
            if isinstance(entries, list):
                candidates.extend(entries)
    for entry in candidates:
        if isinstance(entry, dict) and str(entry.get("vulnerability_id")) == vuln_id:
            return entry
    return {}


def node_hardening_multiplier(state: Dict[str, Any], attacker: Dict[str, Any]) -> float:
    """Live ``harden_node`` overlay multiplier for the attacker's target."""
    hardening = state.get("node_hardening") or {}
    if not isinstance(hardening, dict):
        return 1.0
    target = str(attacker.get("exploit_target") or attacker.get("target_asset") or "")
    overlay = hardening.get(target)
    if not isinstance(overlay, dict):
        return 1.0
    return max(safe_float(overlay.get("attack_cost_multiplier"), 1.0), 1.0)


def node_mission_value(state: Dict[str, Any], attacker: Dict[str, Any]) -> float:
    """Mean CIA mission value of the attacker's target node, or 0.0."""
    values = state.get("node_mission_value") or {}
    target = str(attacker.get("exploit_target") or attacker.get("target_asset") or "")
    entry = values.get(target) if isinstance(values, dict) else None
    if isinstance(entry, dict):
        components = [safe_float(entry.get(key)) for key in ("confidentiality", "integrity", "availability")]
        components = [value for value in components if value > 0]
        if components:
            return mean(components)
    return 0.0


def safe_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def clamp(value: float, lower: float = 0.0, upper: float = 1.0) -> float:
    return max(lower, min(upper, value))


def mean(values: Iterable[float]) -> float:
    values = list(values)
    return sum(values) / len(values) if values else 0.0


def numeric_components(strategy: Dict[str, Any], key: str) -> Dict[str, float]:
    raw = strategy.get(key) or {}
    if not isinstance(raw, dict):
        return {}
    return {str(name): safe_float(value) for name, value in raw.items()}


def component_mean(strategy: Dict[str, Any], key: str) -> float:
    return mean(numeric_components(strategy, key).values())


def merge_parameters(parameters: Optional[Dict[str, Any]] = None) -> Dict[str, float]:
    merged = DEFAULT_PARAMETERS.copy()
    if parameters:
        for key, value in parameters.items():
            if key in merged:
                merged[key] = safe_float(value, merged[key])
    return merged


def path_progress(state: Dict[str, Any]) -> float:
    return clamp(safe_float(state.get("path_stage")) / 3.0)


def attacker_theta(state: Dict[str, Any]) -> float:
    return clamp(
        safe_float(
            (state.get("attacker_observation") or {}).get("estimated_success_probability"),
            default=0.10 + 0.25 * safe_float(state.get("path_stage")),
        )
    )


def target_match(attacker: Dict[str, Any], defender: Dict[str, Any], state: Dict[str, Any]) -> float:
    defender_target = defender.get("target") or (defender.get("action_payload") or {}).get("target")
    if not defender_target:
        return 0.10 if defender.get("action") == "observe" else 0.0

    attack_path = attacker.get("path") or state.get("current_path", [])
    entry_node = attacker.get("entry_node") or state.get("entry_node")
    target_asset = attacker.get("target_asset") or state.get("target_asset")

    score = 0.0
    if defender_target == entry_node:
        score += 0.35
    if defender_target == target_asset:
        score += 0.20
    if defender_target in attack_path:
        score += 0.35
    if defender.get("scenario_id") in ("*", attacker.get("scenario_id")):
        score += 0.10
    return clamp(score)


def action_effectiveness(defender: Dict[str, Any], attacker: Dict[str, Any], state: Dict[str, Any]) -> float:
    """How well the defence blunts *this* attacker.

    The constant ``action_bonus`` table is replaced by the class-keyed
    mitigation matrix (``MTD_EXTENSIONS_DESIGN.md`` section 2.3), so the same
    formula now knows that rate limiting is worth 0.85 against traffic pressure
    but only 0.05 against a recon probe.
    """
    base = safe_float(defender.get("base_reward"), 0.0)
    match = target_match(attacker, defender, state)
    action_bonus = mitigation_for(defender, attacker, state.get("mitigation_profile"))

    stage_bonus = 0.08 if safe_float(state.get("path_stage")) >= 1 else 0.0
    # Sustained-rotation confusion bonus: once a rotation is live and the
    # attacker is wasting probes on dark/expired addresses, credit the observed
    # confusion (which the static matrix value cannot see).  Gated on live
    # rotation state, so it is a no-op when no rotation evidence is present.
    rotation_bonus = _rotation_confusion_bonus(defender, state)
    return clamp((0.45 * base) + (0.35 * action_bonus) + (0.20 * match) + stage_bonus + rotation_bonus)


def _rotation_confusion_bonus(defender: Dict[str, Any], state: Dict[str, Any]) -> float:
    """Bounded effectiveness bonus for a rotate_address action that is actively
    confusing the attacker (rotation live and stale probes accumulating)."""
    action = canonical_defense_action(
        defender.get("action") or (defender.get("action_payload") or {}).get("action") or ""
    )
    if action != "rotate_address":
        return 0.0
    rotation = state.get("rotation") or {}
    if not isinstance(rotation, dict):
        return 0.0
    active = bool(rotation.get("active")) or safe_float(rotation.get("rotations_total")) > 0
    if not active:
        return 0.0
    stale = safe_float(rotation.get("stale_probe_packets_total"))
    # +0.06 for being live, up to a further +0.06 as wasted probes pile up.
    return 0.06 + min(0.06, (stale / 500.0) * 0.06)


def registry_criticality(attacker: Dict[str, Any], state: Dict[str, Any]) -> float:
    """Target value from the vulnerability registry, when wired.

    Replaces a bare ``target_criticality`` with ``risk_reward / MAX_RISK_REWARD``
    weighted by the target node's mission value (``MTD_EXTENSIONS_DESIGN.md``
    section 3.2 step 4).  Returns ``None`` when no registry entry applies so the
    caller can fall back to the legacy criticality.
    """
    vuln = lookup_vulnerability(state, attacker)
    if not vuln:
        return None
    risk_reward = safe_float(vuln.get("risk_reward"))
    if risk_reward <= 0:
        return None
    normalised = clamp(risk_reward / MAX_RISK_REWARD)
    mission = node_mission_value(state, attacker)
    if mission > 0:
        return clamp(0.5 * normalised + 0.5 * normalised * mission + 0.0)
    return normalised


def sal_proxy(attacker: Dict[str, Any], defender: Dict[str, Any], state: Dict[str, Any]) -> float:
    """Security Attribute Loss proxy."""
    base_reward = safe_float(attacker.get("base_reward"), 0.5)
    mulval_risk = safe_float((state.get("mulval") or {}).get("current_path_risk"), 0.0)
    registry_value = registry_criticality(attacker, state)
    legacy_criticality = max(safe_float(attacker.get("target_criticality"), base_reward), mulval_risk)
    # Prefer the registry-derived value when the attacker references a real
    # vulnerability; otherwise keep the pre-extension criticality.
    criticality = max(registry_value, mulval_risk) if registry_value is not None else legacy_criticality
    theta = max(attacker_theta(state), path_progress(state))
    path = attacker.get("path") or state.get("current_path", [])
    lateral_factor = 1.0 + (0.04 * max(len(path) - 2, 0))
    impact_bonus = 0.12 if state.get("attack_effect_success") else 0.0
    defense_reduction = 0.62 * action_effectiveness(defender, attacker, state)
    raw = ((0.65 * base_reward) + (0.35 * criticality)) * (0.30 + 0.70 * theta)
    return clamp((raw * lateral_factor + impact_bonus) * (1.0 - defense_reduction))


def ac_proxy(attacker: Dict[str, Any], state: Dict[str, Any]) -> float:
    """Attack Cost proxy.

    When the attacker references a registry vulnerability the static
    ``base_cost`` term is replaced by the normalised registry ``attack_cost``
    (``MTD_EXTENSIONS_DESIGN.md`` section 3.2 step 3), optionally scaled by a
    live ``harden_node`` overlay.  Otherwise the legacy formula is used, so
    strategies without a vulnerability behave exactly as before.
    """
    component_cost = component_mean(attacker, "attack_cost")
    vuln = lookup_vulnerability(state, attacker)
    if vuln:
        registry_cost = safe_float(vuln.get("attack_cost"))
        hardened_cost = registry_cost * node_hardening_multiplier(state, attacker)
        norm_cost = clamp(hardened_cost / MAX_ATTACK_COST)
        return clamp((0.55 * norm_cost) + (0.45 * component_cost))
    base_cost = safe_float(attacker.get("base_cost"), 0.0)
    return clamp((0.55 * base_cost) + (0.45 * component_cost))


def exploit_feasible(attacker: Dict[str, Any], state: Dict[str, Any]) -> bool:
    """Gate on ``required_privilege`` (section 3.2 step 5).

    ``foothold_on_predecessor`` means the attacker must already hold the node
    before its exploit target on the path.  Without the confirmed foothold the
    exploit cannot even be attempted, so its success probability is zero.
    """
    vuln = lookup_vulnerability(state, attacker)
    required = str(vuln.get("required_privilege") or attacker.get("required_privilege") or "")
    if required != "foothold_on_predecessor":
        return True
    path = list(attacker.get("path") or state.get("current_path") or [])
    target = str(attacker.get("exploit_target") or attacker.get("target_asset") or "")
    compromised = {
        str(node)
        for node in (state.get("confirmed_compromised_nodes") or state.get("compromised_nodes") or [])
    }
    if not compromised:
        # No foothold evidence at all: fall back to the entry node, which every
        # scenario seeds as compromised.
        entry = str(attacker.get("entry_node") or state.get("entry_node") or "")
        compromised = {entry} if entry else set()
    if target in path:
        index = path.index(target)
        if index > 0:
            return path[index - 1] in compromised
    # target not on the path or is the entry: treat the entry foothold as enough
    return bool(compromised)


def exploit_base_probability(attacker: Dict[str, Any], state: Dict[str, Any]) -> float:
    """Prior success probability before the defence is considered."""
    vuln = lookup_vulnerability(state, attacker)
    exploit_class = str(vuln.get("exploit_class") or attacker.get("exploit_class") or "")
    if exploit_class in EXPLOIT_CLASS_BASE_PROBABILITY:
        return EXPLOIT_CLASS_BASE_PROBABILITY[exploit_class]
    explicit = attacker.get("prior_success_probability")
    if explicit is not None:
        return clamp(safe_float(explicit))
    return BASE_SUCCESS_PROBABILITY.get(attack_class_of(attacker), 0.9)


def success_probability(attacker: Dict[str, Any], defender: Dict[str, Any], state: Dict[str, Any]) -> float:
    """p_success = feasible * base_p(class) * (1 - mitigation(defense, class)).

    This is what lets an attack *fail*, and it is the honest,
    attacker-derived definition of containment: the exploit attempt did not
    succeed.
    """
    if not exploit_feasible(attacker, state):
        return 0.0
    base_p = exploit_base_probability(attacker, state)
    reduction = mitigation_for(defender, attacker, state.get("mitigation_profile"))
    return clamp(base_p * (1.0 - reduction))


def gp_proxy(attacker: Dict[str, Any], state: Dict[str, Any], parameters: Dict[str, float]) -> float:
    """Regulatory / detection penalty proxy G_p = beta * theta."""
    beta = safe_float(attacker.get("regulatory_beta"), parameters["regulatory_beta"])
    risk = safe_float((state.get("attacker_observation") or {}).get("estimated_risk"), 0.0)
    return clamp(beta * attacker_theta(state) * (1.0 + risk))


def sap_proxy(attacker: Dict[str, Any], defender: Dict[str, Any], state: Dict[str, Any]) -> float:
    """Security Attribute Protection proxy."""
    mission_value = safe_float(attacker.get("target_criticality"), attacker.get("base_reward", 0.5))
    attack_pressure = clamp(
        0.20
        + (0.55 * path_progress(state))
        + (0.15 if state.get("attack_effect_success") else 0.0)
        + (0.10 if state.get("attack_active") else 0.0)
    )
    effectiveness = action_effectiveness(defender, attacker, state)
    observed_success = (
        0.12 if state.get("drop_rules_active") else 0.0
    ) + (
        0.18 if state.get("counters_stopped") else 0.0
    ) + (
        0.12 if state.get("defense_success") else 0.0
    )
    return clamp(mission_value * attack_pressure * (0.45 + 0.55 * effectiveness) + observed_success)


def dc_proxy(defender: Dict[str, Any], state: Dict[str, Any]) -> float:
    """Defense Cost proxy."""
    base_cost = safe_float(defender.get("base_cost"), 0.0)
    component_cost = component_mean(defender, "defense_cost")
    overhead = state.get("overhead") or {}
    qos = state.get("qos") or {}
    controller_cost = clamp(safe_float(overhead.get("controller_apply_ms")) / 100.0)
    flow_rule_cost = max(
        safe_float(overhead.get("flow_rules_installed_delta")),
        safe_float(overhead.get("active_mtd_flow_count")),
    )
    rule_cost = clamp(
        (
            flow_rule_cost
            + safe_float(overhead.get("flow_delete_commands"))
            + safe_float(overhead.get("meters_added_delta", 0))
        )
        / 120.0
    )
    service_cost = clamp(
        (safe_float(qos.get("sensor_to_edge_latency_ms")) + safe_float(qos.get("edge_to_cloud_latency_ms")))
        / 500.0
        + safe_float(qos.get("loss_rate"))
    )
    raw_dc = (
        (0.50 * base_cost)
        + (0.25 * component_cost)
        + (0.15 * controller_cost)
        + (0.05 * rule_cost)
        + (0.05 * service_cost)
    )
    urgency = path_progress(state)
    return clamp(raw_dc * (1.0 - 0.5 * urgency))


def r_alpha_proxy(defender: Dict[str, Any], state: Dict[str, Any]) -> float:
    """Incentive reward proxy."""
    base = safe_float(defender.get("incentive_reward"), 0.0)
    context_reward = 0.03 if state.get("defense_active") or state.get("attack_active") else 0.0
    return clamp(base + context_reward)


def attacker_utility(
    attacker: Dict[str, Any],
    defender: Dict[str, Any],
    state: Dict[str, Any],
    parameters: Optional[Dict[str, Any]] = None,
) -> float:
    """Expected attacker utility.

    ``E[U_attacker] = p_success * SAL - omega_ac * AC - omega_gp * G_p``
    (``MTD_EXTENSIONS_DESIGN.md`` section 3.2 step 5).  ``p_success`` collapses
    to the class prior (about 0.9 for probes and pressure) when no vulnerability
    is wired, so the pre-extension strategies keep near-deterministic success
    while exploits gain a genuine chance of failure.
    """
    params = merge_parameters(parameters)
    sal = sal_proxy(attacker, defender, state)
    ac = ac_proxy(attacker, state)
    gp = gp_proxy(attacker, state, params)
    p_success = success_probability(attacker, defender, state)
    return (p_success * sal) - (params["omega_ac"] * ac) - (params["omega_gp"] * gp)


def attacker_utility_breakdown(
    attacker: Dict[str, Any],
    defender: Dict[str, Any],
    state: Dict[str, Any],
    parameters: Optional[Dict[str, Any]] = None,
) -> Dict[str, float]:
    """Per-term decomposition, for the report layer and honest-containment metric."""
    params = merge_parameters(parameters)
    sal = sal_proxy(attacker, defender, state)
    ac = ac_proxy(attacker, state)
    gp = gp_proxy(attacker, state, params)
    p_success = success_probability(attacker, defender, state)
    return {
        "sal": sal,
        "ac": ac,
        "gp": gp,
        "p_success": p_success,
        "attack_class": attack_class_of(attacker),
        "feasible": exploit_feasible(attacker, state),
        "expected_sal": p_success * sal,
        "ac_penalty": params["omega_ac"] * ac,
        "gp_penalty": params["omega_gp"] * gp,
        "utility": (p_success * sal) - (params["omega_ac"] * ac) - (params["omega_gp"] * gp),
    }


_MISSION_FLOWS_CACHE: Optional[List[Dict[str, Any]]] = None
_MISSION_FLOWS_PATH = Path(__file__).resolve().parents[1] / "environment" / "security" / "mission_flows.json"
_CUTTING_ACTIONS = {"quarantine_sensor", "isolate_sensor"}


def _critical_mission_flows() -> List[Dict[str, Any]]:
    global _MISSION_FLOWS_CACHE
    if _MISSION_FLOWS_CACHE is None:
        flows: List[Dict[str, Any]] = []
        try:
            payload = json.loads(_MISSION_FLOWS_PATH.read_text(encoding="utf-8"))
            for profile in payload.get("profiles") or []:
                for flow in profile.get("required_flows") or []:
                    if isinstance(flow, dict) and flow.get("critical", False):
                        flows.append(flow)
        except (OSError, ValueError):
            flows = []
        _MISSION_FLOWS_CACHE = flows
    return _MISSION_FLOWS_CACHE


def critical_flows_cut(
    defender: Dict[str, Any],
    compromised_nodes: Optional[Iterable[str]] = None,
    compromised_discount: float = 1.0,
) -> float:
    """Weighted number of registered critical flows a containment action cuts.

    A flow whose source or target is a confirmed attacker foothold counts
    ``compromised_discount`` instead of 1.
    """
    action = canonical_defense_action(defender.get("action") or "")
    target = str(defender.get("target") or "")
    if action not in _CUTTING_ACTIONS or not target:
        return 0.0
    compromised = {str(node) for node in (compromised_nodes or [])}
    total = 0.0
    for flow in _critical_mission_flows():
        source, sink = flow.get("source"), flow.get("target")
        if source != target and sink != target:
            continue
        total += compromised_discount if (source in compromised or sink in compromised) else 1.0
    return total


def defender_utility(
    attacker: Dict[str, Any],
    defender: Dict[str, Any],
    state: Dict[str, Any],
    parameters: Optional[Dict[str, Any]] = None,
) -> float:
    params = merge_parameters(parameters)
    sap = sap_proxy(attacker, defender, state)
    dc = dc_proxy(defender, state)
    reward = r_alpha_proxy(defender, state)
    omega_mission = safe_float(params.get("omega_mission"), 0.0)
    mission_penalty = 0.0
    if omega_mission > 0:
        mission_penalty = omega_mission * critical_flows_cut(
            defender,
            state.get("confirmed_compromised_nodes") or [],
            safe_float(params.get("mission_compromised_discount"), 0.5),
        )
    return sap + (params["omega_r"] * reward) - (params["omega_dc"] * dc) - mission_penalty


def normalize_population(
    ids: List[str],
    previous: Optional[Dict[str, float]] = None,
    epsilon: float = 0.01,
) -> Dict[str, float]:
    if not ids:
        return {}
    previous = previous or {}
    uniform = 1.0 / len(ids)
    values = {sid: max(safe_float(previous.get(sid), uniform), 0.0) for sid in ids}
    return apply_population_floor(values, epsilon)


def apply_population_floor(values: Dict[str, float], epsilon: float = 0.01) -> Dict[str, float]:
    if not values:
        return {}
    count = len(values)
    floor = min(max(float(epsilon), 0.0), 1.0 / count)
    residual = max(1.0 - (floor * count), 0.0)
    positive = {key: max(safe_float(value), 0.0) for key, value in values.items()}
    total = sum(positive.values())
    weights = (
        {key: value / total for key, value in positive.items()}
        if total > 0
        else {key: 1.0 / count for key in positive}
    )
    return {key: floor + residual * weights[key] for key in positive}


def replicator_update(
    population: Dict[str, float],
    utilities: Dict[str, float],
    eta: float,
    epsilon: float = 0.01,
) -> Tuple[Dict[str, float], float]:
    if not population:
        return {}, 0.0
    average = sum(population[sid] * utilities.get(sid, 0.0) for sid in population)
    updated = {}
    for sid, share in population.items():
        next_share = share + eta * share * (utilities.get(sid, 0.0) - average)
        updated[sid] = max(next_share, 0.0)
    return apply_population_floor(updated, epsilon), average


def expected_utilities(
    attackers: List[Dict[str, Any]],
    defenders: List[Dict[str, Any]],
    attacker_population: Dict[str, float],
    defender_population: Dict[str, float],
    state: Dict[str, Any],
    parameters: Dict[str, float],
) -> Dict[str, Any]:
    attacker_payoffs: Dict[str, Dict[str, float]] = {}
    defender_payoffs: Dict[str, Dict[str, float]] = {}

    for attacker in attackers:
        aid = strategy_id(attacker)
        attacker_payoffs[aid] = {}
        defender_payoffs[aid] = {}
        for defender in defenders:
            did = strategy_id(defender)
            attacker_payoffs[aid][did] = attacker_utility(attacker, defender, state, parameters)
            defender_payoffs[aid][did] = defender_utility(attacker, defender, state, parameters)

    attacker_utilities = {
        strategy_id(attacker): sum(
            defender_population.get(strategy_id(defender), 0.0)
            * attacker_payoffs[strategy_id(attacker)].get(strategy_id(defender), 0.0)
            for defender in defenders
        )
        for attacker in attackers
    }
    defender_utilities = {
        strategy_id(defender): sum(
            attacker_population.get(strategy_id(attacker), 0.0)
            * defender_payoffs[strategy_id(attacker)].get(strategy_id(defender), 0.0)
            for attacker in attackers
        )
        for defender in defenders
    }

    return {
        "attacker_payoffs": attacker_payoffs,
        "defender_payoffs": defender_payoffs,
        "attacker_utilities": attacker_utilities,
        "defender_utilities": defender_utilities,
    }


def belief_weighted_attacker_population(
    attackers: List[Dict[str, Any]],
    attacker_population: Dict[str, float],
    belief: Optional[Dict[str, float]],
    weight: float = 1.0,
) -> Dict[str, float]:
    """Defender's posterior view of the attacker mix.

    ``p_hat_i  is proportional to  p_i * b(class_i) ** weight`` where ``b`` is a belief
    over attack classes inferred from evidence (LLM, keyword baseline or oracle).
    ``weight = 0`` returns the evolutionary population unchanged.
    """
    if not belief or weight <= 0 or not attacker_population:
        return dict(attacker_population)
    attack_mass = {name: max(safe_float(belief.get(name)), 0.0) for name in ATTACK_CLASSES}
    total = sum(attack_mass.values())
    if total <= 0:
        return dict(attacker_population)
    attack_mass = {name: value / total for name, value in attack_mass.items()}
    weighted: Dict[str, float] = {}
    for attacker in attackers:
        aid = strategy_id(attacker)
        likelihood = max(attack_mass.get(attack_class_of(attacker), 0.0), 1e-6)
        weighted[aid] = safe_float(attacker_population.get(aid)) * (likelihood ** float(weight))
    norm = sum(weighted.values())
    if norm <= 0:
        return dict(attacker_population)
    return {aid: value / norm for aid, value in weighted.items()}


def belief_weighted_defender_utilities(
    attackers: List[Dict[str, Any]],
    defenders: List[Dict[str, Any]],
    defender_payoffs: Dict[str, Dict[str, float]],
    weighted_attacker_population: Dict[str, float],
    state: Dict[str, Any],
    parameters: Dict[str, Any],
    benign_probability: float = 0.0,
) -> Dict[str, float]:
    """Expected defender utility under the belief, including a benign hypothesis.

    Under the benign hypothesis there is nothing to protect, so a defense only
    costs: ``U_benign(j) = -omega_dc * DC_j``.  Observation therefore wins when
    the evidence says the activity is a benign burst.
    """
    beta = min(max(float(benign_probability), 0.0), 1.0)
    utilities: Dict[str, float] = {}
    for defender in defenders:
        did = strategy_id(defender)
        attack_term = sum(
            weighted_attacker_population.get(strategy_id(attacker), 0.0)
            * defender_payoffs.get(strategy_id(attacker), {}).get(did, 0.0)
            for attacker in attackers
        )
        benign_term = -parameters["omega_dc"] * dc_proxy(defender, state)
        utilities[did] = (1.0 - beta) * attack_term + beta * benign_term
    return utilities


def evolutionary_step(
    attackers: List[Dict[str, Any]],
    defenders: List[Dict[str, Any]],
    state: Dict[str, Any],
    previous_population: Optional[Dict[str, Dict[str, float]]] = None,
    parameters: Optional[Dict[str, Any]] = None,
    attack_class_belief: Optional[Dict[str, float]] = None,
    belief_weight: float = 1.0,
) -> Dict[str, Any]:
    params = merge_parameters(parameters)
    profile = (parameters or {}).get("mitigation_profile") if isinstance(parameters, dict) else None
    if profile and not state.get("mitigation_profile"):
        state = {**state, "mitigation_profile": str(profile)}
    attacker_ids = [strategy_id(strategy) for strategy in attackers]
    defender_ids = [strategy_id(strategy) for strategy in defenders]
    previous_population = previous_population or {}

    attacker_population = normalize_population(
        attacker_ids,
        previous_population.get("attacker"),
        params["population_floor"],
    )
    defender_population = normalize_population(
        defender_ids,
        previous_population.get("defender"),
        params["population_floor"],
    )

    utilities = expected_utilities(
        attackers,
        defenders,
        attacker_population,
        defender_population,
        state,
        params,
    )
    belief_record: Dict[str, Any] = {"applied": False}
    if attack_class_belief and float(belief_weight) > 0:
        weighted_population = belief_weighted_attacker_population(
            attackers, attacker_population, attack_class_belief, float(belief_weight)
        )
        benign_probability = min(
            max(safe_float(attack_class_belief.get("benign")), 0.0) * min(float(belief_weight), 1.0), 1.0
        )
        unweighted_defender_utilities = dict(utilities["defender_utilities"])
        utilities["defender_utilities"] = belief_weighted_defender_utilities(
            attackers,
            defenders,
            utilities["defender_payoffs"],
            weighted_population,
            state,
            params,
            benign_probability=benign_probability,
        )
        belief_record = {
            "applied": True,
            "belief": dict(attack_class_belief),
            "belief_weight": float(belief_weight),
            "benign_probability": benign_probability,
            "attacker_population_belief_weighted": weighted_population,
            "defender_utilities_without_belief": unweighted_defender_utilities,
        }
    updated_attacker_population, avg_attacker = replicator_update(
        attacker_population,
        utilities["attacker_utilities"],
        params["eta_attacker"],
        params["population_floor"],
    )
    updated_defender_population, avg_defender = replicator_update(
        defender_population,
        utilities["defender_utilities"],
        params["eta_defender"],
        params["population_floor"],
    )

    return {
        "parameters": params,
        "attacker_population_before": attacker_population,
        "defender_population_before": defender_population,
        "attacker_population": updated_attacker_population,
        "defender_population": updated_defender_population,
        "attacker_average_utility": avg_attacker,
        "defender_average_utility": avg_defender,
        "attack_belief": belief_record,
        **utilities,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run one evolutionary strategy update.")
    parser.add_argument("--state-json", type=Path, required=True)
    parser.add_argument("--active-json", type=Path, required=True)
    parser.add_argument("--population-json", type=Path)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    with args.state_json.open("r", encoding="utf-8") as handle:
        state = json.load(handle)
    with args.active_json.open("r", encoding="utf-8") as handle:
        active = json.load(handle)
    previous = {}
    if args.population_json and args.population_json.exists():
        with args.population_json.open("r", encoding="utf-8") as handle:
            previous = json.load(handle)
    result = evolutionary_step(
        active.get("attackers", []),
        active.get("defenders", []),
        state,
        previous_population=previous,
    )
    json.dump(result, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
