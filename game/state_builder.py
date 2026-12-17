#!/usr/bin/env python3
"""Build the S_t state object consumed by the strategy layer.

The builder reads the same live surfaces already used by the dashboard:

- cloud_metrics /core
- Ryu /mtd/metrics
- optional Ryu /mtd/status topology state
- optional MulVAL policy JSON

It is intentionally tolerant of missing live services so the strategy model can
still be inspected offline.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from attacker.scenarios.registry import load_scenarios as load_scenario_registry  # noqa: E402


DEFAULT_SCENARIO_REGISTRY = Path(__file__).resolve().parents[1] / "attacker" / "scenarios" / "attack_scenarios.json"
DEFAULT_MULVAL_POLICY = (
    Path(__file__).resolve().parents[1] / "attacker" / "mulval" / "outputs" / "base_edge2_policy.json"
)
DEFAULT_NODE_VULNERABILITIES = (
    Path(__file__).resolve().parents[1] / "environment" / "security" / "node_vulnerabilities.json"
)
DEFAULT_CORE_URL = "http://127.0.0.1:8088/core"
DEFAULT_MTD_METRICS_URL = "http://127.0.0.1:8080/mtd/metrics"
DEFAULT_MTD_STATUS_URL = "http://127.0.0.1:8080/mtd/status"
DEFAULT_CLOUD_METRICS_CONTAINER = os.environ.get(
    "STRATEGY_CLOUD_METRICS_CONTAINER",
    "mn.cloud_metrics",
)
DEFAULT_CORE_DOCKER_FALLBACK = os.environ.get(
    "STRATEGY_CORE_DOCKER_FALLBACK",
    "1",
).strip().lower() not in ("0", "false", "no")
DOCKER_SOCKET_PATH = os.environ.get("DOCKER_HOST", "unix:///var/run/docker.sock").removeprefix(
    "unix://"
)

METRIC_LINE = re.compile(
    r"^([a-zA-Z_:][\w:]*)(?:\{([^}]*)\})?\s+"
    r"([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?|[+-]?Inf|NaN)$"
)
LABEL_PATTERN = re.compile(r'([a-zA-Z_][\w]*)="((?:\\.|[^"\\])*)"')


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def safe_float(value: Any, default: float = 0.0) -> float:
    if value is None:
        return default
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    if math.isnan(parsed) or math.isinf(parsed):
        return default
    return parsed


def safe_int(value: Any, default: int = 0) -> int:
    return int(round(safe_float(value, float(default))))


def bool_metric(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return safe_float(value) > 0
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "ok", "success")
    return False


def clamp(value: float, lower: float = 0.0, upper: float = 1.0) -> float:
    return max(lower, min(upper, value))


def load_json_file(path: Optional[Path], default: Any = None) -> Any:
    if path is None or not path.exists():
        return default
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def fetch_text(url: str, timeout: float = 2.0) -> str:
    request = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", errors="replace")


def fetch_json(url: str, timeout: float = 2.0) -> Dict[str, Any]:
    return json.loads(fetch_text(url, timeout=timeout) or "{}")


def try_fetch_json(url: Optional[str], timeout: float, errors: List[str]) -> Dict[str, Any]:
    if not url:
        return {}
    try:
        return fetch_json(url, timeout=timeout)
    except Exception as error:  # pragma: no cover - live lab dependent
        errors.append(f"json fetch failed for {url}: {error}")
        return {}


def try_fetch_text(url: Optional[str], timeout: float, errors: List[str]) -> str:
    if not url:
        return ""
    try:
        return fetch_text(url, timeout=timeout)
    except Exception as error:  # pragma: no cover - live lab dependent
        errors.append(f"text fetch failed for {url}: {error}")
        return ""


def fetch_json_from_container(
    container_name: str,
    path: str,
    timeout: float,
    errors: List[str],
) -> Dict[str, Any]:
    """Fetch JSON from a service listening on localhost inside a Docker container."""
    if not container_name:
        return {}
    if DOCKER_SOCKET_PATH and DOCKER_SOCKET_PATH.startswith("/") and not os.access(
        DOCKER_SOCKET_PATH,
        os.R_OK | os.W_OK,
    ):
        errors.append(
            f"docker json fetch skipped for {container_name}:{path}: "
            f"Docker socket is not readable/writable by this user: {DOCKER_SOCKET_PATH}. "
            "Run `sudo usermod -aG docker $USER && newgrp docker`, or pass "
            "`--no-core-docker-fallback`."
        )
        return {}

    target_url = f"http://127.0.0.1:8000{path}"
    python_code = (
        "import sys, urllib.request\n"
        "with urllib.request.urlopen(sys.argv[1], timeout=float(sys.argv[2])) as r:\n"
        "    sys.stdout.buffer.write(r.read())\n"
    )
    commands = [
        ["docker", "exec", container_name, "python3", "-c", python_code, target_url, str(timeout)],
        ["docker", "exec", container_name, "python", "-c", python_code, target_url, str(timeout)],
        ["docker", "exec", container_name, "curl", "-fsS", target_url],
    ]

    attempt_errors = []
    for command in commands:
        try:
            result = subprocess.run(
                command,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=max(timeout + 4.0, 6.0),
            )
        except Exception as error:  # pragma: no cover - deployment dependent
            attempt_errors.append(f"{command[3]} failed to start: {error}")
            continue

        if result.returncode == 0:
            try:
                return json.loads(result.stdout.decode("utf-8", errors="replace") or "{}")
            except json.JSONDecodeError as error:
                attempt_errors.append(f"{command[3]} returned invalid json: {error}")
                continue

        detail = (
            result.stderr.decode("utf-8", errors="replace").strip()
            or result.stdout.decode("utf-8", errors="replace").strip()
            or f"exit code {result.returncode}"
        )
        attempt_errors.append(f"{command[3]}: {detail}")

    errors.append(
        f"docker json fetch failed for {container_name}:{path}: "
        + " | ".join(attempt_errors)
    )
    return {}


def parse_prometheus_text(text: str) -> Dict[str, Any]:
    metrics: Dict[str, float] = {}
    series: List[Dict[str, Any]] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = METRIC_LINE.match(line)
        if not match:
            continue

        name, label_text, raw_value = match.groups()
        labels = parse_prometheus_labels(label_text or "")
        value = safe_float(raw_value)
        point = {"name": name, "labels": labels, "value": value}
        series.append(point)
        if not labels:
            metrics[name] = value

    return {"metrics": metrics, "series": series, "raw": text}


def parse_prometheus_labels(label_text: str) -> Dict[str, str]:
    labels: Dict[str, str] = {}
    for match in LABEL_PATTERN.finditer(label_text):
        labels[match.group(1)] = (
            match.group(2)
            .replace(r"\\", "\\")
            .replace(r"\n", "\n")
            .replace(r"\"", '"')
        )
    return labels


def rows(data: Dict[str, Any], key: str) -> List[Dict[str, Any]]:
    value = data.get(key, [])
    return value if isinstance(value, list) else []


def metric_value(
    metric_rows: Iterable[Dict[str, Any]],
    source: Optional[str] = None,
    metric: Optional[str] = None,
    role: Optional[str] = None,
    default: Optional[float] = None,
) -> Optional[float]:
    for row in metric_rows:
        if source is not None and row.get("source") != source:
            continue
        if role is not None and row.get("role") != role:
            continue
        if metric is not None and row.get("metric") != metric:
            continue
        return safe_float(row.get("value"))
    return default


def sum_metrics(
    metric_rows: Iterable[Dict[str, Any]],
    predicate: Callable[[Dict[str, Any]], bool],
) -> float:
    return sum(safe_float(row.get("value")) for row in metric_rows if predicate(row))


def avg_metrics(
    metric_rows: Iterable[Dict[str, Any]],
    predicate: Callable[[Dict[str, Any]], bool],
) -> float:
    values = [safe_float(row.get("value")) for row in metric_rows if predicate(row)]
    if not values:
        return 0.0
    return sum(values) / len(values)


def metric_map(metric_rows: Iterable[Dict[str, Any]]) -> Dict[str, float]:
    result: Dict[str, float] = {}
    for row in metric_rows:
        metric_name = row.get("metric")
        if metric_name:
            result[str(metric_name)] = safe_float(row.get("value"))
    return result


def scenario_by_id(scenarios: Iterable[Dict[str, Any]], scenario_id: str) -> Dict[str, Any]:
    for scenario in scenarios:
        if scenario.get("scenario_id") == scenario_id:
            return scenario
    return {}


def choose_scenario_id(
    core_data: Dict[str, Any],
    scenarios: List[Dict[str, Any]],
    mulval_policy: Dict[str, Any],
    requested_scenario_id: Optional[str] = None,
) -> str:
    if requested_scenario_id:
        return requested_scenario_id

    scores: Dict[str, float] = {}
    for row in rows(core_data, "attack_events") + rows(core_data, "defense_events"):
        source = str(row.get("source", "") or "")
        if not source or source == "unknown":
            continue
        scores[source] = scores.get(source, 0.0) + max(safe_float(row.get("value")), 0.0)
        if row.get("metric") == "attack_active" and bool_metric(row.get("value")):
            scores[source] += 1000.0
        if row.get("metric") in ("success", "defense_success") and bool_metric(row.get("value")):
            scores[source] += 80.0

    known_ids = {str(scenario.get("scenario_id")) for scenario in scenarios}
    ranked_known = [
        item for item in sorted(scores.items(), key=lambda pair: pair[1], reverse=True)
        if item[0] in known_ids
    ]
    if ranked_known:
        return ranked_known[0][0]

    policy_scenario_id = str(mulval_policy.get("scenario_id", "") or "")
    if policy_scenario_id in known_ids:
        return policy_scenario_id

    policy_paths = mulval_policy.get("attack_paths") or []
    if policy_paths:
        first_policy_path = list(policy_paths[0])
        for scenario in scenarios:
            if scenario.get("mulval_path") == first_policy_path:
                return str(scenario.get("scenario_id"))

    return str(scenarios[0].get("scenario_id")) if scenarios else "unknown"


def active_rows_for_scenario(
    core_data: Dict[str, Any],
    group_name: str,
    scenario_id: str,
) -> List[Dict[str, Any]]:
    return [row for row in rows(core_data, group_name) if row.get("source") == scenario_id]


def path_stage_label(path_stage: int) -> str:
    labels = {
        0: "none",
        1: "gateway",
        2: "worker",
        3: "cloud",
    }
    return labels.get(path_stage, "unknown")


def current_path_risk_details(
    path: List[str],
    plausible_candidates: List[Dict[str, Any]],
) -> Dict[str, Any]:
    default_risk = 0.50
    mulval_candidates = [
        candidate for candidate in plausible_candidates
        if str(candidate.get("source") or "").startswith("mulval_")
    ]
    if not path:
        return {
            "current_path_risk": default_risk,
            "mulval_path_mismatch": True,
            "mulval_match_type": "missing_game_path",
            "matched_candidate": {},
        }

    for candidate in mulval_candidates:
        if candidate.get("path") == path:
            return {
                "current_path_risk": safe_float(candidate.get("risk_score"), default_risk),
                "mulval_path_mismatch": False,
                "mulval_match_type": "exact_path",
                "matched_candidate": candidate,
            }

    return {
        "current_path_risk": default_risk,
        "mulval_path_mismatch": True,
        "mulval_match_type": "missing_exact_path",
        "matched_candidate": {},
    }


def estimate_attack_success_probability(
    path_stage: int,
    attack_effect_success: bool,
    attack_success: bool,
    defense_active: bool,
    counters_stopped: bool,
) -> float:
    theta = 0.10 + (0.22 * path_stage)
    if attack_effect_success:
        theta += 0.16
    if attack_success:
        theta += 0.12
    if defense_active:
        theta -= 0.12
    if counters_stopped:
        theta -= 0.28
    return clamp(theta)


def compute_loss_rate(
    generated_total: float,
    gateway_received: float,
    gateway_dropped: float,
) -> float:
    if gateway_received + gateway_dropped > 0:
        return clamp(gateway_dropped / max(gateway_received + gateway_dropped, 1.0))
    if generated_total > 0:
        return clamp(max(generated_total - gateway_received, 0.0) / generated_total)
    return 0.0


def load_node_vulnerabilities(
    path: Optional[Path] = DEFAULT_NODE_VULNERABILITIES,
) -> Dict[str, Any]:
    """Read the vulnerability registry into game-ready lookup tables.

    Extension 3 wiring, step 1 (``MTD_EXTENSIONS_DESIGN.md`` section 3.2): the
    registry is loaded here and exposed on the state as
    ``state["vulnerabilities"]`` (node_id -> [vuln, ...]) and
    ``state["node_mission_value"]`` (node_id -> CIA), which the game model reads
    for AC, SAL and p_success.
    """
    registry = load_json_file(path, default={}) if path else {}
    if not isinstance(registry, dict):
        registry = {}
    vulnerabilities: Dict[str, List[Dict[str, Any]]] = {}
    mission_value: Dict[str, Dict[str, float]] = {}
    max_attack_cost = safe_float((registry.get("normalisation") or {}).get("max_attack_cost"), 10.0)
    max_risk_reward = safe_float((registry.get("normalisation") or {}).get("max_risk_reward"), 25.0)
    for node in registry.get("nodes", []) or []:
        if not isinstance(node, dict):
            continue
        node_id = str(node.get("node_id") or "")
        if not node_id:
            continue
        entries = [entry for entry in (node.get("vulnerabilities") or []) if isinstance(entry, dict)]
        if entries:
            vulnerabilities[node_id] = entries
        cia = node.get("mission_value")
        if isinstance(cia, dict):
            mission_value[node_id] = {
                key: safe_float(cia.get(key))
                for key in ("confidentiality", "integrity", "availability")
            }
    return {
        "vulnerabilities": vulnerabilities,
        "node_mission_value": mission_value,
        "registry_version": str(registry.get("registry_version") or ""),
        "schema_version": str(registry.get("schema_version") or ""),
        "normalisation": {"max_attack_cost": max_attack_cost, "max_risk_reward": max_risk_reward},
        "vulnerable_node_count": len(vulnerabilities),
    }


def summarize_rotation_state(status_data: Dict[str, Any]) -> Dict[str, Any]:
    """Pull the address-rotation and stale-probe evidence out of /mtd/status."""
    status_data = status_data if isinstance(status_data, dict) else {}
    rotation = status_data.get("address_rotation") or {}
    directory = status_data.get("address_directory") or {}
    stale = rotation.get("stale_probes") or {}
    interfaces = rotation.get("rotating_interfaces") or []
    return {
        "active": bool(interfaces),
        "rotating_nodes": sorted({
            str(row.get("node_id"))
            for row in interfaces
            if isinstance(row, dict) and row.get("node_id")
        }),
        "rotating_interface_count": len(interfaces),
        "rotations_total": safe_int(rotation.get("rotations_total")),
        "epoch": safe_int(directory.get("epoch")),
        "flow_rules_installed_total": safe_int(rotation.get("flow_rules_installed_total")),
        "last_rotation_duration_ms": safe_float(rotation.get("last_rotation_duration_ms")),
        "stale_probe_packets_total": safe_int(stale.get("stale_probe_packets_total")),
        "dark_real_ip_probe_packets": safe_int(stale.get("dark_real_ip_probe_packets")),
        "expired_virtual_ip_probe_packets": safe_int(stale.get("expired_virtual_ip_probe_packets")),
        "real_to_virtual": (directory.get("map") or {}).get("real_to_virtual", {}),
        "pool_sizes": (rotation.get("pool") or {}).get("pool_sizes", {}),
    }


def summarize_meter_state(status_data: Dict[str, Any], controller_metrics: Dict[str, Any]) -> Dict[str, Any]:
    """Pull meter drop statistics out of /mtd/status and /mtd/metrics."""
    status_data = status_data if isinstance(status_data, dict) else {}
    meter_stats = status_data.get("meter_stats") or {}
    totals = meter_stats.get("totals") or {}
    overall_ratio = safe_float(
        controller_metrics.get("ryu_controller_meter_drop_ratio_overall"),
        default=safe_float(totals.get("packet_drop_ratio")),
    )
    return {
        "meter_count": len(meter_stats.get("meters") or {}),
        "dropped_packets_total": safe_int(
            controller_metrics.get("ryu_controller_meter_dropped_packets"),
            default=safe_int(totals.get("dropped_packets")),
        ),
        "in_packets_total": safe_int(
            controller_metrics.get("ryu_controller_meter_in_packets"),
            default=safe_int(totals.get("packet_in_count")),
        ),
        "drop_ratio_overall": overall_ratio,
        "meters": meter_stats.get("meters") or {},
    }


def attacker_delivery_from_metrics(attack_metrics: Dict[str, Any]) -> Dict[str, Any]:
    """Compute the attacker-side delivery ratio from the ability's own report.

    ``attacker_delivery_ratio = accepted / (accepted + failed)`` is the first
    metric in the project that does not depend on the defender's own drop rules,
    so it escapes the circularity flagged as issue #1 in the evaluation report.
    """
    accepted = safe_float(attack_metrics.get("accepted_requests"))
    failed = safe_float(attack_metrics.get("failed_requests"))
    reported = attack_metrics.get("attacker_delivery_ratio")
    total = accepted + failed
    if reported is not None:
        ratio = safe_float(reported)
    elif total > 0:
        ratio = accepted / total
    else:
        ratio = None
    return {
        "accepted_requests": accepted,
        "failed_requests": failed,
        "attacker_delivery_ratio": ratio,
        "attack_bytes_sent": safe_float(attack_metrics.get("attack_bytes_sent")),
        "attack_duration_seconds": safe_float(attack_metrics.get("attack_duration_seconds")),
        "has_delivery_evidence": total > 0 or reported is not None,
    }


def summarize_topology_status(status_data: Dict[str, Any]) -> Dict[str, Any]:
    switches = status_data.get("switches") if isinstance(status_data, dict) else []
    known_hosts = status_data.get("known_hosts") if isinstance(status_data, dict) else {}
    active_actions = status_data.get("active_actions") if isinstance(status_data, dict) else {}
    return {
        "switch_count": len(switches) if isinstance(switches, list) else 0,
        "connected_switch_count": sum(
            1 for switch in switches
            if isinstance(switch, dict) and switch.get("connected")
        ) if isinstance(switches, list) else 0,
        "known_host_count": len(known_hosts) if isinstance(known_hosts, dict) else 0,
        "active_action_count": len(active_actions) if isinstance(active_actions, dict) else 0,
        "active_actions": list(active_actions.values()) if isinstance(active_actions, dict) else [],
    }


def path_key(path: Iterable[Any]) -> str:
    return "->".join(str(item) for item in path)


def normalize_path(value: Any) -> List[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value]


def scenario_id_for_path(path: List[str], scenarios: Iterable[Dict[str, Any]]) -> str:
    for scenario in scenarios:
        if normalize_path(scenario.get("mulval_path")) == path:
            return str(scenario.get("scenario_id", ""))
    return ""


def scenario_for_path(path: List[str], scenarios: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    for scenario in scenarios:
        if normalize_path(scenario.get("mulval_path")) == path:
            return scenario
    return {}


def strategy_space_candidates_from_mulval(
    mulval_policy: Dict[str, Any],
    scenarios: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Return path candidates generated by MulVAL plus scenario fallback seeds."""
    candidates: List[Dict[str, Any]] = []
    risk_scores = mulval_policy.get("path_risk_scores") or {}

    for path in mulval_policy.get("attack_paths") or []:
        normalized = normalize_path(path)
        if len(normalized) < 2:
            continue
        mapped_scenario = scenario_for_path(normalized, scenarios)
        scenario_id = (
            str(mapped_scenario.get("scenario_id", ""))
            or str(mulval_policy.get("scenario_id", ""))
        )
        candidates.append(
            {
                "source": "mulval_policy",
                "mulval_scenario_id": mulval_policy.get("scenario_id", ""),
                "scenario_id": scenario_id,
                "entry_node": normalized[0],
                "target_asset": normalized[-1],
                "path": normalized,
                "path_key": path_key(normalized),
                "risk_score": safe_float(risk_scores.get(path_key(normalized)), 0.50),
            }
        )

    for strategy in mulval_policy.get("attacker_strategy_space") or []:
        if not isinstance(strategy, dict):
            continue
        entry = str(strategy.get("entry_node", "") or "")
        target = str(strategy.get("target_asset", "") or "")
        pivot_sequence = normalize_path(strategy.get("pivot_sequence"))
        normalized = [entry] + pivot_sequence + ([target] if target else [])
        normalized = [node for node in normalized if node]
        if len(normalized) < 2:
            continue
        mapped_scenario = scenario_for_path(normalized, scenarios)
        scenario_id = (
            str(mapped_scenario.get("scenario_id", ""))
            or str(mulval_policy.get("scenario_id", ""))
        )
        candidate = {
            "source": "mulval_strategy_space",
            "mulval_scenario_id": mulval_policy.get("scenario_id", ""),
            "scenario_id": scenario_id,
            "entry_node": entry,
            "target_asset": target,
            "path": normalized,
            "path_key": path_key(normalized),
            "risk_score": safe_float(strategy.get("expected_damage_weight"), 0.50),
            "candidate_defender_actions": strategy.get("candidate_defender_actions", []),
        }
        if candidate["path_key"] not in {item["path_key"] for item in candidates}:
            candidates.append(candidate)

    # Scenario registry paths are fallback seeds. They keep the strategy layer
    # useful before every scenario has a generated MulVAL policy JSON.
    existing_keys = {candidate["path_key"] for candidate in candidates}
    for scenario in scenarios:
        normalized = normalize_path(scenario.get("mulval_path"))
        if len(normalized) < 2 or path_key(normalized) in existing_keys:
            continue
        candidates.append(
            {
                "source": "scenario_registry_seed",
                "mulval_scenario_id": "",
                "scenario_id": str(scenario.get("scenario_id", "")),
                "entry_node": str(scenario.get("entry_node", "") or normalized[0]),
                "target_asset": str(scenario.get("target_asset", "") or normalized[-1]),
                "path": normalized,
                "path_key": path_key(normalized),
                "risk_score": 0.50,
                "candidate_defender_actions": scenario.get("candidate_defender_actions", []),
            }
        )

    return candidates


def plausible_candidates_for_scenario(
    candidates: List[Dict[str, Any]],
    scenario_id: str,
    path: List[str],
) -> List[Dict[str, Any]]:
    path_id = path_key(path)
    result = [
        candidate for candidate in candidates
        if candidate.get("scenario_id") == scenario_id
        or candidate.get("path_key") == path_id
    ]
    return result


def query_ryu_defense_state(
    mtd_status_data: Optional[Dict[str, Any]] = None,
    controller_metrics: Optional[Dict[str, Any]] = None,
    defense_metrics: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Derive defense flags from live Ryu state, with stale metric detection."""
    if not isinstance(mtd_status_data, dict):
        mtd_status_data = {}
    controller_metrics = controller_metrics if isinstance(controller_metrics, dict) else {}
    defense_metrics = defense_metrics if isinstance(defense_metrics, dict) else {}

    active_actions_raw = mtd_status_data.get("active_actions")
    if isinstance(active_actions_raw, dict):
        active_actions_list = list(active_actions_raw.values())
    elif isinstance(active_actions_raw, list):
        active_actions_list = active_actions_raw
    else:
        active_actions_list = []

    action_names = []
    active_policy_actions = []
    active_mtd_flow_count = 0
    active_mtd_meter_count = 0
    for action in active_actions_list:
        if not isinstance(action, dict):
            continue
        action_name = str((action.get("action") or "")).lower()
        if action_name:
            action_names.append(action_name)
            target = str(action.get("target") or "").strip()
            active_policy_actions.append(
                f"{action_name}:{target}" if target else action_name
            )
            active_mtd_flow_count += safe_int(action.get("flow_rules_installed"))
            active_mtd_meter_count += safe_int(action.get("meters_added"))

    reported_defense_success = bool_metric(defense_metrics.get("defense_success")) or bool_metric(
        defense_metrics.get("success")
    )
    reported_drop_rules_active = bool_metric(defense_metrics.get("drop_rules_active"))
    reported_counters_stopped = bool_metric(defense_metrics.get("counters_stopped"))
    reported_rate_limit_active = bool_metric(defense_metrics.get("rate_limit_active"))
    reported_defense_active = (
        reported_defense_success
        or reported_drop_rules_active
        or reported_counters_stopped
        or reported_rate_limit_active
    )

    live_drop_rules_active = any(
        action in {"quarantine_sensor", "isolate_sensor", "clear_quarantine"}
        or "quarantine" in action
        or "isolate" in action
        for action in action_names
    )
    live_rate_limit_active = any("rate_limit" in action for action in action_names)
    live_counters_stopped = any("isolate" in action for action in action_names)
    controller_has_active_defense = bool(active_actions_list)
    stale_defense_metrics = controller_has_active_defense is False and reported_defense_active

    return {
        "drop_rules_active": live_drop_rules_active or (
            reported_drop_rules_active and not stale_defense_metrics
        ),
        "rate_limit_active": live_rate_limit_active or (
            reported_rate_limit_active and not stale_defense_metrics
        ),
        "counters_stopped": live_counters_stopped or (
            reported_counters_stopped and not stale_defense_metrics
        ),
        "defense_success": reported_defense_success and not stale_defense_metrics,
        "defense_active": controller_has_active_defense or (
            reported_defense_active and not stale_defense_metrics
        ),
        "active_actions": active_actions_list,
        "active_policy_actions": active_policy_actions,
        "active_mtd_flow_count": active_mtd_flow_count,
        "active_mtd_meter_count": active_mtd_meter_count,
        "flow_rules_installed": safe_int(
            controller_metrics.get("ryu_controller_flow_rules_installed_total")
        ),
        "flow_rules_deleted": safe_int(
            controller_metrics.get("ryu_controller_flow_delete_commands_total")
        ),
        "meters_added": safe_int(controller_metrics.get("ryu_controller_meters_added_total")),
        "ryu_drop_rules_active": live_drop_rules_active,
        "ryu_rate_limit_active": live_rate_limit_active,
        "ryu_counters_stopped": live_counters_stopped,
        "stale_defense_metrics": stale_defense_metrics,
        "defense_evidence_source": "ryu_status" if active_actions_list else (
            "defense_metrics" if reported_defense_active else "none"
        ),
    }


def derive_cloud_seen(
    *,
    attack_metrics: Dict[str, Any],
    cloud_storage_current: float,
    constraints: Optional[Dict[str, Any]],
    has_attack_context: bool,
) -> Dict[str, Any]:
    constraints = constraints or {}
    cloud_storage_baseline = safe_float(constraints.get("cloud_storage_baseline"), 0.0)
    cloud_storage_min_delta = safe_float(constraints.get("cloud_storage_min_delta"), 5.0)
    cloud_storage_min_ratio = safe_float(constraints.get("cloud_storage_min_ratio"), 0.05)
    attacker_exec = constraints.get("attacker_execution")
    if not isinstance(attacker_exec, dict):
        attacker_exec = {}
    abilities_ran = safe_int(attacker_exec.get("abilities_ran", 0))
    if abilities_ran <= 0:
        abilities_ran = safe_int((attacker_exec.get("post_result") or {}).get("abilities_ran", 0))

    cloud_storage_delta = max(cloud_storage_current - cloud_storage_baseline, 0.0)
    cloud_storage_delta_ratio = (
        cloud_storage_delta / cloud_storage_baseline
        if cloud_storage_baseline > 0
        else 0.0
    )
    cloud_exfil_confirmations = safe_int(
        attack_metrics.get("cloud_exfil_confirmations_total"),
        safe_int(attack_metrics.get("cloud_exfil_confirmations")),
    )
    explicit_cloud_seen = bool_metric(attack_metrics.get("cloud_seen"))
    summary_rate_changes = bool_metric(attack_metrics.get("cloud_summary_rate_changes"))
    attack_success_signal = bool_metric(attack_metrics.get("attack_effect_success")) or bool_metric(
        attack_metrics.get("success")
    )

    cloud_seen = False
    cloud_seen_reason = "no_attack_correlated_cloud_signal"
    cloud_seen_confidence = 0.10
    if cloud_exfil_confirmations > 0:
        cloud_seen = True
        cloud_seen_reason = "cloud_exfil_confirmations"
        cloud_seen_confidence = 0.98
    elif explicit_cloud_seen and (abilities_ran > 0 or attack_success_signal):
        cloud_seen = True
        cloud_seen_reason = "attack_metric_cloud_seen"
        cloud_seen_confidence = 0.90
    elif summary_rate_changes and abilities_ran > 0 and has_attack_context:
        cloud_seen = True
        cloud_seen_reason = "cloud_summary_rate_changes"
        cloud_seen_confidence = 0.78
    elif (
        has_attack_context
        and abilities_ran > 0
        and cloud_storage_baseline > 0
        and cloud_storage_delta >= cloud_storage_min_delta
        and cloud_storage_delta_ratio >= cloud_storage_min_ratio
    ):
        cloud_seen = True
        cloud_seen_reason = "cloud_storage_delta_threshold"
        cloud_seen_confidence = 0.70
    elif cloud_storage_baseline <= 0:
        cloud_seen_reason = "missing_cloud_storage_baseline"
    elif abilities_ran <= 0:
        cloud_seen_reason = "no_caldera_abilities_ran"
    elif cloud_storage_delta < cloud_storage_min_delta:
        cloud_seen_reason = "cloud_storage_delta_below_absolute_threshold"
    elif cloud_storage_delta_ratio < cloud_storage_min_ratio:
        cloud_seen_reason = "cloud_storage_delta_below_relative_threshold"

    return {
        "cloud_seen": cloud_seen,
        "cloud_seen_reason": cloud_seen_reason,
        "cloud_seen_confidence": cloud_seen_confidence,
        "cloud_storage_baseline": cloud_storage_baseline,
        "cloud_storage_current": cloud_storage_current,
        "cloud_storage_delta": cloud_storage_delta,
        "cloud_storage_delta_ratio": cloud_storage_delta_ratio,
        "cloud_exfil_confirmations": cloud_exfil_confirmations,
        "caldera_abilities_ran": abilities_ran,
    }


def derive_effective_path_stage(
    raw_path_stage: int,
    drop_rules_active: bool,
    counters_stopped: bool,
    defense_success: bool,
    attack_effect_success: bool,
) -> Tuple[int, str]:
    regression = 0
    reasons: List[str] = []
    if drop_rules_active:
        regression = max(regression, 1)
        reasons.append("drop_rules_active")
    if counters_stopped:
        regression = max(regression, 2)
        reasons.append("counters_stopped")
    if defense_success and not attack_effect_success and raw_path_stage > 0:
        regression = max(regression, 1)
        reasons.append("defense_success_without_attack_effect")
    effective = max(0, raw_path_stage - regression)
    if effective >= raw_path_stage:
        return effective, "blocking_active_no_regression" if reasons else "none"
    return effective, ",".join(reasons) or "none"


def build_state(
    core_url: Optional[str] = DEFAULT_CORE_URL,
    mtd_metrics_url: Optional[str] = DEFAULT_MTD_METRICS_URL,
    mtd_status_url: Optional[str] = DEFAULT_MTD_STATUS_URL,
    scenario_id: Optional[str] = None,
    scenario_registry_path: Path = DEFAULT_SCENARIO_REGISTRY,
    mulval_policy_path: Optional[Path] = DEFAULT_MULVAL_POLICY,
    core_data: Optional[Dict[str, Any]] = None,
    mtd_metrics_text: Optional[str] = None,
    mtd_status_data: Optional[Dict[str, Any]] = None,
    timeout: float = 2.0,
    constraints: Optional[Dict[str, Any]] = None,
    core_docker_fallback: bool = DEFAULT_CORE_DOCKER_FALLBACK,
    cloud_metrics_container: str = DEFAULT_CLOUD_METRICS_CONTAINER,
    node_vulnerabilities_path: Optional[Path] = DEFAULT_NODE_VULNERABILITIES,
) -> Dict[str, Any]:
    errors: List[str] = []
    notes: List[str] = []
    try:
        vulnerability_data = load_node_vulnerabilities(node_vulnerabilities_path)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        vulnerability_data = {
            "vulnerabilities": {},
            "node_mission_value": {},
            "normalisation": {"max_attack_cost": 10.0, "max_risk_reward": 25.0},
            "vulnerable_node_count": 0,
        }
        errors.append(f"node vulnerability registry load failed: {error}")
    try:
        scenarios = load_scenario_registry(scenario_registry_path)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        scenarios = []
        errors.append(f"scenario registry load failed for {scenario_registry_path}: {error}")

    mulval_policy = load_json_file(mulval_policy_path, default={}) if mulval_policy_path else {}
    if not isinstance(mulval_policy, dict):
        mulval_policy = {}
    mulval_candidates = strategy_space_candidates_from_mulval(mulval_policy, scenarios)

    if core_data is None:
        before_core_errors = len(errors)
        core_data = try_fetch_json(core_url, timeout, errors)
        direct_core_errors = errors[before_core_errors:]
        if not core_data and core_docker_fallback and core_url:
            fallback_core_data = fetch_json_from_container(
                cloud_metrics_container,
                "/core",
                timeout,
                errors,
            )
            if fallback_core_data:
                core_data = fallback_core_data
                del errors[before_core_errors:]
                if direct_core_errors:
                    notes.append(
                        "direct /core fetch failed; used Docker fallback "
                        f"{cloud_metrics_container}:8000/core"
                    )
    if mtd_metrics_text is None:
        mtd_metrics_text = try_fetch_text(mtd_metrics_url, timeout, errors)
    if mtd_status_data is None:
        mtd_status_data = try_fetch_json(mtd_status_url, timeout, errors)

    controller_data = parse_prometheus_text(mtd_metrics_text or "")
    selected_scenario_id = choose_scenario_id(core_data, scenarios, mulval_policy, scenario_id)
    scenario = scenario_by_id(scenarios, selected_scenario_id)
    path = list(scenario.get("mulval_path") or [])
    if not path and mulval_policy.get("attack_paths"):
        path = list(mulval_policy["attack_paths"][0])
    plausible_candidates = plausible_candidates_for_scenario(
        mulval_candidates,
        selected_scenario_id,
        path,
    )
    risk_details = current_path_risk_details(path, plausible_candidates)
    current_path_risk = risk_details["current_path_risk"]
    if risk_details["mulval_path_mismatch"]:
        notes.append(
            f"game seed path {path_key(path)} has no exact match in MulVAL "
            f"path_risk_scores; using conservative default risk={current_path_risk:.2f}"
        )
        if bool_metric((constraints or {}).get("strict_preconditions")):
            raise RuntimeError(
                f"MulVAL exact path match missing for {path_key(path)} under strict_preconditions"
            )

    entry_node = str(scenario.get("entry_node") or (path[0] if path else ""))
    target_asset = str(scenario.get("target_asset") or (path[-1] if path else ""))
    gateway_node = path[1] if len(path) > 1 else ""
    worker_node = path[2] if len(path) > 2 else ""

    attack_rows = active_rows_for_scenario(core_data, "attack_events", selected_scenario_id)
    defense_rows = active_rows_for_scenario(core_data, "defense_events", selected_scenario_id)
    attack_metrics = metric_map(attack_rows)
    defense_metrics = metric_map(defense_rows)
    has_attack_context = bool(attack_rows)

    message_rows = rows(core_data, "message_loss_counters")
    throughput_rows = rows(core_data, "throughput")
    resource_rows = rows(core_data, "resource_use")
    sensor_edge_rows = rows(core_data, "sensor_to_edge_latency_ms")
    edge_cloud_rows = rows(core_data, "edge_to_cloud_latency_ms")

    generated_total = metric_value(
        message_rows,
        source=entry_node,
        metric="generated_total",
        role="sensor",
        default=0.0,
    ) or 0.0
    gateway_received = metric_value(
        message_rows,
        source=gateway_node,
        metric=f"sensors.{entry_node}.received",
        role="edge_gateway",
        default=0.0,
    ) or 0.0
    gateway_dropped = metric_value(
        message_rows,
        source=gateway_node,
        metric=f"sensors.{entry_node}.dropped",
        role="edge_gateway",
        default=0.0,
    ) or 0.0
    gateway_forwarded = metric_value(
        message_rows,
        source=gateway_node,
        metric=f"sensors.{entry_node}.forwarded",
        role="edge_gateway",
        default=0.0,
    ) or 0.0
    worker_requests = metric_value(
        message_rows,
        source=worker_node,
        metric="requests_total",
        role="edge_worker",
        default=0.0,
    ) or 0.0
    cloud_storage_confirmations = metric_value(
        message_rows,
        source="cloud_db",
        metric="storage_confirmations_total",
        role="cloud_db",
        default=0.0,
    ) or 0.0

    gateway_seen = bool_metric(attack_metrics.get("gateway_seen")) or (
        has_attack_context and gateway_received > 0
    )
    worker_seen = (
        bool_metric(attack_metrics.get("worker_seen"))
        or bool_metric(attack_metrics.get("worker_requests_increase"))
        or (has_attack_context and worker_requests > 0)
    )
    cloud_evidence = derive_cloud_seen(
        attack_metrics=attack_metrics,
        cloud_storage_current=cloud_storage_confirmations,
        constraints=constraints,
        has_attack_context=has_attack_context,
    )
    cloud_seen = bool(cloud_evidence["cloud_seen"])
    attack_effect_success = bool_metric(attack_metrics.get("attack_effect_success"))
    attack_success = bool_metric(attack_metrics.get("success"))
    attack_active = bool_metric(attack_metrics.get("attack_active")) or has_attack_context

    raw_path_stage = 3 if cloud_seen else 2 if worker_seen else 1 if gateway_seen else 0

    topology_summary = summarize_topology_status(mtd_status_data)
    controller_metrics = controller_data["metrics"]
    controller_active_actions = safe_int(
        controller_metrics.get("ryu_controller_active_policy_actions"),
        default=safe_int(topology_summary.get("active_action_count")),
    )
    controller_apply_ms = safe_float(
        controller_metrics.get("ryu_controller_last_action_duration_ms")
    )
    flow_rules_installed = safe_int(
        controller_metrics.get("ryu_controller_flow_rules_installed_total")
    )
    flow_delete_commands = safe_int(
        controller_metrics.get("ryu_controller_flow_delete_commands_total")
    )
    meters_added = safe_int(controller_metrics.get("ryu_controller_meters_added_total"))
    flow_rules_baseline_raw = (constraints or {}).get("flow_rules_installed_baseline")
    meters_added_baseline_raw = (constraints or {}).get("meters_added_baseline")
    flow_rules_installed_delta = (
        max(flow_rules_installed - safe_int(flow_rules_baseline_raw), 0)
        if flow_rules_baseline_raw is not None
        else 0
    )
    meters_added_delta = (
        max(meters_added - safe_int(meters_added_baseline_raw), 0)
        if meters_added_baseline_raw is not None
        else 0
    )
    controller_reachable = bool(mtd_metrics_text or mtd_status_data)

    defense_state = query_ryu_defense_state(
        mtd_status_data=mtd_status_data,
        controller_metrics=controller_metrics,
        defense_metrics=defense_metrics,
    )
    stale_defense_metrics = bool(defense_state.get("stale_defense_metrics"))
    if stale_defense_metrics:
        notes.append(
            "defense metrics report success/active signals but Ryu has zero "
            "active policy actions; treating defense metrics as stale"
        )
    defense_success = bool(defense_state.get("defense_success"))
    drop_rules_active = bool(defense_state.get("drop_rules_active"))
    rate_limit_active = bool(defense_state.get("rate_limit_active"))
    counters_stopped = bool(defense_state.get("counters_stopped"))
    defense_active = bool(defense_state.get("defense_active"))
    effective_path_stage, path_regression_reason = derive_effective_path_stage(
        raw_path_stage=raw_path_stage,
        drop_rules_active=drop_rules_active,
        counters_stopped=counters_stopped,
        defense_success=defense_success,
        attack_effect_success=attack_effect_success,
    )
    path_stage = effective_path_stage

    sensor_to_edge_latency_ms = avg_metrics(
        sensor_edge_rows,
        lambda row: str(row.get("metric", "")).endswith("last_ingestion_latency_ms")
        and "unmapped" not in str(row.get("metric", "")),
    )
    edge_to_cloud_latency_ms = avg_metrics(edge_cloud_rows, lambda _row: True)
    loss_rate = compute_loss_rate(generated_total, gateway_received, gateway_dropped)

    total_cpu_seconds = sum_metrics(resource_rows, lambda row: "cpu_seconds" in str(row.get("metric", "")))
    total_memory_kb = sum_metrics(resource_rows, lambda row: "memory_kb" in str(row.get("metric", "")))
    throughput_bytes_per_second = sum_metrics(
        throughput_rows,
        lambda row: str(row.get("metric", "")).endswith("bytes_per_second"),
    )

    theta = estimate_attack_success_probability(
        path_stage,
        attack_effect_success,
        attack_success,
        defense_active,
        counters_stopped,
    )

    operational_constraints = {
        "max_attack_cost": 1.0,
        "max_defense_cost": 1.0,
        "allow_disruptive_defense": True,
        "strict_preconditions": False,
    }
    if constraints:
        operational_constraints.update(constraints)

    return {
        "schema_version": "llm-mtd-game-state-v2",
        "built_at": utc_now_iso(),
        "scenario_id": selected_scenario_id,
        "scenario_known": bool(scenario),
        "entry_node": entry_node,
        "target_asset": target_asset,
        "current_path": path,
        "path_stage": path_stage,
        "path_stage_label": path_stage_label(path_stage),
        "raw_path_stage": raw_path_stage,
        "effective_path_stage": effective_path_stage,
        "path_regression_reason": path_regression_reason,
        "mulval_exact_match_required": bool_metric(
            operational_constraints.get("strict_preconditions")
        ),
        "mulval_exact_match_found": not risk_details["mulval_path_mismatch"],
        "mulval_path_mismatch": risk_details["mulval_path_mismatch"],
        "mulval_match_type": risk_details["mulval_match_type"],
        "attacker_filter_mode": (
            "strict_mulval_exact"
            if bool_metric(operational_constraints.get("strict_preconditions"))
            else "non_strict_scenario_seed"
        ),
        "scenario_seed_allowed": not bool_metric(
            operational_constraints.get("strict_preconditions")
        ),
        "mulval": {
            "policy_path": str(mulval_policy_path) if mulval_policy_path else "",
            "policy_scenario_id": mulval_policy.get("scenario_id", ""),
            "path_candidates": mulval_candidates,
            "plausible_candidates": plausible_candidates,
            "plausible_paths": [candidate["path"] for candidate in plausible_candidates],
            "current_path_risk": current_path_risk,
            "mulval_exact_match_required": bool_metric(
                operational_constraints.get("strict_preconditions")
            ),
            "mulval_exact_match_found": not risk_details["mulval_path_mismatch"],
            "mulval_path_mismatch": risk_details["mulval_path_mismatch"],
            "mulval_match_type": risk_details["mulval_match_type"],
            "attacker_filter_mode": (
                "strict_mulval_exact"
                if bool_metric(operational_constraints.get("strict_preconditions"))
                else "non_strict_scenario_seed"
            ),
            "scenario_seed_allowed": not bool_metric(
                operational_constraints.get("strict_preconditions")
            ),
        },
        "attack_active": attack_active,
        "attack_success": attack_success,
        "attack_effect_success": attack_effect_success,
        "defense_active": defense_active,
        "defense_success": defense_success,
        "defense_metrics_stale": stale_defense_metrics,
        "drop_rules_active": drop_rules_active,
        "rate_limit_active": rate_limit_active,
        "counters_stopped": counters_stopped,
        "controller_reachable": controller_reachable,
        "path_evidence": {
            "gateway_seen": gateway_seen,
            "worker_seen": worker_seen,
            "cloud_seen": cloud_seen,
            "cloud_seen_reason": cloud_evidence["cloud_seen_reason"],
            "cloud_seen_confidence": cloud_evidence["cloud_seen_confidence"],
            "raw_path_stage": raw_path_stage,
            "effective_path_stage": effective_path_stage,
            "path_regression_reason": path_regression_reason,
        },
        "defense_evidence": {
            "drop_rules_active": drop_rules_active,
            "rate_limit_active": rate_limit_active,
            "counters_stopped": counters_stopped,
            "active_policy_actions": defense_state.get("active_policy_actions", []),
            "flow_rules_installed": defense_state.get("flow_rules_installed", 0),
            "flow_rules_deleted": defense_state.get("flow_rules_deleted", 0),
            "meters_added": defense_state.get("meters_added", 0),
            "ryu_drop_rules_active": defense_state.get("ryu_drop_rules_active", False),
            "ryu_counters_stopped": defense_state.get("ryu_counters_stopped", False),
            "stale_defense_metrics": stale_defense_metrics,
            "source": defense_state.get("defense_evidence_source", "none"),
        },
        "observability": {
            "defender": "full_system_state",
            "attacker": "partial_local_and_inferred_state",
        },
        "attacker_observation": {
            "foothold": entry_node,
            "observed_path_stage": path_stage,
            "observed_blocking": defense_active or drop_rules_active or counters_stopped,
            "estimated_success_probability": theta,
            "estimated_containment": clamp(
                (0.35 if drop_rules_active else 0.0)
                + (0.45 if counters_stopped else 0.0)
                + (0.10 if controller_active_actions else 0.0)
            ),
            "estimated_risk": clamp(
                0.12
                + (0.10 if attack_effect_success else 0.0)
                + (0.20 if defense_active else 0.0)
                + (0.25 if drop_rules_active else 0.0)
            ),
        },
        "defender_observation": {
            "gateway_seen": gateway_seen,
            "worker_seen": worker_seen,
            "cloud_seen": cloud_seen,
            "cloud_seen_reason": cloud_evidence["cloud_seen_reason"],
            "cloud_seen_confidence": cloud_evidence["cloud_seen_confidence"],
            "attack_metrics": attack_metrics,
            "defense_metrics": defense_metrics,
            "topology": topology_summary,
        },
        "qos": {
            "sensor_to_edge_latency_ms": sensor_to_edge_latency_ms,
            "edge_to_cloud_latency_ms": edge_to_cloud_latency_ms,
            "loss_rate": loss_rate,
            "throughput_bytes_per_second": throughput_bytes_per_second,
        },
        "workload": {
            "generated_total": generated_total,
            "gateway_received": gateway_received,
            "gateway_forwarded": gateway_forwarded,
            "gateway_dropped": gateway_dropped,
            "worker_requests": worker_requests,
            "cloud_storage_confirmations": cloud_storage_confirmations,
            "cloud_storage_baseline": cloud_evidence["cloud_storage_baseline"],
            "cloud_storage_delta": cloud_evidence["cloud_storage_delta"],
            "cloud_storage_delta_ratio": cloud_evidence["cloud_storage_delta_ratio"],
            "cloud_exfil_confirmations": cloud_evidence["cloud_exfil_confirmations"],
        },
        "overhead": {
            "controller_apply_ms": controller_apply_ms,
            "flow_rules_installed": flow_rules_installed,
            "flow_rules_installed_total": flow_rules_installed,
            "flow_rules_installed_delta": flow_rules_installed_delta,
            "active_mtd_flow_count": defense_state.get("active_mtd_flow_count", 0),
            "flow_delete_commands": flow_delete_commands,
            "meters_added": meters_added,
            "meters_added_total": meters_added,
            "meters_added_delta": meters_added_delta,
            "active_mtd_meter_count": defense_state.get("active_mtd_meter_count", 0),
            "controller_active_actions": controller_active_actions,
            "total_cpu_seconds": total_cpu_seconds,
            "total_memory_kb": total_memory_kb,
        },
        "controller": {
            "active_actions": topology_summary.get("active_actions", []),
        },
        # --- MTD extensions -------------------------------------------------
        # Extension 3: the vulnerability registry the game reads for AC/SAL/p_success.
        "vulnerabilities": vulnerability_data["vulnerabilities"],
        "node_mission_value": vulnerability_data["node_mission_value"],
        "vulnerability_registry": {
            "registry_version": vulnerability_data.get("registry_version", ""),
            "vulnerable_node_count": vulnerability_data.get("vulnerable_node_count", 0),
            "normalisation": vulnerability_data.get("normalisation", {}),
        },
        # Nodes the attacker is confirmed to hold: feeds the required_privilege
        # exploit-feasibility gate and the availability guard.
        "confirmed_compromised_nodes": sorted(
            {entry_node}
            | ({gateway_node} if gateway_seen and gateway_node else set())
            | ({worker_node} if worker_seen and worker_node else set())
        ),
        # Live harden_node overlays reported by the controller.
        "node_hardening": (mtd_status_data or {}).get("hardened_nodes", {})
        if isinstance(mtd_status_data, dict) else {},
        # Extension 1: address-rotation and stale-probe evidence.
        "rotation": summarize_rotation_state(mtd_status_data or {}),
        # Extension 2: meter drop statistics and the attacker-side delivery ratio.
        "meters": summarize_meter_state(mtd_status_data or {}, controller_metrics),
        "attacker_delivery": attacker_delivery_from_metrics(attack_metrics),
        "operational_constraints": operational_constraints,
        "source_errors": errors,
        "source_notes": notes,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build the current LLM_MTD_emo strategy state.")
    parser.add_argument("--core-url", default=DEFAULT_CORE_URL)
    parser.add_argument("--mtd-metrics-url", default=DEFAULT_MTD_METRICS_URL)
    parser.add_argument("--mtd-status-url", default=DEFAULT_MTD_STATUS_URL)
    parser.add_argument("--cloud-metrics-container", default=DEFAULT_CLOUD_METRICS_CONTAINER)
    parser.add_argument("--scenario-id", default="")
    parser.add_argument("--scenario-registry", type=Path, default=DEFAULT_SCENARIO_REGISTRY)
    parser.add_argument("--mulval-policy", type=Path, default=DEFAULT_MULVAL_POLICY)
    parser.add_argument("--timeout-seconds", type=float, default=2.0)
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Do not fetch live endpoints; build from local scenario files only.",
    )
    parser.add_argument(
        "--no-core-docker-fallback",
        action="store_true",
        help="Disable Docker fallback through mn.cloud_metrics when /core is unreachable from the host.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    state = build_state(
        core_url=None if args.offline else args.core_url,
        mtd_metrics_url=None if args.offline else args.mtd_metrics_url,
        mtd_status_url=None if args.offline else args.mtd_status_url,
        scenario_id=args.scenario_id or None,
        scenario_registry_path=args.scenario_registry,
        mulval_policy_path=args.mulval_policy,
        timeout=args.timeout_seconds,
        core_docker_fallback=not args.no_core_docker_fallback,
        cloud_metrics_container=args.cloud_metrics_container,
    )
    json.dump(state, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
