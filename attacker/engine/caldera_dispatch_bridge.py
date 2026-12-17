#!/usr/bin/env python3
"""Dispatch strategy-layer attacker plans into Caldera operations.

The strategy runtime sends the selected attacker plan here with:

    --execute-attacker
    --attacker-dispatch-url http://127.0.0.1:9000/caldera/dispatch

The bridge creates a Caldera operation, posts attack_start immediately, then
polls the operation in the background and posts attack_result when Caldera
finishes or times out.
"""

from __future__ import annotations

import argparse
import base64
import http.cookiejar
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional


PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from attacker.scenarios.registry import load_scenario as load_registered_scenario  # noqa: E402


DEFAULT_SCENARIO_REGISTRY = Path(__file__).resolve().parents[1] / "scenarios" / "attack_scenarios.json"
DEFAULT_CALDERA_URL = os.environ.get("CALDERA_BASE_URL", "http://127.0.0.1:8888")
DEFAULT_LOGGER_URL = os.environ.get(
    "CALDERA_BRIDGE_LOGGER_URL",
    os.environ.get("CLOUD_LOGGER_URL", ""),
)
DEFAULT_POLICY_URL = os.environ.get(
    "CALDERA_BRIDGE_POLICY_URL",
    os.environ.get("CLOUD_POLICY_URL", ""),
)
DEFAULT_API_KEY = os.environ.get("CALDERA_API_KEY") or os.environ.get("API_TOKEN", "")
DEFAULT_USERNAME = os.environ.get("CALDERA_USERNAME", "")
DEFAULT_PASSWORD = os.environ.get("CALDERA_PASSWORD", "")
DEFAULT_GROUP = os.environ.get("CALDERA_GROUP", "red")
DEFAULT_PORT = int(os.environ.get("CALDERA_DISPATCH_PORT", "9000"))
DEFAULT_RESULT_GRACE_SECONDS = float(
    os.environ.get("CALDERA_RESULT_GRACE_SECONDS", "30")
)
TERMINAL_STATES = {"finished", "cleanup", "out_of_time"}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_json_file(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def endpoint_url(url: str, fallback_path: str) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.path and parsed.path != "/":
        return url
    return url.rstrip("/") + fallback_path


def configured_callback_url(
    plan: Dict[str, Any],
    plan_key: str,
    default_url: str,
) -> str:
    if default_url:
        return default_url
    value = plan.get(plan_key)
    if isinstance(value, str) and value.strip():
        return value.strip()
    return ""


def unique_nonempty_strings(values: Iterable[Any]) -> List[str]:
    unique: List[str] = []
    seen = set()
    for value in values:
        normalized = str(value or "").strip()
        if not normalized:
            continue
        lowered = normalized.lower()
        if lowered in seen:
            continue
        seen.add(lowered)
        unique.append(normalized)
    return unique


def post_json(url: str, payload: Dict[str, Any], timeout: float) -> Dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return {
                "ok": 200 <= response.status < 300,
                "status": response.status,
                "url": url,
                "body": response.read().decode("utf-8", errors="replace"),
                "error": "",
            }
    except urllib.error.HTTPError as error:
        return {
            "ok": False,
            "status": error.code,
            "url": url,
            "body": error.read().decode("utf-8", errors="replace"),
            "error": str(error),
        }
    except Exception as error:
        return {"ok": False, "status": 0, "url": url, "body": "", "error": str(error)}


class CalderaSession:
    def __init__(
        self,
        base_url: str,
        api_key: str = "",
        username: str = "",
        password: str = "",
        timeout: float = 8.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.username = username
        self.password = password
        self.timeout = timeout
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies)
        )
        self._logged_in = False

    def request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        form: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        self.ensure_auth()
        url = f"{self.base_url}{path}"
        data = None
        headers = {}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if form is not None:
            data = urllib.parse.urlencode(form).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if self.api_key:
            headers["KEY"] = self.api_key

        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                body = response.read().decode("utf-8", errors="replace")
                parsed: Any
                try:
                    parsed = json.loads(body or "{}")
                except json.JSONDecodeError:
                    parsed = body
                return {
                    "ok": 200 <= response.status < 300,
                    "status": response.status,
                    "url": url,
                    "json": parsed,
                    "body": body,
                    "error": "",
                }
        except urllib.error.HTTPError as error:
            return {
                "ok": False,
                "status": error.code,
                "url": url,
                "json": {},
                "body": error.read().decode("utf-8", errors="replace"),
                "error": str(error),
            }
        except Exception as error:
            return {
                "ok": False,
                "status": 0,
                "url": url,
                "json": {},
                "body": "",
                "error": str(error),
            }

    def ensure_auth(self) -> None:
        if self.api_key or self._logged_in or not (self.username and self.password):
            return
        result = self.login()
        if result.get("ok") or result.get("status") in (200, 302):
            self._logged_in = True

    def login(self) -> Dict[str, Any]:
        url = f"{self.base_url}/enter"
        data = urllib.parse.urlencode(
            {"username": self.username, "password": self.password}
        ).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                return {
                    "ok": 200 <= response.status < 400,
                    "status": response.status,
                    "url": url,
                    "body": response.read().decode("utf-8", errors="replace"),
                    "error": "",
                }
        except urllib.error.HTTPError as error:
            return {
                "ok": False,
                "status": error.code,
                "url": url,
                "body": error.read().decode("utf-8", errors="replace"),
                "error": str(error),
            }
        except Exception as error:
            return {"ok": False, "status": 0, "url": url, "body": "", "error": str(error)}


def load_scenario(registry_path: Path, scenario_id: str) -> Dict[str, Any]:
    return load_registered_scenario(scenario_id, registry_path)


def as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def normalized_link_status(link: Dict[str, Any]) -> str:
    return str((link or {}).get("status", "")).strip().lower()


def link_is_cleanup(link: Dict[str, Any]) -> bool:
    cleanup = (link or {}).get("cleanup")
    if isinstance(cleanup, bool):
        return cleanup
    if isinstance(cleanup, (int, float)):
        return cleanup != 0
    if isinstance(cleanup, str):
        normalized = cleanup.strip().lower()
        return bool(normalized) and normalized not in ("0", "false", "no")
    return False


def link_is_failed(link: Dict[str, Any]) -> bool:
    return normalized_link_status(link) in ("-3", "failed", "error")


def link_is_completed(link: Dict[str, Any]) -> bool:
    if normalized_link_status(link) in ("0", "1", "success", "completed"):
        return True
    return bool((link or {}).get("finish"))


def link_is_successful_execution(link: Dict[str, Any]) -> bool:
    if link_is_cleanup(link):
        return False
    status = normalized_link_status(link)
    if status in ("1", "success", "completed"):
        return True
    return (
        status == "0"
        and bool((link or {}).get("finish"))
        and bool(str((link or {}).get("command", "")).strip())
    )


def summarize_chain(operation: Dict[str, Any]) -> Dict[str, int]:
    chain = as_list(operation.get("chain"))
    ability_links = [link for link in chain if isinstance(link, dict) and not link_is_cleanup(link)]
    cleanup_links = [link for link in chain if isinstance(link, dict) and link_is_cleanup(link)]
    completed_links = [link for link in ability_links if link_is_completed(link)]
    successful_links = [link for link in ability_links if link_is_successful_execution(link)]
    failed_links = [link for link in ability_links if link_is_failed(link)]
    return {
        "link_count": len(chain),
        "ability_link_count": len(ability_links),
        "cleanup_link_count": len(cleanup_links),
        "completed_link_count": len(completed_links),
        "successful_link_count": len(successful_links),
        "failed_link_count": len(failed_links),
    }


def value_matches(candidate: Any, values: Iterable[str]) -> bool:
    normalized = str(candidate or "").strip().lower()
    return bool(normalized) and normalized in {str(value).strip().lower() for value in values if value}


def first_matching(
    items: Iterable[Dict[str, Any]],
    keys: Iterable[str],
    values: Iterable[str],
) -> Dict[str, Any]:
    for item in items:
        if not isinstance(item, dict):
            continue
        for key in keys:
            if value_matches(item.get(key), values):
                return item
    return {}


def candidate_target_hosts(plan: Dict[str, Any]) -> List[str]:
    explicit_targets = unique_nonempty_strings(as_list(plan.get("caldera_target_hosts")))
    if explicit_targets:
        return explicit_targets

    executor = plan.get("executor") if isinstance(plan.get("executor"), dict) else {}
    plan_env = plan.get("caldera_env") if isinstance(plan.get("caldera_env"), dict) else {}
    executor_env = executor.get("env") if isinstance(executor.get("env"), dict) else {}

    inferred = unique_nonempty_strings(
        [
            plan_env.get("ENTRY_NODE"),
            plan_env.get("ATTACK_SENSOR_ID"),
            plan_env.get("SENSOR_ID"),
            executor_env.get("ENTRY_NODE"),
            executor_env.get("ATTACK_SENSOR_ID"),
            executor_env.get("SENSOR_ID"),
            plan.get("entry_node"),
        ]
    )
    if inferred:
        return inferred

    path = as_list(plan.get("path"))
    if path:
        return unique_nonempty_strings([path[0]])
    return []


def agent_is_alive(agent: Dict[str, Any]) -> bool:
    return str((agent or {}).get("status", "")).strip().lower() == "alive"


def agent_is_trusted(agent: Dict[str, Any]) -> bool:
    return (agent or {}).get("trusted") is True


def agent_matches_host(agent: Dict[str, Any], host_names: Iterable[str]) -> bool:
    host = str((agent or {}).get("host", "")).strip()
    display_name = str((agent or {}).get("display_name", "")).strip()
    if value_matches(host, host_names):
        return True
    lowered_display = display_name.lower()
    for candidate in host_names:
        normalized = str(candidate or "").strip().lower()
        if normalized and lowered_display.startswith(f"{normalized}$"):
            return True
    return False


def live_agents_for_hosts(
    session: CalderaSession,
    host_names: Iterable[str],
) -> Dict[str, Any]:
    targets = unique_nonempty_strings(host_names)
    result = session.request("GET", "/api/v2/agents")
    agents = as_list(result.get("json"))
    matched_alive = [
        agent
        for agent in agents
        if isinstance(agent, dict)
        and agent.get("paw")
        and agent_is_alive(agent)
        and agent_matches_host(agent, targets)
    ]
    matched = [agent for agent in matched_alive if agent_is_trusted(agent)]
    return {
        "query_result": result,
        "target_hosts": targets,
        "agents": matched,
        "untrusted_agents": [
            {
                "paw": str(agent.get("paw") or ""),
                "host": str(agent.get("host") or ""),
                "group": str(agent.get("group") or ""),
            }
            for agent in matched_alive
            if not agent_is_trusted(agent)
        ],
    }


def patch_agent_group(
    session: CalderaSession,
    paw: str,
    group: str,
) -> Dict[str, Any]:
    return session.request("PATCH", f"/api/v2/agents/{paw}", {"group": group})


def restore_agent_groups(
    session: CalderaSession,
    assignments: Iterable[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for assignment in assignments:
        paw = str(assignment.get("paw", "")).strip()
        original_group = str(assignment.get("original_group", "")).strip()
        if not paw:
            continue
        result = patch_agent_group(session, paw, original_group)
        results.append(
            {
                "paw": paw,
                "host": assignment.get("host", ""),
                "group": original_group,
                "result": result,
            }
        )
    return results


def stage_targeted_operation_group(
    session: CalderaSession,
    plan: Dict[str, Any],
    fallback_group: str,
) -> Dict[str, Any]:
    target_hosts = candidate_target_hosts(plan)
    if not target_hosts:
        return {
            "mode": "default_group",
            "operation_group": fallback_group,
            "target_hosts": [],
            "selected_agents": [],
            "group_assignments": [],
        }

    agent_selection = live_agents_for_hosts(session, target_hosts)
    selected_agents = agent_selection["agents"]
    if not selected_agents:
        return {
            "mode": "target_agents_unavailable",
            "operation_group": "",
            "target_hosts": target_hosts,
            "selected_agents": [],
            "group_assignments": [],
            "untrusted_agents": agent_selection.get("untrusted_agents", []),
            "agent_query": agent_selection["query_result"],
            "error": "no alive trusted Caldera agent matched the requested target hosts",
        }

    scoped_group = f"llm-mtd-{uuid.uuid4().hex[:10]}"
    assignments: List[Dict[str, Any]] = []
    patch_results: List[Dict[str, Any]] = []
    for agent in selected_agents:
        paw = str(agent.get("paw", "")).strip()
        if not paw:
            continue
        patch_result = patch_agent_group(session, paw, scoped_group)
        patch_results.append(
            {
                "paw": paw,
                "host": agent.get("host", ""),
                "group": scoped_group,
                "result": patch_result,
            }
        )
        if not patch_result.get("ok"):
            restore_results = restore_agent_groups(session, assignments)
            return {
                "mode": "default_group",
                "operation_group": fallback_group,
                "target_hosts": target_hosts,
                "selected_agents": [
                    {
                        "paw": item.get("paw", ""),
                        "host": item.get("host", ""),
                        "group": item.get("group", ""),
                    }
                    for item in selected_agents
                ],
                "group_assignments": [],
                "patch_results": patch_results,
                "restore_results": restore_results,
                "error": "failed to stage targeted Caldera group",
            }
        assignments.append(
            {
                "paw": paw,
                "host": agent.get("host", ""),
                "original_group": str(agent.get("group", "")).strip(),
            }
        )

    return {
        "mode": "scoped_group",
        "operation_group": scoped_group,
        "target_hosts": target_hosts,
        "selected_agents": [
            {
                "paw": item.get("paw", ""),
                "host": item.get("host", ""),
                "group": item.get("group", ""),
            }
            for item in selected_agents
        ],
        "group_assignments": assignments,
        "patch_results": patch_results,
    }


def _adversary_has_abilities(adversary: Dict[str, Any]) -> bool:
    ordering = adversary.get("atomic_ordering")
    if isinstance(ordering, list) and ordering:
        return True
    return False


def verify_adversary_exists(
    session: CalderaSession,
    adversary_id: str,
) -> Dict[str, Any]:
    """Preflight check: verify that an adversary exists in Caldera and is populated."""
    result = session.request("GET", "/api/v2/adversaries")
    adversaries = as_list(result.get("json"))
    match = first_matching(adversaries, ("adversary_id", "id", "name"), [adversary_id])
    if match:
        return {
            "exists": True,
            "has_abilities": _adversary_has_abilities(match),
            "adversary_id": match.get("adversary_id") or match.get("id") or adversary_id,
            "adversary_name": match.get("name") or "",
            "atomic_ordering": match.get("atomic_ordering") or [],
        }
    return {
        "exists": False,
        "has_abilities": False,
        "adversary_id": adversary_id,
        "adversary_name": "",
        "atomic_ordering": [],
    }


def local_adversary_import_hint(plan: Dict[str, Any]) -> Dict[str, Any]:
    executor = plan.get("executor") if isinstance(plan.get("executor"), dict) else {}
    raw_path = str(
        plan.get("caldera_adversary_file")
        or executor.get("adversary_file")
        or ""
    ).strip()
    if not raw_path:
        return {}
    path = Path(raw_path)
    if not path.is_absolute():
        path = Path.cwd() / path
    return {
        "local_adversary_file": str(path),
        "local_adversary_file_exists": path.exists(),
    }


def select_adversary(session: CalderaSession, plan: Dict[str, Any]) -> Dict[str, Any]:
    result = session.request("GET", "/api/v2/adversaries")
    adversaries = as_list(result.get("json"))
    executor = plan.get("executor") if isinstance(plan.get("executor"), dict) else {}
    candidates = [
        plan.get("caldera_adversary_yaml_id"),
        plan.get("caldera_adversary"),
        executor.get("adversary_yaml_id"),
        executor.get("name"),
    ]
    match = first_matching(adversaries, ("adversary_id", "id", "name"), candidates)
    if match:
        adversary_id = match.get("adversary_id") or match.get("id")
        if not _adversary_has_abilities(match):
            for adv in adversaries:
                if not isinstance(adv, dict):
                    continue
                if value_matches(adv.get("name"), candidates) and _adversary_has_abilities(adv):
                    return {"adversary_id": adv.get("adversary_id") or adv.get("id")}
        return {"adversary_id": adversary_id}
    if plan.get("caldera_adversary_yaml_id"):
        return {"adversary_id": plan["caldera_adversary_yaml_id"]}
    return {"adversary_id": "ad-hoc"}


def select_named_resource(
    session: CalderaSession,
    path: str,
    name_candidates: Iterable[str],
    fallback: Dict[str, Any],
) -> Dict[str, Any]:
    result = session.request("GET", path)
    items = as_list(result.get("json"))
    match = first_matching(items, ("name", "id"), name_candidates)
    if match:
        resource_id = match.get("id") or match.get("name")
        return {"id": resource_id} if resource_id else fallback
    if items and isinstance(items[0], dict):
        resource_id = items[0].get("id") or items[0].get("name")
        return {"id": resource_id} if resource_id else fallback
    return fallback


#: env keys the strategy layer may pass through to the sandcat agent so it can
#: dial the attack volume, the rescan rate and the target host per stage.  These
#: back the ``${VAR:-default}`` reads in the ability YAML.
PASSTHROUGH_ENV_KEYS = (
    "ATTACK_SENSOR_ID",
    "ATTACK_REQUESTS",
    "ATTACK_SLEEP_SECONDS",
    "ATTACK_PAYLOAD_BYTES",
    "ATTACK_MAX_SECONDS",
    "TARGET_GATEWAYS",
    "RESCAN_SUBNET_PREFIX",
    "RESCAN_PROBE_RATE",
    "RESCAN_HOST_START",
    "RESCAN_HOST_END",
    "RESCAN_PORT",
    "RESCAN_PATH",
    "RESCAN_MATCH",
    "RESCAN_MAX_PROBES",
    "RESCAN_MAX_SECONDS",
    "EVIDENCE_RUN_ID",
    "EVIDENCE_TRIAL_ID",
    "EVIDENCE_EPISODE_ID",
    "EVIDENCE_CONDITION_ID",
    "EVIDENCE_STAGE_ID",
    "EVIDENCE_CORRELATION_ID",
    "EVIDENCE_OPERATION_ID",
    "EVIDENCE_CAPABILITY_ID",
    "EVIDENCE_TARGET_ID",
    "EVIDENCE_OBSERVATION_PHASE",
)

ATTACK_FACT_DEFAULTS = {
    "ATTACK_REQUESTS": "2000",
    "ATTACK_SLEEP_SECONDS": "0.005",
    "ATTACK_PAYLOAD_BYTES": "0",
    "ATTACK_MAX_SECONDS": "20",
}

RESCAN_FACT_DEFAULTS = {
    "RESCAN_SUBNET_PREFIX": "10.0.2",
    "RESCAN_PROBE_RATE": "20",
    "RESCAN_HOST_START": "1",
    "RESCAN_HOST_END": "254",
    "RESCAN_PORT": "8000",
    "RESCAN_PATH": "/health",
    "RESCAN_MATCH": "edge-gateway",
    "RESCAN_MAX_PROBES": "254",
    "RESCAN_MAX_SECONDS": "20",
}


def evidence_fields(plan: Dict[str, Any], *, operation_id: str) -> Dict[str, Any]:
    context = dict(plan.get("evidence_context") or {})
    return {
        "schema_version": "llm-mtd-event-v3",
        "event_id": uuid.uuid4().hex,
        "run_id": str(context.get("run_id") or ""),
        "trial_id": str(context.get("trial_id") or ""),
        "episode_id": str(context.get("episode_id") or ""),
        "condition_id": str(context.get("condition_id") or ""),
        "stage_id": str(context.get("stage_id") or ""),
        "correlation_id": str(context.get("correlation_id") or ""),
        "operation_id": str(operation_id or context.get("operation_id") or ""),
        "capability_id": str(context.get("capability_id") or plan.get("strategy_id") or ""),
        "target_id": str(context.get("target_id") or ""),
        "observation_phase": str(context.get("observation_phase") or "unspecified"),
        "observed_at": utc_now_iso(),
        "controller_epoch": context.get("controller_epoch"),
        "mtd_epoch": context.get("mtd_epoch"),
        "provenance": {
            "source": "caldera_dispatch_bridge",
            "trust": "orchestrator_bound",
            "authenticated": False,
            "identifier_authority": str(context.get("identifier_authority") or "eval.run_stage"),
        },
    }


def passthrough_env(plan: Dict[str, Any]) -> Dict[str, str]:
    """Build the complete, whitelisted fact set required by an adversary.

    Caldera will not schedule an ability if even a shell-fallback placeholder
    is unresolved.  Defaults therefore have to exist as operation facts; they
    cannot live only inside the shell command.
    """
    env = plan.get("caldera_env") or {}
    forwarded: Dict[str, str] = {}
    for key in PASSTHROUGH_ENV_KEYS:
        if key in env and str(env[key]).strip() != "":
            forwarded[key] = str(env[key])

    adversary = str(plan.get("caldera_adversary") or "").strip().lower()
    target_id = str((plan.get("evidence_context") or {}).get("target_id") or "").strip().lower()
    needs_attack_facts = (
        adversary == "dual_homed_sensor_path"
        or (adversary == "sensor_to_edge" and target_id not in {"edge2_gw", "edge3_gw"})
    )
    if needs_attack_facts:
        sensor_id = str(env.get("ATTACK_SENSOR_ID") or env.get("ENTRY_NODE") or "sen4")
        forwarded.setdefault("ATTACK_SENSOR_ID", sensor_id)
        for key, value in ATTACK_FACT_DEFAULTS.items():
            forwarded.setdefault(key, value)
        if "TARGET_GATEWAYS" not in forwarded:
            forwarded["TARGET_GATEWAYS"] = (
                "http://10.0.2.1:8000/telemetry http://10.0.3.1:8000/telemetry"
                if sensor_id == "sen6"
                else "http://10.0.2.1:8000/telemetry"
            )

    if adversary == "rescan_and_abuse" or any(
        str(key).startswith("RESCAN_") for key in env
    ):
        for key, value in RESCAN_FACT_DEFAULTS.items():
            forwarded.setdefault(key, value)
    return forwarded


def caldera_fact_source(plan: Dict[str, Any]) -> Dict[str, Any]:
    """Build a Caldera fact source from the strategy-supplied attack env.

    Caldera substitutes ``#{trait}`` in abilities from operation facts; the
    abilities here also honour ``${VAR}`` from the agent environment.  Attaching
    the facts makes the chosen attack intensity part of the operation record
    even when the agent already carries the defaults.
    """
    forwarded = passthrough_env(plan)
    if not forwarded:
        return {}
    source_id = f"llm-mtd-{uuid.uuid4().hex}"
    return {
        "id": source_id,
        "name": source_id,
        "facts": [
            {"trait": f"env.{key.lower()}", "value": value}
            for key, value in sorted(forwarded.items())
        ],
        "rules": [],
        "relationships": [],
        "adjustments": [],
    }


def create_operation_fact_source(
    session: CalderaSession,
    plan: Dict[str, Any],
) -> Dict[str, Any]:
    """Create the operation-bound source Caldera actually uses for facts.

    Caldera's operation API consumes only ``source.id``.  Supplying a top-level
    ``facts`` list on an operation is silently ineffective, so each dispatch
    gets its own source and the operation is bound to that source explicitly.
    """
    source = caldera_fact_source(plan)
    if not source:
        return {
            "ok": False,
            "status": 0,
            "error": "no whitelisted Caldera environment facts were provided",
            "source": {},
        }
    result = session.request("POST", "/api/v2/sources", source)
    created = result.get("json") if isinstance(result.get("json"), dict) else {}
    created_id = str(created.get("id") or "")
    if not result.get("ok") or created_id != source["id"]:
        return {
            "ok": False,
            "status": result.get("status", 0),
            "error": result.get("error") or "Caldera did not return the requested fact source",
            "source": source,
            "result": result,
        }
    return {
        "ok": True,
        "status": result.get("status", 0),
        "error": "",
        "source": created,
        "result": result,
    }


def delete_operation_fact_source(session: CalderaSession, source_id: str) -> Dict[str, Any]:
    """Remove a completed operation's transient source from Caldera."""
    if not source_id:
        return {"ok": True, "status": 0, "skipped": True}
    return session.request("DELETE", f"/api/v2/sources/{urllib.parse.quote(source_id, safe='')}")


def operation_payload(
    session: CalderaSession,
    plan: Dict[str, Any],
    group: str,
    *,
    fact_source: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    operation_id = f"llm-mtd-{uuid.uuid4().hex[:12]}"
    forwarded_env = passthrough_env(plan)
    payload = {
        "name": f"{operation_id} {plan.get('strategy_id', 'attack')}",
        "autonomous": int(os.environ.get("CALDERA_AUTONOMOUS", "1")),
        "use_learning_parsers": True,
        "auto_close": bool(os.environ.get("CALDERA_AUTO_CLOSE", "1") != "0"),
        "jitter": os.environ.get("CALDERA_JITTER", "2/8"),
        "state": os.environ.get("CALDERA_OPERATION_STATE", "running"),
        "visibility": int(os.environ.get("CALDERA_VISIBILITY", "51")),
        "obfuscator": select_named_resource(
            session,
            "/api/v2/obfuscators",
            ("plain-text", "none", ""),
            {"id": "plain-text"},
        ).get("id", "plain-text"),
        "source": {"id": str((fact_source or {}).get("id") or "basic")},
        "planner": select_named_resource(
            session,
            "/api/v2/planners",
            ("atomic", "batch", ""),
            {"id": "atomic"},
        ),
        "adversary": select_adversary(session, plan),
        "group": group,
    }
    if forwarded_env:
        # This is diagnostic metadata only. Caldera substitutions come from the
        # explicitly bound source above, not from arbitrary operation fields.
        payload["llm_mtd_attack_env"] = forwarded_env
    return payload


def post_attack_start(
    logger_url: str,
    plan: Dict[str, Any],
    operation_id: str,
    timeout: float,
) -> Dict[str, Any]:
    if not logger_url:
        return {"status": "skipped", "reason": "logger URL not configured"}
    event = {
        **evidence_fields(plan, operation_id=operation_id),
        "event_type": "attack_start",
        "tool": "caldera",
        "operation_id": operation_id,
        "scenario_id": plan.get("scenario_id"),
        "entry_node": (plan.get("caldera_env") or {}).get("ENTRY_NODE") or "",
        "attempted_path": plan.get("path") or [],
        "live_attack_type": plan.get("live_attack_type", ""),
        "adversary_id": plan.get("caldera_adversary") or plan.get("caldera_adversary_yaml_id") or "",
        "attack_env": passthrough_env(plan),
        "timestamp": utc_now_iso(),
        "occurred_at": utc_now_iso(),
        "payload": {"evidence_role": "orchestration", "attempt_observed": False},
    }
    result = post_json(endpoint_url(logger_url, "/attack/event"), event, timeout)
    return {"status": "posted" if result.get("ok") else "post_failed", "payload": event, "post_result": result}


def operation_success(operation: Dict[str, Any]) -> bool:
    state = str(operation.get("state", "")).lower()
    if state not in ("finished", "cleanup"):
        return False
    summary = summarize_chain(operation)
    if summary["failed_link_count"] > 0:
        return False
    if summary["ability_link_count"] == 0:
        return False
    return (
        summary["completed_link_count"] > 0
        and summary["successful_link_count"] > 0
    )


def build_attack_result(plan: Dict[str, Any], operation: Dict[str, Any]) -> Dict[str, Any]:
    path = as_list(plan.get("path"))
    expected = set(as_list(plan.get("expected_effects")))
    success = operation_success(operation)
    chain_summary = summarize_chain(operation)
    return {
        **evidence_fields(plan, operation_id=str(operation.get("id") or operation.get("name", ""))),
        "event_type": "attack_result",
        "tool": "caldera",
        "operation_id": operation.get("id") or operation.get("name", ""),
        "scenario_id": plan.get("scenario_id"),
        "entry_node": (plan.get("caldera_env") or {}).get("ENTRY_NODE") or (path[0] if path else ""),
        "attempted_path": path,
        "target_asset": path[-1] if path else "",
        "live_attack_type": plan.get("live_attack_type", ""),
        "adversary_id": plan.get("caldera_adversary") or plan.get("caldera_adversary_yaml_id") or "",
        "success": success,
        "gateway_seen": success and ("gateway_seen" in expected or len(path) > 1),
        "worker_seen": success and ("worker_seen" in expected or len(path) > 2),
        "cloud_seen": success and ("cloud_seen" in expected or len(path) > 3),
        "attack_effect_success": success,
        "attack_env": passthrough_env(plan),
        "signals": {
            "operation_state": operation.get("state", ""),
            **chain_summary,
        },
        "timestamp": utc_now_iso(),
        "occurred_at": utc_now_iso(),
        "payload": {
            "evidence_role": "orchestration_only",
            "attempt_observed": chain_summary.get("ability_link_count", 0) > 0,
            "outcome_observed": False,
            "capability_succeeded": None,
        },
    }


CAPABILITY_RESULT_PREFIX = "LLM_MTD_CAPABILITY_RESULT="
CAPABILITY_RESULT_SCHEMA = "llm-mtd-capability-result-v1"
CAPABILITY_RESULT_FIELDS = {
    "capability_succeeded",
    "gateway_seen",
    "edge2_gateway_status",
    "edge3_gateway_status",
    "rediscovered",
    "rescan_probes_sent",
    "rescan_seconds",
    "rescan_hit_ip",
    "rescan_probe_rate",
    "accepted_requests",
    "failed_requests",
    "attacker_delivery_ratio",
    "attack_bytes_sent",
    "attack_duration_seconds",
    "cloud_seen",
    "cloud_db_status",
    "cloud_object_status",
}


def _marker_timestamp(value: Any) -> str:
    """Return a valid marker timestamp or the bridge observation time."""
    try:
        parsed = datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return utc_now_iso()
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def _capability_marker_payload(marker: Dict[str, Any]) -> Dict[str, Any]:
    """Keep only typed scalar measurements from a versioned stdout marker."""
    if marker.get("schema_version") != CAPABILITY_RESULT_SCHEMA:
        return {}
    if not isinstance(marker.get("capability_succeeded"), bool):
        return {}
    measurements: Dict[str, Any] = {}
    for key in CAPABILITY_RESULT_FIELDS:
        if key not in marker:
            continue
        value = marker.get(key)
        if isinstance(value, (bool, int, float)) or value is None:
            measurements[key] = value
        elif isinstance(value, str) and len(value) <= 512:
            measurements[key] = value
    return measurements


def collect_link_capability_events(
    session: CalderaSession,
    plan: Dict[str, Any],
    operation: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Convert structured attacker stdout into transport-independent v3 events.

    A defense may correctly block the compromised node's direct logger route.
    Caldera still collects the command result over its control channel, so the
    bridge retrieves that immutable link result and forwards only an explicit
    structured terminal marker. Arbitrary stdout is never interpreted as an
    outcome.
    """
    operation_id = str(operation.get("id") or operation.get("name") or "")
    logical_operation_id = str(
        (plan.get("evidence_context") or {}).get("operation_id") or operation_id
    )
    events: List[Dict[str, Any]] = []
    for link in as_list(operation.get("chain")):
        if not isinstance(link, dict) or link_is_cleanup(link):
            continue
        link_id = str(link.get("id") or "")
        if not link_id:
            continue
        result = session.request(
            "GET",
            f"/api/v2/operations/{urllib.parse.quote(operation_id, safe='')}/links/"
            f"{urllib.parse.quote(link_id, safe='')}/result",
        )
        body = result.get("json") if isinstance(result.get("json"), dict) else {}
        encoded = body.get("result")
        if not result.get("ok") or not isinstance(encoded, str) or not encoded:
            continue
        try:
            decoded = base64.b64decode(encoded, validate=True).decode(
                "utf-8", errors="replace"
            )
            decoded_result = json.loads(decoded)
        except (ValueError, json.JSONDecodeError):
            continue
        if not isinstance(decoded_result, dict):
            continue
        stdout = str((decoded_result or {}).get("stdout") or "")
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith(CAPABILITY_RESULT_PREFIX):
                continue
            try:
                marker = json.loads(line[len(CAPABILITY_RESULT_PREFIX):])
            except json.JSONDecodeError:
                continue
            if not isinstance(marker, dict):
                continue
            measurements = _capability_marker_payload(marker)
            if not measurements:
                continue
            payload = {
                "evidence_role": "capability_observation",
                "attempt_observed": True,
                "outcome_observed": True,
                **measurements,
                "marker_schema_version": CAPABILITY_RESULT_SCHEMA,
                "caldera_operation_id": operation_id,
                "caldera_link_id": link_id,
            }
            event = {
                **evidence_fields(plan, operation_id=logical_operation_id),
                "event_type": "attack_result",
                "tool": "caldera_link_result",
                "scenario_id": plan.get("scenario_id"),
                "occurred_at": _marker_timestamp(marker.get("occurred_at")),
                "payload": payload,
            }
            event["provenance"] = {
                "source": "caldera_link_result",
                "trust": "attacker_observation_via_control_channel",
                "authenticated": bool(session.api_key),
                "identifier_authority": str(
                    (plan.get("evidence_context") or {}).get("identifier_authority")
                    or "eval.run_stage"
                ),
            }
            events.append(event)
    return events


def wait_for_link_capability_events(
    session: CalderaSession,
    plan: Dict[str, Any],
    operation: Dict[str, Any],
    *,
    interval_seconds: float,
    max_seconds: float,
) -> List[Dict[str, Any]]:
    """Wait briefly for Caldera's terminal link result to become readable.

    Caldera can expose an operation as ``cleanup`` before Sandcat has uploaded
    the final command result.  Treating that first terminal snapshot as the
    only chance to fetch stdout loses the structured capability marker exactly
    when a defense blocks the attacker's direct logger route.
    """
    deadline = time.monotonic() + max(0.0, float(max_seconds))
    while True:
        events = collect_link_capability_events(session, plan, operation)
        if events or time.monotonic() >= deadline:
            return events
        time.sleep(
            min(
                max(float(interval_seconds), 0.05),
                max(0.0, deadline - time.monotonic()),
            )
        )


def post_attack_result(
    session: CalderaSession,
    logger_url: str,
    policy_url: str,
    plan: Dict[str, Any],
    operation: Dict[str, Any],
    timeout: float,
    capability_events: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    result_payload = build_attack_result(plan, operation)
    posts = {}
    if capability_events is None:
        capability_events = collect_link_capability_events(session, plan, operation)
    if logger_url:
        posts["capability_results"] = [
            post_json(endpoint_url(logger_url, "/attack/event"), event, timeout)
            for event in capability_events
        ]
        posts["logger"] = post_json(
            endpoint_url(logger_url, "/attack/event"),
            result_payload,
            timeout,
        )
    if policy_url:
        posts["policy"] = post_json(
            endpoint_url(policy_url, "/context"),
            {"caldera_result": result_payload, "observe_only": True},
            timeout,
        )
    return {
        "payload": result_payload,
        "capability_events": capability_events,
        "posts": posts,
    }


def poll_operation(
    session: CalderaSession,
    operation_id: str,
    plan: Dict[str, Any],
    logger_url: str,
    policy_url: str,
    group_assignments: List[Dict[str, Any]],
    fact_source_id: str,
    interval_seconds: float,
    max_seconds: float,
    timeout: float,
    result_grace_seconds: float,
) -> None:
    # This runs only after the HTTP 202 has been written.  A 202 means the
    # operation was accepted, never that an ability ran or succeeded.
    post_attack_start(logger_url, plan, operation_id, timeout)
    deadline = time.monotonic() + max_seconds
    last_operation: Dict[str, Any] = {"id": operation_id, "state": "unknown", "chain": []}
    try:
        while time.monotonic() < deadline:
            time.sleep(interval_seconds)
            result = session.request("GET", f"/api/v2/operations/{operation_id}")
            if isinstance(result.get("json"), dict):
                last_operation = result["json"]
            state = str(last_operation.get("state", "")).lower()
            if state in TERMINAL_STATES:
                capability_events = wait_for_link_capability_events(
                    session,
                    plan,
                    last_operation,
                    interval_seconds=min(max(interval_seconds, 0.05), 1.0),
                    max_seconds=result_grace_seconds,
                )
                post_attack_result(
                    session,
                    logger_url,
                    policy_url,
                    plan,
                    last_operation,
                    timeout,
                    capability_events,
                )
                return

        last_operation["state"] = last_operation.get("state") or "poll_timeout"
        post_attack_result(session, logger_url, policy_url, plan, last_operation, timeout)
    finally:
        if group_assignments:
            restore_agent_groups(session, group_assignments)
        delete_operation_fact_source(session, fact_source_id)


class DispatchHandler(BaseHTTPRequestHandler):
    config: argparse.Namespace

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            parsed = json.loads(body or "{}")
        except json.JSONDecodeError:
            return {}
        return parsed if isinstance(parsed, dict) else {}

    def send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/caldera/operations/"):
            operation_id = path.rsplit("/", 1)[-1]
            if not operation_id:
                self.send_json(400, {"error": "missing operation id"})
                return
            session = CalderaSession(
                self.config.caldera_url,
                api_key=self.config.api_key,
                username=self.config.username,
                password=self.config.password,
                timeout=self.config.timeout_seconds,
            )
            result = session.request("GET", f"/api/v2/operations/{operation_id}")
            if not result.get("ok") or not isinstance(result.get("json"), dict):
                self.send_json(502, {"operation_id": operation_id, "status": "operation_lookup_failed", "lookup": result})
                return
            operation = result["json"]
            summary = summarize_chain(operation)
            self.send_json(200, {
                "operation_id": operation.get("id") or operation_id,
                "operation_state": operation.get("state", "unknown"),
                "terminal": str(operation.get("state", "")).lower() in TERMINAL_STATES,
                "chain_summary": summary,
                "links": operation.get("chain") or [],
                "observed_at": utc_now_iso(),
            })
            return
        if path not in ("/health", "/caldera/health"):
            self.send_json(404, {"error": "not found"})
            return
        self.send_json(
            200,
            {
                "service": "caldera-dispatch-bridge",
                "caldera_url": self.config.caldera_url,
                "logger_url": self.config.logger_url,
                "policy_url": self.config.policy_url,
                "api_key_configured": bool(self.config.api_key),
                "username_configured": bool(self.config.username),
            },
        )

    def do_POST(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path != "/caldera/dispatch":
            self.send_json(404, {"error": "not found"})
            return

        plan = self.read_json()
        if not plan.get("strategy_id"):
            self.send_json(400, {"error": "missing selected attacker plan"})
            return

        session = CalderaSession(
            self.config.caldera_url,
            api_key=self.config.api_key,
            username=self.config.username,
            password=self.config.password,
            timeout=self.config.timeout_seconds,
        )
        logger_url = configured_callback_url(
            plan,
            "bridge_logger_url",
            self.config.logger_url,
        )
        policy_url = configured_callback_url(
            plan,
            "bridge_policy_url",
            self.config.policy_url,
        )
        adversary_selection = select_adversary(session, plan)
        requested_adversary_id = adversary_selection.get("adversary_id", "")
        if requested_adversary_id and requested_adversary_id != "ad-hoc":
            preflight = verify_adversary_exists(session, requested_adversary_id)
            if not preflight.get("exists"):
                self.send_json(400, {
                    "status": "adversary_not_found",
                    "error": "adversary_not_found",
                    "adversary_id": requested_adversary_id,
                    "message": f"Adversary '{requested_adversary_id}' is not imported in Caldera.",
                    **local_adversary_import_hint(plan),
                    "import_instruction": (
                        "Import it via Campaigns -> Adversaries -> Import before starting the game."
                    ),
                })
                return
            if not preflight.get("has_abilities"):
                self.send_json(400, {
                    "status": "adversary_empty",
                    "error": "adversary_empty",
                    "adversary_id": requested_adversary_id,
                    "message": (
                        f"Adversary '{requested_adversary_id}' exists but has no abilities in atomic_ordering."
                    ),
                    **local_adversary_import_hint(plan),
                    "import_instruction": (
                        "Re-import the adversary YAML or sync the Caldera resources before starting the game."
                    ),
                })
                return

        fact_source_result = create_operation_fact_source(session, plan)
        if not fact_source_result.get("ok"):
            self.send_json(
                502,
                {
                    "status": "fact_source_creation_failed",
                    "error": "fact_source_creation_failed",
                    "message": (
                        "Caldera could not create the per-dispatch fact source; "
                        "the operation was not launched because its evidence variables "
                        "would be unresolved."
                    ),
                    "fact_source_result": fact_source_result,
                },
            )
            return
        fact_source = fact_source_result["source"]
        fact_source_id = str(fact_source.get("id") or "")

        targeting = stage_targeted_operation_group(session, plan, self.config.group)
        if targeting.get("error") and not targeting.get("selected_agents"):
            fact_source_cleanup = delete_operation_fact_source(session, fact_source_id)
            self.send_json(
                503,
                {
                    "status": "target_agent_unavailable",
                    "error": "target_agent_unavailable",
                    "message": targeting["error"],
                    "targeting": targeting,
                    "fact_source_cleanup": fact_source_cleanup,
                },
            )
            return
        payload = operation_payload(
            session,
            plan,
            targeting["operation_group"],
            fact_source=fact_source,
        )
        launch = session.request("POST", "/api/v2/operations", payload)
        if not launch.get("ok"):
            restore_results = restore_agent_groups(
                session,
                targeting.get("group_assignments", []),
            )
            fact_source_cleanup = delete_operation_fact_source(session, fact_source_id)
            self.send_json(
                502,
                {
                    "status": "dispatch_failed",
                    "targeting": targeting,
                    "restore_results": restore_results,
                    "fact_source_cleanup": fact_source_cleanup,
                    "operation_payload": payload,
                    "launch_result": launch,
                },
            )
            return

        operation = launch.get("json") if isinstance(launch.get("json"), dict) else {}
        operation_id = operation.get("id") or operation.get("name") or payload["name"]

        warnings = []
        launched_adversary = operation.get("adversary") if isinstance(operation.get("adversary"), dict) else {}
        launched_adversary_id = launched_adversary.get("adversary_id") or launched_adversary.get("name") or ""
        launched_adversary_name = launched_adversary.get("name") or ""
        chain_summary = summarize_chain(operation)
        used_ad_hoc = str(launched_adversary_id).strip().lower() == "ad-hoc" or str(
            launched_adversary_name
        ).strip().lower() == "ad-hoc"
        if launched_adversary_id == "ad-hoc":
            requested_id = (payload.get("adversary") or {}).get("adversary_id", "")
            warnings.append(
                f"Caldera substituted 'ad-hoc' for requested adversary '{requested_id}'. "
                "The adversary is likely not imported or has empty atomic_ordering. "
                "Import it via DEPLOYMENT.md Step 6b and restart Caldera."
            )
        if not as_list(operation.get("chain")) and not as_list(launched_adversary.get("atomic_ordering")):
            warnings.append(
                "Operation has zero abilities to execute. "
                "Check that the adversary YAML has abilities linked in atomic_ordering."
            )
        if used_ad_hoc:
            restore_results = restore_agent_groups(
                session,
                targeting.get("group_assignments", []),
            )
            fact_source_cleanup = delete_operation_fact_source(session, fact_source_id)
            self.send_json(
                400,
                {
                    "status": "adversary_substituted",
                    "error": "adversary_substituted",
                    "message": "Caldera substituted the requested adversary with ad-hoc; refusing empty attack execution.",
                    "requested_adversary_id": requested_adversary_id,
                    "operation_id": operation_id,
                    "operation_state": operation.get("state", ""),
                    "used_ad_hoc": True,
                    "chain_summary": chain_summary,
                    "warnings": warnings,
                    "restore_results": restore_results,
                    "fact_source_cleanup": fact_source_cleanup,
                },
            )
            return

        response = {
            "status": "dispatched",
            "operation_id": operation_id,
            "operation_mapping": {
                "evidence_operation_id": str((plan.get("evidence_context") or {}).get("operation_id") or ""),
                "caldera_operation_id": str(operation_id),
                "mapping_created_at": utc_now_iso(),
                "mapping_source": "caldera_dispatch_bridge",
            },
            "operation_status": operation.get("state", ""),
            "adversary_id": launched_adversary_id or requested_adversary_id,
            "adversary_name": launched_adversary_name or preflight.get("adversary_name", "") if requested_adversary_id and requested_adversary_id != "ad-hoc" else launched_adversary_name,
            "adversary_verified": bool(requested_adversary_id and requested_adversary_id != "ad-hoc"),
            "used_ad_hoc": used_ad_hoc,
            "abilities_ran": chain_summary.get("successful_link_count", 0),
            "links_collected": chain_summary.get("link_count", 0),
            "successful_link_count": chain_summary.get("successful_link_count", 0),
            "ability_link_count": chain_summary.get("ability_link_count", 0),
            "chain_summary": chain_summary,
            "execution_valid": not used_ad_hoc,
            "targeting": targeting,
            "fact_source_binding": {
                "id": fact_source_id,
                "fact_count": len(as_list(fact_source.get("facts"))),
                "transient": True,
            },
            "operation_payload": payload,
            "launch_result": launch,
            "dispatch_accepted_at": utc_now_iso(),
            "attack_start": "scheduled_after_response",
            "polling": "scheduled_after_response",
        }
        if warnings:
            response["warnings"] = warnings
        self.send_json(202, response)
        threading.Thread(
            target=poll_operation,
            args=(
                session,
                operation_id,
                plan,
                logger_url,
                policy_url,
                targeting.get("group_assignments", []),
                fact_source_id,
                self.config.poll_interval_seconds,
                self.config.poll_timeout_seconds,
                self.config.timeout_seconds,
                self.config.result_grace_seconds,
            ),
            daemon=True,
        ).start()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Bridge strategy attacker plans to Caldera.")
    parser.add_argument("--host", default=os.environ.get("CALDERA_DISPATCH_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--caldera-url", default=DEFAULT_CALDERA_URL)
    parser.add_argument("--api-key", default=DEFAULT_API_KEY)
    parser.add_argument("--username", default=DEFAULT_USERNAME)
    parser.add_argument("--password", default=DEFAULT_PASSWORD)
    parser.add_argument("--group", default=DEFAULT_GROUP)
    parser.add_argument("--logger-url", default=DEFAULT_LOGGER_URL)
    parser.add_argument("--policy-url", default=DEFAULT_POLICY_URL)
    parser.add_argument("--timeout-seconds", type=float, default=8.0)
    parser.add_argument("--poll-interval-seconds", type=float, default=5.0)
    parser.add_argument("--poll-timeout-seconds", type=float, default=180.0)
    parser.add_argument(
        "--result-grace-seconds",
        type=float,
        default=DEFAULT_RESULT_GRACE_SECONDS,
        help="Seconds to wait for terminal Caldera link stdout to become readable",
    )
    parser.add_argument("--scenario-registry", type=Path, default=DEFAULT_SCENARIO_REGISTRY)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    DispatchHandler.config = args
    server = ThreadingHTTPServer((args.host, args.port), DispatchHandler)
    print(
        f"Caldera dispatch bridge: http://{args.host}:{args.port}/caldera/dispatch",
        flush=True,
    )
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
