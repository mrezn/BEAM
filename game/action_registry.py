"""Loader and API-boundary normalization for the canonical action registry."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any


DEFAULT_ACTION_REGISTRY = Path(__file__).resolve().parent / "action_registry.json"
ACTION_SCHEMA_VERSION = "llm-mtd-action-registry-v2"


def load_action_registry(path: Path | str = DEFAULT_ACTION_REGISTRY) -> dict[str, Any]:
    registry_path = Path(path)
    with registry_path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict) or data.get("schema_version") != ACTION_SCHEMA_VERSION:
        raise ValueError(f"unsupported action registry: {registry_path}")
    for role in ("attacker_actions", "defender_actions"):
        actions = data.get(role)
        if not isinstance(actions, list):
            raise ValueError(f"{role} must be a list in {registry_path}")
        ids = [str(action.get("id", "")) for action in actions]
        if any(not action_id for action_id in ids):
            raise ValueError(f"{role} contains an action without an id")
        if len(ids) != len(set(ids)):
            raise ValueError(f"{role} contains duplicate ids")
    return deepcopy(data)


def canonical_action_name(action: str, registry: dict[str, Any] | None = None) -> str:
    data = registry or load_action_registry()
    aliases = (data.get("aliases") or {}).get("actions") or {}
    current = str(action or "")
    seen: set[str] = set()
    while current in aliases:
        if current in seen:
            raise ValueError(f"action alias cycle detected at {current}")
        seen.add(current)
        current = str(aliases[current])
    return current


def action_by_id(action_id: str, registry: dict[str, Any] | None = None) -> dict[str, Any]:
    data = registry or load_action_registry()
    for role in ("attacker_actions", "defender_actions"):
        for action in data.get(role, []):
            if str(action.get("id", "")) == action_id:
                return deepcopy(action)
    return {}
