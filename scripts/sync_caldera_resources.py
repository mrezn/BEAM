#!/usr/bin/env python3
"""Idempotently load this project's abilities and adversaries into Caldera."""

from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import yaml


PROJECT_ROOT = Path(__file__).resolve().parents[1]
REQUEST_TIMEOUT_SECONDS = 10


def _response_body(error: urllib.error.HTTPError) -> str:
    return error.read().decode("utf-8", errors="replace").strip()


def request_json(
    base_url: str,
    api_key: str,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        base_url.rstrip("/") + path,
        data=data,
        headers={"Accept": "application/json", "Content-Type": "application/json", "KEY": api_key},
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            body = response.read().decode("utf-8", errors="replace")
            try:
                return response.status, json.loads(body or "{}")
            except json.JSONDecodeError as error:
                raise RuntimeError(
                    f"Caldera {method} {path} returned non-JSON data: {body[:200]!r}"
                ) from error
    except urllib.error.HTTPError as error:
        body = _response_body(error)
        if error.code in (401, 403):
            raise RuntimeError(
                f"Caldera authentication failed (HTTP {error.code}) for {method} {path}. "
                "The supplied CALDERA_API_KEY does not match the running Caldera server; "
                "update the key or Caldera's api_key_red setting, restart Caldera, and retry."
            ) from error
        if error.code in (301, 302, 303, 307, 308):
            location = error.headers.get("Location", "<missing>")
            raise RuntimeError(
                f"Caldera redirected {method} {path} to {location!r} (HTTP {error.code}). "
                "This normally means a legacy/session-authenticated endpoint was used."
            ) from error
        detail = f": {body[:500]}" if body else ""
        raise RuntimeError(
            f"Caldera {method} {path} returned HTTP {error.code}{detail}"
        ) from error
    except urllib.error.URLError as error:
        raise RuntimeError(
            f"Cannot reach Caldera at {base_url.rstrip('/')}: {error.reason}"
        ) from error


def load_yaml(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def ability_payload(path: Path) -> dict[str, Any]:
    records = load_yaml(path)
    if not isinstance(records, list) or len(records) != 1 or not isinstance(records[0], dict):
        raise ValueError(f"Expected exactly one ability in {path}")
    record = dict(records[0])
    ability_id = str(record.pop("id", record.pop("ability_id", "")))
    if not ability_id:
        raise ValueError(f"Ability {path} needs an id")

    technique = record.pop("technique", {})
    if technique is None:
        technique = {}
    if not isinstance(technique, dict):
        raise ValueError(f"Ability {path} has an invalid technique")

    platforms = record.pop("platforms", {})
    if not isinstance(platforms, dict) or not platforms:
        raise ValueError(f"Ability {path} needs at least one platform executor")
    executors: list[dict[str, Any]] = []
    for platform, platform_executors in platforms.items():
        if not isinstance(platform_executors, dict):
            raise ValueError(f"Ability {path} has invalid executors for {platform}")
        for executor_name, executor_config in platform_executors.items():
            if not isinstance(executor_config, dict):
                raise ValueError(
                    f"Ability {path} has an invalid {platform}/{executor_name} executor"
                )
            executor = dict(executor_config)
            cleanup = executor.get("cleanup")
            if isinstance(cleanup, str):
                executor["cleanup"] = [cleanup]
            executor.update(name=str(executor_name), platform=str(platform))
            executors.append(executor)

    payload = {
        "ability_id": ability_id,
        "technique_id": str(technique.get("attack_id", record.pop("technique_id", ""))),
        "technique_name": str(technique.get("name", record.pop("technique_name", ""))),
        "executors": executors,
        **record,
    }
    if not payload.get("name") or not payload.get("tactic"):
        raise ValueError(f"Ability {path} needs a name and tactic")
    return payload


def adversary_payload(path: Path) -> dict[str, Any]:
    loaded = load_yaml(path)
    if not isinstance(loaded, dict):
        raise ValueError(f"Expected one adversary object in {path}")
    record = dict(loaded)
    phases = record.pop("phases", None)
    atomic_ordering = record.pop("atomic_ordering", None)
    if phases is not None and atomic_ordering is not None:
        raise ValueError(f"Adversary {path} cannot define both phases and atomic_ordering")

    ordering: list[str] = []
    if phases is not None:
        if not isinstance(phases, dict):
            raise ValueError(f"Adversary {path} has invalid phases")

        def phase_sort_key(value: Any) -> tuple[int, int | str]:
            try:
                return 0, int(value)
            except (TypeError, ValueError):
                return 1, str(value)

        for phase in sorted(phases, key=phase_sort_key):
            abilities = phases.get(phase) or []
            if not isinstance(abilities, list):
                raise ValueError(f"Adversary {path} phase {phase!r} must be a list")
            ordering.extend(str(item) for item in abilities)
    elif isinstance(atomic_ordering, list):
        ordering = [str(item) for item in atomic_ordering]

    adversary_id = str(record.pop("id", record.pop("adversary_id", "")))
    if not adversary_id or not ordering:
        raise ValueError(f"Adversary {path} needs an id and at least one ability")
    return {
        "adversary_id": adversary_id,
        "atomic_ordering": ordering,
        **record,
    }


def resource_path(resource: str, identifier: str) -> str:
    return f"/api/v2/{resource}/{urllib.parse.quote(identifier, safe='')}"


def sync(base_url: str, api_key: str) -> dict[str, Any]:
    if not api_key:
        raise ValueError("Set CALDERA_API_KEY or pass --api-key")

    # Fail before writing anything if the endpoint or API key is wrong.
    request_json(base_url, api_key, "GET", "/api/v2/abilities")

    imported_abilities: list[str] = []
    for path in sorted((PROJECT_ROOT / "attacker" / "actions" / "linux").glob("*.yml")):
        payload = ability_payload(path)
        ability_id = str(payload["ability_id"])
        request_json(base_url, api_key, "PUT", resource_path("abilities", ability_id), payload)
        imported_abilities.append(ability_id)

    imported_adversaries: list[str] = []
    for path in sorted((PROJECT_ROOT / "attacker" / "adversaries").glob("*.yml")):
        payload = adversary_payload(path)
        adversary_id = str(payload["adversary_id"])
        request_json(base_url, api_key, "PUT", resource_path("adversaries", adversary_id), payload)
        imported_adversaries.append(adversary_id)

    verified_abilities: list[str] = []
    for ability_id in imported_abilities:
        status, record = request_json(
            base_url, api_key, "GET", resource_path("abilities", ability_id)
        )
        if status != 200 or not isinstance(record, dict) or record.get("ability_id") != ability_id:
            raise RuntimeError(f"Ability verification failed: {ability_id}")
        verified_abilities.append(ability_id)

    verified_adversaries: list[str] = []
    for adversary_id in imported_adversaries:
        status, record = request_json(
            base_url, api_key, "GET", resource_path("adversaries", adversary_id)
        )
        if status != 200 or not isinstance(record, dict) or not record.get("atomic_ordering"):
            raise RuntimeError(f"Adversary verification failed: {adversary_id}")
        verified_adversaries.append(adversary_id)

    return {
        "status": "synchronized",
        "caldera_url": base_url,
        "abilities": imported_abilities,
        "adversaries": imported_adversaries,
        "verified_abilities": verified_abilities,
        "verified_adversaries": verified_adversaries,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--caldera-url",
        default=os.environ.get("CALDERA_BASE_URL", "http://127.0.0.1:8888"),
    )
    parser.add_argument("--api-key", default=os.environ.get("CALDERA_API_KEY", ""))
    args = parser.parse_args()
    try:
        result = sync(args.caldera_url, args.api_key)
    except (RuntimeError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
