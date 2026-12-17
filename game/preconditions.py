"""Schema-backed, fail-closed precondition DSL.

The evaluator intentionally supports a small deterministic predicate set.  It
never executes text, Python expressions, shell commands, or arbitrary callables.
Unknown or malformed predicates are rejected with machine-readable reasons.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping


@dataclass(frozen=True)
class PreconditionResult:
    passed: bool
    reason: str = ""
    predicate_id: str = ""


def get_value(state: Mapping[str, Any], path: str, default: Any = None) -> Any:
    value: Any = state
    for part in str(path).split("."):
        if isinstance(value, Mapping) and part in value:
            value = value[part]
        else:
            return default
    return value


def _resolve(value: Any, bindings: Mapping[str, Any]) -> Any:
    if isinstance(value, str) and value.startswith("$"):
        return bindings.get(value[1:], value)
    if isinstance(value, list):
        return [_resolve(item, bindings) for item in value]
    return value


def _failure(predicate_id: str, detail: str) -> PreconditionResult:
    return PreconditionResult(
        passed=False,
        reason=f"formal_precondition_failed:{predicate_id}:{detail}",
        predicate_id=predicate_id,
    )


def evaluate_precondition(
    condition: Mapping[str, Any],
    state: Mapping[str, Any],
    *,
    bindings: Mapping[str, Any] | None = None,
) -> PreconditionResult:
    if not isinstance(condition, Mapping):
        return _failure("invalid", "condition_not_object")
    predicate = str(condition.get("predicate", "")).strip()
    predicate_id = str(condition.get("id") or predicate or "missing")
    resolved_bindings = bindings or {}

    if predicate == "always":
        return PreconditionResult(True, predicate_id=predicate_id)
    if predicate in {"truthy", "falsy", "nonempty", "exists", "equals"}:
        path = str(condition.get("path", ""))
        if not path:
            return _failure(predicate_id, "missing_path")
        sentinel = object()
        value = get_value(state, path, sentinel)
        if predicate == "truthy":
            passed = value is not sentinel and bool(value)
        elif predicate == "falsy":
            passed = value is not sentinel and not bool(value)
        elif predicate == "nonempty":
            try:
                passed = value is not sentinel and value is not None and len(value) > 0
            except TypeError:
                passed = False
        elif predicate == "exists":
            passed = value is not sentinel
        else:
            passed = value is not sentinel and value == _resolve(condition.get("value"), resolved_bindings)
        return PreconditionResult(True, predicate_id=predicate_id) if passed else _failure(predicate_id, predicate)

    if predicate == "node_in":
        node = _resolve(condition.get("node"), resolved_bindings)
        collection = get_value(state, str(condition.get("path", "")), [])
        passed = isinstance(collection, (list, tuple, set)) and node in collection
        return PreconditionResult(True, predicate_id=predicate_id) if passed else _failure(predicate_id, "node_not_in_set")

    if predicate == "edge_in":
        edge = _resolve(condition.get("edge"), resolved_bindings)
        collection = get_value(state, str(condition.get("path", "")), [])
        normalized = {tuple(item) for item in collection if isinstance(item, (list, tuple)) and len(item) == 2}
        passed = isinstance(edge, (list, tuple)) and len(edge) == 2 and tuple(edge) in normalized
        return PreconditionResult(True, predicate_id=predicate_id) if passed else _failure(predicate_id, "edge_not_in_set")

    if predicate in {"all", "any"}:
        children = condition.get("conditions")
        if not isinstance(children, list) or not children:
            return _failure(predicate_id, "missing_conditions")
        results = [evaluate_precondition(item, state, bindings=resolved_bindings) for item in children]
        passed = all(item.passed for item in results) if predicate == "all" else any(item.passed for item in results)
        if passed:
            return PreconditionResult(True, predicate_id=predicate_id)
        detail = next((item.reason for item in results if not item.passed), predicate)
        return _failure(predicate_id, detail)

    if predicate == "not":
        child = condition.get("condition")
        if not isinstance(child, Mapping):
            return _failure(predicate_id, "missing_condition")
        child_result = evaluate_precondition(child, state, bindings=resolved_bindings)
        return PreconditionResult(True, predicate_id=predicate_id) if not child_result.passed else _failure(predicate_id, "negated_condition_passed")

    return _failure(predicate_id, f"unknown_predicate:{predicate}")


def evaluate_preconditions(
    conditions: Iterable[Mapping[str, Any]],
    state: Mapping[str, Any],
    *,
    bindings: Mapping[str, Any] | None = None,
) -> list[PreconditionResult]:
    return [
        evaluate_precondition(condition, state, bindings=bindings)
        for condition in conditions
    ]


def first_precondition_failure(
    conditions: Iterable[Mapping[str, Any]],
    state: Mapping[str, Any],
    *,
    bindings: Mapping[str, Any] | None = None,
) -> str | None:
    for result in evaluate_preconditions(conditions, state, bindings=bindings):
        if not result.passed:
            return result.reason
    return None
