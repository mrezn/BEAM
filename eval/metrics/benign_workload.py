"""Accounting for an independent benign request ledger."""

from __future__ import annotations

import math
from statistics import fmean
from typing import Any, Iterable


LEDGER_SCHEMA_VERSION = "llm-mtd-benign-request-ledger-v1"


def _percentile(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    rank = (len(ordered) - 1) * percentile
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (rank - low)


def aggregate_request_ledger(records: Iterable[dict[str, Any]], *, deadline_ms: float, window_seconds: float) -> dict[str, Any]:
    """Count logical requests once; retries and duplicate responses stay visible."""
    by_request: dict[str, list[dict[str, Any]]] = {}
    malformed = 0
    for raw in records:
        row = dict(raw or {})
        request_id = str(row.get("request_id") or "")
        if not request_id:
            malformed += 1
            continue
        by_request.setdefault(request_id, []).append(row)

    offered = len(by_request)
    completed = correct = deadline_met = late = failed = timed_out = 0
    retries = duplicate_responses = 0
    terminal_latencies: list[float] = []
    service_errors: dict[str, int] = {}
    normalized: list[dict[str, Any]] = []
    for request_id, attempts in sorted(by_request.items()):
        attempts = sorted(attempts, key=lambda item: int(item.get("attempt") or 1))
        retries += max(0, len(attempts) - 1)
        responses = [item for item in attempts if item.get("response_received") is True]
        duplicate_responses += max(0, len(responses) - 1)
        terminal = responses[0] if responses else attempts[-1]
        status = str(terminal.get("status") or "failed")
        latency = terminal.get("latency_ms")
        latency_value = float(latency) if isinstance(latency, (int, float)) else None
        is_completed = bool(responses)
        is_correct = bool(is_completed and terminal.get("response_correct") is True)
        is_timeout = status == "timed_out"
        is_deadline = bool(is_correct and latency_value is not None and latency_value <= float(deadline_ms))
        is_late = bool(is_correct and latency_value is not None and latency_value > float(deadline_ms))
        completed += int(is_completed)
        correct += int(is_correct)
        timed_out += int(is_timeout)
        deadline_met += int(is_deadline)
        late += int(is_late)
        failed += int(not is_completed and not is_timeout or (is_completed and not is_correct))
        if latency_value is not None:
            # Timeout rows must carry the configured deadline/timeout duration,
            # so tails do not condition on success.
            terminal_latencies.append(latency_value)
        error = str(terminal.get("service_error") or "")
        if error:
            service_errors[error] = service_errors.get(error, 0) + 1
        normalized.append({
            "request_id": request_id,
            "attempt_count": len(attempts),
            "status": status,
            "completed": is_completed,
            "correct": is_correct,
            "deadline_met": is_deadline,
            "latency_ms": latency_value,
        })

    if offered != deadline_met + late + failed + timed_out:
        raise ValueError("request accounting invariant violated")
    return {
        "schema_version": LEDGER_SCHEMA_VERSION,
        "offered": offered,
        "completed": completed,
        "correct": correct,
        "deadline_met": deadline_met,
        "late": late,
        "failed": failed,
        "timed_out": timed_out,
        "retries": retries,
        "duplicate_responses": duplicate_responses,
        "malformed_records": malformed,
        "completion_rate": completed / offered if offered else None,
        "correct_rate": correct / offered if offered else None,
        "deadline_completion_rate": deadline_met / offered if offered else None,
        "goodput_requests_per_second": deadline_met / float(window_seconds) if window_seconds > 0 else None,
        "latency_sample_count": len(terminal_latencies),
        "latency_mean_ms": fmean(terminal_latencies) if terminal_latencies else None,
        "latency_p95_ms": _percentile(terminal_latencies, 0.95),
        "latency_p99_ms": _percentile(terminal_latencies, 0.99),
        "tail_estimate_warning": len(terminal_latencies) < 100,
        "service_errors": service_errors,
        "requests": normalized,
    }
