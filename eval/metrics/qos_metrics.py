from __future__ import annotations

from eval.types import NormalizedState


def compute_qos_metrics(before: NormalizedState, after: NormalizedState | None = None) -> dict[str, float]:
    after_state = after or before
    return {
        "sensor_to_gateway_latency_ms_before": before.qos_context.sensor_to_gateway_latency_ms,
        "sensor_to_gateway_latency_ms_after": after_state.qos_context.sensor_to_gateway_latency_ms,
        "gateway_to_worker_latency_ms_before": before.qos_context.gateway_to_worker_latency_ms,
        "gateway_to_worker_latency_ms_after": after_state.qos_context.gateway_to_worker_latency_ms,
        "edge_to_cloud_latency_ms_before": before.qos_context.edge_to_cloud_latency_ms,
        "edge_to_cloud_latency_ms_after": after_state.qos_context.edge_to_cloud_latency_ms,
        "queue_length_before": float(before.qos_context.queue_length),
        "queue_length_after": float(after_state.qos_context.queue_length),
        "throughput_bps_before": before.qos_context.throughput_bps,
        "throughput_bps_after": after_state.qos_context.throughput_bps,
        "message_loss_rate_before": before.qos_context.message_loss_rate,
        "message_loss_rate_after": after_state.qos_context.message_loss_rate,
    }


def probe_liveness(workload: dict, *, traffic_expected: bool) -> dict[str, object]:
    required = ("generated_total", "gateway_received", "gateway_forwarded", "worker_requests")
    missing = [key for key in required if key not in workload]
    all_zero = traffic_expected and not missing and all(float(workload.get(key) or 0.0) == 0.0 for key in required)
    return {"valid": not missing and not all_zero, "missing_counters": missing, "all_zero_when_traffic_expected": all_zero}


def mission_availability(flows: list[dict]) -> dict[str, object]:
    """Aggregate flow records while preserving denominators for QoS reporting."""
    normalized = []
    for flow in flows:
        offered = float(flow.get("offered_load", 0.0) or 0.0)
        completed = float(flow.get("completed_requests", 0.0) or 0.0)
        reachable = bool(flow.get("reachable", False))
        normalized.append({
            "flow_id": str(flow.get("flow_id", "")), "offered_load": offered,
            "completed_requests": completed, "failures": float(flow.get("failures", 0.0) or 0.0),
            "timeouts": float(flow.get("timeouts", 0.0) or 0.0), "packet_drops": float(flow.get("packet_drops", 0.0) or 0.0),
            "bytes_sent": float(flow.get("bytes_sent", 0.0) or 0.0), "bytes_received": float(flow.get("bytes_received", 0.0) or 0.0),
            "p50_latency_ms": flow.get("p50_latency_ms"), "p95_latency_ms": flow.get("p95_latency_ms"),
            "reachable": reachable, "critical": bool(flow.get("critical", False)),
        })
    offered = sum(row["offered_load"] for row in normalized)
    completed = sum(row["completed_requests"] for row in normalized)
    critical_reachable = all(row["reachable"] for row in normalized if row["critical"])
    return {"flows": normalized, "sample_count": len(normalized), "completion_rate": completed / offered if offered else None,
            "critical_flows_reachable": critical_reachable, "mission_available": bool(critical_reachable and (completed / offered if offered else 0.0) > 0.0)}
