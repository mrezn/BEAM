#!/usr/bin/env python3
"""Run an independently identified benign edge-service workload.

This tool is intentionally separate from attack-result logging.  Each logical
request has one ID; retries share that ID and cloud confirmations are polled by
the same ID so duplicate responses cannot inflate completion.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time
import urllib.parse
import urllib.request
import uuid
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from eval.metrics.benign_workload import LEDGER_SCHEMA_VERSION, aggregate_request_ledger


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def request_json(url: str, *, payload: dict[str, Any] | None = None, timeout: float) -> tuple[int, Any, str]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="GET" if payload is None else "POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(body or "{}")
            except json.JSONDecodeError:
                parsed = None
            return response.status, parsed, ""
    except Exception as error:
        return 0, None, f"{type(error).__name__}:{error}"


def cloud_has_request(cloud_db_url: str, sensor_id: str, request_id: str, *, timeout: float) -> bool:
    query = urllib.parse.urlencode({"table": "summaries", "sensor_id": sensor_id, "limit": 100})
    status, body, _ = request_json(f"{cloud_db_url.rstrip('/')}/records?{query}", timeout=timeout)
    if status != 200 or not isinstance(body, dict):
        return False
    for raw in body.get("records") or []:
        try:
            record = json.loads(raw) if isinstance(raw, str) else raw
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict) and str(record.get("request_id") or "") == request_id:
            return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--gateway-url", required=True, help="Protected gateway base URL or /telemetry URL")
    parser.add_argument("--cloud-db-url", required=True, help="Cloud DB base URL")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--condition-id", required=True)
    parser.add_argument("--trial-id", required=True)
    parser.add_argument("--episode-id", required=True)
    parser.add_argument("--sensor-id", default="sen4")
    parser.add_argument("--rate", type=float, default=2.0)
    parser.add_argument("--duration", type=float, default=30.0)
    parser.add_argument("--deadline-ms", type=float, default=1000.0)
    parser.add_argument("--timeout-ms", type=float, default=1500.0)
    parser.add_argument("--max-retries", type=int, default=1)
    args = parser.parse_args()
    if args.rate <= 0 or args.duration <= 0 or args.deadline_ms <= 0 or args.timeout_ms <= 0:
        parser.error("rate, duration, deadline and timeout must be positive")

    endpoint = args.gateway_url if args.gateway_url.endswith("/telemetry") else args.gateway_url.rstrip("/") + "/telemetry"
    args.out.parent.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    count = max(1, int(args.rate * args.duration))
    interval = 1.0 / args.rate
    workload_started = time.monotonic()
    with args.out.open("a", encoding="utf-8") as ledger:
        for sequence in range(1, count + 1):
            scheduled = workload_started + (sequence - 1) * interval
            delay = scheduled - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            request_id = uuid.uuid4().hex
            logical_started = time.monotonic()
            for attempt in range(1, args.max_retries + 2):
                payload = {
                    "request_id": request_id,
                    "benign_probe": True,
                    "sensor_id": args.sensor_id,
                    "sequence": sequence,
                    "value": float(sequence),
                    "payload_type": "evaluation_benign_workload",
                    "sensor_sent_at": utc_now(),
                    "evaluation_identity": {
                        "run_id": args.run_id,
                        "condition_id": args.condition_id,
                        "trial_id": args.trial_id,
                        "episode_id": args.episode_id,
                    },
                }
                status, response, error = request_json(endpoint, payload=payload, timeout=args.timeout_ms / 1000.0)
                deadline = logical_started + args.timeout_ms / 1000.0
                confirmed = False
                while time.monotonic() < deadline and status in {200, 201, 202}:
                    if cloud_has_request(args.cloud_db_url, args.sensor_id, request_id, timeout=0.5):
                        confirmed = True
                        break
                    time.sleep(0.05)
                latency_ms = (time.monotonic() - logical_started) * 1000.0
                row = {
                    "schema_version": LEDGER_SCHEMA_VERSION,
                    "run_id": args.run_id,
                    "condition_id": args.condition_id,
                    "trial_id": args.trial_id,
                    "episode_id": args.episode_id,
                    "request_id": request_id,
                    "attempt": attempt,
                    "offered_at": payload["sensor_sent_at"],
                    "observed_at": utc_now(),
                    "response_received": confirmed,
                    "response_correct": confirmed,
                    "latency_ms": latency_ms,
                    "deadline_ms": args.deadline_ms,
                    "workload_window_seconds": args.duration,
                    "status": "completed" if confirmed else ("timed_out" if status == 0 or latency_ms >= args.timeout_ms else "failed"),
                    "gateway_http_status": status,
                    "gateway_response": response,
                    "service_error": error,
                }
                ledger.write(json.dumps(row, sort_keys=True) + "\n")
                ledger.flush()
                records.append(row)
                if confirmed:
                    break

    summary = aggregate_request_ledger(records, deadline_ms=args.deadline_ms, window_seconds=args.duration)
    summary_path = args.out.with_suffix(".summary.json")
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps({"ledger": str(args.out), "summary": str(summary_path), **{k: summary[k] for k in ("offered", "correct", "deadline_met", "timed_out", "failed")}}, indent=2))
    return 0 if summary["offered"] and summary["completed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
