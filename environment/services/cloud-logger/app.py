import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mtd_common import (
    env,
    env_float,
    env_int,
    now_iso,
    post_json,
    read_json,
    route_path,
    route_query,
    send_json,
)


LOG_PATH = env("LOG_PATH", "/data/experiment-events.jsonl")
QUARANTINE_PATH = env("QUARANTINE_PATH", "/data/quarantined-events.jsonl")
METRICS_URL = env("METRICS_URL")
HTTP_TIMEOUT_SECONDS = env_float("HTTP_TIMEOUT_SECONDS", 2.0)
PORT = env_int("PORT", 8000)

state_lock = threading.Lock()
state = {"events_total": 0, "attack_events_total": 0, "defense_events_total": 0, "quarantined_events_total": 0}
seen_event_ids = set()
os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)


def validate_v3_event(event):
    if event.get("schema_version") != "llm-mtd-event-v3":
        return []  # legacy is retained but cannot be v3 evidence
    required = (
        "event_id", "run_id", "trial_id", "episode_id", "condition_id",
        "stage_id", "correlation_id", "operation_id", "capability_id",
        "target_id", "observation_phase", "occurred_at", "observed_at",
    )
    reasons = [f"missing_{key}" for key in required if not str(event.get(key) or "").strip()]
    event_id = str(event.get("event_id") or "")
    if event_id and event_id in seen_event_ids:
        reasons.append("duplicate_event_id")
    return reasons


def append_event(event):
    event.setdefault("timestamp", now_iso())
    with state_lock:
        reasons = validate_v3_event(event)
        if reasons:
            quarantined = {"quarantined_at": now_iso(), "reasons": sorted(set(reasons)), "event": event}
            with open(QUARANTINE_PATH, "a", encoding="utf-8") as quarantine_file:
                quarantine_file.write(json.dumps(quarantined, sort_keys=True) + "\n")
            state["quarantined_events_total"] += 1
            return {"accepted": False, **quarantined}
        if event.get("schema_version") == "llm-mtd-event-v3":
            seen_event_ids.add(str(event.get("event_id")))
        with open(LOG_PATH, "a", encoding="utf-8") as log_file:
            log_file.write(json.dumps(event, sort_keys=True) + "\n")
        state["events_total"] += 1
        if is_attack_event(event):
            state["attack_events_total"] += 1
        if is_defense_event(event):
            state["defense_events_total"] += 1
    return {"accepted": True, "event": event}


def is_attack_event(event):
    return str(event.get("event_type", "")).startswith("attack_")


def is_defense_event(event):
    return str(event.get("event_type", "")) == "defense_result"


def is_experiment_event(event):
    return is_attack_event(event) or is_defense_event(event)


def report_experiment_event(event):
    if not METRICS_URL or not is_experiment_event(event):
        return
    post_json(METRICS_URL, event, timeout=HTTP_TIMEOUT_SECONDS)


MAX_TAIL_EVENTS = env_int("MAX_TAIL_EVENTS", 5000)
TAIL_BLOCK_BYTES = 64 * 1024


def _tail_lines(path, limit):
    """Last ``limit`` lines of ``path`` read backwards from the end.

    The event log grows for the whole life of the testbed and /events is
    polled every 0.5 s during each stage.  Reading the whole file per request
    (readlines) made memory grow with uptime until the container hit its
    mem_limit and was OOM-killed after ~12 h; this reads only the tail."""
    limit = max(0, min(int(limit), MAX_TAIL_EVENTS))
    if limit == 0 or not os.path.exists(path):
        return []
    with open(path, "rb") as handle:
        handle.seek(0, os.SEEK_END)
        position = handle.tell()
        data = b""
        while position > 0 and data.count(b"\n") <= limit:
            step = min(TAIL_BLOCK_BYTES, position)
            position -= step
            handle.seek(position)
            data = handle.read(step) + data
    lines = data.splitlines()
    if position > 0 and lines:
        lines = lines[1:]  # first line may be cut in the middle
    return [line.decode("utf-8", "replace") for line in lines[-limit:] if line.strip()]


def _parse(lines):
    events = []
    for line in lines:
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


def tail_events(limit):
    return _parse(_tail_lines(LOG_PATH, limit))


def tail_quarantine(limit):
    return _parse(_tail_lines(QUARANTINE_PATH, limit))


class LoggerHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        path = route_path(self)

        if path == "/health":
            with state_lock:
                payload = {
                    "service": "cloud-logger",
                    "log_path": LOG_PATH,
                    "metrics_url": METRICS_URL,
                    **state,
                }
            send_json(self, 200, payload)
            return

        if path == "/events":
            query = route_query(self)
            limit = int(query.get("limit", ["50"])[0])
            send_json(self, 200, {"events": tail_events(limit)})
            return

        if path == "/quarantine":
            query = route_query(self)
            limit = int(query.get("limit", ["50"])[0])
            send_json(self, 200, {"events": tail_quarantine(limit)})
            return

        send_json(self, 404, {"error": "not found"})

    def do_POST(self):
        path = route_path(self)
        if path not in ("/log", "/attack/event", "/experiment/event"):
            send_json(self, 404, {"error": "not found"})
            return

        event = read_json(self)
        if path == "/attack/event":
            event.setdefault("event_type", "attack_event")
        if path == "/experiment/event":
            event.setdefault("event_type", "experiment_event")
        result = append_event(event)
        if result["accepted"]:
            report_experiment_event(event)
            send_json(self, 202, {"status": "logged", "event_id": event.get("event_id", "")})
        else:
            send_json(self, 422, {"status": "quarantined", "reasons": result["reasons"]})


def main():
    print(f"cloud-logger starting log_path={LOG_PATH} port={PORT}", flush=True)
    server = ThreadingHTTPServer(("0.0.0.0", PORT), LoggerHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
