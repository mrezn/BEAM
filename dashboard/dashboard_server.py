"""Serve Dashboard.html and proxy the live metrics endpoints.

Run from the project root:

    python3 dashboard_server.py

If the host cannot reach the Containernet cloud_metrics IP directly, run with
Docker access so the fallback can execute inside mn.cloud_metrics:

    sudo -E python3 dashboard_server.py
"""

import argparse
import errno
import json
import os
import socket
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = ROOT.parent
DASHBOARD_FILE = ROOT / "Dashboard.html"
OUTPUT_ROOT = Path(os.environ.get("DASHBOARD_OUTPUT_ROOT", str(PROJECT_ROOT / "outputs")))

LISTEN_HOST = os.environ.get("DASHBOARD_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("DASHBOARD_PORT", "8088"))
CONFIGURED_CLOUD_METRICS_URL = os.environ.get("DASHBOARD_CLOUD_METRICS_URL", "").strip().rstrip("/")
DEFAULT_CLOUD_METRICS_URL = os.environ.get(
    "DASHBOARD_DEFAULT_CLOUD_METRICS_URL",
    "http://10.0.10.12:8000",
).rstrip("/")
DASHBOARD_DISCOVERY_PORT_START = int(os.environ.get("DASHBOARD_DISCOVERY_PORT_START", "32790"))
DASHBOARD_DISCOVERY_PORT_END = int(os.environ.get("DASHBOARD_DISCOVERY_PORT_END", "32999"))
RYU_URL = os.environ.get("DASHBOARD_RYU_URL", "http://127.0.0.1:8080").rstrip("/")
DOCKER_FALLBACK = os.environ.get("DASHBOARD_DOCKER_FALLBACK", "1") != "0"
CLOUD_METRICS_CONTAINER = os.environ.get(
    "DASHBOARD_CLOUD_METRICS_CONTAINER",
    "mn.cloud_metrics",
)
DISCOVERED_CLOUD_METRICS_URL = ""


def fetch_http(url, timeout=3):
    request = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return (
            response.status,
            response.headers.get("Content-Type", "application/octet-stream"),
            response.read(),
        )


def parse_json_bytes(body):
    try:
        return json.loads(body.decode("utf-8"))
    except Exception:
        return {}


def read_jsonl_tail(path, limit=30):
    if not path.exists():
        return []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except Exception:
        return []
    rows = []
    for line in lines[-limit:]:
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except Exception:
            continue
    return rows


def discover_latest_run_dir(output_root=None):
    """Return the most recently updated isolated run that contains stage data."""
    configured = os.environ.get("DASHBOARD_RUN_DIR", "").strip()
    if configured:
        return Path(configured).expanduser().resolve()

    runs_root = Path(output_root or OUTPUT_ROOT) / "runs"
    if not runs_root.is_dir():
        return None
    candidates = []
    for run_dir in runs_root.iterdir():
        stage_history = run_dir / "raw" / "live_stage_history.jsonl"
        if run_dir.is_dir() and (run_dir / "manifest.json").is_file() and stage_history.is_file():
            try:
                modified_at = stage_history.stat().st_mtime_ns
            except OSError:
                continue
            candidates.append((modified_at, run_dir.name, run_dir.resolve()))
    return max(candidates)[2] if candidates else None


def dashboard_data_sources(project_root=None, output_root=None):
    """Resolve dashboard files on every request so a server restart is not needed for a new run."""
    project_root = Path(project_root or PROJECT_ROOT)
    output_root = Path(output_root or OUTPUT_ROOT)
    active_run_dir = discover_latest_run_dir(output_root)
    isolated_raw = active_run_dir / "raw" if active_run_dir is not None else None

    def resolve(env_name, legacy_path, isolated_name=None):
        configured = os.environ.get(env_name, "").strip()
        if configured:
            return Path(configured).expanduser().resolve()
        if isolated_raw is not None and isolated_name:
            return isolated_raw / isolated_name
        return legacy_path

    game_dir = project_root / "game"
    legacy_raw = output_root / "raw"
    return {
        "run_dir": active_run_dir,
        "decision_trace": resolve(
            "DASHBOARD_DECISION_TRACE_FILE", game_dir / "decision_trace.jsonl"
        ),
        "stage_history": resolve(
            "DASHBOARD_STAGE_HISTORY_FILE", game_dir / "stage_history.jsonl"
        ),
        "eval_decision_trace": resolve(
            "DASHBOARD_EVAL_DECISION_TRACE_FILE",
            legacy_raw / "live_decision_trace.jsonl",
            "live_decision_trace.jsonl",
        ),
        "eval_stage_history": resolve(
            "DASHBOARD_EVAL_STAGE_HISTORY_FILE",
            legacy_raw / "live_stage_history.jsonl",
            "live_stage_history.jsonl",
        ),
        "eval_summary": resolve(
            "DASHBOARD_EVAL_SUMMARY_FILE",
            legacy_raw / "stage_summaries.jsonl",
            "stage_summaries.jsonl",
        ),
    }


def infer_stage_scenario_id(row):
    if not isinstance(row, dict):
        return ""
    candidates = [
        row.get("scenario_id"),
        (row.get("state_summary") or {}).get("scenario_id"),
        (row.get("next_state") or {}).get("scenario_id"),
        (row.get("previous_state") or {}).get("scenario_id"),
        ((row.get("selection") or {}).get("attacker") or {}).get("scenario_id"),
        ((row.get("selection") or {}).get("defender") or {}).get("scenario_id"),
    ]
    for candidate in candidates:
        normalized = str(candidate or "").strip()
        if normalized and normalized != "None":
            return normalized
    return ""


def normalize_stage_history_row(row):
    if not isinstance(row, dict):
        return {}

    normalized = dict(row)
    game = normalized.get("game") if isinstance(normalized.get("game"), dict) else {}
    game = dict(game)
    population_before = normalized.get("population_before") if isinstance(normalized.get("population_before"), dict) else {}
    population_after = normalized.get("population_after") if isinstance(normalized.get("population_after"), dict) else {}

    if "attacker_population" not in game and isinstance(population_after.get("attacker"), dict):
        game["attacker_population"] = population_after["attacker"]
    if "defender_population" not in game and isinstance(population_after.get("defender"), dict):
        game["defender_population"] = population_after["defender"]
    if "attacker_population_before" not in game and isinstance(population_before.get("attacker"), dict):
        game["attacker_population_before"] = population_before["attacker"]
    if "defender_population_before" not in game and isinstance(population_before.get("defender"), dict):
        game["defender_population_before"] = population_before["defender"]

    normalized["game"] = game
    normalized["scenario_id"] = infer_stage_scenario_id(normalized)

    selection = normalized.get("selection") if isinstance(normalized.get("selection"), dict) else {}
    selection = dict(selection)
    if normalized.get("attacker_strategy_id") and not isinstance(selection.get("attacker"), dict):
        selection["attacker"] = {"id": normalized["attacker_strategy_id"]}
    if normalized.get("defender_strategy_id") and not isinstance(selection.get("defender"), dict):
        selection["defender"] = {"id": normalized["defender_strategy_id"]}
    if selection:
        normalized["selection"] = selection

    execution = normalized.get("execution") if isinstance(normalized.get("execution"), dict) else {}
    if execution and not isinstance(execution.get("attacker"), dict) and execution.get("attacker_status"):
        execution = dict(execution)
        execution["attacker"] = {"status": execution["attacker_status"]}
    if execution and not isinstance(execution.get("defender"), dict) and execution.get("defender_status"):
        execution = dict(execution)
        execution["defender"] = {
            "status": execution["defender_status"],
            "action": execution.get("defender_action", ""),
            "target": execution.get("defender_target", ""),
        }
    if execution:
        normalized["execution"] = execution

    stage_summary = normalized.get("stage_summary")
    if not isinstance(stage_summary, dict):
        stage_summary = {}
    else:
        stage_summary = dict(stage_summary)
    if not stage_summary.get("summary_text") and normalized.get("summary_text"):
        stage_summary["summary_text"] = normalized.get("summary_text")
    for key in ("security_outcome", "qos_delta", "controller_delta", "stage_validation"):
        if key not in stage_summary and isinstance(normalized.get(key), dict):
            stage_summary[key] = normalized[key]
    if stage_summary:
        normalized["stage_summary"] = stage_summary
    return normalized


def send_json(handler, payload, status=200):
    body = json.dumps(payload).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def is_cloud_metrics_response(body):
    parsed = parse_json_bytes(body)
    return isinstance(parsed, dict) and parsed.get("service") == "cloud-metrics"


def core_response_looks_valid(body):
    parsed = parse_json_bytes(body)
    return isinstance(parsed, dict) and "attack_events" in parsed and "message_loss_counters" in parsed


def local_port_open(port, timeout=0.1):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def candidate_cloud_metrics_urls():
    yielded = set()
    for candidate in (DISCOVERED_CLOUD_METRICS_URL, CONFIGURED_CLOUD_METRICS_URL):
        if candidate and candidate not in yielded:
            yielded.add(candidate)
            yield candidate
    for port in range(DASHBOARD_DISCOVERY_PORT_START, DASHBOARD_DISCOVERY_PORT_END + 1):
        if not local_port_open(port):
            continue
        candidate = f"http://127.0.0.1:{port}"
        if candidate in yielded:
            continue
        yielded.add(candidate)
        yield candidate
    if DEFAULT_CLOUD_METRICS_URL and DEFAULT_CLOUD_METRICS_URL not in yielded:
        yield DEFAULT_CLOUD_METRICS_URL


def discover_cloud_metrics_url(force_refresh=False):
    global DISCOVERED_CLOUD_METRICS_URL
    if DISCOVERED_CLOUD_METRICS_URL and not force_refresh:
        return DISCOVERED_CLOUD_METRICS_URL

    for base_url in candidate_cloud_metrics_urls():
        try:
            status, _, body = fetch_http(f"{base_url}/health", timeout=0.5)
            if status == 200 and is_cloud_metrics_response(body):
                DISCOVERED_CLOUD_METRICS_URL = base_url.rstrip("/")
                return DISCOVERED_CLOUD_METRICS_URL
        except Exception:
            pass

        try:
            status, _, body = fetch_http(f"{base_url}/core", timeout=0.5)
            if status == 200 and core_response_looks_valid(body):
                DISCOVERED_CLOUD_METRICS_URL = base_url.rstrip("/")
                return DISCOVERED_CLOUD_METRICS_URL
        except Exception:
            pass

    DISCOVERED_CLOUD_METRICS_URL = (CONFIGURED_CLOUD_METRICS_URL or DEFAULT_CLOUD_METRICS_URL).rstrip("/")
    return DISCOVERED_CLOUD_METRICS_URL


def fetch_from_cloud_metrics_container(path):
    if not DOCKER_FALLBACK:
        raise RuntimeError("Docker fallback disabled")

    container_url = f"http://127.0.0.1:8000{path}"
    python_code = (
        "import sys, urllib.request\n"
        "with urllib.request.urlopen(sys.argv[1], timeout=3) as r:\n"
        "    sys.stdout.buffer.write(r.read())\n"
    )
    commands = [
        ["docker", "exec", CLOUD_METRICS_CONTAINER, "python3", "-c", python_code, container_url],
        ["docker", "exec", CLOUD_METRICS_CONTAINER, "python", "-c", python_code, container_url],
        ["docker", "exec", CLOUD_METRICS_CONTAINER, "curl", "-fsS", container_url],
        ["docker", "exec", CLOUD_METRICS_CONTAINER, "wget", "-qO-", container_url],
    ]

    errors = []
    for command in commands:
        try:
            result = subprocess.run(
                command,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=6,
            )
        except Exception as error:
            errors.append(f"{command[3]} failed to start: {error}")
            continue

        if result.returncode == 0:
            content_type = (
                "application/json"
                if path in ("/core", "/experiment/summary")
                else "text/plain"
            )
            return 200, content_type, result.stdout

        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        stdout = result.stdout.decode("utf-8", errors="replace").strip()
        detail = stderr or stdout or f"exit code {result.returncode}"
        errors.append(f"{command[3]}: {detail}")

    raise RuntimeError(
        f"Docker fallback could not query {CLOUD_METRICS_CONTAINER}. "
        "Run this server with Docker access, for example `sudo -E python3 dashboard_server.py`, "
        "or set DASHBOARD_CLOUD_METRICS_URL to a host-reachable cloud_metrics URL. "
        f"Attempts: {' | '.join(errors)}"
    )


class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("%s - - [%s] %s\n" % (self.address_string(), self.log_date_time_string(), fmt % args))

    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        sources = dashboard_data_sources()

        if path in ("", "/", "/Dashboard.html"):
            self.send_file(DASHBOARD_FILE, "text/html; charset=utf-8")
            return

        if path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return

        if path in ("/core", "/experiment/summary", "/metrics"):
            self.proxy_cloud_metrics(path)
            return

        if path.startswith("/mtd/"):
            self.proxy_http(f"{RYU_URL}{path}", "Ryu")
            return

        if path == "/decision-trace":
            source = urllib.parse.parse_qs(parsed.query).get("source", ["both"])[0]
            if source == "eval":
                rows = read_jsonl_tail(sources["eval_decision_trace"], 40)
            elif source == "both":
                rows = read_jsonl_tail(sources["decision_trace"], 20) + read_jsonl_tail(
                    sources["eval_decision_trace"], 40
                )
            else:
                rows = read_jsonl_tail(sources["decision_trace"], 40)
            send_json(self, {
                "rows": rows,
                "source": source,
                "run_dir": str(sources["run_dir"] or ""),
                "live_path": str(sources["decision_trace"]),
                "eval_path": str(sources["eval_decision_trace"]),
            })
            return

        if path == "/stage-history":
            source = urllib.parse.parse_qs(parsed.query).get("source", ["both"])[0]
            if source == "eval":
                raw_rows = read_jsonl_tail(sources["eval_stage_history"], 40)
            elif source == "both":
                raw_rows = read_jsonl_tail(sources["stage_history"], 20) + read_jsonl_tail(
                    sources["eval_stage_history"], 40
                )
            else:
                raw_rows = read_jsonl_tail(sources["stage_history"], 40)
            rows = [normalize_stage_history_row(row) for row in raw_rows]
            send_json(self, {
                "rows": rows,
                "source": source,
                "run_dir": str(sources["run_dir"] or ""),
                "live_path": str(sources["stage_history"]),
                "eval_path": str(sources["eval_stage_history"]),
            })
            return

        if path == "/eval-summary":
            summary_file = sources["eval_summary"]
            rows = [normalize_stage_history_row(row) for row in read_jsonl_tail(summary_file, 40)]
            send_json(self, {
                "rows": rows,
                "exists": summary_file.exists(),
                "run_dir": str(sources["run_dir"] or ""),
                "expected_path": str(summary_file),
                "message": (
                    ""
                    if summary_file.exists()
                    else f"No eval summary file found yet at {summary_file}"
                ),
            })
            return

        if path == "/dashboard-status":
            send_json(self, {
                "run_dir": str(sources["run_dir"] or ""),
                "sources": {
                    name: {
                        "path": str(source_path),
                        "exists": source_path.is_file(),
                    }
                    for name, source_path in sources.items()
                    if name != "run_dir"
                },
            })
            return

        self.send_error(404, "File not found")

    def send_file(self, file_path, content_type):
        if not file_path.exists():
            self.send_error(404, "File not found")
            return

        body = file_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def proxy_cloud_metrics(self, path):
        base_url = discover_cloud_metrics_url()
        target = f"{base_url}{path}"
        try:
            status, content_type, body = fetch_http(target)
        except Exception as direct_error:
            refreshed_url = discover_cloud_metrics_url(force_refresh=True)
            if refreshed_url and refreshed_url != base_url:
                try:
                    status, content_type, body = fetch_http(f"{refreshed_url}{path}")
                    self.send_proxy_response(status, content_type, body)
                    return
                except Exception as refreshed_error:
                    direct_error = f"{direct_error}; rediscovery={refreshed_error}"
            try:
                status, content_type, body = fetch_from_cloud_metrics_container(path)
            except Exception as fallback_error:
                message = (
                    "Could not reach cloud_metrics through "
                    f"{target} or Docker fallback. direct={direct_error}; "
                    f"fallback={fallback_error}"
                )
                self.send_text(502, message)
                return

        self.send_proxy_response(status, content_type, body)

    def proxy_http(self, target, label):
        try:
            status, content_type, body = fetch_http(target)
        except urllib.error.HTTPError as error:
            self.send_proxy_response(
                error.code,
                error.headers.get("Content-Type", "text/plain"),
                error.read(),
            )
            return
        except Exception as error:
            self.send_text(502, f"Could not reach {label} endpoint {target}: {error}")
            return

        self.send_proxy_response(status, content_type, body)

    def send_proxy_response(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_text(self, status, message):
        body = message.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def build_arg_parser():
    parser = argparse.ArgumentParser(description="LLM_MTD dashboard proxy server.")
    parser.add_argument("--host", default=LISTEN_HOST, help="Bind address (env DASHBOARD_HOST).")
    parser.add_argument("--port", type=int, default=LISTEN_PORT, help="Bind port (env DASHBOARD_PORT).")
    parser.add_argument(
        "--auto-port",
        action="store_true",
        help="If the port is busy, bind the next free port instead of exiting.",
    )
    return parser


def _port_holder_hint(port):
    """Best-effort description of whatever already owns the port."""
    for command in (["ss", "-ltnp"], ["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN"]):
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            continue
        matches = [line.strip() for line in completed.stdout.splitlines() if f":{port}" in line]
        if matches:
            return "\n".join(f"  {line}" for line in matches[:4])
    return ""


def serve(host, port, auto_port=False, max_attempts=20):
    """Bind the dashboard, reporting a busy port instead of a raw traceback."""
    for offset in range(max_attempts if auto_port else 1):
        candidate = port + offset
        try:
            return ThreadingHTTPServer((host, candidate), DashboardHandler), candidate
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise
            if auto_port:
                print(f"port {candidate} is in use, trying {candidate + 1}", flush=True)
                continue
            hint = _port_holder_hint(candidate)
            raise SystemExit(
                f"Dashboard port {candidate} on {host} is already in use.\n"
                + (f"Currently held by:\n{hint}\n" if hint else "")
                + "The dashboard is probably still running from an earlier session. Either:\n"
                f"  reuse it        -> open http://127.0.0.1:{candidate}/Dashboard.html\n"
                f"  stop it         -> pkill -f dashboard/dashboard_server.py\n"
                f"  use a free port -> python3 dashboard/dashboard_server.py --port {candidate + 1}\n"
                "                     (or add --auto-port to pick the next free one)"
            ) from error
    raise SystemExit(
        f"No free dashboard port found in {port}-{port + max_attempts - 1} on {host}."
    )


def main(argv=None):
    args = build_arg_parser().parse_args(argv)
    resolved_cloud_metrics_url = discover_cloud_metrics_url(force_refresh=True)
    server, port = serve(args.host, args.port, auto_port=args.auto_port)
    print(
        f"Dashboard server: http://{args.host}:{port}/Dashboard.html\n"
        f"  /core and /metrics -> {resolved_cloud_metrics_url}, Docker fallback={DOCKER_FALLBACK}\n"
        f"  Docker fallback container -> {CLOUD_METRICS_CONTAINER}\n"
        f"  /mtd/* -> {RYU_URL}/mtd/*",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping dashboard server", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
