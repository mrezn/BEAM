#!/usr/bin/env bash
# Verify that the services required for a full LLM-MTD evaluation are ready.

set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

TIMEOUT_SECONDS="${STACK_HEALTH_TIMEOUT_SECONDS:-5}"
OLLAMA_INFERENCE_TIMEOUT_SECONDS="${OLLAMA_INFERENCE_HEALTH_TIMEOUT_SECONDS:-180}"
OLLAMA_URL="${OLLAMA_BASE_URL:-http://127.0.0.1:11435}"
OLLAMA_MODEL="${LLM_MODEL_NAME:-gemma4:e4b}"
CALDERA_URL="${CALDERA_BASE_URL:-http://127.0.0.1:8888}"
RYU_STATUS_URL="${LLM_MTD_EVAL_RYU_STATUS_URL:-http://127.0.0.1:8080/mtd/status}"
RYU_METRICS_URL="${LLM_MTD_EVAL_RYU_METRICS_URL:-http://127.0.0.1:8080/mtd/metrics}"
CORE_URL="${DEFENDER_CORE_URL:-${LLM_MTD_EVAL_CORE_URL:-http://127.0.0.1:8088/core}}"
DASHBOARD_URL="${DASHBOARD_HEALTH_URL:-http://127.0.0.1:${DASHBOARD_PORT:-8088}/}"
DISPATCH_URL="${STRATEGY_ATTACKER_DISPATCH_URL:-http://127.0.0.1:9000/caldera/dispatch}"
BRIDGE_BASE_URL="${DISPATCH_URL%/caldera/dispatch}"
BRIDGE_HEALTH_URL="${CALDERA_BRIDGE_HEALTH_URL:-${BRIDGE_BASE_URL}/health}"
REQUIRED_AGENTS="${REQUIRED_CALDERA_AGENTS:-sen4 sen6 edge2_gw}"
MAX_AGENT_SLEEP_SECONDS="${CALDERA_AGENT_MAX_SLEEP_SECONDS:-5}"
REQUIRED_CONTAINERS="${REQUIRED_TOPOLOGY_CONTAINERS:-mn.sen4 mn.sen6 mn.edge2_gw mn.edge3_gw mn.cloud_db mn.cloud_logger mn.cloud_policy}"

PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf '  [OK]   %-18s %s\n' "$1" "$2"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  printf '  [FAIL] %-18s %s\n' "$1" "$2"
}

warn() {
  WARN_COUNT=$((WARN_COUNT + 1))
  printf '  [WARN] %-18s %s\n' "$1" "$2"
}

fetch_url() {
  local url="$1"
  shift
  curl -fsS --max-time "$TIMEOUT_SECONDS" "$@" "$url" 2>/dev/null
}

check_json_endpoint() {
  local label="$1"
  local url="$2"
  local body
  if ! body="$(fetch_url "$url")"; then
    fail "$label" "unreachable: $url"
    return
  fi
  if ! printf '%s' "$body" | python3 -c 'import json,sys; json.load(sys.stdin)' 2>/dev/null; then
    fail "$label" "returned non-JSON data: $url"
    return
  fi
  pass "$label" "$url"
}

check_text_endpoint() {
  local label="$1"
  local url="$2"
  local expected="$3"
  local body
  if ! body="$(fetch_url "$url")"; then
    fail "$label" "unreachable: $url"
    return
  fi
  if ! printf '%s\n' "$body" | grep -Fq "$expected"; then
    fail "$label" "response is missing expected metric: $expected"
    return
  fi
  pass "$label" "$url"
}

printf 'LLM-MTD full-stack health check\n'
printf 'Repository: %s\n\n' "$ROOT_DIR"

# LLM backend.  LLM_HEALTH_BACKEND=claude checks the Claude Code CLI and its
# OAuth token (journal campaign); the default keeps the original Ollama check.
if [ "${LLM_HEALTH_BACKEND:-ollama}" = "claude" ]; then
  if ! command -v "${CLAUDE_CLI_PATH:-claude}" >/dev/null 2>&1; then
    fail "Claude CLI" "'claude' not on PATH in this shell (conda env: ${CONDA_DEFAULT_ENV:-none}); add \$(npm prefix -g)/bin to PATH or set CLAUDE_CLI_PATH"
  elif [ -z "${CLAUDE_CODE_OAUTH_TOKEN:-}" ]; then
    fail "Claude CLI" "CLAUDE_CODE_OAUTH_TOKEN is not set in this shell; run: source ~/.llm_mtd_claude.env"
  elif CLAUDE_STATUS="$(env -u ANTHROPIC_API_KEY "${CLAUDE_CLI_PATH:-claude}" auth status 2>/dev/null)"; then
    CLAUDE_METHOD="$(printf '%s' "$CLAUDE_STATUS" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("authMethod",""))' 2>/dev/null)"
    if [ "$CLAUDE_METHOD" = "oauth_token" ]; then
      pass "Claude CLI" "authMethod=oauth_token"
    else
      fail "Claude CLI" "authMethod=${CLAUDE_METHOD:-unknown}; export CLAUDE_CODE_OAUTH_TOKEN (claude setup-token)"
    fi
  else
    fail "Claude CLI" "claude auth status failed (is Claude Code installed and on PATH?)"
  fi
else
# Ollama and the exact model required by both LLM evaluation arms.
OLLAMA_BODY=""
if OLLAMA_BODY="$(fetch_url "${OLLAMA_URL%/}/api/tags")"; then
  MODEL_RESULT="$(printf '%s' "$OLLAMA_BODY" | python3 -c '
import json, sys
required = sys.argv[1]
try:
    payload = json.load(sys.stdin)
except Exception as error:
    print(f"invalid JSON: {error}")
    raise SystemExit(2)
names = sorted({str(item.get("name") or item.get("model") or "") for item in payload.get("models", [])})
if required not in names:
    print(f"model {required!r} missing; installed: {names}")
    raise SystemExit(1)
print(f"{required} installed ({len(names)} model(s) available)")
' "$OLLAMA_MODEL" 2>&1)"
  MODEL_STATUS=$?
  if [ "$MODEL_STATUS" -eq 0 ]; then
    pass "Ollama/model" "${OLLAMA_URL%/}; $MODEL_RESULT"
    INFERENCE_BODY=""
    if INFERENCE_BODY="$(curl -fsS --max-time "$OLLAMA_INFERENCE_TIMEOUT_SECONDS" \
      -H 'Content-Type: application/json' \
      --data-binary "{\"model\":\"${OLLAMA_MODEL}\",\"prompt\":\"Reply with READY.\",\"stream\":false,\"options\":{\"temperature\":0,\"num_predict\":16},\"keep_alive\":\"30m\"}" \
      "${OLLAMA_URL%/}/api/generate" 2>/dev/null)"; then
      INFERENCE_RESULT="$(printf '%s' "$INFERENCE_BODY" | python3 -c '
import json, sys
try:
    payload = json.load(sys.stdin)
except Exception as error:
    print(f"invalid JSON: {error}")
    raise SystemExit(2)
response = payload.get("response")
if payload.get("done") is not True or not isinstance(response, str) or not response.strip():
    print(f"generation was incomplete or empty: done={payload.get('done')!r}")
    raise SystemExit(1)
print(f"generation completed ({len(response)} response characters)")
' 2>&1)"
      INFERENCE_STATUS=$?
      if [ "$INFERENCE_STATUS" -eq 0 ]; then
        pass "Ollama inference" "$INFERENCE_RESULT"
      else
        fail "Ollama inference" "$INFERENCE_RESULT"
      fi
    else
      fail "Ollama inference" "generation failed or exceeded ${OLLAMA_INFERENCE_TIMEOUT_SECONDS}s"
    fi
  else
    fail "Ollama/model" "$MODEL_RESULT"
  fi
else
  fail "Ollama/model" "unreachable: ${OLLAMA_URL%/}/api/tags"
fi
fi

# Controller, dispatch bridge, and dashboard data plane.
check_json_endpoint "Ryu status" "$RYU_STATUS_URL"
check_text_endpoint "Ryu metrics" "$RYU_METRICS_URL" "ryu_controller_actions_total"
check_json_endpoint "Dispatch bridge" "$BRIDGE_HEALTH_URL"
# The bridge must have been started with .env loaded: without Caldera
# credentials every dispatch fails (HTTP 400 "adversary_not_found").
if BRIDGE_JSON="$(fetch_url "$BRIDGE_HEALTH_URL")"; then
  if BRIDGE_CREDS="$(printf '%s' "$BRIDGE_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
ok = d.get("api_key_configured") or d.get("username_configured")
print("ok" if ok else "missing")' 2>/dev/null)" && [ "$BRIDGE_CREDS" = "ok" ]; then
    pass "Bridge creds" "Caldera credentials loaded"
  else
    fail "Bridge creds" "bridge runs WITHOUT Caldera credentials; restart it with .env loaded (set -a; source .env; set +a)"
  fi
fi
check_json_endpoint "Dashboard core" "$CORE_URL"
if curl -fsS --max-time "$TIMEOUT_SECONDS" "$DASHBOARD_URL" >/dev/null 2>&1; then
  pass "Dashboard UI" "$DASHBOARD_URL"
else
  fail "Dashboard UI" "unreachable: $DASHBOARD_URL"
fi

# Caldera authentication, alive agents, and synchronized project adversaries.
if [ -z "${CALDERA_API_KEY:-}" ]; then
  fail "Caldera" "CALDERA_API_KEY is unset"
else
  CALDERA_AGENTS=""
  if CALDERA_AGENTS="$(fetch_url "${CALDERA_URL%/}/api/v2/agents" -H "KEY: $CALDERA_API_KEY")"; then
    AGENT_RESULT="$(printf '%s' "$CALDERA_AGENTS" | python3 -c '
import json, sys
required = sys.argv[1].split()
max_sleep = int(sys.argv[2])
try:
    agents = json.load(sys.stdin)
except Exception as error:
    print(f"invalid JSON: {error}")
    raise SystemExit(2)
if not isinstance(agents, list):
    print("agents endpoint did not return a list")
    raise SystemExit(2)
alive = sorted({str(agent.get("host", "")) for agent in agents if agent.get("status") == "alive"})
trusted = sorted({
    str(agent.get("host", ""))
    for agent in agents
    if agent.get("status") == "alive" and agent.get("trusted") is True
})
missing = [host for host in required if host not in alive]
untrusted = [host for host in required if host in alive and host not in trusted]
slow = sorted({
    str(agent.get("host", ""))
    for agent in agents
    if agent.get("status") == "alive"
    and str(agent.get("host", "")) in required
    and int(agent.get("sleep_max") or 999999) > max_sleep
})
if missing or untrusted or slow:
    print(f"alive={alive}; trusted={trusted}; missing required={missing}; untrusted required={untrusted}; slow required={slow}; max sleep={max_sleep}s")
    raise SystemExit(1)
joined_required = ", ".join(required)
print(f"authenticated; required agents alive, trusted, and sleep_max <= {max_sleep}s: {joined_required}")
' "$REQUIRED_AGENTS" "$MAX_AGENT_SLEEP_SECONDS" 2>&1)"
    AGENT_STATUS=$?
    if [ "$AGENT_STATUS" -eq 0 ]; then
      pass "Caldera agents" "$AGENT_RESULT"
    else
      fail "Caldera agents" "$AGENT_RESULT"
    fi

    CALDERA_ADVERSARIES=""
    if CALDERA_ADVERSARIES="$(fetch_url "${CALDERA_URL%/}/api/v2/adversaries" -H "KEY: $CALDERA_API_KEY")"; then
      ADVERSARY_RESULT="$(printf '%s' "$CALDERA_ADVERSARIES" | python3 -c '
import json, pathlib, sys, yaml
root = pathlib.Path(sys.argv[1])
try:
    records = json.load(sys.stdin)
except Exception as error:
    print(f"invalid JSON: {error}")
    raise SystemExit(2)
available = {
    str(item.get("adversary_id")): item
    for item in records
    if isinstance(item, dict) and item.get("adversary_id")
}
required = []
for path in sorted((root / "attacker/adversaries").glob("*.yml")):
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    required.append((path.name, str(data.get("id", ""))))
missing = [name for name, identifier in required if identifier not in available]
empty = [name for name, identifier in required if identifier in available and not available[identifier].get("atomic_ordering")]
if missing or empty:
    print(f"missing={missing}; empty={empty}; run scripts/sync_caldera_resources.py")
    raise SystemExit(1)
print(f"{len(required)} project adversaries synchronized")
' "$ROOT_DIR" 2>&1)"
      ADVERSARY_STATUS=$?
      if [ "$ADVERSARY_STATUS" -eq 0 ]; then
        pass "Caldera content" "$ADVERSARY_RESULT"
      else
        fail "Caldera content" "$ADVERSARY_RESULT"
      fi
    else
      fail "Caldera content" "cannot query /api/v2/adversaries"
    fi
  else
    fail "Caldera" "authentication or connection failed: ${CALDERA_URL%/}/api/v2/agents"
  fi
fi

# Relevant Containernet nodes and health endpoints for the two host-mapped services.
DOCKER_COMMAND=()
if docker ps >/dev/null 2>&1; then
  DOCKER_COMMAND=(docker)
elif sudo -n docker ps >/dev/null 2>&1; then
  DOCKER_COMMAND=(sudo -n docker)
else
  fail "Topology" "Docker is unavailable or requires interactive sudo"
fi

if [ "${#DOCKER_COMMAND[@]}" -gt 0 ]; then
  RUNNING_CONTAINERS="$("${DOCKER_COMMAND[@]}" ps --format '{{.Names}}')"
  MISSING_CONTAINERS=""
  for container in $REQUIRED_CONTAINERS; do
    if ! printf '%s\n' "$RUNNING_CONTAINERS" | grep -Fxq "$container"; then
      MISSING_CONTAINERS="${MISSING_CONTAINERS} ${container}"
    fi
  done
  if [ -z "$MISSING_CONTAINERS" ]; then
    TOPOLOGY_COUNT="$(printf '%s\n' "$RUNNING_CONTAINERS" | grep -c '^mn\.' || true)"
    pass "Topology" "$TOPOLOGY_COUNT mn.* containers running; required nodes present"
  else
    fail "Topology" "missing containers:${MISSING_CONTAINERS}"
  fi

  for service in mn.cloud_logger mn.cloud_policy; do
    SERVICE_PORT="$("${DOCKER_COMMAND[@]}" port "$service" 8000/tcp 2>/dev/null | head -1 | awk -F: '{print $NF}')"
    if [ -z "$SERVICE_PORT" ]; then
      fail "$service" "no host port mapping for 8000/tcp"
    elif curl -fsS --max-time "$TIMEOUT_SECONDS" "http://127.0.0.1:${SERVICE_PORT}/health" >/dev/null 2>&1; then
      pass "$service" "http://127.0.0.1:${SERVICE_PORT}/health"
    else
      fail "$service" "health endpoint failed on host port $SERVICE_PORT"
    fi
  done
fi

printf '\nSummary: %d passed, %d failed, %d warnings\n' "$PASS_COUNT" "$FAIL_COUNT" "$WARN_COUNT"
if [ "$FAIL_COUNT" -gt 0 ]; then
  printf 'Stack is not ready for a full evaluation.\n' >&2
  exit 1
fi

printf 'Stack is ready for a full evaluation.\n'
