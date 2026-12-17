#!/usr/bin/env bash
# Journal campaign: multi-step adaptive episodes on the live testbed.
#
# Each (scenario, seed, condition) is one episode of STEPS decisions.  MTD
# actions are cleared only at the start of an episode, so defenses persist and
# the attacker adapts within the episode (attacker/scenarios/adaptive_playbooks.json).
#
# Usage (from the repository root, testbed already up):
#   bash scripts/run_journal_campaign.sh                       # main campaign
#   SEEDS="1 2" STEPS=2 bash scripts/run_journal_campaign.sh   # quick pilot
#   LADDER=1 CONDITIONS="game_llm_belief" bash scripts/run_journal_campaign.sh
#   RESUME_RUN_DIR=evaluation_runs_journal/runs/<id> bash scripts/run_journal_campaign.sh
set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# Caldera settings (CALDERA_API_KEY ...) for the per-stage agent check; the
# values are only exported to child processes, never printed.
if [ -f .env ]; then set -a; source .env; set +a; fi

OUTPUT_ROOT="${OUTPUT_ROOT:-evaluation_runs_journal}"
SCENARIOS="${SCENARIOS:-sen4_edge2_clouddb sen6_edge3_clouddb edge2_gateway_clouddb}"
SEEDS="${SEEDS:-1 2 3 4 5 6 7 8 9 10 11 12}"
STEPS="${STEPS:-4}"
CONDITIONS="${CONDITIONS:-no_defense contextual_rule game_only game_keyword_belief llm_no_game game_plus_llm game_llm_belief}"
LADDER="${LADDER:-0}"                       # 1 adds game_llm_belief_haiku/_opus/_local
INCLUDE_ORACLE="${INCLUDE_ORACLE:-1}"       # diagnostic upper bound (not in primary comparison)
MAIN_MODEL="${MAIN_MODEL:-sonnet}"
SMALL_MODEL="${SMALL_MODEL:-haiku}"                          # game_llm_belief_haiku
LOCAL_MODEL="${LOCAL_MODEL:-gemma4:e4b}"                     # game_llm_belief_local (Ollama)
LOCAL_BASE_URL="${LOCAL_BASE_URL:-http://127.0.0.1:11434}"
EFFORT="${EFFORT:-low}"
EVIDENCE_STYLE="${EVIDENCE_STYLE:-suricata}"
WINDOW="${WINDOW:-30}"
WORKLOAD_RATE="${WORKLOAD_RATE:-2}"
WORKLOAD_DURATION="${WORKLOAD_DURATION:-75}"
SKIP_HEALTH="${SKIP_HEALTH:-0}"
RESUME_RUN_DIR="${RESUME_RUN_DIR:-}"
STRATEGY_SPACE="${STRATEGY_SPACE:-game/strategy_space_journal.json}"   # e.g. game/strategy_space_journal_v3emu.json

# One campaign per testbed: two campaigns at once share the SDN, the attacker
# and the controller and contaminate each other.  The lock is held by this
# shell and every stage it starts; a second launch exits immediately.
LOCK_FILE="${CAMPAIGN_LOCK_FILE:-/tmp/llm_mtd_campaign.lock}"
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  echo "Another campaign is already running on this testbed (lock $LOCK_FILE held)." >&2
  echo "Running: $(pgrep -f 'run_journal_campaign.sh|eval.cli run-stage' | tr '\n' ' ')" >&2
  echo "Stop it first (see DEPLOY_JOURNAL_RUNS.md, 'Stopping and resuming')." >&2
  exit 3
fi

if [ "$LADDER" = "1" ]; then
  CONDITIONS="$CONDITIONS game_llm_belief_haiku game_llm_belief_opus game_llm_belief_local"
fi
if [ "$INCLUDE_ORACLE" = "1" ]; then
  CONDITIONS="$CONDITIONS game_oracle_belief"
fi

echo "== LLM-MTD journal campaign =="
echo "scenarios : $SCENARIOS"
echo "seeds     : $SEEDS"
echo "steps     : $STEPS"
echo "conditions: $CONDITIONS"
echo "strategies: $STRATEGY_SPACE"
echo "LLMs      : main=$MAIN_MODEL small=$SMALL_MODEL local=$LOCAL_MODEL@$LOCAL_BASE_URL"

# 1) Model configs (one YAML per condition, identical trial settings).
python3 tools/make_journal_configs.py \
  --main-model "$MAIN_MODEL" --ladder-small "$SMALL_MODEL" --local-model "$LOCAL_MODEL" --local-base-url "$LOCAL_BASE_URL" \
  --effort "$EFFORT" --evidence-style "$EVIDENCE_STYLE" \
  --observation-window "$WINDOW" >/dev/null || { echo "config generation failed" >&2; exit 2; }

# 2) Preflight: testbed health and Claude authentication (for LLM conditions).
if [ "$SKIP_HEALTH" != "1" ]; then
  # Claude is checked here; an Ollama model (game_llm_belief_local) is checked
  # by the per-condition LLM preflight below (real inference on LOCAL_BASE_URL).
  HEALTH_BACKEND=claude
  LLM_HEALTH_BACKEND="$HEALTH_BACKEND" bash scripts/check_stack_health.sh \
    || { echo "Testbed health check failed (set SKIP_HEALTH=1 to bypass)" >&2; exit 2; }
fi
for CONDITION in $CONDITIONS; do
  python3 - "$CONDITION" <<'PY' || exit 2
import sys, yaml
from defender.decision.llm_client import LLMClient
condition = sys.argv[1]
config = yaml.safe_load(open(f"eval/configs/models/journal/{condition}.yaml"))
llm = config.get("llm") or {}
if llm.get("provider") in {"claude_cli", "anthropic", "ollama"}:
    result = LLMClient(llm).preflight()
    status = "ok" if result["ok"] else "FAILED"
    print(f"LLM preflight [{condition}] {llm.get('provider')}:{llm.get('model_name')} -> {status} {result.get('error','')}")
    sys.exit(0 if result["ok"] else 1)
PY
done

DOCKER=docker
docker ps >/dev/null 2>&1 || DOCKER="sudo docker"
# Container host ports change whenever Containernet recreates a container, so
# they are resolved again before every stage (not once at start-up), and the
# logger/policy services must answer /health.  If they stay down for ~3 min the
# campaign stops instead of burning through the schedule with failed stages.
resolve_ports() {
  local attempt
  for attempt in $(seq 1 18); do
    LOGGER_PORT="$($DOCKER port mn.cloud_logger 8000/tcp 2>/dev/null | head -1 | cut -d: -f2)"
    POLICY_PORT="$($DOCKER port mn.cloud_policy 8000/tcp 2>/dev/null | head -1 | cut -d: -f2)"
    GATEWAY_PORT="$($DOCKER port mn.edge2_gw 8000/tcp 2>/dev/null | head -1 | cut -d: -f2)"
    CLOUD_DB_PORT="$($DOCKER port mn.cloud_db 8000/tcp 2>/dev/null | head -1 | cut -d: -f2)"
    if [ -n "$LOGGER_PORT" ] && [ -n "$POLICY_PORT" ] && [ -n "$GATEWAY_PORT" ] && [ -n "$CLOUD_DB_PORT" ] \
       && curl -sf -m 5 "http://127.0.0.1:${LOGGER_PORT}/health" >/dev/null 2>&1 \
       && curl -sf -m 5 "http://127.0.0.1:${POLICY_PORT}/health" >/dev/null 2>&1; then
      LOGGER_URL="http://127.0.0.1:${LOGGER_PORT}/attack/event"
      POLICY_URL="http://127.0.0.1:${POLICY_PORT}/context"
      GATEWAY_URL="http://127.0.0.1:${GATEWAY_PORT}"
      CLOUD_DB_URL="http://127.0.0.1:${CLOUD_DB_PORT}"
      PORT_SIGNATURE="${LOGGER_PORT}/${POLICY_PORT}/${GATEWAY_PORT}/${CLOUD_DB_PORT}"
      return 0
    fi
    sleep 10
  done
  return 1
}
resolve_ports || { echo "Testbed containers not reachable (ports or /health of cloud_logger/cloud_policy)" >&2; exit 2; }
DISPATCH_URL="${STRATEGY_ATTACKER_DISPATCH_URL:-http://127.0.0.1:9000/caldera/dispatch}"
RYU_ACTION_URL="${DEFENDER_RYU_ACTION_URL:-http://127.0.0.1:8080/mtd/action}"

WORKLOAD_PID=""
cleanup_background_workload() {
  if [ -n "$WORKLOAD_PID" ] && kill -0 "$WORKLOAD_PID" 2>/dev/null; then
    kill "$WORKLOAD_PID" 2>/dev/null || true
    wait "$WORKLOAD_PID" 2>/dev/null || true
  fi
}
trap cleanup_background_workload EXIT
trap 'cleanup_background_workload; echo "campaign stopped by signal" >&2; exit 130' INT TERM

# 3) Run directory and schedule (or resume an interrupted campaign).
if [ -n "$RESUME_RUN_DIR" ]; then
  RUN_DIR="$RESUME_RUN_DIR"
  test -f "$RUN_DIR/schedule.json" || { echo "No schedule in $RUN_DIR" >&2; exit 2; }
  echo "Resuming $RUN_DIR"
else
  RUN_DIR="$(python3 -m eval.cli create-run --model-config eval/configs/models/journal/game_only.yaml --output-root "$OUTPUT_ROOT" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["run_dir"])')"
  python3 tools/generate_trial_schedule.py \
    --study-id "$(basename "$RUN_DIR")" --out "$RUN_DIR/schedule.json" \
    --scenarios $SCENARIOS --seeds $SEEDS --conditions $CONDITIONS \
    --stages-per-episode "$STEPS" \
    --workload-config eval/configs/experiments/repaired_pilot.json \
    --attacker-policy-config attacker/scenarios/adaptive_playbooks.json >/dev/null || exit 2
  cp -r eval/configs/models/journal "$RUN_DIR/configurations/journal_models" 2>/dev/null || true
  cp "$STRATEGY_SPACE" attacker/scenarios/adaptive_playbooks.json eval/configs/evidence/cti_advisories.json "$RUN_DIR/configurations/" 2>/dev/null || true
  cp game/mitigation_profiles/*.json "$RUN_DIR/configurations/" 2>/dev/null || true
fi
mkdir -p "$RUN_DIR/logs"
SCHEDULE_HASH="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["schedule_hash"])' "$RUN_DIR/schedule.json")"
TOTAL_ROWS="$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["rows"]))' "$RUN_DIR/schedule.json")"
echo "run dir   : $RUN_DIR ($TOTAL_ROWS stages)"

# 4) Execute the schedule.  Completed (trial, step) pairs are skipped on resume.
ROW_NUMBER=0
while IFS=$'\t' read -r CONDITION TRIAL EPISODE SCENARIO SEED STAGE_INDEX DONE; do
  ROW_NUMBER=$((ROW_NUMBER + 1))
  if [ "$DONE" = "1" ]; then continue; fi
  printf '[%s/%s] %s step %s (%s)\n' "$ROW_NUMBER" "$TOTAL_ROWS" "$TRIAL" "$STAGE_INDEX" "$(date -u +%H:%M:%S)"
  # Stop instead of burning through the schedule when the disk is (nearly) full
  # or stages keep failing back to back.
  FREE_KB="$(df -Pk "$RUN_DIR" | awk 'NR==2{print $4}')"
  if [ "${FREE_KB:-0}" -lt $(( ${MIN_FREE_GB:-2} * 1024 * 1024 )) ]; then
    echo "  ! less than ${MIN_FREE_GB:-2} GB free on disk; stopping. Free space, then resume with RESUME_RUN_DIR=$RUN_DIR" >&2
    exit 6
  fi
  if [ "${CONSECUTIVE_FAILURES:-0}" -ge "${MAX_CONSECUTIVE_FAILURES:-3}" ]; then
    echo "  ! ${CONSECUTIVE_FAILURES} stages failed in a row; stopping. Check the last stage log, then resume with RESUME_RUN_DIR=$RUN_DIR" >&2
    exit 7
  fi
  PREVIOUS_PORTS="$PORT_SIGNATURE"
  if ! resolve_ports; then
    echo "  ! cloud_logger/cloud_policy unreachable for 3 minutes; stopping. Fix the testbed, then resume with RESUME_RUN_DIR=$RUN_DIR" >&2
    exit 4
  fi
  # Local model behind an SSH tunnel (scripts/ollama_tunnel.sh): wait for it
  # to come back instead of failing stages; stop if it stays down.
  if [ "$CONDITION" = "game_llm_belief_local" ]; then
    WAITED=0
    until curl -fsS -m 5 "$LOCAL_BASE_URL/api/tags" >/dev/null 2>&1; do
      if [ "$WAITED" -ge "${LOCAL_WAIT_SECONDS:-600}" ]; then
        echo "  ! Ollama at $LOCAL_BASE_URL unreachable for ${WAITED}s; stopping. Check scripts/ollama_tunnel.sh status, then resume with RESUME_RUN_DIR=$RUN_DIR" >&2
        exit 9
      fi
      [ "$WAITED" -eq 0 ] && echo "  waiting for Ollama at $LOCAL_BASE_URL ..." >&2
      sleep 15; WAITED=$((WAITED + 15))
    done
  fi
  # Caldera agents: re-trust alive agents that Caldera marked untrusted; stop
  # if a required agent is gone (attacks would silently not execute).
  AGENT_OK=0
  for AGENT_TRY in 1 2 3 4 5 6; do
    AGENT_MSG="$(python3 tools/caldera_agents.py ensure-trusted 2>&1)" && { AGENT_OK=1; break; }
    sleep 10
  done
  if [ -n "$AGENT_MSG" ]; then
    echo "  $AGENT_MSG" >&2
    printf '{"trial_id":"%s","stage_index":%s,"at":"%s","message":%s}\n' "$TRIAL" "$STAGE_INDEX" "$(date -u +%FT%TZ)" \
      "$(printf '%s' "$AGENT_MSG" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" >>"$RUN_DIR/logs/agent_checks.jsonl"
  fi
  if [ "$AGENT_OK" != "1" ]; then
    echo "  ! Caldera agents not usable; stopping. Redeploy (scripts/deploy_agents.sh), then resume with RESUME_RUN_DIR=$RUN_DIR" >&2
    exit 5
  fi
  if [ "$PORT_SIGNATURE" != "$PREVIOUS_PORTS" ]; then
    echo "  ! container ports changed ($PREVIOUS_PORTS -> $PORT_SIGNATURE): a testbed container was recreated" >&2
    printf '{"trial_id":"%s","stage_index":%s,"old_ports":"%s","new_ports":"%s","at":"%s"}\n' \
      "$TRIAL" "$STAGE_INDEX" "$PREVIOUS_PORTS" "$PORT_SIGNATURE" "$(date -u +%FT%TZ)" >>"$RUN_DIR/logs/container_restarts.jsonl"
  fi
  if [ "$STAGE_INDEX" = "1" ]; then
    bash scripts/drive_mtd_actions.sh clear-all >"$RUN_DIR/logs/reset-${TRIAL}.log" 2>&1 || true
    sleep 2
  fi
  python3 tools/run_benign_workload.py \
    --gateway-url "$GATEWAY_URL" --cloud-db-url "$CLOUD_DB_URL" \
    --out "$RUN_DIR/raw/benign_request_ledger.jsonl" \
    --run-id "$(basename "$RUN_DIR")" --condition-id "$CONDITION" \
    --trial-id "$TRIAL" --episode-id "$EPISODE" \
    --rate "$WORKLOAD_RATE" --duration "$WORKLOAD_DURATION" --deadline-ms 1000 --timeout-ms 1500 --max-retries 1 \
    >"$RUN_DIR/logs/workload-${TRIAL}-${STAGE_INDEX}.log" 2>&1 &
  WORKLOAD_PID=$!

  EXTRA_FLAGS=(--require-attack-capability)
  if [ "$CONDITION" = "no_defense" ]; then EXTRA_FLAGS=(); fi
  # Episode start: run-stage clears and verifies the controller state itself;
  # later steps keep the defenses of the episode (reset disabled in the configs).
  if [ "$STAGE_INDEX" = "1" ]; then EXTRA_FLAGS+=(--pre-stage-reset); fi
  STAGE_STATUS=0
  python3 -m eval.cli run-stage \
    --model-config "eval/configs/models/journal/${CONDITION}.yaml" --scenario-id "$SCENARIO" \
    --strategy-space "$STRATEGY_SPACE" \
    --run-dir "$RUN_DIR" --random-seed "$SEED" \
    --condition-id "$CONDITION" --trial-id "$TRIAL" --episode-id "$EPISODE" --schedule-id "$SCHEDULE_HASH" \
    --attacker-dispatch-url "$DISPATCH_URL" --ryu-action-url "$RYU_ACTION_URL" \
    --cloud-logger-url "$LOGGER_URL" --cloud-policy-url "$POLICY_URL" \
    --strict-comparable-strategies --strict-preconditions \
    "${EXTRA_FLAGS[@]}" >"$RUN_DIR/logs/stage-${TRIAL}-${STAGE_INDEX}.log" 2>&1 || STAGE_STATUS=$?
  wait "$WORKLOAD_PID" 2>/dev/null || true
  WORKLOAD_PID=""
  if [ "$STAGE_STATUS" -ne 0 ]; then
    CONSECUTIVE_FAILURES=$(( ${CONSECUTIVE_FAILURES:-0} + 1 ))
  else
    CONSECUTIVE_FAILURES=0
  fi
  # Outcome guard: if the attacker outcome cannot be observed for many stages
  # in a row (dispatch accepted but no capability evidence reaches the logger,
  # e.g. services holding stale container ports after a testbed restart), every
  # stage is "unknown" and useless.  Stop instead of running for hours.
  if [ "$STAGE_STATUS" -eq 0 ] && [ "$CONDITION" != "no_defense" ]; then
    LAST_CATEGORY="$(tail -n 1 "$RUN_DIR/raw/live_stage_history.jsonl" 2>/dev/null | python3 -c '
import json, sys
try:
    j = json.loads(sys.stdin.read()).get("journal") or {}
except Exception:
    print("unknown"); raise SystemExit
if not j.get("attacker_strategy_id"):
    print("no_attack")
elif j.get("precheck_outcome") == "verified_failure" or j.get("containment_outcome") in ("verified_capability_loss", "continuing_attack"):
    print("observed")
else:
    print("unknown")')"
    if [ "$LAST_CATEGORY" = "unknown" ]; then UNKNOWN_STREAK=$(( ${UNKNOWN_STREAK:-0} + 1 )); else UNKNOWN_STREAK=0; fi
    if [ "${UNKNOWN_STREAK:-0}" -ge "${MAX_UNKNOWN_STREAK:-6}" ]; then
      echo "  ! ${UNKNOWN_STREAK} stages in a row without an observable attacker outcome; stopping." >&2
      echo "    Restart the whole testbed (scripts/stop_testbed.sh; scripts/start_testbed.sh), redeploy agents, then resume with RESUME_RUN_DIR=$RUN_DIR" >&2
      exit 8
    fi
  fi
  # Keep the disk footprint down (~10x): the stage log of a successful stage
  # (it holds the full JSON payload) and the per-stage result/trace copies are
  # compressed; the report reads only raw/*.jsonl.  Failed stage logs stay plain.
  if [ "$STAGE_STATUS" -eq 0 ]; then gzip -f "$RUN_DIR/logs/stage-${TRIAL}-${STAGE_INDEX}.log" 2>/dev/null || true; fi
  find "$RUN_DIR/raw" -maxdepth 1 -name 'stage_*.json' -print0 2>/dev/null | xargs -0 -r gzip -f -6 2>/dev/null || true
  find "$RUN_DIR/traces" -name '*.json' -print0 2>/dev/null | xargs -0 -r gzip -f -6 2>/dev/null || true
  if [ "$STAGE_STATUS" -ne 0 ]; then
    echo "  ! stage failed (exit $STAGE_STATUS); see $RUN_DIR/logs/stage-${TRIAL}-${STAGE_INDEX}.log" >&2
    printf '{"trial_id":"%s","stage_index":%s,"exit_code":%s}\n' "$TRIAL" "$STAGE_INDEX" "$STAGE_STATUS" >>"$RUN_DIR/logs/failed_stages.jsonl"
  fi
done < <(python3 - "$RUN_DIR" <<'PY'
import json, sys
from collections import Counter
from pathlib import Path
run = Path(sys.argv[1])
done = Counter()
history = run / "raw" / "live_stage_history.jsonl"
if history.exists():
    for line in history.read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        identity = row.get("experimental_identity") or {}
        done[str(identity.get("trial_id") or row.get("trial_id") or "")] += 1
for row in json.load(open(run / "schedule.json", encoding="utf-8"))["rows"]:
    finished = "1" if int(row["stage_index"]) <= done.get(str(row["trial_id"]), 0) else "0"
    print("\t".join(str(row[k]) for k in ("condition_id", "trial_id", "episode_id", "scenario_id", "seed", "stage_index")) + "\t" + finished)
PY
)

# 5) Audit and journal report.
python3 tools/audit_experiment_run.py --run-dir "$RUN_DIR" --out "$RUN_DIR/audit/independent_audit_v1.json" --diagnostic || true
python3 -m eval.reports.journal_report emulation --run-dir "$RUN_DIR" --out "$RUN_DIR/reports/journal" || true
printf 'Campaign complete: %s\nJournal report: %s\n' "$RUN_DIR" "$RUN_DIR/reports/journal"
