#!/usr/bin/env bash
# Small, gated September-30 repair pilot.  This is the only live entry point
# that should be used before a pilot audit has passed.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

OUTPUT_ROOT="${OUTPUT_ROOT:-evaluation_runs_v3}"
SCENARIOS="${SCENARIOS:-sen4_edge2_clouddb}"
SEEDS="${SEEDS:-42}"
STAGES_PER_EPISODE="${STAGES_PER_EPISODE:-1}"
RUN_KIND="${RUN_KIND:-pilot}"
DIAGNOSTIC_RUN="${DIAGNOSTIC_RUN:-0}"
READINESS_OUT="$OUTPUT_ROOT/readiness/pre_${RUN_KIND}.json"
READINESS_FLAGS=(--out "$READINESS_OUT" --gate "$RUN_KIND" --check-live)
if [ "$RUN_KIND" = "campaign" ]; then
  test -n "${PILOT_AUDIT:-}" || { echo "PILOT_AUDIT is required for a campaign" >&2; exit 2; }
  READINESS_FLAGS+=(--pilot-audit "$PILOT_AUDIT")
fi
if [ "$DIAGNOSTIC_RUN" = "1" ]; then READINESS_FLAGS+=(--diagnostic); fi
python3 tools/check_campaign_readiness.py "${READINESS_FLAGS[@]}"

DOCKER=docker
docker ps >/dev/null 2>&1 || DOCKER="sudo docker"
LOGGER_PORT="$($DOCKER port mn.cloud_logger 8000/tcp | head -1 | cut -d: -f2)"
POLICY_PORT="$($DOCKER port mn.cloud_policy 8000/tcp | head -1 | cut -d: -f2)"
GATEWAY_PORT="$($DOCKER port mn.edge2_gw 8000/tcp | head -1 | cut -d: -f2)"
CLOUD_DB_PORT="$($DOCKER port mn.cloud_db 8000/tcp | head -1 | cut -d: -f2)"
test -n "$LOGGER_PORT" && test -n "$POLICY_PORT" && test -n "$GATEWAY_PORT" && test -n "$CLOUD_DB_PORT"

LOGGER_URL="http://127.0.0.1:${LOGGER_PORT}/attack/event"
POLICY_URL="http://127.0.0.1:${POLICY_PORT}/context"
GATEWAY_URL="http://127.0.0.1:${GATEWAY_PORT}"
CLOUD_DB_URL="http://127.0.0.1:${CLOUD_DB_PORT}"
DISPATCH_URL="${STRATEGY_ATTACKER_DISPATCH_URL:-http://127.0.0.1:9000/caldera/dispatch}"
RYU_ACTION_URL="${DEFENDER_RYU_ACTION_URL:-http://127.0.0.1:8080/mtd/action}"
WORKLOAD_PID=""

cleanup_background_workload() {
  if [ -n "$WORKLOAD_PID" ] && kill -0 "$WORKLOAD_PID" 2>/dev/null; then
    kill "$WORKLOAD_PID" 2>/dev/null || true
    wait "$WORKLOAD_PID" 2>/dev/null || true
  fi
}
trap cleanup_background_workload EXIT INT TERM

RUN_DIR="$(python3 -m eval.cli create-run --model-config eval/configs/models/baseline_game.yaml --output-root "$OUTPUT_ROOT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["run_dir"])')"
python3 tools/generate_trial_schedule.py \
  --study-id "$(basename "$RUN_DIR")" \
  --out "$RUN_DIR/schedule.json" \
  --scenarios $SCENARIOS \
  --seeds $SEEDS \
  --stages-per-episode "$STAGES_PER_EPISODE" \
  --workload-config eval/configs/experiments/repaired_pilot.json >/dev/null
SCHEDULE_HASH="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["schedule_hash"])' "$RUN_DIR/schedule.json")"

model_for_condition() {
  case "$1" in
    no_defense) echo no_defense ;;
    contextual_rule) echo baseline_rule ;;
    game_only) echo baseline_game ;;
    llm_no_game) echo llm_only ;;
    game_plus_llm) echo hybrid_game_llm ;;
    *) return 1 ;;
  esac
}

while IFS=$'\t' read -r CONDITION TRIAL EPISODE SCENARIO SEED STAGE_INDEX; do
  MODEL="$(model_for_condition "$CONDITION")"
  WORKLOAD_LOG="$RUN_DIR/logs/workload-${TRIAL}-${STAGE_INDEX}.log"
  STAGE_LOG="$RUN_DIR/logs/stage-${TRIAL}-${STAGE_INDEX}.log"
  mkdir -p "$RUN_DIR/logs"
  bash scripts/drive_mtd_actions.sh clear-all >"$RUN_DIR/logs/reset-${TRIAL}-${STAGE_INDEX}.log" 2>&1
  python3 tools/run_benign_workload.py \
    --gateway-url "$GATEWAY_URL" --cloud-db-url "$CLOUD_DB_URL" \
    --out "$RUN_DIR/raw/benign_request_ledger.jsonl" \
    --run-id "$(basename "$RUN_DIR")" --condition-id "$CONDITION" \
    --trial-id "$TRIAL" --episode-id "$EPISODE" \
    --rate 2 --duration 30 --deadline-ms 1000 --timeout-ms 1500 --max-retries 1 \
    >"$WORKLOAD_LOG" 2>&1 &
  WORKLOAD_PID=$!

  EXTRA_FLAGS=(--require-attack-capability)
  if [ "$CONDITION" = "no_defense" ]; then EXTRA_FLAGS=(); fi
  STAGE_STATUS=0
  python3 -m eval.cli run-stage \
    --model-config "eval/configs/models/${MODEL}.yaml" --scenario-id "$SCENARIO" \
    --run-dir "$RUN_DIR" --random-seed "$SEED" \
    --condition-id "$CONDITION" --trial-id "$TRIAL" --episode-id "$EPISODE" --schedule-id "$SCHEDULE_HASH" \
    --attacker-dispatch-url "$DISPATCH_URL" --ryu-action-url "$RYU_ACTION_URL" \
    --cloud-logger-url "$LOGGER_URL" --cloud-policy-url "$POLICY_URL" \
    --strict-comparable-strategies --strict-preconditions \
    "${EXTRA_FLAGS[@]}" >"$STAGE_LOG" 2>&1 || STAGE_STATUS=$?
  WORKLOAD_STATUS=0
  wait "$WORKLOAD_PID" || WORKLOAD_STATUS=$?
  WORKLOAD_PID=""
  if [ "$STAGE_STATUS" -ne 0 ]; then
    echo "Stage failed for condition=$CONDITION trial=$TRIAL; inspect $STAGE_LOG" >&2
    exit "$STAGE_STATUS"
  fi
  if [ "$WORKLOAD_STATUS" -ne 0 ]; then
    echo "Benign workload failed for condition=$CONDITION trial=$TRIAL; inspect $WORKLOAD_LOG" >&2
    exit "$WORKLOAD_STATUS"
  fi
done < <(python3 - "$RUN_DIR/schedule.json" <<'PY'
import json, sys
for row in json.load(open(sys.argv[1], encoding="utf-8"))["rows"]:
    print("\t".join(str(row[k]) for k in ("condition_id", "trial_id", "episode_id", "scenario_id", "seed", "stage_index")))
PY
)

AUDIT_FLAGS=(--run-dir "$RUN_DIR" --out "$RUN_DIR/audit/independent_audit_v1.json")
if [ "$RUN_KIND" = "campaign" ]; then AUDIT_FLAGS+=(--campaign-gate); fi
if [ "$DIAGNOSTIC_RUN" = "1" ]; then AUDIT_FLAGS+=(--diagnostic); fi
python3 tools/audit_experiment_run.py "${AUDIT_FLAGS[@]}"
python3 -m eval.cli build-report --run-dir "$RUN_DIR" --paper-mode --extensions
printf '%s complete: %s\nAudit: %s\n' "$RUN_KIND" "$RUN_DIR" "$RUN_DIR/audit/independent_audit_v1.json"
