#!/usr/bin/env bash
# Extension-focused study: run the sen4->edge2->cloud_db scenario under three
# defensive regimes and collect the empirical evidence for the paper.
#
#   arm 1  baseline    no MTD extension active (control)
#   arm 2  ip_hop      edge2_gw address rotating (T=30s) for the whole arm
#   arm 3  rate_limit  sen4 metered at 128 kbps + a loud attack
#
# For each arm the per-stage state records the controller-side evidence
# (rotation directory, stale probes, meter drops) and the attacker-side delivery
# ratio, so eval/reports/mtd_ext_report.py can draw the empirical figures.
#
# Prerequisites: the full stack up (Ryu, topology, Caldera + agents, dispatch
# bridge) -- see DEPLOYMENT_IP_HOP.md steps 1-9.
#
# Usage:
#   set -a; source .env; set +a
#   bash scripts/run_mtd_ext_scenarios.sh
#   STAGES=8 bash scripts/run_mtd_ext_scenarios.sh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$ROOT_DIR"

if [ "${FORCED_ACTUATOR_DIAGNOSTIC:-0}" != "1" ]; then
  echo "This script forces rotation/rate-limit actuators and is diagnostic only." >&2
  echo "Re-run with FORCED_ACTUATOR_DIAGNOSTIC=1; use run_gated_campaign.sh for selector comparisons." >&2
  exit 2
fi

STAGES="${STAGES:-6}"
SCENARIO="${SCENARIO:-sen4_edge2_clouddb}"
MODEL="${MODEL:-baseline_game}"
OUTPUT_ROOT="${OUTPUT_ROOT:-evaluation_diagnostics_v3}"
if [[ "$OUTPUT_ROOT" = /* ]]; then
  OUTPUT_ROOT_ABS="$OUTPUT_ROOT"
else
  OUTPUT_ROOT_ABS="$ROOT_DIR/$OUTPUT_ROOT"
fi
LATEST_RUN_FILE="$OUTPUT_ROOT_ABS/latest_mtd_ext_run.txt"
RYU="${DASHBOARD_RYU_URL:-http://127.0.0.1:8080}"
DISPATCH_URL="${STRATEGY_ATTACKER_DISPATCH_URL:-http://127.0.0.1:9000/caldera/dispatch}"
RYU_ACTION_URL="${DEFENDER_RYU_ACTION_URL:-${RYU}/mtd/action}"

DOCKER="docker"; docker ps >/dev/null 2>&1 || DOCKER="sudo docker"
LOGGER_PORT="$($DOCKER port mn.cloud_logger 8000/tcp 2>/dev/null | head -1 | cut -d: -f2)"
POLICY_PORT="$($DOCKER port mn.cloud_policy 8000/tcp 2>/dev/null | head -1 | cut -d: -f2)"
[ -n "$LOGGER_PORT" ] && [ -n "$POLICY_PORT" ] || { echo "start the topology first"; exit 1; }
LOGGER_URL="http://127.0.0.1:${LOGGER_PORT}/attack/event"
POLICY_URL="http://127.0.0.1:${POLICY_PORT}/context"

log() { printf '\n[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
drive() { bash scripts/drive_mtd_actions.sh "$@" >/dev/null 2>&1 || true; }

RUN_DIR="$(python3 -m eval.cli create-run --model-config eval/configs/models/${MODEL}.yaml --output-root "$OUTPUT_ROOT" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["run_dir"])')"
log "Study run: $RUN_DIR (stages=$STAGES/arm)"

# run_arm ARM ATTACK_ENV RESET_FLAGS REGIME_CMD
#   RESET_FLAGS : extra run-stage flags (e.g. "--no-pre-stage-reset --no-post-stage-reset")
#   REGIME_CMD  : optional drive_mtd_actions command re-asserted before every
#                 stage so an externally-driven MTD regime (rotation / meter)
#                 stays live across the whole arm instead of being cleared by
#                 the per-stage reset. Without this the rotation epoch stayed 0
#                 and the empirical figures had no data.
run_arm() {
  local ARM="$1"; local ATTACK_ENV="$2"; local RESET_FLAGS="${3:-}"; local REGIME_CMD="${4:-}"
  local POP="$RUN_DIR/raw/populations/${SCENARIO}_${ARM}.json"; mkdir -p "$(dirname "$POP")"
  log "arm=${ARM}"
  for i in $(seq 1 "$STAGES"); do
    log "  [$ARM] stage $i/$STAGES"
    if [ -n "$REGIME_CMD" ]; then drive $REGIME_CMD; fi
    # shellcheck disable=SC2086
    env $ATTACK_ENV python3 -m eval.cli run-stage \
      --model-config "eval/configs/models/${MODEL}.yaml" \
      --scenario-id "$SCENARIO" --run-dir "$RUN_DIR" --population-file "$POP" \
      --attacker-dispatch-url "$DISPATCH_URL" --ryu-action-url "$RYU_ACTION_URL" \
      --cloud-logger-url "$LOGGER_URL" --cloud-policy-url "$POLICY_URL" \
      --require-attack-capability $RESET_FLAGS >/dev/null \
      || echo "    warn: stage failed ($ARM #$i)"
  done
}

# --- arm 1: baseline (stage isolation ON: reset before/after each stage) ----
drive clear-all
run_arm "baseline" "" "" ""

# --- arm 2: IP shuffling ----------------------------------------------------
# Keep the rotation alive for the WHOLE arm: disable the per-stage reset and
# re-assert the rotation before each stage, so the rotation epoch advances and
# the empirical timeline has data (a per-stage reset previously cancelled the
# rotation before its first scheduled hop).
drive clear-all
run_arm "ip_hop" "" "--no-pre-stage-reset --no-post-stage-reset" "rotate edge2_gw 30"
drive clear-all

# --- arm 3: rate limiting ---------------------------------------------------
# Same: keep the sen4 meter installed across the arm. The loud attack volume is
# carried per-stage as Caldera facts (attack.requests / attack.sleep_seconds),
# which the abilities now read; the wall-clock cap keeps each stage bounded.
drive clear-all
run_arm "rate_limit" "ATTACK_REQUESTS=2000 ATTACK_SLEEP_SECONDS=0.005" "--no-pre-stage-reset --no-post-stage-reset" "limit sen4 128"
drive clear-all

# --- reports ----------------------------------------------------------------
log "Building base + extension reports"
python3 -m eval.cli build-report --run-dir "$RUN_DIR" --extensions --include-debug-stages >/dev/null \
  || echo "  warn: report build failed"

mkdir -p "$(dirname "$LATEST_RUN_FILE")"
if ! printf '%s\n' "$RUN_DIR" > "$LATEST_RUN_FILE"; then
  echo "  warn: could not write latest-run pointer: $LATEST_RUN_FILE" >&2
fi

log "Done."
echo "  run dir     : $RUN_DIR"
echo "  base report : $RUN_DIR/reports/"
echo "  extension   : $(python3 -c "import os;print(os.path.join('$RUN_DIR','reports','mtd_ext'))")"
echo "  latest file : $LATEST_RUN_FILE"
echo "  (also: python3 tools/build_extension_report.py --run-dir $RUN_DIR --out $RUN_DIR/reports/mtd_ext)"
