#!/usr/bin/env bash
# Run one isolated validity-focused study across every configured arm/scenario.
#
# Prerequisites (see INSTALL_AND_RUN.md sections 4-7):
#   Ollama :11434, Caldera :8888, Ryu :8080/:6653, Containernet topology,
#   dispatch bridge :9000, dashboard :8088, and live Caldera agents on every
#   scenario entry node (sen4, sen6, edge2_gw).
#
# Usage:
#   set -a; source .env; set +a
#   bash scripts/run_all_scenarios.sh
#
# Overridable environment variables:
#   STAGES      stages per scenario per model        (default 5)
#   SCENARIOS   space-separated scenario ids
#   MODELS      space-separated model config basenames
#   RUN_REPORT  1/0 build report + audit at the end   (default 1)
#   OUTPUT_ROOT root holding immutable outputs/runs directories (default outputs)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# The historical loop has no immutable schedule and is retained only for
# explicitly labelled diagnostics.  Comparative campaigns use the gated v3
# runner, which requires a passing pilot audit.
if [ "${LEGACY_DIAGNOSTIC_RUN:-0}" != "1" ]; then
  exec bash scripts/run_gated_campaign.sh
fi
export DIAGNOSTIC_RUN=1

STAGES="${STAGES:-5}"
SCENARIOS="${SCENARIOS:-sen4_edge2_clouddb sen6_edge3_clouddb edge2_gateway_clouddb}"
MODELS="${MODELS:-hybrid_game_llm llm_only baseline_game baseline_rule}"
RUN_REPORT="${RUN_REPORT:-1}"
OUTPUT_ROOT="${OUTPUT_ROOT:-evaluation_diagnostics_v3}"

DISPATCH_URL="${STRATEGY_ATTACKER_DISPATCH_URL:-http://127.0.0.1:9000/caldera/dispatch}"
RYU_ACTION_URL="${DEFENDER_RYU_ACTION_URL:-http://127.0.0.1:8080/mtd/action}"
CALDERA_URL="${CALDERA_BASE_URL:-http://127.0.0.1:8888}"

log() { printf '\n[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

# --- resolve host-mapped cloud service ports -------------------------------
DOCKER="docker"
docker ps >/dev/null 2>&1 || DOCKER="sudo docker"

LOGGER_PORT="$($DOCKER port mn.cloud_logger 8000/tcp 2>/dev/null | head -1 | cut -d: -f2)"
POLICY_PORT="$($DOCKER port mn.cloud_policy 8000/tcp 2>/dev/null | head -1 | cut -d: -f2)"
[ -n "$LOGGER_PORT" ] || die "mn.cloud_logger not running - start the topology first."
[ -n "$POLICY_PORT" ] || die "mn.cloud_policy not running - start the topology first."
LOGGER_URL="http://127.0.0.1:${LOGGER_PORT}/attack/event"
POLICY_URL="http://127.0.0.1:${POLICY_PORT}/context"

# --- preflight --------------------------------------------------------------
log "Preflight"
curl -sf "${OLLAMA_BASE_URL:-http://127.0.0.1:11435}/api/tags" >/dev/null \
  || die "Ollama not reachable at ${OLLAMA_BASE_URL:-http://127.0.0.1:11435}"
curl -sf http://127.0.0.1:9000/health      >/dev/null || die "Dispatch bridge not reachable on :9000"
curl -sf http://127.0.0.1:8080/mtd/status  >/dev/null || die "Ryu not reachable on :8080"
[ -n "${CALDERA_API_KEY:-}" ] || die "CALDERA_API_KEY unset - run: set -a; source .env; set +a"
curl -sf "$CALDERA_URL/api/v2/agents" -H "KEY: $CALDERA_API_KEY" >/dev/null \
  || die "Caldera not reachable at $CALDERA_URL"

ALIVE="$(curl -s "$CALDERA_URL/api/v2/agents" -H "KEY: $CALDERA_API_KEY" \
  | python3 -c 'import sys,json;print(" ".join(a.get("host","") for a in json.load(sys.stdin) if a.get("status")=="alive"))')"
log "Alive Caldera agents: ${ALIVE:-<none>}"
[ -n "$ALIVE" ] || die "No alive Caldera agent - deploy one per entry node (INSTALL_AND_RUN.md section 5)."

for SC in $SCENARIOS; do
  case "$SC" in
    sen4_edge2_clouddb) REQUIRED_AGENT="sen4" ;;
    sen6_edge3_clouddb) REQUIRED_AGENT="sen6" ;;
    edge2_gateway_clouddb) REQUIRED_AGENT="edge2_gw" ;;
    *) REQUIRED_AGENT="" ;;
  esac
  if [ -n "$REQUIRED_AGENT" ] && ! printf '%s\n' "$ALIVE" | tr ' ' '\n' | grep -Fxq "$REQUIRED_AGENT"; then
    die "Scenario $SC requires an alive Caldera agent on $REQUIRED_AGENT; alive hosts: ${ALIVE:-<none>}"
  fi
done

MISSING_ADVERSARIES=""
for ADVERSARY_FILE in attacker/adversaries/*.yml; do
  ADVERSARY_ID="$(python3 -c 'import sys,yaml; print(yaml.safe_load(open(sys.argv[1], encoding="utf-8"))["id"])' "$ADVERSARY_FILE")"
  if ! python3 scripts/check_caldera_adversary.py \
      --caldera-url "$CALDERA_URL" \
      --api-key "$CALDERA_API_KEY" \
      --adversary-id "$ADVERSARY_ID" >/dev/null; then
    MISSING_ADVERSARIES="${MISSING_ADVERSARIES} ${ADVERSARY_ID}"
  fi
done
[ -z "$MISSING_ADVERSARIES" ] || die "Required Caldera adversaries are missing or empty:$MISSING_ADVERSARIES. Run: python3 scripts/sync_caldera_resources.py --caldera-url $CALDERA_URL --api-key \"\$CALDERA_API_KEY\""

STUDY_RUN_DIR="$(python3 -m eval.cli create-run --model-config eval/configs/models/baseline_game.yaml --output-root "$OUTPUT_ROOT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["run_dir"])')" \
  || die "Unable to create an isolated study run."
log "Config: stages=$STAGES scenarios=[$SCENARIOS] models=[$MODELS] logger=$LOGGER_PORT policy=$POLICY_PORT run=$STUDY_RUN_DIR"

# --- sweep ------------------------------------------------------------------
for SC in $SCENARIOS; do
  for M in $MODELS; do
    CFG="eval/configs/models/${M}.yaml"
    [ -f "$CFG" ] || { echo "  warn: missing $CFG - skipped"; continue; }
    POPULATION_FILE="$STUDY_RUN_DIR/raw/populations/${SC}_${M}.json"
    mkdir -p "$(dirname "$POPULATION_FILE")"
    for i in $(seq 1 "$STAGES"); do
      log "[$SC] $M stage $i/$STAGES"
      python3 -m eval.cli run-stage \
        --model-config "$CFG" \
        --scenario-id "$SC" \
        --run-dir "$STUDY_RUN_DIR" \
        --population-file "$POPULATION_FILE" \
        --attacker-dispatch-url "$DISPATCH_URL" \
        --ryu-action-url "$RYU_ACTION_URL" \
        --cloud-logger-url "$LOGGER_URL" \
        --cloud-policy-url "$POLICY_URL" >/dev/null \
        || echo "  warn: eval stage failed ($SC/$M #$i)"
    done
  done
done

# --- reports ----------------------------------------------------------------
if [ "$RUN_REPORT" = "1" ]; then
  log "Building report"
  python3 -m eval.cli build-report \
    --run-dir "$STUDY_RUN_DIR" \
    --include-debug-stages >/dev/null || echo "  warn: report build failed"

  log "Running post-fix audit"
  python3 tools/audit_post_fix_issues.py \
    --run-dir "$STUDY_RUN_DIR" >/dev/null || echo "  warn: audit failed"

  python3 tools/jsonl_to_logs_txt.py \
    --run-dir "$STUDY_RUN_DIR" >/dev/null 2>&1 || true
fi

log "Done. Run: $STUDY_RUN_DIR  Tables: $STUDY_RUN_DIR/reports/tables/  Figures: $STUDY_RUN_DIR/reports/figures/  Audit: outputs/audit/"
