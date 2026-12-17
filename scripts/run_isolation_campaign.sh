#!/usr/bin/env bash
# P1 isolation campaign: separate the contributions of the game and the LLM
# under matched information and resources.
#
# Conditions (see docs/EVALUATION_PLAN.md "P1"):
#   rules_only    strong deterministic contextual policy (path-relevance),
#                 no game, no LLM                         -> baseline_rule.yaml
#   game_only     model-based candidate eval + selection,
#                 no language-model call                  -> baseline_game.yaml
#   true_llm_only same observations + candidate action
#                 descriptions, but NO game utilities,
#                 populations, rankings or recommendation -> llm_only.yaml
#   game_llm      the full proposed system                -> hybrid_game_llm.yaml
#   oracle        diagnostic control, clearly labelled    -> hybrid + --oracle-state
#
# Isolation discipline:
#   * same scenario + --random-seed for every condition in a (scenario, seed) cell
#   * conditions run in a RANDOMIZED order per cell
#   * pre/post-stage reset ON (independent reset between stages)
#   * --require-attack-capability so an attack that never started is not scored
#     as mitigated; censored/unknown outcomes are recorded separately
#
# Usage:
#   set -a; source .env; set +a
#   bash scripts/run_isolation_campaign.sh
#   STAGES=8 SEEDS="42 43 44" SCENARIOS="sen4_edge2_clouddb" bash scripts/run_isolation_campaign.sh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$ROOT_DIR"

if [ "${LEGACY_DIAGNOSTIC_RUN:-0}" != "1" ]; then
  exec bash scripts/run_gated_campaign.sh
fi
export DIAGNOSTIC_RUN=1

STAGES="${STAGES:-6}"
SEEDS="${SEEDS:-42 43 44}"
SCENARIOS="${SCENARIOS:-sen4_edge2_clouddb sen6_edge3_clouddb edge2_gateway_clouddb}"
OUTPUT_ROOT="${OUTPUT_ROOT:-evaluation_diagnostics_v3}"
DISPATCH_URL="${STRATEGY_ATTACKER_DISPATCH_URL:-http://127.0.0.1:9000/caldera/dispatch}"
RYU="${DASHBOARD_RYU_URL:-http://127.0.0.1:8080}"
RYU_ACTION_URL="${DEFENDER_RYU_ACTION_URL:-${RYU}/mtd/action}"

# condition -> model config (+ extra flags)
declare -A CFG=(
  [rules_only]="eval/configs/models/baseline_rule.yaml"
  [game_only]="eval/configs/models/baseline_game.yaml"
  [true_llm_only]="eval/configs/models/llm_only.yaml"
  [game_llm]="eval/configs/models/hybrid_game_llm.yaml"
  [oracle]="eval/configs/models/hybrid_game_llm.yaml"
)
declare -A EXTRA=(
  [oracle]="--oracle-state"
)
CONDITIONS="rules_only game_only true_llm_only game_llm oracle"

log() { printf '\n[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

DOCKER="docker"; docker ps >/dev/null 2>&1 || DOCKER="sudo docker"
LOGGER_PORT="$($DOCKER port mn.cloud_logger 8000/tcp 2>/dev/null | head -1 | cut -d: -f2)"
POLICY_PORT="$($DOCKER port mn.cloud_policy 8000/tcp 2>/dev/null | head -1 | cut -d: -f2)"
[ -n "$LOGGER_PORT" ] && [ -n "$POLICY_PORT" ] || { echo "start the topology first"; exit 1; }
LOGGER_URL="http://127.0.0.1:${LOGGER_PORT}/attack/event"
POLICY_URL="http://127.0.0.1:${POLICY_PORT}/context"

RUN_DIR="$(python3 -m eval.cli create-run --model-config eval/configs/models/baseline_game.yaml --output-root "$OUTPUT_ROOT" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["run_dir"])')"
log "Isolation campaign run: $RUN_DIR (stages=$STAGES seeds=[$SEEDS] scenarios=[$SCENARIOS])"

shuffle() { printf '%s\n' "$@" | shuf 2>/dev/null || printf '%s\n' "$@"; }

for SC in $SCENARIOS; do
  for SEED in $SEEDS; do
    # randomize condition order within each (scenario, seed) cell
    ORDER="$(shuffle $CONDITIONS | tr '\n' ' ')"
    log "cell scenario=$SC seed=$SEED order=[$ORDER]"
    for COND in $ORDER; do
      MODEL_CFG="${CFG[$COND]}"; FLAGS="${EXTRA[$COND]:-}"
      POP="$RUN_DIR/raw/populations/${SC}_${SEED}_${COND}.json"; mkdir -p "$(dirname "$POP")"
      # independent reset before each condition
      bash scripts/drive_mtd_actions.sh clear-all >/dev/null 2>&1 || true
      for i in $(seq 1 "$STAGES"); do
        log "  [$SC seed=$SEED $COND] stage $i/$STAGES"
        # shellcheck disable=SC2086
        python3 -m eval.cli run-stage \
          --model-config "$MODEL_CFG" --scenario-id "$SC" \
          --run-dir "$RUN_DIR" --population-file "$POP" \
          --random-seed "$SEED" \
          --attacker-dispatch-url "$DISPATCH_URL" --ryu-action-url "$RYU_ACTION_URL" \
          --cloud-logger-url "$LOGGER_URL" --cloud-policy-url "$POLICY_URL" \
          --require-attack-capability --pre-stage-reset --post-stage-reset \
          $FLAGS >/dev/null || echo "    warn: stage failed ($SC/$SEED/$COND #$i)"
      done
    done
  done
done

log "Building report"
python3 -m eval.cli build-report --run-dir "$RUN_DIR" --extensions --include-debug-stages >/dev/null \
  || echo "  warn: report build failed"
log "Done. Run: $RUN_DIR"
echo "  NOTE: the 'oracle' condition is a labelled diagnostic control, not a"
echo "  deployable baseline. It currently marks the run; a perfect-state oracle"
echo "  that injects trusted facts is future work (see docs/EVALUATION_PLAN.md)."
