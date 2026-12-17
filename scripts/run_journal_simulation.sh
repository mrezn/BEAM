#!/usr/bin/env bash
# Tier A simulation experiments + report (no testbed needed; Claude via OAuth).
#
#   bash scripts/run_journal_simulation.sh                 # full set (main, heldout, lambda, noise, mission, ladder)
#   PHASE=main bash scripts/run_journal_simulation.sh      # one experiment
#   SEEDS=2 EPISODES=60 bash scripts/run_journal_simulation.sh   # cheap trial run
#
# LLM answers are cached in $OUT/llm_cache, so re-running (or resuming after a
# usage-limit pause) only pays for new evidence patterns.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

OUT="${OUT:-sim_results}"
EPISODES="${EPISODES:-200}"
SEEDS="${SEEDS:-5}"
MODEL="${MODEL:-sonnet}"                  # main LLM
SWEEP_MODEL="${SWEEP_MODEL:-$MODEL}"      # set to haiku to save quota on the sweeps
LADDER_MODELS="${LADDER_MODELS:-haiku sonnet opus}"
WORKERS="${WORKERS:-2}"
PHASE="${PHASE:-all}"
PROVIDER="${PROVIDER:-claude_cli}"

unset ANTHROPIC_API_KEY || true   # an API key would outrank the OAuth token
if [ "$PROVIDER" = "claude_cli" ]; then
  python3 -c "from defender.decision.llm_client import LLMClient as C; r=C({'provider':'claude_cli','model_name':'$MODEL'}).preflight(); print('Claude preflight:', 'ok' if r['ok'] else r['error']); raise SystemExit(0 if r['ok'] else 1)"
fi

COMMON=(--out "$OUT" --episodes "$EPISODES" --seeds "$SEEDS" --workers "$WORKERS" --llm-provider "$PROVIDER")
run() { echo; echo "=== $* ==="; python3 -m sim.run "$@"; }

case "$PHASE" in
  main|all)    run main "${COMMON[@]}" --model "$MODEL" ;;&
  heldout|all) run heldout "${COMMON[@]}" --model "$MODEL" ;;&
  lambda|all)  run lambda "${COMMON[@]}" --model "$SWEEP_MODEL" ;;&
  noise|all)   run noise "${COMMON[@]}" --model "$SWEEP_MODEL" ;;&
  mission|all) run mission "${COMMON[@]}" --model "$SWEEP_MODEL" ;;&
  ladder|all)  run ladder "${COMMON[@]}" --models $LADDER_MODELS ;;&
  legacy)      run main "${COMMON[@]}" --model "$MODEL" --mitigation-profile legacy --out "${OUT}_legacy_profile" ;;
  *) ;;
esac

python3 -m eval.reports.journal_report simulation --sim-dir "$OUT"
echo "Report: $OUT/report (SUMMARY.md, tables/, figures/, pgf/)"
