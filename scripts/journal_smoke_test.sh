#!/usr/bin/env bash
# Five-minute check on the compute node before any long run.
#  1. unit tests            2. Claude OAuth + one real call
#  3. offline run-stage for every journal condition (no testbed actions)
#  4. tiny simulation with the real LLM + report
set -uo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
MODEL="${MODEL:-haiku}"
unset ANTHROPIC_API_KEY || true
OK=1
step() { printf '\n== %s ==\n' "$1"; }

step "1/4 unit tests"
mkdir -p tmp/pytest
python3 -m pytest -q || OK=0

step "2/4 Claude CLI authentication and one belief call ($MODEL)"
python3 - "$MODEL" <<'PY' || OK=0
import json, sys, time
from defender.decision.llm_client import LLMClient
from defender.decision.defender_selector import infer_attack_belief
model = sys.argv[1]
pre = LLMClient({"provider": "claude_cli", "model_name": model}).preflight()
print("preflight:", json.dumps({k: pre.get(k) for k in ("ok", "auth_method", "error")}))
if not pre["ok"]:
    sys.exit(1)
state = {"scenario_id": "sen4_edge2_clouddb", "entry_node": "sen4", "attack_active": True, "path_stage": 1,
         "defender_evidence": {"alerts": ["[1:2010937:3] ET SCAN Suspicious inbound to multiple hosts 10.0.2.14 -> 10.0.2.0/24 (41 distinct destinations in 5s)"],
                               "ops_notes": [], "cti_advisories": []}}
started = time.time()
result = infer_attack_belief(llm_config={"provider": "claude_cli", "model_name": model, "effort": "low", "timeout_seconds": 120}, live_state=state)
print(f"belief call ok={result['ok']} in {time.time() - started:.1f}s; top class:",
      max(result["belief"].items(), key=lambda kv: kv[1]), "model:", getattr(result.get("trace"), "model_digest", ""))
print("error:", result["error"]) if result["error"] else None
sys.exit(0 if result["ok"] else 1)
PY

step "3/4 offline run-stage for every journal condition"
python3 tools/make_journal_configs.py --main-model "$MODEL" >/dev/null
RUN="$(python3 -m eval.cli create-run --model-config eval/configs/models/journal/game_only.yaml --output-root tmp/journal_smoke | python3 -c 'import json,sys; print(json.load(sys.stdin)["run_dir"])')"
for CONDITION in contextual_rule game_only game_keyword_belief game_oracle_belief llm_no_game game_plus_llm game_llm_belief; do
  for STEP in 1 2; do
    if python3 -m eval.cli run-stage --model-config "eval/configs/models/journal/${CONDITION}.yaml" \
        --scenario-id sen4_edge2_clouddb --strategy-space game/strategy_space_journal.json --run-dir "$RUN" \
        --offline --no-execute-attacker --no-execute-defender --random-seed 1 \
        --condition-id "$CONDITION" --trial-id "smoke-$CONDITION" --episode-id "smoke-$CONDITION" >/dev/null 2>"tmp/smoke_${CONDITION}.err"; then
      printf '  %-22s step %s ok\n' "$CONDITION" "$STEP"
    else
      printf '  %-22s step %s FAILED (see tmp/smoke_%s.err)\n' "$CONDITION" "$STEP" "$CONDITION"; OK=0
    fi
  done
done
python3 -m eval.reports.journal_report emulation --run-dir "$RUN" --out "$RUN/reports/journal" >/dev/null || OK=0

step "4/4 tiny simulation with the real LLM ($MODEL) + report"
python3 -m sim.run main --out tmp/sim_smoke --episodes 20 --seeds 1 --classes A1 --model "$MODEL" \
  --conditions game_only game_keyword_belief game_llm_belief game_oracle_belief --workers 2 || OK=0
python3 -m eval.reports.journal_report simulation --sim-dir tmp/sim_smoke >/dev/null || OK=0
cat tmp/sim_smoke/report/SUMMARY.md 2>/dev/null | head -20

if [ "$OK" = "1" ]; then echo; echo "SMOKE TEST PASSED"; else echo; echo "SMOKE TEST FAILED (see messages above)"; exit 1; fi
