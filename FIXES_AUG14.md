# AUG_14 run: what failed, what I changed, what to do next

All edits are in this folder (`LLM_MTD_AUG_14`). Your live repo is on the Linux
box at `~/Desktop/najafi/LLM_MTD`, so copy the six changed files across
(§4). Test suite after the changes: **88 passed** (was 75).

---

## 1. What the AUG_14 run actually shows

The run directory is `outputs/runs/20260814T025611Z-e99f3b75`, 40 stages
(20 `egt` + 20 `egt_llm`). Good news first: the redesign works. `abilities_ran`
and `ability_link_count` are now non-zero, the operation is re-polled, and the
mission guard exists — the two biggest holes from the AUG_13 report are closed.

But three blockers made the study non-paper-valid (1/40 = 2.5 %):

| # | Blocker | Evidence | Root cause |
|---|---|---|---|
| 1 | **Every LLM call failed** | `llm_request_failed` in 18 stages, `fallback_reason = "RuntimeError:Ollama completion failed: HTTP Error 404: Not Found"` in all 20 `egt_llm` stages, `raw_text = ""`, latency 12.6 ms | Ollama returns **404** for `model: gemma4:e4b` — the model is not installed on that host. The code is byte-identical to AUG_13, so this is an environment change, not a regression. |
| 2 | **The mission guard vetoed every containment action** | `defender_execution_status = action_rejected_mission_guard` in 19/40, `unreachable_critical_flows: ["sen4_to_edge2_gw"]` | The guard rejected any cutting action whose target appeared in a critical flow *as source or target*. `sen4` is the source of a critical flow, so quarantining the compromised sensor was always refused — and nothing was executed instead. |
| 3 | **No live Caldera agent** | `agent_alive_count = 0` in 40/40, `successful_link_count = 0` in 35/40, `attacker_outcome = indeterminate` in 39/40 | Environmental: the sandcat agent was not running in the target container. |

The three CLI errors you pasted were **not** bugs — they were the run-isolation
guard rails telling you the legacy `outputs/raw/*` paths are retired. I made the
documented commands work again anyway (§2.3).

---

## 2. Code changes

### 2.1 `defender/decision/llm_client.py` — surface the real error, fail fast

* `HTTPError` bodies are now read and included, so the message becomes
  `HTTP 404 Not Found: model 'gemma4:e4b' not found, try pulling it first`
  instead of a bare `404`.
* 400/401/403/404/405/422 are **not retried** — a wrong model name cannot be
  fixed by retrying, and a 404 now reports the installed model list plus the
  exact `ollama pull` command.
* New `preflight()` checks `/api/tags` and whether the configured model exists
  (accepting an implicit `:latest` tag). It never raises; it returns
  `{ok, reachable, model_present, available_models, error}`.

### 2.2 `eval/runners/run_stage.py` — abort instead of degrading 20 stages

* For `model.mode: egt_llm` the LLM preflight runs alongside the existing
  cloud-logger/cloud-policy preflight, is recorded under
  `endpoint_preflight["llm"]`, and **raises** when the model is unusable.
  Set `trial.allow_degraded_llm_run: true` if you ever want fallback-only
  stages on purpose.
* `_confirmed_compromised_nodes()` derives the attacker's confirmed footholds
  from the entry node plus observed path evidence.
* `enrich_candidate_rankings()` now falls back to the **system-offered**
  candidate set (active defenders ordered by EGT utility) when the model
  returned none, tagging each row `candidate_source = system_offered` vs
  `llm_ranked`. The candidate set is computed by your code, not the model, so it
  must survive an LLM failure.
* A vetoed action is now **substituted**, not dropped: the guard's
  least-disruptive alternative on the same target is re-checked and executed,
  recorded as `mission_guard.substituted = true` with `original_payload`.
  Disable with `trial.mission_guard_substitution: false`.

### 2.3 `game/availability_guard.py` — stop vetoing containment of owned nodes

* `pre_action_mission_guard(..., compromised_nodes=[...])` skips flows whose
  **source is a confirmed-compromised node**: the attacker already owns that
  origin, so cutting it is not a *new* mission outage. Flows excused this way
  are listed in `excused_compromised_flows`.
* Genuinely shared, still-trustworthy flows are still protected, and the guard
  now returns a `substitute_payload` (`rate_limit`, 64 kbps on the same target)
  instead of a bare veto.
* Degrading actions (`observe`, `rate_limit`, `reroute_*`, `release_*`) can
  never trigger a veto — same as before, now in a named constant.

Behaviour on the sen4 scenario with `sen4`, `edge2_gw`, `edge2_vm_s4` confirmed:

| Action | Before | After |
|---|---|---|
| `observe` | accepted | accepted |
| `rate_limit sen4` | accepted | accepted |
| `quarantine_sensor sen4` | **rejected** | accepted (`cut_flow_originates_at_compromised_node`) |
| `isolate_sensor edge2_gw` | **rejected** | accepted once `edge2_gw` is confirmed |
| `isolate_sensor edge2_vm_s4` | **rejected** | accepted once `edge2_vm_s4` is confirmed |

### 2.4 `eval/reports/build_figures.py` + `load_results.py` — audit issue D

The real mapping bug: the LLM figures filtered on
`decision_source == "llm_defender"`, but `decision_source` records *per-stage
provenance* and becomes `system_fallback` whenever the model call fails. So the
figures blanked for exactly the stages worth looking at.

* New `_llm_arm_rows()` selects the LLM **arm** (`method == "llm_defender"`, or
  any LLM-side provenance) and is used by the alignment and timing figures.
* A failed request is labelled `llm_request_failed` in the alignment field
  rather than collapsing into `unknown`.
* The candidate-scatter placeholder now explains *why* it is empty.

Result on your existing run: `llm_baseline_alignment.csv` and
`llm_decision_timing_vs_path_stage.csv` contain real rows.
`llm_candidate_tradeoff_scatter.csv` stays a placeholder because those records
genuinely contain no candidate set — it will populate on the next run.

### 2.5 `eval/reports/report_cli.py` + `tools/jsonl_to_logs_txt.py` — legacy paths

Both commands now fall back to the newest isolated run, with a warning on
stderr, **only** when the missing paths are the documented `outputs/raw/...`
layout. A genuinely wrong path still raises, so your two run-isolation tests
still pass.

---

## 3. Do this before the next run

```bash
# 1. The model must exist. Check what is actually installed:
curl -s http://127.0.0.1:11435/api/tags | python3 -m json.tool | grep '"name"'
ollama list

# 2. 'gemma4:e4b' is very likely a typo for Gemma 3n. Either pull it:
ollama pull gemma3n:e4b
#    and set the name in BOTH places:
#      eval/configs/models/hybrid_game_llm.yaml -> llm.model_name
#      .env                                      -> LLM_MODEL_NAME
#    (.env wins over the YAML — see issue #4 in the AUG_13 report)

# 3. Verify end to end before spending stages:
python3 -c "
from defender.decision.llm_client import LLMClient
print(LLMClient({'provider':'ollama','model_name':'gemma3n:e4b'}).preflight())"

# 4. Deploy the Caldera agent so agent_alive_count > 0
#    (INSTALL_AND_RUN.md section 5), then confirm:
curl -s http://127.0.0.1:8888/api/v2/agents -H "KEY: $CALDERA_API_KEY" \
 | python3 -c 'import sys,json;print([(a["host"],a["status"]) for a in json.load(sys.stdin)])'
```

Then run the study. With the preflight in place, a bad model now fails in the
first second instead of after 40 stages.

---

## 4. Files to copy to `~/Desktop/najafi/LLM_MTD`

```
defender/decision/llm_client.py
eval/runners/run_stage.py
eval/reports/build_figures.py
eval/reports/load_results.py
eval/reports/report_cli.py
game/availability_guard.py
tools/jsonl_to_logs_txt.py
tests/test_aug14_regressions.py      (new — 13 tests)
tests/test_logs_txt_converter.py     (updated for the new convert() return)
```

Then `python3 -m pytest -q` → expect **88 passed**.

---

## 5. Audit issues that still need a fresh run

These are data-dependent, not code-dependent, and will only move once the LLM
and the agent are healthy:

| ID | Status now | Why it will clear |
|---|---|---|
| D | `confirmed` | Two of three placeholder figures are fixed; the candidate scatter needs a run recording the system-offered candidate set. |
| E | `partially_confirmed` (1/40 paper-valid) | Driven entirely by blockers 1–3. With a working model, an alive agent and the guard substituting instead of vetoing, executed stages become valid. |
| H | `partially_confirmed` | Only 1 paper-valid row exists, and its QoS deltas are zero. Needs more valid stages; also check the QoS probe (`all_qos_deltas_zero_possible_probe_failure` was true). |
| A | `partially_confirmed` | 16 baseline rows at `path_stage=3`; the baseline-delta fix is present, so regenerate and re-check. |

One thing I did **not** change: `environment/security/mission_flows.json` only
declares critical flows for `sen1` and `sen4`. Nothing protects sen5/sen6
traffic through `edge2_gw`, so once `edge2_gw` is confirmed compromised the
guard will allow isolating it even though other sensors depend on it. If you
want that protected, add their flows to the profile.
