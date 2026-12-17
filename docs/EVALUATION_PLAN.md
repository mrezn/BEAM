# Evaluation correctness fixes and campaign plan (2026-09)

This document records the reviewer-driven changes made to the evaluation
pipeline, and analyses the proposed deployment experiments (P0–P3) as
**required-before-the-next-campaign** vs **implemented-now** vs **deferred
research work**. It is the companion to `docs/PAPER_REPORTING_GUIDE.md`
(claim→figure map) and `MODIFICATION_PLAN.md` (the MTD-extension work log).

Test status after these changes: `python3 -m pytest -q` → 199 passed. (Two
run-selection tests, `test_latest_run_dir_resolves_most_recent_stage_file` and
`test_dashboard_discovers_most_recent_active_run`, depend on sub-second file
mtimes; they pass on a normal ext4 disk but fail on filesystems that flatten
`os.utime` to whole seconds — e.g. a 9p/virtio bind mount.)

---

## 1. Reporting & instrumentation fixes (do before any new campaign)

These do **not** change the archived observations; they correct how the
pipeline reports and records them. Correct, then produce new versioned outputs.

| # | Issue (from the review) | Fix | Files |
|---|---|---|---|
| 1 | Exported baseline disagreed with raw records on 9 comparative LLM stages, flipping the follow/override count (exported 16/14 vs raw 14/16). | The report loader no longer reconstructs the baseline from the LLM-ranked **shortlist**; it trusts the recorded `baseline_top_defender_strategy_id` (computed at decision time from the full active set and real game utilities) and only reconstructs when no baseline was recorded. Verified: the archived run `20260824T054854Z` now reports **14 followed / 16 overrode**. | `eval/reports/load_results.py` |
| 2 | Loader read shortlist fields (`baseline_utility_prior`, `defender_population_share`, `base_cost`) that the archived shortlist omits, turning missing values into zero-valued evidence. | Same fix as #1: the shortlist reconstruction is now a last-resort fallback only. | `eval/reports/load_results.py` |
| 3 | `all_qos_deltas_zero_possible_probe_failure` was always True — it checked unsuffixed keys (`sensor_to_edge_latency_ms`) while the stored deltas carry a `_delta` suffix, so every lookup missed and defaulted to 0.0. | New `_all_qos_deltas_zero()` tries both key spellings and returns True only when the deltas are **present and all ~0**; missing keys → False (missing evidence is not a zero measurement). | `eval/runners/run_stage.py` |
| 4 | Unknown was represented as failure: `_previous_defense_failed_same_action` treated an absent/False prior `defense_success` as a failed action. | New tri-state `_previous_defense_outcome()` = success / failure / **unknown**; only an explicit False with prior execution/confirmation counts as failure. The prompt now carries `previous_defense_outcome`; stage memory preserves the tri-state (`_first_known_bool`). | `defender/decision/defender_selector.py`, `eval/runners/run_stage.py` |
| 5 | Only a 240-char prompt preview was archived. | `LLMResponseTrace` now stores the full sanitized `prompt_full`, `system_prompt`, structured `decision_payload`, `prompt_version`, `prompt_mode`, `model_digest` and `created_at`. No credentials are in the payload (it is built only from game/telemetry state). | `eval/types.py`, `defender/decision/llm_client.py`, `defender/decision/defender_selector.py` |
| 6 | Three score families were conflated. | Candidate rows now carry explicit provenance: `utility_provenance="game_model_utility"`, `expected_score_provenance` ∈ {`model_claimed`, `prompt_heuristic`}, and `is_observed_security_outcome=False`. None is a measured containment result. | `eval/runners/run_stage.py` |

---

## 2. Harness bugs fixed (found in the code review)

| Bug | Effect | Fix |
|---|---|---|
| Pre-stage reset wiped an arm-level MTD regime. | The extension arms (ip_hop, rate_limit) were reset before every stage, so the rotation epoch never advanced and all arms behaved identically; the empirical rotation/delivery figures had no data. | `pre_stage_reset` / `post_stage_reset` are now configurable (trial config + `--no-pre-stage-reset` / `--no-post-stage-reset`). `scripts/run_mtd_ext_scenarios.sh` keeps the regime alive for the whole arm and re-asserts it each stage. |
| Nearly all attacker outcomes were `indeterminate`. | The 2000-request abuse ability outlives the 30 s window, and the evaluator matched the logger `attack_result` only by `operation_id` (which the ability never sets) and only treated an explicit `terminal` flag as terminal. | `_logger_attack_result` now falls back to the most recent `attack_result` for the same scenario/entry ingested at/after dispatch; the abilities gained a wall-clock cap (`ATTACK_MAX_SECONDS`, default 20 s) and a shorter per-request timeout so the operation terminates within the observation horizon. |
| `agent_alive_count` was always 0. | Read from a `selected_agents` key the bridge never populated; the bridge reports agents under `targeting.selected_agents`. | Read `targeting.selected_agents` (then `group_assignments`) as fallback. |
| `llm_only` was identical to the hybrid arm. | Both used `mode: egt_llm`, so their comparison could not isolate game↔LLM synergy. | New `mode: llm_only` + `information_mode="llm_only"` builds a prompt with the candidate action **descriptions only** — no game utilities, populations, rankings or recommendation (leakage-audited by a unit test). Report labels distinguish "LLM defender" (hybrid) from "LLM only (no game info)". |
| Scenario leakage / self-rotation. | `*`-scoped defenders (D2A–D14) offered sen4 rate limits in the sen6 scenario and rotation of `edge2_gw` when the attacker's entry **is** `edge2_gw`. | `_scenario_matches` honours `activation.scenario_ids`; the graded sen4 rate limits, edge2 rotations and hardening are scoped to `sen4_edge2_clouddb`. |
| Per-stage attack intensity never reached the agent. | The bridge attached env as Caldera facts, but the abilities read `${VAR}` shell env fixed at agent launch. | The abilities read `#{env.*}` facts with `${VAR}`/default fallback, so per-stage `attack.requests` / `attack.sleep_seconds` / `rescan.probe_rate` now take effect. |
| Docs drift & secret in git. | Port 11434/11435, model gemma3n/gemma4, stale test counts; `.env` (Caldera key/password) was tracked. | Docs aligned to `gemma4:e4b` and a port-sync note; `pydantic` added to install lists; `.env`/`.env-old` added to `.gitignore` and `.env` untracked. **Rotate the committed Caldera key** and consider scrubbing it from history. |

---

## 3. P0 — make the outcome observable (partly implemented, required)

**Required before a large run. Implemented now:**

- Per-stage `correlation_id` on every stage record and attacker execution, for
  timestamp-synchronised joins across logger / controller / stage logs.
- Opt-in `--require-attack-capability` (trial `require_attack_capability`,
  `precheck_window_seconds`): confirms the attack demonstrated capability
  **before** the defender acts and records `attack_capability_before_defense`.
  A stage where the attack never started is labelled `attack_never_started`,
  excluded from paper-valid learning, and **not** counted as mitigated.
- Censored/unknown outcomes are already distinct (`verified_success` /
  `verified_failure` / `indeterminate`) with a fixed observation horizon and
  reason codes; the terminal-evidence fix above makes them reachable.
- Rotation epoch/address, stale-probe counters, meter drop ratio and
  attacker delivery ratio already flow into `next_state` and the empirical
  figures; the reset fix lets them accumulate across an arm.

**Still to do (needs the live stack, not code here):**

- Legitimate-user service metrics as a first-class outcome: requests offered,
  requests completed, deadlines met, errors, p95/p99 latency. The services
  expose packet counters today; add an application-completion probe so "mission
  survived" is measured, not inferred from a control-plane call or a lower
  path-stage counter.
- Confirm continued attacker access through any pre-existing session after a
  rotation (the C2 stays up by design; measure it explicitly).

## 4. P1 — isolate the LLM and the game (implemented, required)

`scripts/run_isolation_campaign.sh` runs the five conditions with matched
inputs, per-cell `--random-seed`, **randomised condition order**, and
independent resets between trials:

| Condition | Selector / information |
|---|---|
| rules_only | strong deterministic contextual policy (now path-relevance + lowest service impact), no game, no LLM — `baseline_rule.yaml` |
| game_only | model-based selection, no LLM — `baseline_game.yaml` |
| true_llm_only | same observations + candidate action descriptions, **no** game utilities/populations/rankings/recommendation — `llm_only.yaml` (leakage-audited) |
| game_llm | full proposed system — `hybrid_game_llm.yaml` |
| oracle | diagnostic control, **labelled** via `--oracle-state` |

Report verified attacker-capability loss and completed legitimate tasks as
**separate** primary outcomes; include inference + verification cost in one
end-to-end budget; pick repetitions from pilot variance and a pre-declared
effect/precision target; do not pool consecutive correlated stages as
independent trials; do not choose thresholds after seeing results.

**Deferred:** a true perfect-state **oracle** that injects trusted facts
(currently only a label), and a formal power analysis to set the repetition
count.

## 5. P2 — test the actual reason for using an LLM (partly scaffolded)

Implemented enabler: the `information_mode` switch already supports the core
ablation "remove game information" (true_llm_only), and the full prompt is now
archived for leakage auditing. **Deferred (design + data work):** held-out log
formats / service descriptions / dependency changes whose action-relevant
meaning is not already in the structured state; context ablations (remove recent
history; strip semantic text but keep structured fields; mask experiment-only
attack labels); benign workload bursts and delayed/misleading low-trust
observations; and comparison against parsers/retrieval/a small classifier under
matched budgets. For the stage-21 example, first test a simple target-relevance
filter — the strengthened `rule` baseline now provides exactly that control, so
"does language reasoning beat a path-relevance rule?" is directly testable.

## 6. P3 — the stronger research-gap mechanism (deferred: research)

Action-dependent verification (jointly choosing whether to verify, which fact to
verify, and which MTD/containment action to take under service and observation
budgets) is genuine research beyond collecting more runs of the present model.
It requires: two situations that look alike to passive telemetry but need
different actions; a feasible trusted check that distinguishes them; stable asset
identity + MTD-epoch tracking with precondition revalidation before commitment;
and sweeps over spare capacity, delay, state age, attacker influence and LLM
latency. Proceed with a major novelty claim only if the failure survives simple
deterministic fixes (the `rule` baseline, a freshness/target check) and the new
mechanism improves the joint security/service outcome.

---

## 7. Commands

```bash
# 1) Rebuild the corrected report on the archived comparative run
#    (now reports 14 followed / 16 overrode).
python3 -m eval.cli build-report --run-dir outputs/runs/20260824T054854Z-e99f3b75 --include-debug-stages

# 2) Extension study with the regime kept alive across each arm (populates the
#    empirical rotation/delivery figures).
set -a; source .env; set +a
STAGES=6 bash scripts/run_mtd_ext_scenarios.sh

# 3) P1 isolation campaign (rules / game / true-LLM / game+LLM / oracle-label).
STAGES=6 SEEDS="42 43 44" bash scripts/run_isolation_campaign.sh
```
