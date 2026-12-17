# LLM-MTD — Journal Revision Plan

**Scope:** stronger LLM role, Claude backend via OAuth token, and a comprehensive evaluation in the style of the old paper.
**Based on:** `main.tex`, `main_old.tex`, the code in this repo, and the archived campaign `evaluation_runs_v3/runs/20261003T102450Z-ecf6e3b0` (75 trials, the one the new paper reports).
**Date:** 19 Nov 2026

---

## 0. Summary

1. **The new paper's negative result comes mostly from the pipeline, not from the LLM.** The LLM gets action estimates that contradict the game's own mitigation model. It gets no attack-class evidence and a stale state. It is scored on an endpoint that only rewards blocking. The Game baseline, by contrast, effectively knows the attacker, because the same evolutionary step that ranks the defenses also selects the attacker.
2. **The old paper had the right evaluation shape, but its LLM evidence was weak.** It had a simulator over attacker classes plus live emulation, episode-level figures, and a backend comparison. However, Llama 3.2 and GPT matched to three decimals on every metric, and the LLM changed the decision in only 45 of 6,000 episodes. A reviewer will read that as "the LLM is inert".
3. **Recommendation: give the LLM a role that depends on language and can be measured.** It should infer the attack hypothesis from unstructured, defender-observable evidence and curate the strategy pool. The evolutionary game keeps decision authority under bounded controllability. Evaluate in two tiers as in the old paper. Use ablations (λ sweep, placebo, information ablation, model ladder) so that any LLM gain can be attributed to the LLM.
4. **Replace Ollama with Claude via `claude -p` and `CLAUDE_CODE_OAUTH_TOKEN`** (code in §6). Per-call latency should drop from about 52 s (gemma4:e4b) to a few seconds. That drop is itself a precondition for the LLM to matter in a live loop.

---

## 1. Diagnosis

### 1.1 What the archived campaign shows (75 trials, one decision each)

Confirmed capability loss (losses/trials):

| Condition | P1 sen4, A10 subnet rescan (recon) | P2 sen6, A3 HTTP abuse (pressure) | P3 edge2_gw, A5 service abuse (exploit) | Total |
|---|---|---|---|---|
| No defense | 0/5 | 0/5 | 0/5 | 0/15 |
| Rule | 5/5 (D1 quarantine) | 5/5 (D5 quarantine) | 5/5 (D9 isolate) | 15/15 |
| Game | 5/5 (D1) | 5/5 (D5) | 5/5 (D9) | 15/15 |
| Game+LLM | 1/5 (4× D2C 16 kbps meter) | 5/5 | 4/5 (1× observe, stale state) | 10/15 |
| LLM-no-prior | 0/5 (5× D2C meter) | 0/5 (5× D7 meter) | 5/5 | 5/15 |

- All 30 Rule and Game decisions were quarantine or isolation. Every LLM failure was either metering or the single stale-state observe.
- No condition ever selected address rotation (D10–D13) or hardening (D14), so the paper's MTD mechanism is never tested in the main campaign.
- LLM latency was 20–69 s per call (mean ≈ 52 s), which is longer than the 30 s benign workload window.

### 1.2 Root causes in the code

| # | Problem | Where | Effect |
|---|---|---|---|
| 1 | **Candidate estimates contradict the game's mitigation model.** `_candidate_record` hard-codes a security gain per action family, regardless of attack class (rate_limit 0.58, quarantine 0.82). `rotate_address` and `harden_node` fall to the default of 0.2. The game uses `MITIGATION`, where rate_limit vs recon is 0.05 and rotate vs recon is 0.82. | `defender/decision/defender_selector.py:329–382` vs `game/game_model.py:46–56` | The LLM is told that metering is a good general defense and that MTD is weak. It therefore meters against recon and never rotates. |
| 2 | **No attack evidence in the prompt.** `selected_attacker` is passed to `_build_prompt_payload` but never used. No code in the repo populates `defender_observation.inferred_attack`, so the prompt always shows `class: "unknown"`. | `defender_selector.py:384–515` | LLM-no-prior cannot tell recon from pressure from exploit. |
| 3 | **The Game baseline has privileged attacker knowledge.** The executed attacker is the argmax share of the same `evolutionary_step` whose utilities pick the defense (`selection_mode: dominant`). Eligible attackers come from the scenario path model, as `docs/METHOD_INFORMATION_MATRIX.md` already notes. | `eval/runners/run_stage.py:1693–1713` | Game best-responds to a known attacker, so it is not comparable to an LLM that sees only telemetry. |
| 4 | **Stale state.** The state is built at line 1658, before attacker dispatch and before the capability pre-check at line 1756. The decision at line 1785 uses that old state. | `run_stage.py` | Produced the observe decision in the P3 Game+LLM trial. |
| 5 | **Prompt bias toward under-reaction.** `defender_system.txt` rule 3 says "If the situation is uncertain, prefer observe". The full prompt says "Prefer the least disruptive sufficient action" without defining "sufficient" for each attack class. | prompts | Systematic choice of metering. |
| 6 | **The endpoint structurally favours blocking.** The endpoint is binary ("probe fails twice"). It does not measure what metering is for (reducing pressure while keeping service) or what rotation is for (invalidating discovered addresses). Service cost is not in the primary endpoint, and the LLM trials had zero requests after commit. | `eval/metrics/*`, protocol | "Always isolate" is optimal by construction, so Rule and Game hit a 15/15 ceiling. |
| 7 | **One step per trial, empty memory.** | `stages_per_episode: 1` | The LLM's strengths (history, adapting, escalating after a failure) are never exercised. |
| 8 | **Weak and slow local model** (gemma4:e4b). | model configs | Decisions age before they are applied. |
| 9 | **The old paper's LLM roles are gone.** There is no λ-blend, no pool promotion, and no mutation. `active_pool_manager.py` is a placeholder. The old analytical simulator is not in this repo (`tools/mtd_ext_simulate.py` is only 101 lines). | — | The LLM is reduced to a one-shot selector. |

### 1.3 What a reviewer will say about the old paper's LLM evidence

- **Backend comparison:** `tab:llm_backend_compare` shows Llama and GPT with identical SAL, U_D, AC, θ and β. That means the LLM's influence cannot be detected.
- **Override table:** improvements are reported only in the 45/6,000 override episodes. This is a selection effect with no counterfactual: what would the evolutionary game have done in those exact states?
- **Emulation:** the LLM defender had 92.3% attack-effect success vs 23.1% for EGT.

**Fix:** use counterfactual ablations on identical seeds (§3–4).

---

## 2. Proposed LLM role (methodology)

**Framing:** the game decides; the LLM perceives and curates. Each role has its own switch so it can be ablated.

### R0 — Attack-hypothesis inference (new, primary)

From the defender-observable evidence $E_k$ the LLM returns a belief $b_k(c)$ over the classes $\mathcal{C}=\{\text{benign},\text{recon},\text{pressure},\text{exploit},\text{pivot}\}$, together with the evidence it cites. The evidence $E_k$ includes:

- detector alerts;
- gateway and worker access-log excerpts;
- flow and meter counters;
- CTI advisories;
- operations notes.

The game uses the belief as a tempered likelihood on the attacker population:

$$\hat p_i(k) \propto p_i(k)\, b_k\big(\kappa(G_{Ai})\big)^{\lambda_b}, \qquad f_{G_{Dj}}(k)=\sum_i \hat p_i(k)\, b_{ij}(k).$$

$\lambda_b=0$ is pure EGT. This role is the right one for three reasons:

- Attacker type is the weakest input to the game.
- Unstructured evidence is where an LLM has a real advantage over rules.
- It is measurable: type-inference macro-F1 against ground truth can be logged on the evaluation side and never shown to the defender.

### R1 — Macro policy blend (kept from the old paper)

$\bar q=(1-\lambda)q+\lambda\,\sigma^{\text{LLM}}$, with the trust region $\|\Delta q\|_1\le\epsilon_q$.

### R2 — Active/pool management (kept)

The LLM proposes at most one promotion and one demotion per trigger, within the budget $B_{\text{act}}$. Proposals are justified by evidence. For example: "CTI: edge-worker CVE under active exploitation → promote D14 harden". Test this role with the correct strategy starting in the pool.

### R3 — Mutation matrix

Keep it in simulation only, and only if its ablation shows an effect. Otherwise drop it; the new paper already says mutation is untested.

### Engineering principles

- **Event-triggered LLM calls.** Call the LLM on a new alert, a SAL spike, an attacker-population shift, a CTI arrival, or a failed previous defense — not at every step. This controls cost and latency.
- **Two-speed control.** The game, using the current belief, acts immediately. The LLM revision can then escalate or de-escalate within a budget (for example 10 s). Report decision age.
- **Bounded authority stays.** The LLM never emits controller commands. The output JSON schema restricts the selected strategy to an `enum` of eligible IDs, so invalid IDs become impossible.

---

## 3. Evaluation design

### 3.1 Tier A — analytical simulation (restores the old paper's richness)

Build a `sim/` package that reuses `game/game_model.py` payoffs, so both tiers share one payoff model. Reviewers will value that consistency.

**Setup**

- **Topology:** 4 layers and 2–3 entry paths. The defender library has 8–18 strategies, with 3 active at the start, the rest in the pool, and $B_{\text{act}}=5$.
- **Attackers:** classes A1–A4 (the old table) plus a non-stationary regime:
  - the attacker type switches at episodes 150 and 300 (recon → pressure → exploit);
  - at episode 400 a novel TTP appears whose correct counter is dormant in the pool.
- **Evidence generator:** synthetic evidence text from templates, conditioned on the true class. It adds noise and decoys (benign bursts) and keeps one held-out template family for generalization tests.
- **Scale:** 500 episodes × 10 seeds × 4 attacker classes.
- **LLM calls:** event-triggered and memoized by (evidence hash, state bucket). Use Haiku for bulk sweeps and Sonnet for the main runs.

**Conditions**

| ID | Description | Purpose |
|---|---|---|
| EGT | λ=0, no LLM | base |
| EGT+Keyword | regex/keyword classifier → belief | "does a parser do the same?" |
| EGT+Classifier | small trained classifier (e.g. TF-IDF + logistic regression) on non-held-out templates | matched-budget ML baseline |
| EGT+Placebo | random Dirichlet belief or σ with the same λ | rules out "the LLM is just exploration noise" |
| Bandit/DRL | contextual Thompson sampling or DQN over the same actions | reviewers will ask for a learning baseline |
| LLM-only | no game | — |
| **LLM-MTD (R0)** | belief only | main |
| **LLM-MTD (R0+R1+R2)** | full | main |
| Oracle-belief | true class | upper bound |

**Sweeps**

- $\lambda_b,\lambda \in \{0, 0.1, 0.25, 0.5, 0.75, 1\}$, plus $\epsilon_q$, $B_{\text{act}}$ and the evidence-noise level.
- **Model ladder:** Claude Haiku, Sonnet and Opus, plus gemma4:e4b and Llama 3.2 (local).

**Metrics**

- Keep the old set: SAL, SAP, U_D, U_A, AC, DC (ASSC/NC/AIC), ξ_total, θ_xy, β_y.
- Add:
  - cumulative regret vs Oracle;
  - recovery time after a regime switch (episodes until SAL is back within 5% of the pre-switch level);
  - type-inference macro-F1;
  - gap closed to Oracle: $G=(M_x-M_{\text{EGT}})/(M_{\text{oracle}}-M_{\text{EGT}})$;
  - LLM calls per episode, tokens, and latency.

**Figures and tables** (mapped to the old paper)

| Item | Status | Content |
|---|---|---|
| F-A1 | old | Active/pool size over episodes, with promotions annotated by CTI events |
| F-A2 | old | q̄ trends, λ=0 vs λ=0.25 |
| F-A3 | old | Attacker strategy and path trends |
| F-A4 | old | SAL/SAP and U_A/U_D with regime-switch markers and 95% CI bands over seeds |
| F-A5 | old | Cost components |
| F-A6 | old, extended | SAL_cum boxplots by attacker class **× condition** |
| F-A7 | new | λ sweep: SAL_cum and DC vs λ |
| F-A8 | new | Gap closed to Oracle, by condition and evidence-noise level |
| F-A9 | new | Model ladder: type-F1 and SAL_cum vs median latency, one point per model |
| F-A10 | new | Recovery after a regime switch |
| T-A1 | old | Attacker classes |
| T-A2 | old | AC/SAL by episode range |
| T-A3 | replaces the override table | Paired comparison of each condition vs EGT on identical seeds: Δ, 95% CI, p, effect size |
| T-A4 | old, extended | Backend comparison, now with latency and cost |

### 3.2 Tier B — live emulation (keeps the new paper's rigor, fixes the design)

1. **Decouple the attacker.** Attackers follow scripted adaptive playbooks with their own seeded RNG, not the defender's game. The game's attacker prior becomes uniform or history-based over the eligible attackers.
2. **Use multi-step episodes.** Run 4–6 decisions per episode. Do not reset inside an episode (reset only between episodes) and turn stage memory on.
3. **Make the attacker adaptive.** When blocked, it falls back:
   - sen4 quarantined → pivot via sen6 / A8 alternate route;
   - gateway rotated → A10 rescan;
   - metered → switch to exploit (A5).
4. **Use scenarios where the right action depends on context**, so that both "always isolate" and "always meter" lose:

| Scenario | Ground truth | Best response | Why blunt policies fail |
|---|---|---|---|
| S1: recon against the shared gateway `edge2_gw` | recon | rotate D10/D12 | isolating edge2_gw cuts critical flows (`mission_flows.json`); metering barely affects discovery (0.05) |
| S2: flood from a critical telemetry sensor | pressure | meter D2/D2B | quarantine kills the critical `sen4→edge2_gw` flow |
| S3: exploit on `edge2_vm_s4` plus a CTI advisory | exploit | harden D14, then isolate the worker (D4) if the attack continues | rotation and metering are insufficient |
| S4: benign flash crowd or maintenance burst (ops note in the logs) | benign | observe | rule and game over-react and cause a service loss |
| S5: dual-homed sen6 under pressure | pressure → pivot | reroute D6, then quarantine D5 if it escalates | needs an escalation decision from history |
| S6 (held out): novel low-and-slow scan with a new log format | recon | rotate | tests zero-shot generalization |

5. **Make the primary endpoint class-appropriate, and pre-register it.** The primary endpoint is *mission-preserving containment* (MPC) per episode. An episode counts as MPC only when all three of these hold:
   - the attacker objective is not reached by step K;
   - critical-flow availability is ≥ 99%;
   - benign deadline completion is ≥ 95% during and after enforcement.

   Success criteria per attack class:
   - **recon:** discovery returns no live, non-stale address;
   - **pressure:** the attack request rate at the target drops by ≥ X% while the SLO holds;
   - **exploit:** the exploit fails.

   Secondary endpoints:
   - the existing verified capability loss (keep the evidence contract);
   - time to containment;
   - maximum attacker path stage;
   - whether cloud_db was reached;
   - benign completion and latency;
   - controller cost;
   - decision latency;
   - LLM output validity.
6. **Run the benign workload continuously** through decision, enforcement and recovery, with a common post-enforcement window. This fixes the exposure mismatch the paper reports.
7. **Add an evidence channel:**
   - populate `defender_observation.inferred_attack` and a new `evidence_text` field;
   - feed them from detectors on Ryu flow and meter stats (scan detection from distinct destinations, rate spikes), service access logs, a CTI file and ops notes;
   - strip attacker IDs and Caldera ability names, and keep the existing prompt-leakage audit.
8. **Keep the state fresh.** Rebuild or patch the state after the pre-check, just before the decision.
9. **Conditions** (kept manageable for the testbed):
   - No-defense;
   - Rule (tuned, using the same structured features);
   - Game (uniform prior);
   - Game+Classifier belief;
   - **LLM-MTD** (Claude Sonnet, R0+R2);
   - a model-ladder subset (Haiku, Opus, gemma4:e4b) run on LLM-MTD only;
   - Oracle (diagnostic only).
10. **Budget** (observation windows of 20–30 s; 4 steps ≈ 4–5 min per episode):
    - main campaign: 6 scenarios × 5 conditions × 12 seeds = 360 episodes ≈ 27 h of testbed time;
    - model ladder: 6 × 3 × 6 = 108 episodes ≈ 8 h;
    - about 290 LLM calls per LLM condition.
11. **Statistics:**
    - pair conditions by seed (same attacker RNG and benign workload);
    - binary outcomes: exact McNemar;
    - continuous outcomes: Wilcoxon signed-rank;
    - bootstrap 95% CIs and Holm correction;
    - report per scenario and pooled.

**Emulation tables and figures**

- **T-B1** Environment (old).
- **T-B2** Scenario and attack setup.
- **T-B3** Main comparison, upgrading the old `tab:main_compare_chart` with CIs: MPC, capability loss, time to containment, benign completion, flow rules, apply ms, decision latency.
- **T-B4** Stage validity (old). The fallback and timeout rows should now be close to zero.
- **T-B5** LLM ranking case study (old), now showing the cited evidence and the attack hypothesis.
- **F-B1** Stage trace (old figure): one S1 episode, LLM-MTD vs Game, showing the attacker adapting.
- **F-B2** Security–service Pareto plot: MPC or capability loss vs benign completion, one marker per condition.
- **F-B3** Latency and decision-age distribution by model.
- **F-B4** Rotation: attacker rediscovery time vs rotation period T (10/30/120 s). This links to the break-even appendix that `main.tex` already has.

---

## 4. Hypotheses to pre-register, and the evidence for each

| H | Claim | Evidence | What would falsify it |
|---|---|---|---|
| H1 Perception | LLM belief macro-F1 > keyword and classifier baselines on held-out evidence formats | F-A9; S6 | classifier ≥ LLM |
| H2 Decision | Game + LLM belief beats Game (uniform) on MPC/SAL_cum and closes ≥ X% of the gap to Oracle; Placebo ≈ Game | T-A3, F-A8, T-B3 | Placebo ≈ LLM |
| H3 Dose-response | Outcomes improve with λ up to an optimum, and with model capability (Haiku < Sonnet < Opus) | F-A7, F-A9 | flat curves (the old paper's Llama ≈ GPT) |
| H4 Adaptation | Faster recovery after a regime switch or an attacker fallback | F-A10, F-B1 | equal recovery |
| H5 Boundary | With structured-only evidence, LLM ≈ Game | info ablation | — report it openly; it shows *when* the LLM is needed |

**Integrity guardrails:**

- Baselines must see the same information.
- Freeze prompts and thresholds after a pilot on separate seeds.
- Never tune on S6.
- Keep the Oracle out of primary comparisons.
- Report scenarios where the LLM does not help.

A design where context matters is legitimate because real MTD decisions are context-dependent. It stays legitimate only if the baselines are strong.

---

## 5. File-by-file change list

### P0 — required before any new campaign

| File | Change |
|---|---|
| `defender/decision/llm_client.py` | Add a `claude_cli` provider (OAuth, §6) and an `anthropic` provider (API key). Preflight with `claude auth status`. Log the resolved model ID per call. Accept a JSON schema. |
| `eval/configs/models/hybrid_game_llm_claude.yaml`, `llm_only_claude.yaml` (new) | `provider: claude_cli`, `model_name: sonnet`, `timeout_seconds: 60`. |
| `defender/decision/defender_selector.py` → `_candidate_record` | Remove the hard-coded per-family estimates. Supply declared action semantics (what each family stops and what it costs). In Game+LLM, also supply the `game_model.MITIGATION` row per attack class. Give rotation and hardening correct descriptions. |
| `defender_selector.py` → `_build_prompt_payload` | Add an `evidence` block: alerts, log excerpts, CTI, ops notes, and the last N steps with their outcomes. Require `attack_hypothesis` (a class distribution plus cited evidence) in the output. Make the ID field an `enum` of eligible IDs. |
| `defender_selector.py` → `_build_prompts`, `eval/configs/prompts/defender_system.txt` | Delete "If uncertain, prefer observe". Add an MTD doctrine: rotation breaks recon and re-discovery; metering is for pressure; harden or isolate is for exploits; observe is for benign. Ask for the hypothesis first, then the action. |
| `eval/runners/run_stage.py` | Refresh the state after the pre-check (between lines 1756 and 1765). Reorder the decision path to: state → evidence → LLM R0 → game with belief → selection (optional R1 review) → mission guard → execute. Add a scripted, seeded attacker policy instead of `policy_selector.select_strategy` on the defender's populations (line 1707). |
| `game/game_model.py` | `evolutionary_step(..., attack_class_belief=None, belief_weight=0.0)` reweights attacker shares before `expected_utilities`. Add a benign pseudo-attacker so that observe can be optimal. |

### P1 — the emulation redesign

| File | Change |
|---|---|
| `game/state_builder.py` | Populate `inferred_attack` and `evidence_text`; add detectors (scan, rate, error-pattern) over Ryu stats and service logs. |
| `environment/services/edge-gateway/app.py`, `edge-worker/app.py` | Emit structured access logs to cloud_logger, with no attacker labels. |
| `attacker/adversaries/*.yml`, `attacker/scenarios/attack_scenarios.json` | Adaptive fallback branches; scenarios S1–S6; benign-burst generator. |
| `eval/experimental_controls.py`, `eval/configs/experiments/` | `stages_per_episode: 4`, no reset inside an episode, new condition list, pre-registered thresholds. |
| `eval/metrics/*`, `tools/run_benign_workload.py` | MPC, per-class success criteria, time to containment, max depth, rediscovery time; continuous benign workload. |
| `eval/reports/build_tables.py`, `build_figures.py` | Tables T-B* and figures F-B*; paired statistics, CIs, Holm correction. |
| `defender/decision/active_pool_manager.py` | Wire it into the run loop with $B_{\text{act}}$, demotion rules and audit records (currently a placeholder). |

### P2 — Tier A simulator

| Path | Change |
|---|---|
| `sim/` (new) | Simulator on top of `game_model` payoffs; evidence generator; baselines (keyword, classifier, placebo, bandit/DQN); λ/ε/noise sweeps; LLM cache; CSV export in the old `pics/data_*.csv` format so the old pgfplots code can be reused. |

---

## 6. Claude via the OAuth token

### Setup (on the machine that runs the evaluator)

1. Install the Claude Code CLI, then run `claude setup-token`. This needs a Pro, Max, Team or Enterprise plan. The command prints a one-year token and does not save it.
2. Put `CLAUDE_CODE_OAUTH_TOKEN=...` in `.env`, which is already in `.gitignore`, or in the runner's environment.
3. **Unset `ANTHROPIC_API_KEY`.** In `-p` mode an API key outranks the OAuth token.
4. **Do not pass `--bare`.** Bare mode does not read `CLAUDE_CODE_OAUTH_TOKEN`.
5. Check that `claude auth status` reports `"authMethod": "oauth_token"`.

### Caveats

- **Usage comes from your subscription limits**, the same pool as interactive use. A campaign of about 1–2k Haiku/Sonnet calls is reasonable, but schedule runs around the limit windows and log the `total_cost_usd` estimate from the JSON output.
- **`claude -p` has no temperature flag.**
  - Keep prompts fixed.
  - Report decision self-consistency by re-asking 3× on a sample of states.
  - Treat seeds as replications.
  - For temperature 0 and exact model pinning in the camera-ready version, use the `anthropic` provider with a Console API key. Anthropic's Oct 2026 update says Max/Team plans include monthly API credits usable with a linked Console key; check your plan.
- **Aliases such as `sonnet` move over time.** Store the resolved model ID from the JSON output with every decision trace.
- **This is for personal research runs.** If you release the code, document the API-key provider as the default; Anthropic does not allow third-party products to offer claude.ai login.

### Code — additions to `defender/decision/llm_client.py`

```python
import os, shutil, subprocess, tempfile

# in __init__:
        self.effort = str(config.get("effort", "") or "")           # e.g. "low" for Haiku/Sonnet speed
        self.cli_path = str(config.get("cli_path", "claude"))
        self.json_schema = config.get("json_schema")                 # dict or None

# in preflight(), before the "ollama" branch:
        if self.provider == "claude_cli":
            exe = shutil.which(self.cli_path)
            if not exe:
                result["error"] = "claude CLI not found; install Claude Code"
                return result
            try:
                out = subprocess.run([exe, "auth", "status"], capture_output=True, text=True,
                                     timeout=timeout_seconds, env=self._claude_env())
                method = json.loads(out.stdout or "{}").get("authMethod", "")
            except Exception as error:
                result["error"] = f"{type(error).__name__}:{error}"
                return result
            result.update(reachable=True, model_present=True,
                          ok=(method == "oauth_token"),
                          model_digest=f"alias:{self.model_name}")
            if method != "oauth_token":
                result["error"] = f"expected authMethod=oauth_token, got {method!r} (run: claude setup-token)"
            return result

    def _claude_env(self) -> dict:
        env = dict(os.environ)
        env.pop("ANTHROPIC_API_KEY", None)   # API key outranks the OAuth token in -p mode
        return env

# in complete_json(), before `raise ValueError(...)`:
        if self.provider == "claude_cli":
            return self._complete_claude_cli(system_prompt, user_prompt, started_at)
        if self.provider == "anthropic":
            return self._complete_anthropic(system_prompt, user_prompt, started_at)

    def _complete_claude_cli(self, system_prompt, user_prompt, started_at):
        exe = shutil.which(self.cli_path) or self.cli_path
        last_error = ""
        for attempt in range(self.max_retries + 1):
            with tempfile.TemporaryDirectory() as cwd:   # empty cwd: no CLAUDE.md / project settings
                sys_file = os.path.join(cwd, "system.txt")
                with open(sys_file, "w", encoding="utf-8") as handle:
                    handle.write(system_prompt)
                cmd = [exe, "-p", "Select the defender strategy for the incident JSON on stdin.",
                       "--output-format", "json", "--model", self.model_name,
                       "--system-prompt-file", sys_file,
                       "--tools", "", "--disallowedTools", "mcp__*",
                       "--no-session-persistence", "--max-turns", "3"]
                if self.json_schema:
                    cmd += ["--json-schema", json.dumps(self.json_schema)]
                if self.effort:
                    cmd += ["--effort", self.effort]
                try:
                    proc = subprocess.run(cmd, input=user_prompt, capture_output=True, text=True,
                                          timeout=self.timeout_seconds, env=self._claude_env(), cwd=cwd)
                    envelope = json.loads(proc.stdout or "{}")
                except Exception as error:
                    last_error = f"{type(error).__name__}:{error}"
                    continue
            if proc.returncode != 0 or envelope.get("is_error"):
                last_error = str(envelope.get("result") or proc.stderr)[:400]
                continue
            structured = envelope.get("structured_output")
            raw_text = json.dumps(structured) if structured is not None else str(envelope.get("result", ""))
            resolved = ",".join(sorted((envelope.get("modelUsage") or {}).keys())) or f"alias:{self.model_name}"
            return LLMResponseTrace(
                provider=self.provider, model_name=self.model_name, raw_text=raw_text,
                latency_ms=(time.monotonic() - started_at) * 1000, retries_used=attempt,
                prompt_preview=user_prompt[:240], system_prompt=system_prompt, prompt_full=user_prompt,
                prompt_version=DEFENDER_PROMPT_VERSION, model_digest=resolved, created_at=_utc_now_iso(),
            )
        raise RuntimeError(f"claude -p failed: {last_error}")

    def _complete_anthropic(self, system_prompt, user_prompt, started_at):
        import anthropic                       # pip install anthropic; reads ANTHROPIC_API_KEY
        client = anthropic.Anthropic(timeout=self.timeout_seconds, max_retries=self.max_retries)
        message = client.messages.create(
            model=self.model_name, max_tokens=1500, temperature=self.temperature,
            system=system_prompt, messages=[{"role": "user", "content": user_prompt}],
        )
        raw_text = "".join(block.text for block in message.content if block.type == "text")
        return LLMResponseTrace(
            provider=self.provider, model_name=self.model_name, raw_text=raw_text,
            latency_ms=(time.monotonic() - started_at) * 1000, retries_used=0,
            prompt_preview=user_prompt[:240], system_prompt=system_prompt, prompt_full=user_prompt,
            prompt_version=DEFENDER_PROMPT_VERSION, model_digest=message.model, created_at=_utc_now_iso(),
        )
```

Notes on the code:

- `model_digest()` currently returns `unavailable:non-ollama-provider` for anything that is not Ollama. Make it return the resolved ID for the Claude providers.
- Check the JSON field names (`structured_output`, `is_error`, `modelUsage`) against the output of your installed CLI with one manual `claude -p ... --output-format json` call.
- If your CLI version supports `--safe-mode`, add it as well. The empty temporary working directory already avoids project settings.

### Model config — `eval/configs/models/hybrid_game_llm_claude.yaml`

```yaml
model:
  name: hybrid_game_llm_claude
  mode: egt_llm
llm:
  provider: claude_cli        # OAuth via CLAUDE_CODE_OAUTH_TOKEN
  model_name: sonnet          # haiku | sonnet | opus for the model ladder
  effort: low
  timeout_seconds: 60
  llm_timeout_seconds: 60
  max_retries: 1
  strict_json: true
# ...rest identical to hybrid_game_llm.yaml
```

Build the decision JSON schema per call, so that `selected_defender_strategy_id` is an `enum` of the currently eligible IDs and `attack_hypothesis` is an object with one probability per class. Pass it as `json_schema` in the LLM config.

---

## 7. Roadmap

| Phase | Duration | Work | Exit check |
|---|---|---|---|
| 0 | 2–3 days | Claude provider; fixes 1, 2, 4, 5 from §1.2; rerun the existing 75-trial design with Haiku and Sonnet. | LLM conditions no longer lose to Rule/Game on capability loss. This removes the "LLM is worse" headline but does not yet show a benefit. |
| 1 | 1–2 weeks | Decouple the attacker; evidence channel; R0 belief in the game; multi-step adaptive episodes; MPC endpoint; S1–S5. Pilot on 3 seeds, then freeze prompts and thresholds. | Pilot shows the scenarios separate the blunt policies. |
| 2 | 1–2 weeks, parallel, no testbed | Tier A simulator, baselines, sweeps, model ladder. | F-A1…F-A10 drafts. |
| 3 | about 1 week of testbed time | Final emulation campaign, model ladder, held-out S6. | T-B3 with CIs. |
| 4 | 1–2 weeks | Rewrite the paper (§8). | — |

---

## 8. Paper restructuring

- **Keep from the new paper:**
  - the evidence contract and the double-checked capability loss;
  - the mission guard;
  - the careful validity section;
  - the IP-rotation implementation and the break-even appendix;
  - the terminology box (trial, step, stage, epoch).
- **Bring back from the old paper:**
  - Preliminaries (SAL/SAP) in the main body;
  - attacker classes A1–A4;
  - the active/pool library and bounded controllability;
  - episode-level figures;
  - the LLM backend table, now with a real spread and latency;
  - the two-tier evaluation.
- **New contributions to state:**
  - the LLM as a belief and strategy-space layer inside EGT, under bounded controllability;
  - the two-tier evaluation with counterfactual ablations and dose-response;
  - a class-appropriate, security-plus-service endpoint on a live SDN testbed.
- **Abstract and discussion:**
  - replace "the deterministic baselines remove the tested capability more often" with the new results, whatever they turn out to be;
  - state explicitly the conditions under which the LLM helps (semantic evidence, novelty, non-stationarity) and when it does not (fully structured, stationary settings). That boundary statement is what makes a positive result credible.

---

## 9. Open questions

1. Where is the old analytical simulator code (the anonymous repo `LLM_MTD-8B5A` cited in `main_old.tex`)? If it can be recovered, Phase 2 is mostly porting; if not, it is a rebuild.
2. Which machine runs the evaluator? It needs the `claude` CLI and the token.
3. Which Claude plan do you have? This determines how large the model-ladder and simulation sweeps can be.
