# LLM-MTD journal revision: deploy and run guide

This guide covers moving the modified code to the compute node, connecting Claude through your OAuth token, and producing the simulation and emulation results.

> **Status of the results.** Nothing in this folder is a real result yet. The live testbed (Mininet/Ryu/Caldera) and the
> real Claude calls can only run on your node. Everything below was tested with unit tests, offline
> `run-stage` calls and a fake `claude` binary: **261 tests pass**. Run the pilot in Step 6 before the long campaign.

---

## 0. What changed

| Area | Change | Files |
|---|---|---|
| Claude backend | New `claude_cli` provider (`claude -p` + `CLAUDE_CODE_OAUTH_TOKEN`) and an `anthropic` provider (API key). Supports structured output (JSON schema), drops CLI flags that older versions reject, records the resolved model ID and cost. | `defender/decision/llm_client.py` |
| LLM prompt | Removed the hard-coded per-action "security gain" values, which contradicted the game. Each candidate now carries its effectiveness per attack class, its critical-flow impact and its parameters. The prompt adds the evidence, the episode history and an attack hypothesis. The selected-ID field is an `enum` of eligible IDs. Removed the "prefer observe" bias. | `defender/decision/defender_selector.py`, `action_semantics.py`, `eval/configs/prompts/defender_system.txt` |
| LLM role R0 | New condition `game_llm_belief`: the LLM infers an attack-class belief from evidence, the evolutionary game reweights its attacker model with it, and the game decides. | `defender/decision/belief.py`, `game/game_model.py` (`attack_class_belief`, `belief_weight`) |
| Evidence | Emulated NIDS/log/CTI feed with stated detection, confusion, decoy and false-alert rates. Formats: `suricata`, `syslog`, and a held-out `zeek_json`. Text is label-free; the ground truth is stored separately for evaluation. | `defender/decision/evidence.py`, `eval/configs/evidence/cti_advisories.json` |
| Fair baseline | The attacker is no longer selected by the defender's game. A seeded adaptive playbook switches technique when blocked and escalates when it succeeds. | `attacker/scenarios/playbook.py`, `adaptive_playbooks.json`, `eval/runners/run_stage.py` |
| Stale state | The state is rebuilt after the capability pre-check, before the decision. | `eval/runners/run_stage.py` |
| Game model | `mitigation_profile` (`legacy` or `calibrated_v2`, which is phase-specific). Mission-aware penalty `omega_mission` per critical flow cut. Benign hypothesis. Defaults reproduce the old model exactly. | `game/game_model.py`, `game/strategy_space_journal.json` |
| Multi-step episodes | 4 decisions per episode. Defenses persist inside an episode; reset only at episode start. Resume support. | `scripts/run_journal_campaign.sh`, `tools/make_journal_configs.py` |
| Simulator (Tier A) | Old-paper style: attacker classes A1–A4, active/pool library, regime switches, a novel exploit. Conditions: EGT, keyword, classifier, placebo, bandit, LLM-only, EGT+LLM, LLM-MTD (+pool), oracle. Experiments: λ sweep, noise sweep, held-out format, mission sensitivity, model ladder. | `sim/` |
| Reports | Paired statistics (Wilcoxon, exact McNemar, bootstrap CI, Holm), LaTeX tables, pgfplots CSVs (old figure format) and PNG/PDF figures. | `eval/reports/journal_report.py`, `journal_stats.py` |
| Health check | `LLM_HEALTH_BACKEND=claude` checks the Claude CLI instead of Ollama. | `scripts/check_stack_health.sh` |
| Tests | New tests for all of the above. | `tests/test_journal_*.py` |

Review the changes on Windows with `git diff --stat` and `git diff`. On Linux/WSL use `git -c core.fileMode=false diff` to hide permission-bit noise.

---

## 1. Copy the code to the compute node

From **Windows PowerShell** in `C:\Users\reza\Desktop\najafi\PHD\MTD`, create a code-only archive. It excludes old runs, caches and your `.env` with the Caldera secrets.

```powershell
tar --exclude=LLM_MTD_AUG_IP_HOP/evaluation_runs_v3 --exclude=LLM_MTD_AUG_IP_HOP/evaluation_diagnostics_v3 `
    --exclude=LLM_MTD_AUG_IP_HOP/output --exclude=LLM_MTD_AUG_IP_HOP/outputs --exclude=LLM_MTD_AUG_IP_HOP/_to_delete `
    --exclude=LLM_MTD_AUG_IP_HOP/report_aug13 --exclude=LLM_MTD_AUG_IP_HOP/tmp --exclude=__pycache__ `
    --exclude=LLM_MTD_AUG_IP_HOP/.env --exclude=LLM_MTD_AUG_IP_HOP/.env-old `
    -czf llm_mtd_journal.tgz LLM_MTD_AUG_IP_HOP
scp llm_mtd_journal.tgz <user>@<node>:~/
```

On the **node**, back up the current copy, then unpack over it. This keeps the node's `.env` and existing runs.

```bash
cd ~
cp -a LLM_MTD_AUG_IP_HOP LLM_MTD_AUG_IP_HOP.bak-$(date +%F)      # if it already exists
tar -xzf llm_mtd_journal.tgz                                     # creates/updates ~/LLM_MTD_AUG_IP_HOP
cd ~/LLM_MTD_AUG_IP_HOP
sed -i 's/\r$//' scripts/*.sh                                    # only needed if you see "bad interpreter: ^M"
chmod +x scripts/*.sh
```

## 2. Python dependencies

```bash
python3 -m pip install -r requirements-eval.txt                  # pydantic, pyyaml, pandas, numpy, matplotlib, pytest ...
# optional, only for the API-key provider:  python3 -m pip install anthropic
```

## 3. Claude Code and the OAuth token

1. Install the CLI on the node. With npm (Node ≥ 22, no `sudo`): `npm install -g @anthropic-ai/claude-code`. Alternatively, use the native installer command from https://code.claude.com/docs/en/setup.
2. Check the install: `claude --version` (and `claude doctor` if needed).
3. Create the token: run `claude setup-token`. It needs a browser and a Pro/Max/Team/Enterprise plan. You can run it on your laptop; the one-year token it prints works on any machine.
4. Store the token on the node, readable only by you:

   ```bash
   cat > ~/.llm_mtd_claude.env <<'TOKEN'
   export CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-...your-token...
   unset ANTHROPIC_API_KEY
   TOKEN
   chmod 600 ~/.llm_mtd_claude.env
   echo 'source ~/.llm_mtd_claude.env' >> ~/.bashrc && source ~/.llm_mtd_claude.env
   ```

5. Confirm the auth method: `claude auth status` must show `"authMethod": "oauth_token"`.

Notes:

- `ANTHROPIC_API_KEY` outranks the token in `-p` mode. The code removes it for every Claude call, but keep it unset anyway.
- Do not add `--bare`: bare mode ignores `CLAUDE_CODE_OAUTH_TOKEN`.
- Calls count against your subscription usage limits. If you hit a limit, wait and re-run the same command. Simulator answers are cached, and the campaign resumes (`RESUME_RUN_DIR`).
- Run the long jobs as the normal user who can use Docker (in the `docker` group), inside `tmux`. If you run them with `sudo`, use `sudo -E`, and the `claude` binary must also be on root's PATH.

## 4. Smoke test (about 5 minutes; testbed not required)

```bash
cd ~/LLM_MTD_AUG_IP_HOP
MODEL=haiku bash scripts/journal_smoke_test.sh
```

It runs:

1. the unit tests;
2. one real Claude belief call (prints the latency and the resolved model ID);
3. an offline `run-stage` for every journal condition;
4. a 20-episode simulation with the real LLM, plus its report.

It must end with `SMOKE TEST PASSED`.

## 5. Simulation results (Tier A; no testbed needed; run first)

```bash
tmux new -s sim
cd ~/LLM_MTD_AUG_IP_HOP && source ~/.llm_mtd_claude.env

# cheap trial run first (~10-20 min)
OUT=sim_trial SEEDS=2 EPISODES=60 PHASE=main bash scripts/run_journal_simulation.sh

# full set: main + held-out + lambda + noise + mission + model ladder (haiku/sonnet/opus)
OUT=sim_results MODEL=sonnet SWEEP_MODEL=haiku bash scripts/run_journal_simulation.sh

# sensitivity to the mitigation profile (reviewers will ask)
OUT=sim_results MODEL=sonnet PHASE=legacy bash scripts/run_journal_simulation.sh
```

- **Budget.** The defaults are 200 episodes × 5 seeds × 4 attacker classes. Answers are cached by masked evidence pattern, so most decisions reuse a verdict. With the fake CLI, `game_llm_belief` needed about 900 unique calls for 4,000 decisions. Expect a few thousand Claude calls for the full set, at roughly 5–10 s each with 4 workers in parallel. `WORKERS=8` is faster, but may hit usage limits sooner.
- **Output.** `sim_results/report/` contains `SUMMARY.md`, `tables/*.tex|csv`, `figures/*.png|pdf` and `pgf/*.csv`.

## 6. Emulation results (Tier B; live testbed)

1. **Start the testbed** exactly as before (`DEPLOYMENT_IP_HOP.md`: Ryu controller, topology, Caldera + bridge, agents, dashboard/core). Then check it:

   ```bash
   LLM_HEALTH_BACKEND=claude bash scripts/check_stack_health.sh
   ```

2. **Pilot** (2 seeds × 3 steps; about 2–3 h). Check that stages run and that the report is sensible before the long campaign:

   ```bash
   tmux new -s emu
   cd ~/LLM_MTD_AUG_IP_HOP && source ~/.llm_mtd_claude.env
   OUTPUT_ROOT=evaluation_runs_journal SEEDS="1 2" STEPS=3 bash scripts/run_journal_campaign.sh
   cat evaluation_runs_journal/runs/*/reports/journal/SUMMARY.md
   ```

   Check:
   - `logs/failed_stages.jsonl` should be empty or small;
   - `reports/journal/tables/emu_step_outcomes.csv` should mostly show `contained`/`continuing` (not `unknown`);
   - the playbook switches technique after a block (`steps.csv`, column `attacker`).

   If many stages are `unknown`, increase `WINDOW` (e.g. `WINDOW=45`).

3. **Main campaign.** The default is 3 scenarios × 12 seeds × 8 conditions × 4 steps = 1,152 stages, about 1.5 min each, so roughly 30 h. Split it by scenario if needed:

   ```bash
   OUTPUT_ROOT=evaluation_runs_journal bash scripts/run_journal_campaign.sh
   # or per scenario:
   SCENARIOS=sen4_edge2_clouddb bash scripts/run_journal_campaign.sh
   ```

4. **Resume** after any interruption. Finished steps are skipped:

   ```bash
   RESUME_RUN_DIR=evaluation_runs_journal/runs/<run-id> bash scripts/run_journal_campaign.sh
   ```

5. **Model ladder on the testbed** (secondary; local needs Ollama running):

   ```bash
   LADDER=1 INCLUDE_ORACLE=0 CONDITIONS="game_llm_belief" SEEDS="1 2 3 4 5 6" bash scripts/run_journal_campaign.sh
   ```

6. **Held-out alert format on the testbed** (optional): add `EVIDENCE_STYLE=zeek_json` to any of the commands above.

7. **Rebuild a report** at any time:

   ```bash
   python3 -m eval.reports.journal_report emulation --run-dir evaluation_runs_journal/runs/<run-id>
   ```

Conditions and their information:

| condition | decides | sees game | sees evidence | LLM |
|---|---|---|---|---|
| `no_defense` | observe | – | – | – |
| `contextual_rule` | rule | – | structured flags | – |
| `game_only` | EGT | yes | – | – |
| `game_keyword_belief` | EGT + keyword belief | yes | alert text | – |
| `llm_no_game` | LLM | no | yes | Claude |
| `game_plus_llm` | LLM over the game priors | yes | yes | Claude |
| `game_llm_belief` (**LLM-MTD**) | EGT + LLM belief | yes | yes | Claude |
| `game_oracle_belief` | EGT + true class | yes | – | diagnostic only, not in the primary comparison |

## 7. Bringing results back and into the paper

```bash
# on the node
tar -czf journal_results.tgz sim_results/report sim_results_legacy_profile/report evaluation_runs_journal/runs/*/reports
# on Windows
scp <user>@<node>:~/LLM_MTD_AUG_IP_HOP/journal_results.tgz .
```

Mapping to the old paper:

| Old paper item | New file |
|---|---|
| Fig. active/pool size | `pgf/active_pool_game_llm_belief_pool.csv` (columns `episode, active_size, pool_size`) |
| Fig. q̄ trends | `pgf/defender_q_game_llm_belief.csv` |
| Fig. attacker strategy/path trends | `pgf/attacker_p_*.csv` |
| Fig. SAL/SAP, U_A/U_D, costs, ξ | `pgf/security_payoff_*.csv`, `costs_*.csv`, `xi_payoffs_*.csv` |
| Fig. robustness boxplots | `pgf/sal_cum_boxplot.csv` (quartiles per class × condition) |
| Table AC/SAL ranges | `tables/sim_ac_sal_ranges.tex` |
| Table override effect | replaced by `tables/sim_main_comparison.tex` (paired vs EGT, CI, Holm p) |
| Table LLM models | `tables/sim_model_ladder.tex` (now with latency and calls) |
| Emulation main table | `tables/emu_main_comparison.tex` |
| New | `sim_heldout.tex`, `sim_recovery.tex`, `sim_belief_accuracy.tex`, `figures/sim_lambda_sweep`, `sim_noise_sweep`, `sim_gap_closed_to_oracle`, `emu_security_service` |

The pgf CSVs use the same column names as the old `\addplot table[x=episode_k, ...]` code once you change `x=episode_k` to `x=episode`.

## 8. What to state in the paper (methodology transparency)

- The evidence feed is an **emulated IDS/log sensor** with stated detection, confusion, decoy and false-alert rates. The noise sweep reports sensitivity to them.
- `calibrated_v2` is a phase-specific mitigation profile. The `legacy` profile run is the sensitivity analysis.
- `omega_mission = 0.06` per critical flow cut, discounted to 0.5 for flows at a confirmed foothold. The mission sweep reports sensitivity.
- The attacker is independent of the defender's game (adaptive playbook in emulation; own replicator population plus regime switches in simulation).
- Simulator LLM verdicts are cached by masked evidence pattern (numbers removed). Report the cache statistics from `manifest.json`.
- `claude -p` exposes no temperature. Treat seeds as replications, and report the resolved model IDs from the traces. For camera-ready, the `anthropic` provider with a pinned model ID and `temperature 0` is the reproducible alternative.
- The oracle-belief condition is a diagnostic upper bound, not a deployable method.

## 9. Troubleshooting

| Symptom | Fix |
|---|---|
| `expected authMethod=oauth_token, got 'api_key'` | `unset ANTHROPIC_API_KEY`; re-source `~/.llm_mtd_claude.env` |
| `401` / `Invalid bearer token` | Run `claude setup-token` again; check that the token has no surrounding quotes or spaces |
| Calls stop with a usage-limit message | Wait for the window to reset; re-run the same command (cache and resume skip finished work) |
| `claude CLI not found` | Add the npm global bin to PATH (`export PATH="$(npm prefix -g)/bin:$PATH"`) or set `CLAUDE_CLI_PATH=/path/to/claude` |
| A CLI flag is rejected | Handled automatically (the flag is dropped and the call retried); update the CLI with `npm install -g @anthropic-ai/claude-code@latest` |
| Many `unknown` step outcomes | Increase `WINDOW`; check Caldera agents (`check_stack_health.sh`) |
| A stage failed | `evaluation_runs_journal/runs/<id>/logs/stage-<trial>-<step>.log`; the campaign continues and lists it in `logs/failed_stages.jsonl` |
| `reset_not_verified` in the audit for steps ≥ 2 | Expected: defenses persist inside an episode by design (step 1 is reset and verified) |

## Stopping and resuming

Only one campaign may run on the testbed at a time.  `run_journal_campaign.sh`
now takes a lock (`/tmp/llm_mtd_campaign.lock`); a second launch exits with
"Another campaign is already running".  It also re-reads the container ports
before every stage and records a recreated container in
`<run>/logs/container_restarts.jsonl`.

Stop everything:

    pkill -f run_journal_campaign.sh; pkill -f "eval.cli run-stage"; pkill -f run_benign_workload.py
    sleep 5; pgrep -fa "run_journal_campaign|eval.cli run-stage|run_benign_workload" || echo stopped

Inspect runs (progress, partial episodes, runs that overlapped in time):

    python3 tools/campaign_runs.py status

Remove contaminated or half-finished episodes (dry run first; raw/ is backed up):

    python3 tools/campaign_runs.py prune --run-dir <run> --drop-incomplete --drop-self-overlap --drop-restarted --dry-run
    python3 tools/campaign_runs.py prune --run-dir <run> --drop-incomplete --drop-self-overlap --drop-restarted
    # optional: --drop-window START [END]  (ISO UTC) for a period the testbed was disturbed

Resume (finished episodes are skipped, dropped ones rerun from step 1):

    RESUME_RUN_DIR=<run> nohup env OUTPUT_ROOT=evaluation_runs_journal SEEDS="..." STEPS=3 WINDOW=75 \
        bash scripts/run_journal_campaign.sh >> emu_full.log 2>&1 &
