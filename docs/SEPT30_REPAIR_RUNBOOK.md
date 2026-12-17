# September 30 deployment and evaluation runbook

This runbook is limited to the authorized isolated Containernet/Caldera lab.
It does not authorize public or production targeting.

## 1. Prerequisites and source gate

Use a clean, committed and tagged checkout. Rotate the Caldera credentials
that were previously present in Git. The campaign gate rejects a dirty tree.

```bash
python3.11 -m venv .venv-eval
source .venv-eval/bin/activate
python -m pip install -U pip
python -m pip install -r requirements-eval.txt

python tools/validate_experiment_model.py
python -m pytest -q
python -m compileall -q attacker defender environment eval game tools
```

Use a separate Python 3.10/3.11 environment for Ryu and the system Python that
already imports Mininet for the topology. Keep `LLM_MTD_DYNAMIC_MODEL` unset;
the dynamic topology is still incomplete.

## 2. Rebuild changed live components

The cloud logger, gateway, worker and Caldera abilities changed. Rebuild the
images and resynchronize Caldera before a pilot.

```bash
bash scripts/build_images.sh
set -a; source .env; set +a
python scripts/sync_caldera_resources.py \
  --caldera-url "$CALDERA_BASE_URL" --api-key "$CALDERA_API_KEY"
```

If the YAML abilities are not resynchronized, their events lack v3 identifiers
and the repaired evaluator correctly leaves their outcomes unknown.

## 3. Start the isolated lab

The checked-in model configs use Ollama port 11435.

```bash
OLLAMA_HOST=127.0.0.1:11435 ollama serve
ollama pull gemma4:e4b
```

The health gate performs a real generation, not just a tag lookup, so an
incomplete Ollama installation cannot pass. On a CPU-only host with about
8 GiB RAM, install the reversible text-only runner shim after extracting a
complete Ollama distribution. It preserves the original runner, enables mmap,
and omits the unused vision projector; the evaluation model weights and tag do
not change.

```bash
OLLAMA_INSTALL_DIR=/absolute/path/to/ollama-v0.35.0 \
  bash scripts/install_ollama_low_memory_runner.sh
LLAMA_ARG_FIT=off OLLAMA_CONTEXT_LENGTH=2048 \
OLLAMA_HOST=127.0.0.1:11435 /absolute/path/to/ollama-v0.35.0/bin/ollama serve
```

Restore the stock runner with the same command plus `--restore`.

Start Caldera v4 in its own checkout (`--insecure` only in this isolated lab),
then clean stale Mininet state before starting Ryu:

```bash
sudo mn -c
source .venv-ryu/bin/activate
ryu-manager --observe-links environment/sdn/controller_app.py
```

In another terminal:

```bash
sudo -E /usr/bin/python3 environment/network/topology.py
```

Load `.env`, deploy the three scenario agents, and start the bridge with
explicit callbacks:

```bash
set -a; source .env; set +a
bash scripts/deploy_agents.sh

LOGGER_PORT=$(docker port mn.cloud_logger 8000/tcp | head -1 | cut -d: -f2)
POLICY_PORT=$(docker port mn.cloud_policy 8000/tcp | head -1 | cut -d: -f2)
python attacker/engine/caldera_dispatch_bridge.py \
  --port 9000 --caldera-url "$CALDERA_BASE_URL" --api-key "$CALDERA_API_KEY" \
  --group red \
  --logger-url "http://127.0.0.1:${LOGGER_PORT}/attack/event" \
  --policy-url "http://127.0.0.1:${POLICY_PORT}/context"
```

Optionally start the dashboard on localhost:

```bash
DASHBOARD_HOST=127.0.0.1 python dashboard/dashboard_server.py
bash scripts/check_stack_health.sh
```

Pass signal: every health check succeeds and the required `sen4`, `sen6`, and
`edge2_gw` Caldera agents are alive, trusted, and use a control-channel
`sleep_max` of at most five seconds. The deployment script configures a 1–2
second cadence so dispatch plus result collection remains inside the declared
75-second observation window. Cleanup is scoped to this lab:

```bash
bash scripts/drive_mtd_actions.sh clear-all
sudo mn -c
```

Run `sudo mn -c` only after the experiment because it stops the lab topology.

## 4. Non-live validation and readiness

```bash
mkdir -p evaluation_runs_v3/readiness
python tools/check_campaign_readiness.py \
  --out evaluation_runs_v3/readiness/offline.json \
  --gate offline
```

Pass signal: `selected_gate_ready=true`. The current dirty checkout is expected
to fail until the operator commits the repaired source. `--diagnostic` records
the failure without authorizing paper use.

## 5. Small repaired pilot

This creates `evaluation_runs_v3/runs/<run-id>/schedule.json`, one trial per
condition, a benign request ledger, raw stage records, a report and an
independent audit. It never uses the historical `outputs/` tree.

```bash
set -a; source .env; set +a
SCENARIOS="sen4_edge2_clouddb" SEEDS="42" \
  bash scripts/run_repaired_pilot.sh
```

Pass signals:

- five identifiable conditions are present;
- pre/post operation and correlation IDs differ for reactive conditions;
- no foreign, duplicate, stale or reused event is accepted;
- each condition has attempted and eligible counts;
- attacker outcomes remain loss, continuing, unknown or invalid;
- the benign ledger reports offered/completed/correct/deadline/late/failure/
  timeout counts and p95/p99 sample counts;
- `audit/independent_audit_v1.json` has `passed=true` and
  `readiness.live_pilot_valid=true`.

For troubleshooting only:

```bash
DIAGNOSTIC_RUN=1 bash scripts/run_repaired_pilot.sh
```

That override is recorded and is not paper-eligible.

## 6. Gated comparative campaign

Choose final seeds/repetitions from pilot variance and a declared precision or
effect target. The default five seeds are only an operational starting point.

```bash
export PILOT_AUDIT=/absolute/path/to/pilot/audit/independent_audit_v1.json
SCENARIOS="sen4_edge2_clouddb sen6_edge3_clouddb edge2_gateway_clouddb" \
SEEDS="42 43 44 45 46" STAGES_PER_EPISODE=1 \
  bash scripts/run_gated_campaign.sh
```

The command refuses to start unless source, live health and pilot audit gates
pass. Conditions are counterbalanced within scenario/seed blocks. Seeds are
the independent units; stages inside a shared episode are not treated as IID.

## 7. Reports and independent audit

For an existing new v3 run:

```bash
RUN=evaluation_runs_v3/runs/<run-id>
python tools/audit_experiment_run.py \
  --run-dir "$RUN" --out "$RUN/audit/independent_audit_v1.json" \
  --campaign-gate
python -m eval.cli build-report --run-dir "$RUN" --paper-mode --extensions
```

Primary security and service outcomes remain separate. The generated
`trial_outcome_summary.csv` reports all attempted, eligible, capability-loss,
continuing, unknown and invalid trials at trial level. Do not convert unknowns
to failures/wins, remove poorly performing trials, or present forced actuator
diagnostics and analytical hardening sweeps as selector effectiveness.
