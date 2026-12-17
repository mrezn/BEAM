# LLM_MTD_AUG_IP_HOP — full deployment & experiment guide

Zero to results: install everything, build and deploy every module and all
attacker agents, bring up the dashboard, run several scenarios, and produce the
figures for the paper. This build layers three extensions on the base system —
**IP shuffling**, **rate limiting that bites**, and **vulnerability-driven
attacker cost** — and is backward compatible (with no new env vars it behaves
like the base system).

> Everything is additive and tested: `mkdir -p tmp/pytest && python3 -m pytest -q`
> → the full unit/mocked suite passes (`python3 -m pytest -q`, currently ~188 tests;
> two run-selection tests need real sub-second file mtimes and are skipped on
> filesystems that don't preserve them). `python3 tools/validate_experiment_model.py` → exit 0.

**What you will have at the end**

- A live edge–cloud emulation (5 OVS switches, ~28 Docker service containers)
  under a Ryu SDN controller.
- Caldera driving real attacker operations from sandcat agents inside the entry
  nodes.
- A dashboard that shows **every node's current IP** and, during IP shuffling,
  **highlights the rotating node and shows its new virtual IP** live.
- Three results: the IP-shuffling asymmetry (attacker goes stale, mission
  survives), the rate-limit bite (delivery ratio vs meter drops), and the
  hardening flip (attacker abandons a hardened path).

Component / port map:

```
Host machine
  Ollama        :11434     Caldera        :8888     Dashboard     :8088
  Ryu OpenFlow  :6653      Ryu REST       :8080      Dispatch      :9000
  Containernet: 5 OVS switches (s_edge1/2/3, s_core, s_cloud), Docker nodes on 10.0.x.x
  MTD address directory: http://172.17.0.1:8080/mtd/addresses  (outside the shuffled subnets)
```

---

## Step 0 — System requirements

| Requirement | Version / notes |
|---|---|
| OS | Ubuntu 20.04 / 22.04 (or WSL2) |
| Python | 3.9+ |
| Docker | 20.10+ (BuildKit) |
| Containernet | Mininet fork with Docker support |
| Open vSwitch | 2.13+ (comes with Containernet) |
| Ryu | `pip install ryu` |
| Caldera | v4.x on `localhost:8888` |
| Ollama | optional — only for the LLM defender arm |
| MulVAL | optional — only to regenerate attack graphs |
| root / sudo | required for Containernet and Docker |

---

## Step 1 — Install packages

```bash
# 1a. OS packages
sudo apt-get update
sudo apt-get install -y python3-pip git curl openvswitch-switch docker.io

# 1b. Containernet (Mininet + Docker). If you do not already have it:
git clone https://github.com/containernet/containernet.git
cd containernet && sudo util/install.sh -W && cd ..

# 1c. Python dependencies for this project
cd LLM_MTD_AUG_IP_HOP/
pip install ryu requests pyyaml matplotlib pandas numpy pydantic
#   ryu      -> the SDN controller
#   matplotlib/pandas/numpy -> the report figures
#   requests/pyyaml -> Caldera sync + eval harness

# 1d. Confirm the code base is healthy before deploying anything
mkdir -p tmp/pytest && python3 -m pytest -q          # expect: 185 passed
python3 tools/validate_experiment_model.py           # expect: exit 0 (warnings OK)
```

> Ryu needs an older eventlet/Python; if `pip install ryu` conflicts, run the
> controller in its own venv. The pure-Python logic modules (`ip_pool`,
> `address_rotation`, `meter_stats`) import no Ryu and run anywhere.

---

## Step 2 — Configure `.env`

Create `.env` in the project root. The block below is the base config plus the
new MTD variables (all optional — omit them to run the base system).

```bash
# === Caldera (attacker) ===
CALDERA_BASE_URL=http://127.0.0.1:8888
CALDERA_API_KEY=your_caldera_api_key_here
CALDERA_USERNAME=red
CALDERA_PASSWORD=your_password
CALDERA_GROUP=red
CALDERA_DISPATCH_PORT=9000

# === LLM defender (optional) ===
LLM_PROVIDER=ollama
LLM_MODEL_NAME=gemma4:e4b  # must match llm.model_name in eval/configs/models/*.yaml
OLLAMA_BASE_URL=http://127.0.0.1:11434

# === Ryu / game / eval ===
DEFENDER_RYU_ACTION_URL=http://127.0.0.1:8080/mtd/action
STRATEGY_ATTACKER_DISPATCH_URL=http://127.0.0.1:9000/caldera/dispatch
STRATEGY_CLOUD_LOGGER_URL=
LLM_MTD_EVAL_RYU_STATUS_URL=http://127.0.0.1:8080/mtd/status
LLM_MTD_EVAL_RYU_METRICS_URL=http://127.0.0.1:8080/mtd/metrics
LLM_MTD_EVAL_RYU_ACTION_URL=http://127.0.0.1:8080/mtd/action
LLM_MTD_EVAL_OUTPUT_DIR=outputs

# === Dashboard ===
DASHBOARD_HOST=0.0.0.0
DASHBOARD_PORT=8088
DASHBOARD_RYU_URL=http://127.0.0.1:8080

# === MTD extensions (NEW — all optional) ===
# The address directory services resolve through. The host bridge is OUTSIDE
# the rotated 10.0.x.x space (like Caldera's C2), so the control plane stays up.
MTD_HOST_BRIDGE_IP=172.17.0.1
MTD_CONTROLLER_REST_PORT=8080
# NOTE: the Ollama REST port below must match llm.base_url in the model YAMLs
# (currently http://127.0.0.1:11435). Keep OLLAMA_BASE_URL, .env and the YAML in sync.
MTD_RESOLVER_TTL_SECONDS=2.0
ROTATION_EXCLUDED_NODES=cloud_logger,cloud_metrics,cloud_policy
# Make the attack loud enough for the meter to bite (used in the rate-limit arm)
ATTACK_REQUESTS=2000
ATTACK_SLEEP_SECONDS=0.005
```

Load it before running anything: `set -a; source .env; set +a`

---

## Step 3 — (Optional) Ollama for the LLM defender

Only needed for the `hybrid_game_llm` / `llm_only` arms. The `baseline_game`
arm — which is all you need for the three extension results — does not use it.

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull gemma4:e4b             # set the same name in .env LLM_MODEL_NAME and the model YAMLs
python3 -c "from defender.decision.llm_client import LLMClient; print(LLMClient({'provider':'ollama','model_name':'gemma4:e4b'}).preflight())"
```

---

## Step 4 — Build the Docker service images

Every service image now also carries the MTD address resolver, so rebuild once:

```bash
bash scripts/build_images.sh
docker images | grep llm-mtd-emo        # expect 8 images, all :latest
```

The images are: sensor-node, edge-gateway, edge-worker, cloud-db, cloud-object,
cloud-metrics, cloud-policy, cloud-logger. Each Dockerfile copies
`mtd_common.py` **and** `mtd_resolver.py`.

---

## Step 5 — Start the Ryu SDN controller

**Terminal 1** — must be up before the topology.

```bash
cd LLM_MTD_AUG_IP_HOP/
ryu-manager --observe-links environment/sdn/controller_app.py
```

Listens on `6653` (OpenFlow) and `8080` (REST). The controller now also starts
three background loops: the rotation timer, the meter-stats poller and the
stale-probe poller. Verify the new REST surface:

```bash
curl -s http://127.0.0.1:8080/mtd/status    | python3 -m json.tool | head -20
curl -s http://127.0.0.1:8080/mtd/addresses | python3 -m json.tool   # empty until a rotation starts
curl -s http://127.0.0.1:8080/mtd/meters    | python3 -m json.tool
curl -s http://127.0.0.1:8080/mtd/rotations | python3 -m json.tool
```

---

## Step 6 — Start the Containernet topology (deploys the node containers)

**Terminal 2** — root; Ryu must already be running.

```bash
cd LLM_MTD_AUG_IP_HOP/
sudo mn -c                                        # clean any stale state
sudo -E python3 environment/network/topology.py   # -E keeps your .env in scope
```

This builds the 5 switches and starts every service container (`mn.sen1` …
`mn.cloud_logger`) with its real IP and the MTD resolver environment injected.
When the Mininet CLI (`containernet>`) appears the fabric is live. Confirm the
containers and their addresses:

```bash
sudo docker ps --format '{{.Names}}' | grep '^mn\.' | sort
curl -s http://127.0.0.1:8080/mtd/status | python3 -c "
import sys,json; d=json.load(sys.stdin)
print('known hosts:', len(d.get('known_hosts',{})))
for ip,info in sorted(d['known_hosts'].items())[:6]: print(' ', ip, info.get('node'))"
```

---

## Step 7 — Set up Caldera and import the attacker resources

**7a — Start Caldera** (in its own checkout):

```bash
cd /path/to/caldera && python3 server.py --insecure &
# wait until http://127.0.0.1:8888 responds, then put the API key in .env
```

**7b — Import this project's abilities and adversaries** (idempotent). This now
includes the new `subnet_rescan` ability and the `rescan_and_abuse` adversary:

```bash
cd LLM_MTD_AUG_IP_HOP/
python3 scripts/sync_caldera_resources.py --caldera-url "$CALDERA_BASE_URL" --api-key "$CALDERA_API_KEY"
# verify the rescan adversary imported with a non-empty ability list
python3 scripts/check_caldera_adversary.py --adversary-id 5f2b7c8d-9e1a-4b3c-8d7e-6a5f4c3b2a19
```

---

## Step 8 — Deploy the attacker agents into every entry node

Without a live sandcat agent inside each entry container Caldera creates
operations but nothing executes. Deploy one agent per scenario entry node in a
single command:

```bash
set -a; source .env; set +a
bash scripts/deploy_agents.sh                 # deploys into sen4, sen6, edge2_gw
# expect: "3 alive agent(s): host=sen4 ... host=sen6 ... host=edge2_gw ..."
```

The script auto-detects the docker0 host IP, downloads sandcat once, copies it
into each `mn.<node>`, starts it against `http://<HOST_IP>:8888`, and verifies
registration. To target a subset: `NODES="sen4" bash scripts/deploy_agents.sh`.
If a node is missing, read its log: `sudo docker exec mn.sen4 cat /tmp/caldera_agent.log`.

> The sandcat C2 channel is `172.17.0.1:8888`, **outside** the shuffled
> `10.0.x.x` subnets — so agents stay alive across IP rotations; only the
> in-scenario targets go stale.

---

## Step 9 — Start the attacker dispatch bridge

**Terminal 3** — bridges the game engine to Caldera.

```bash
cd LLM_MTD_AUG_IP_HOP/
set -a; source .env; set +a
python3 attacker/engine/caldera_dispatch_bridge.py --port 9000
curl -s http://127.0.0.1:9000/health          # expect ok
```

---

## Step 10 — Start the dashboard

**Terminal 4** — serves the UI and proxies `/core`, `/mtd/*` to the live services.

```bash
cd LLM_MTD_AUG_IP_HOP/
sudo -E python3 dashboard/dashboard_server.py
# open http://127.0.0.1:8088/Dashboard.html
```

**Reading the new "Node Addresses & IP Shuffling" panel** (full-width band under
the topology):

- Every node shows its **current IP**, grouped by subnet (Edge 1/2/3, Cloud).
- A node that is **rotating** gets an amber ring + pulse, a `virtual IP` tag, its
  **epoch** and a **countdown** to the next hop.
- The instant an address changes, the card **flashes green**, shows the **new
  IP**, and prints the **old IP struck through** (`was 10.0.2.37`).
- `cloud_logger` / `cloud_metrics` / `cloud_policy` show **no-rotate** (they carry
  the evidence/control plane and are never shuffled).
- The summary line reports how many nodes are rotating, total rotations, and how
  many **stale attacker probes** hit dark addresses.

The panel refreshes every 2 s (independent of the 10 s metrics loop), so even a
fast `T=10s` rotation is caught and highlighted.

---

## Step 11 — Full-stack health check

```bash
set -a; source .env; set +a
echo "Ollama   :"; curl -sf http://127.0.0.1:11435/api/tags   >/dev/null && echo ok || echo "skip (LLM arm only)"
echo "Ryu      :"; curl -sf http://127.0.0.1:8080/mtd/status  >/dev/null && echo ok
echo "Bridge   :"; curl -sf http://127.0.0.1:9000/health      >/dev/null && echo ok
echo "Dashboard:"; curl -sf http://127.0.0.1:8088/            >/dev/null && echo ok
echo "Caldera  :"; curl -s http://127.0.0.1:8888/api/v2/agents -H "KEY: $CALDERA_API_KEY" \
  | python3 -c 'import sys,json;a=json.load(sys.stdin);print("alive:",[x["host"] for x in a if x.get("status")=="alive"])'
```

All five must be healthy before running scenarios.

---

## Step 12 — Smoke-test the three extensions (watch the dashboard)

Drive the MTD actions by hand with the helper and watch the dashboard react.

```bash
# 12a. IP shuffling — start rotating edge2_gw every 30 s
bash scripts/drive_mtd_actions.sh rotate edge2_gw 30
#   -> the edge2_gw card highlights and its IP starts changing every 30 s.
#   Confirm the mission still flows and the attacker's target is dark:
sudo docker exec mn.sen4 curl -s http://127.0.0.1:8000/config | python3 -m json.tool | grep -A2 resolved
sudo docker exec mn.sen4 sh -c 'curl -sS -m 2 http://10.0.2.1:8000/health || echo "gateway dark (expected)"'
bash scripts/drive_mtd_actions.sh status          # rotating interfaces + stale probes

# 12b. Rate limiting — meter sen4 at 128 kbps, then a loud attack
bash scripts/drive_mtd_actions.sh limit sen4 128
#   run the loud attack from the sensor (or let a scenario do it), then:
bash scripts/drive_mtd_actions.sh meters          # expect drop_ratio > 0.5

# 12c. Node hardening — raise edge2_vm_s4 attack cost x3
bash scripts/drive_mtd_actions.sh harden edge2_vm_s4 3.0
curl -s http://127.0.0.1:8080/mtd/hardening | python3 -m json.tool

# 12d. Clear everything
bash scripts/drive_mtd_actions.sh clear-all
```

---

## Step 13 — Run scenarios

Two options. Do **13a** for the standard multi-scenario study, **13b** for the
extension comparison that produces the paper's empirical figures.

### 13a — Standard multi-scenario sweep

```bash
set -a; source .env; set +a
STAGES=5 bash scripts/run_all_scenarios.sh
#   scenarios: sen4_edge2_clouddb, sen6_edge3_clouddb, edge2_gateway_clouddb
#   models:    hybrid_game_llm, llm_only, baseline_game, baseline_rule
#   -> writes an isolated run under outputs/runs/<id>/ and builds the base report.
```

### 13b — Extension comparison (baseline vs IP-hop vs rate-limit)

This runs the same scenario under three defensive regimes, capturing the
controller-side and attacker-side evidence into each stage, then builds both the
base and extension reports:

```bash
set -a; source .env; set +a
STAGES=6 bash scripts/run_mtd_ext_scenarios.sh
#   arm 1 baseline    : no MTD extension (control)
#   arm 2 ip_hop      : edge2_gw rotating (T=30s) for the whole arm
#   arm 3 rate_limit  : sen4 metered 128 kbps + loud attack (2000 req)
#   -> prints the run dir and the report locations at the end.
```

During arm 2 you will see, live on the dashboard, `edge2_gw` shuffling and the
stale-probe counter climbing while the sensor telemetry keeps flowing.

You can also run a single stage by hand for debugging:

```bash
python3 -m eval.cli run-stage \
  --model-config eval/configs/models/baseline_game.yaml \
  --scenario-id sen4_edge2_clouddb \
  --attacker-dispatch-url "$STRATEGY_ATTACKER_DISPATCH_URL" \
  --ryu-action-url "$DEFENDER_RYU_ACTION_URL" \
  --cloud-logger-url "http://127.0.0.1:$(sudo docker port mn.cloud_logger 8000/tcp | cut -d: -f2)/attack/event" \
  --cloud-policy-url "http://127.0.0.1:$(sudo docker port mn.cloud_policy 8000/tcp | cut -d: -f2)/context"
```

---

## Step 14 — Build the results and figures

The extension study (13b) already builds the reports. To (re)build them for any
run directory:

```bash
RUN=outputs/runs/<id>          # the run dir printed by the study

# base report (existing figures + tables)
python3 -m eval.cli build-report --run-dir "$RUN" --include-debug-stages

# extension report: 5 analytical + 2 empirical figures + 3 tables
python3 tools/build_extension_report.py --run-dir "$RUN" --out "$RUN/reports/mtd_ext"

# the two analytical tools that print the paper's key numbers
python3 tools/rotation_interval_sweep.py       # T vs tau table
python3 tools/vuln_hardening_sweep.py           # the strategy flip
```

Validate the plotting pipeline without a live run (figures are watermarked
`NOT PAPER DATA`):

```bash
python3 tools/mtd_ext_simulate.py --out outputs/runs/synthetic-mtd-ext
python3 tools/build_extension_report.py --run-dir outputs/runs/synthetic-mtd-ext --out outputs/reports/mtd_ext_check
```

---

## Step 15 — Where the results are, and what each shows

```
outputs/runs/<id>/reports/
  figures/                     base study figures (outcomes, QoS, overhead, population…)
  tables/                      base study CSVs
  mtd_ext/
    f_gm1_mitigation_matrix.png        defence effectiveness by attacker class (analytical)
    f_gm2_defender_ranking_shift.png   rate limiting repriced: recon vs pressure (analytical)
    f_vu1_hardening_sweep.png          hardening flips the attacker's path (analytical)
    f_ip2_rotation_tradeoff.png        T vs tau MTD break-even (analytical)
    f_rl3_meter_drop_model.png         attack volume vs meter rate (analytical)
    f_ip1_rotation_timeline.png        stale probes vs path stage over the run (empirical)
    f_rl1_delivery_ratio.png           delivery ratio vs meter drop ratio (empirical)
    t_address_pool.csv                 free space per subnet (247/247/243/249)
    t_vulnerability_registry.csv       per-node attack_cost / risk_reward / p_success inputs
    t_defender_strategies.csv          the extended defender catalogue
    mtd_ext_manifest.json              records whether empirical data was synthetic
```

`docs/PAPER_REPORTING_GUIDE.md` maps every paper claim to its figure/table and
the command that regenerates it. `docs/IP_HOPPING_DESIGN.md` has the mechanism
and the maths.

**Analytical vs empirical.** The five analytical figures are deterministic
outputs of the committed model — paper-valid with no run. The two empirical
figures need a live run (13b); if built from the synthetic harness they carry a
`PIPELINE VALIDATION - NOT PAPER DATA` watermark — never put a watermarked figure
in the paper.

---

## Step 16 — Teardown

```bash
# in the Mininet CLI (Terminal 2):
containernet> exit
sudo mn -c
# stop the background services
pkill -f dashboard/dashboard_server.py
pkill -f caldera_dispatch_bridge.py
# Ctrl-C the ryu-manager terminal
```

---

## Step 17 — One-shot bring-up (copy/paste, after Step 1–4 are done once)

```bash
cd LLM_MTD_AUG_IP_HOP/ && set -a && source .env && set +a
# T1: ryu-manager --observe-links environment/sdn/controller_app.py
# T2: sudo -E python3 environment/network/topology.py     (leave at the CLI)
python3 scripts/sync_caldera_resources.py --api-key "$CALDERA_API_KEY"
bash scripts/deploy_agents.sh
# T3: python3 attacker/engine/caldera_dispatch_bridge.py --port 9000
# T4: sudo -E python3 dashboard/dashboard_server.py
STAGES=6 bash scripts/run_mtd_ext_scenarios.sh
```

---

## Step 18 — Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Telemetry stops when a node rotates | resolver can't reach the directory | `sudo docker exec mn.<node> curl -s $MTD_DIRECTORY_URL` — the resolver fails open, so this means the URL is wrong. Check `MTD_HOST_BRIDGE_IP` matches `ip addr show docker0`. |
| Dashboard IP panel says "controller not reachable" | Ryu down or `DASHBOARD_RYU_URL` wrong | start Ryu (Step 5); the panel still shows static topology IPs meanwhile. |
| A node never highlights | no rotation active | start one: `bash scripts/drive_mtd_actions.sh rotate edge2_gw 30`. |
| `rotate_address` → HTTP 409 "refused" | target on the exclusion list | correct for `cloud_logger/metrics/policy`; pick another node. |
| Proxy ARP "deferred: MAC not learned" | controller hasn't seen the host | it installs on the next ARP; the topology's ARP discovery covers this. |
| Meter drop ratio stays 0 | attack too quiet | `ATTACK_REQUESTS=2000 ATTACK_SLEEP_SECONDS=0.005` (already in `.env`). |
| Caldera `chain: []`, `links=0` | no live agent in the entry node | `bash scripts/deploy_agents.sh`; check `mn.<node>:/tmp/caldera_agent.log`. |
| Agent dies after a rotation | you rotated the C2 host | never rotate `172.17.0.x`; only `10.0.x.x` nodes rotate. |
| `ryu-manager` import error on `hub` | wrong Ryu | `pip install ryu`; the logic modules need no Ryu and are tested standalone. |
| A figure has a "NOT PAPER DATA" watermark | built from synthetic data | rebuild with `--run-dir` pointing at a real run. |

---

## Appendix — resume-safe development

`MODIFICATION_PLAN.md` at the repo root is the living work log: every change is a
`W-xx` item with its files, acceptance test and status. If you switch models or
sessions, read it first. `docs/IP_HOPPING_DESIGN.md` and
`docs/PAPER_REPORTING_GUIDE.md` cover the mechanism and the claim→evidence map.
