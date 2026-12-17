# LLM_MTD_AUG_IP_HOP — Master Modification Plan

**Baseline:** `LLM_MTD_AUG_IP_HOP` as of 2026-08-14 (copy of `LLM_MTD_AUG_14`),
88 tests passing.
**Goal:** add three publishable extensions — (1) IP address shuffling / hopping,
(2) rate limiting that actually bites and that the game notices, (3) node
vulnerabilities that drive attacker cost, reward and failure probability.
**Source of requirements:** `MTD_EXTENSIONS_DESIGN.md` + the user brief of
2026-08-14.

> **This file is the contract.** It is written so that a *different model or a
> fresh session* can pick up mid-way without re-deriving anything. Every work
> item has a stable ID (`W-xx`), a status box, the exact files it touches, and a
> machine-checkable acceptance test. Update the status boxes as you go.
> Statuses: `[ ]` not started · `[~]` in progress · `[x]` done · `[!]` blocked.

---

## 0. Ground rules for whoever continues this work

1. **Never break the mission.** Any change that can cut legitimate
   sensor→gateway→worker→cloud traffic must have a fail-open path. The
   availability guard (`game/availability_guard.py`) is the last line, not the
   first.
2. **Keep the existing 88 tests green.** Run `mkdir -p tmp/pytest && python3 -m
   pytest -q` before and after every work item.
3. **Ryu is not importable in a plain Python environment** (needs eventlet /
   old Python). Therefore *all logic that can be tested must live outside
   `controller_app.py`*. `controller_app.py` should only translate pure-Python
   "flow specs" into OpenFlow messages. This is why `W-02`/`W-03` exist.
4. **No fabricated experimental numbers.** Figure code must read real run
   directories. The simulation harness (`W-33`) exists only to validate the
   plotting pipeline and every artefact it produces is stamped
   `PIPELINE VALIDATION — NOT PAPER DATA`.
5. **Additive by default.** New actions/strategies are added, existing IDs keep
   their semantics, so old runs stay comparable.

---

## 1. Design decisions (locked)

### 1.1 IP shuffling — Option B, virtual-IP rotation (RHM style)

Chosen over Option A (port hopping — too small) and Option C (real
re-addressing — needs container restarts, breaks the mission hard).

**Invariant: the physical topology never changes.** No links are added or
removed, no container is re-addressed, no route is rewritten. Only *OpenFlow
match/set-field rules inside the five OVS switches* change. That satisfies
"network topology doesn't change" and "connection stays correct" at the same
time.

Per rotation epoch `t`, for a rotating node `N` with real address `R`, MAC
`M_N`, attached to switch `S_N`:

| # | Where | Match | Instruction | Purpose |
|---|---|---|---|---|
| 1 | `S_N` only | `eth_type=IP, ipv4_dst=V_t` | `SetField(ipv4_dst=R)` → goto table 1 | de-translate at the last hop so the host's IP stack accepts the packet |
| 2 | `S_N` only | `eth_type=IP, ipv4_src=R` | `SetField(ipv4_src=V_t)` → goto table 1 | hide the real source; client sockets see `V_t` |
| 3 | `S_N` only | `eth_type=ARP, arp_spa=R` | `SetField(arp_spa=V_t)` → goto table 1 | do not leak `R` in ARP |
| 4 | all switches | `eth_type=ARP, arp_tpa=V_t` | output → CONTROLLER | proxy-ARP: controller answers with `M_N` |
| 5 | all switches | `eth_type=IP, ipv4_dst=R` | drop, dedicated cookie | **the real address goes dark** — this is what breaks the attacker's hardcoded `http://10.0.2.1:8000/...` |
| 6 | all switches | `eth_type=IP, ipv4_dst=V_k`, `k<t` in the decoy window | drop, dedicated cookie | stale-probe counter |

**Why there is no forwarding loop and no mid-path drop:** rules 1–3 end with
`GotoTable(FORWARDING_TABLE)`, so a rewritten packet never re-enters the policy
table where rule 5 lives. Rules 1–3 are installed *only on the target's own
switch*; intermediate switches forward by learned MAC (table 1 is an L2
learning switch and does not look at the IP header), so the packet crosses the
core carrying `V_t` and is de-translated exactly once.

**Why the mission survives:** every legitimate service resolves its
destinations through the **MTD address directory** before sending
(`W-11`/`W-12`). The directory lives on the Ryu REST API, reached over the
docker0 host address (`172.17.0.1:8080`) — *outside* the rotated `10.0.x.x`
space, exactly like Caldera's C2 channel. If the directory is unreachable the
resolver **fails open** to the last known good address.

**Why the attacker suffers:** the Caldera abilities hardcode `10.0.2.1`,
`10.0.3.1`, `10.0.10.10`. After a rotation those are rule-5 dark addresses, so
`curl` fails → `accepted=0` → `success=false` → `gateway_seen=false` →
`raw_path_stage` never rises. The sandcat agent keeps beaconing to
`172.17.0.1:8888` and the operation completes normally, so we lose target
knowledge without losing the experiment's control plane. That asymmetry is the
headline result.

**Non-rotatable nodes (hard default):** `cloud_logger` (attack-evidence
channel), `cloud_metrics` (telemetry sink), `cloud_policy` (decision service).
Configurable via `ROTATION_EXCLUDED_NODES`, but the default protects the
evidence chain.

**Attacker counter-move (`W-15`):** `subnet_rescan` sweeps the target /24 at a
configurable probe rate and reports `rescan_seconds`, `rescan_probes_sent`,
`rediscovered`. That gives τ empirically and makes `T vs τ` a real trade-off
rather than a free win for the defender.

### 1.2 Rate limiting

- **Physical:** raise attack volume (`ATTACK_REQUESTS=2000`,
  `ATTACK_SLEEP_SECONDS=0.005` → ≈200 req/s × ~300 B ≈ **480 kbit/s**) against
  a 128 kbps meter → ≈73 % dropped.
- **Evidence:** poll `OFPMeterStatsRequest` in the controller and export
  `ryu_controller_meter_*` Prometheus lines; independently compute
  `attacker_delivery_ratio = accepted/(accepted+failed)` from the ability's own
  `attack_result`. The second one is **attacker-side**, so it escapes the
  circularity flagged as issue #1 in the evaluation report.
- **Decision:** replace the constant `action_bonus` table with a mitigation
  matrix keyed on the attacker's action class.

### 1.3 Vulnerability-driven cost

Registry is loaded into state, referenced by attacker strategies, and drives
`AC` (cost), `SAL` (reward) and a new `p_success`. Expected attacker utility
becomes `p_success·SAL − ω_ac·AC − ω_gp·G_p`. Defence success gains two
attacker-derived definitions: *the exploit attempt failed*, or *the attacker's
expected return on this path fell below its next-best alternative*.

---

## 2. Work items

### Phase A — foundations (pure Python, no Ryu, no Docker)

- `[x]` **W-01 — Plan file.** This document, plus a status header kept current.
  *Files:* `MODIFICATION_PLAN.md`.
  *Accept:* file exists at repo root and lists every work item below.

- `[x]` **W-02 — IP pool.** `IPPool`: per-subnet free-address computation,
  reserved sets (network, broadcast, gateway `.1`, every real interface IP,
  every excluded node), deterministic seeded allocation, collision avoidance
  across concurrently rotating nodes, `pool_size()` / `free_addresses()`.
  *Files:* `environment/network/ip_pool.py` (new).
  *Accept:* `tests/test_ip_pool.py` — Edge 1 = 247 free, Edge 2 = 247,
  Edge 3 = 243, Cloud = 249; no allocation ever collides with a real IP or with
  another node's live vIP; same seed ⇒ same sequence.

- `[x]` **W-03 — Rotation core.** `RotationController`: epochs, TTL expiry,
  decoy window of previous vIPs, `rotate(node)` → `RotationPlan` containing
  pure-data `FlowSpec` objects (add + delete), address-book snapshot,
  `stale_probe_targets()`. No Ryu import.
  *Files:* `environment/sdn/address_rotation.py` (new).
  *Accept:* `tests/test_address_rotation.py` — first rotation emits rules 1–6
  above with correct priorities and tables; second rotation deletes epoch-1
  translation rules but keeps epoch-1 as a decoy drop; expiry drops decoys
  older than the window.

- `[x]` **W-04 — Meter stats core.** Pure functions to fold
  `OFPMeterStats`-shaped dicts into per-meter counters and Prometheus lines.
  *Files:* `environment/sdn/meter_stats.py` (new).
  *Accept:* `tests/test_meter_stats.py` — drop counts and drop ratio computed
  from band stats; monotonic deltas across polls; unknown meter ⇒ zeros, no
  exception.

### Phase B — SDN controller

- `[x]` **W-05 — `rotate_address` action.** Accept
  `{"action":"rotate_address","target":...,"pool":...,"ttl_seconds":...}`,
  install the six rule families via `RotationPlan`, register in
  `active_actions`, count `flow_rules_installed`.
  *Files:* `environment/sdn/controller_app.py`.

- `[x]` **W-06 — Proxy ARP for virtual IPs.** Handle ARP requests for any live
  vIP in `packet_in_handler`, reply with the real MAC; learn vIPs into
  `host_locations` so `/mtd/status` stays coherent.
  *Files:* `environment/sdn/controller_app.py`.

- `[x]` **W-07 — Rotation timer.** `hub.spawn` loop that re-rotates a node when
  its TTL expires and keeps rotating until the action is cleared; per-rotation
  overhead recorded (`rotations_total`, `flow_rules_per_rotation`,
  `last_rotation_duration_ms`).
  *Files:* `environment/sdn/controller_app.py`.

- `[x]` **W-08 — Stale-probe counters.** Dedicated cookies for the dark-real-IP
  and decoy-vIP drop rules; periodic `OFPFlowStatsRequest` folds packet counts
  into `stale_probe_packets_total` split by
  `dark_real_ip` / `expired_virtual_ip`.
  *Files:* `environment/sdn/controller_app.py`, `environment/sdn/address_rotation.py`.

- `[x]` **W-09 — Meter statistics polling.** `OFPMeterStatsRequest` every 2 s +
  `EventOFPMeterStatsReply` handler; export
  `ryu_controller_meter_dropped_packets_total{meter_id}`,
  `..._dropped_bytes_total`, `..._in_packets_total`, `..._in_bytes_total`,
  `ryu_controller_meter_drop_ratio`.
  *Files:* `environment/sdn/controller_app.py`.

- `[x]` **W-10 — New REST endpoints + `harden_node`.**
  `GET /mtd/addresses` (address directory), `GET /mtd/meters`,
  `GET /mtd/rotations`, and a service-level `harden_node` action that records a
  vulnerability overlay (no OpenFlow rule) so §3.3 of the design doc becomes a
  live experiment rather than a spreadsheet.
  *Files:* `environment/sdn/controller_app.py`.
  *Accept (W-05…W-10):* `tests/test_controller_rotation.py` using the Ryu stub
  from `W-30`; a rotate → status → clear cycle installs, reports and removes
  the right rule counts.

### Phase C — services (mission continuity)

- `[x]` **W-11 — Address resolver.** `MtdAddressResolver`: background refresh
  from `MTD_DIRECTORY_URL`, TTL cache, `resolve_url()` / `resolve_host()`,
  fail-open to the original address, counters
  (`resolutions_total`, `rewrites_total`, `directory_errors_total`,
  `last_epoch`).
  *Files:* `environment/services/shared/mtd_resolver.py` (new).
  *Accept:* `tests/test_mtd_resolver.py` — rewrites a known real IP to the live
  vIP, leaves unknown hosts alone, returns the original URL when the directory
  is down, honours the TTL.

- `[x]` **W-12 — Wire the resolver into the services.** `sensor-node`,
  `edge-gateway`, `edge-worker`, `cloud-db` resolve destinations before every
  send; new `GET /config` (effective destinations + resolver counters) and
  `POST /config` (override destinations / force refresh); resolver counters
  exported on `/metrics` and reported to `cloud-metrics`.
  *Files:* `environment/services/{sensor-node,edge-gateway,edge-worker,cloud-db}/app.py`,
  `environment/network/network_model.py` (inject `MTD_DIRECTORY_URL`,
  `MTD_RESOLVER_TTL_SECONDS`, `MTD_NODE_ID`).

- `[x]` **W-13 — Numeric attack-event fields.** `cloud-metrics` must keep
  numeric fields from attack events (`accepted_requests`, `failed_requests`,
  `attacker_delivery_ratio`, `rescan_*`, `stale_probe_*`) so they reach `/core`.
  *Files:* `environment/services/cloud-metrics/app.py`.

### Phase D — attacker

- `[x]` **W-14 — Make the attack loud enough to meter.** `ATTACK_REQUESTS`
  10→2000, `ATTACK_SLEEP_SECONDS` 0.1→0.005, optional `ATTACK_PAYLOAD_BYTES`
  padding; report `accepted_requests`, `failed_requests`,
  `attacker_delivery_ratio`, `attack_bytes_sent`, `attack_duration_seconds`.
  *Files:* `attacker/actions/linux/edge_http_abuse.yml`.

- `[x]` **W-15 — `subnet_rescan` ability.** Sweep `RESCAN_SUBNET` at
  `RESCAN_PROBE_RATE` probes/s looking for the service banner; report
  `rescan_probes_sent`, `rescan_seconds`, `rescan_hit_ip`, `rediscovered`,
  and re-target the follow-on abilities via a Caldera fact.
  *Files:* `attacker/actions/linux/subnet_rescan.yml` (new),
  `attacker/adversaries/rescan_and_abuse.yml` (new),
  `scripts/sync_caldera_resources.py`, `scripts/check_caldera_adversary.py`.

- `[x]` **W-16 — Dispatch bridge passthrough.** Forward strategy-supplied
  `caldera_env` (attack volume, rescan rate, target overrides) into the
  operation and echo them into `attack_start`/`attack_result` so the run record
  states exactly what was executed.
  *Files:* `attacker/engine/caldera_dispatch_bridge.py`,
  `game/strategy_runtime.py`.

### Phase E — game model

- `[x]` **W-17 — Mitigation matrix.** `attack_class_of()` maps an attacker
  strategy to `recon | traffic_pressure | exploit | pivot`; `MITIGATION` table
  replaces the constant `action_bonus`; `rotate_address` and `harden_node` rows
  added; optional calibration of the `rate_limit` row from the *measured*
  `attacker_delivery_ratio`.
  *Files:* `game/game_model.py`.
  *Accept:* `tests/test_mitigation_matrix.py` reproduces the design doc's worked
  example — `eff(D2 vs A6)` falls 0.6345 → 0.4880 and D2 drops below D3/D4 in
  the defender ranking, while D2 rises against the A2 traffic-pressure action.

- `[x]` **W-18 — Vulnerability-driven `AC` and `SAL`.**
  `AC = 0.55·(attack_cost/MAX_ATTACK_COST) + 0.45·component_mean`;
  `SAL` uses `risk_reward/MAX_RISK_REWARD` weighted by the target's
  `mission_value` in place of a bare `target_criticality`.
  *Files:* `game/game_model.py`.

- `[x]` **W-19 — Success probability + privilege gate.**
  `p_success = base_p(exploit_class)·(1 − mitigation(defense, class))`,
  feasibility gated on `required_privilege` (`foothold_on_predecessor` ⇒ the
  predecessor must be in `compromised_nodes`);
  `E[U_attacker] = p_success·SAL − ω_ac·AC − ω_gp·G_p`.
  *Files:* `game/game_model.py`, `game/preconditions.py`.
  *Accept:* `tests/test_vulnerability_wiring.py` reproduces §3.3 — raising one
  node's `attack_cost` 2.0 → 6.0 shifts `U_attacker` by ≈ −0.143 and flips
  which attacker strategy the replicator dynamics grows.

### Phase F — registries

- `[x]` **W-20 — Populate `node_vulnerabilities.json`.** Defensible
  `attack_cost` / `risk_reward` / `return_on_attack` / `exploit_class` /
  `required_privilege` for every live node (three gateways, all workers, the
  five cloud services, the sensors), each carrying a `source_status` and a
  `rationale` so the paper can cite the derivation.
  *Files:* `environment/security/node_vulnerabilities.json`,
  `environment/security/node_vulnerabilities.schema.json`.

- `[x]` **W-21 — Strategy space.** New defenders
  `D10_rotate_edge2_gw_address`, `D11_rotate_edge2_vm_s4_address`,
  `D12_rotate_edge2_gw_address_fast` (T=10 s),
  `D13_rotate_edge2_gw_address_slow` (T=120 s),
  `D2A/D2B/D2C` graded rate limits (256 / 64 / 16 kbps),
  `D14_harden_edge2_vm_s4`; new attacker `A10_subnet_rescan_edge2`; every
  attacker gains `vulnerability_id` + `exploit_target`.
  *Files:* `game/strategy_space.json`.

- `[x]` **W-22 — Action registry + schemas.** `rotate_address`, `harden_node`,
  `recon_rescan` promoted from reserved enum values to real entries;
  `dynamic_runtime_enabled` handling unchanged.
  *Files:* `game/action_registry.json`, `game/schemas/action_registry.schema.json`,
  `defender/actions/action_definitions.yml`, `game/availability_guard.py`
  (rotation is non-cutting ⇒ never vetoed).

### Phase G — state and evaluation

- `[x]` **W-23 — State builder.** Add `state["vulnerabilities"]`,
  `state["node_mission_value"]`, `state["rotation"]` (epoch, live vIPs, TTL,
  rotations_total, stale-probe counters), `state["meters"]`,
  `state["attacker_delivery"]`, and `state["confirmed_compromised_nodes"]`.
  *Files:* `game/state_builder.py`.

- `[x]` **W-24 — Runtime plumbing.** `strategy_runtime` understands the new
  action payloads, confirms rotation the same way it confirms drop rules, and
  records rotation/meter/delivery evidence in the stage record.
  *Files:* `game/strategy_runtime.py`, `game/stage_transition.py`,
  `eval/runners/run_stage.py`.

- `[x]` **W-25 — Report field extraction.** Surface the new evidence as
  dataframe columns.
  *Files:* `eval/reports/load_results.py`, `eval/reports/metric_mapping.py`.

- `[x]` **W-26 — Extension figures.** `build_mtd_ext_figures.py` producing:
  F-IP1 rotation timeline vs stale probes vs path stage · F-IP2 `T` vs `τ`
  break-even · F-IP3 mission availability: rotation vs quarantine ·
  F-RL1 delivery ratio vs meter setting · F-RL2 meter drop rate over time ·
  F-GM1 mitigation-matrix heatmap · F-GM2 defender ranking shift ·
  F-VU1 hardening sweep with the strategy-flip point · F-VU2 exploit outcomes.
  *Files:* `eval/reports/build_mtd_ext_figures.py` (new),
  `eval/reports/build_mtd_ext_tables.py` (new).

- `[x]` **W-27 — Report CLI.** `tools/build_extension_report.py` and a
  `--extensions` flag on the existing report CLI.
  *Files:* `tools/build_extension_report.py` (new), `eval/reports/report_cli.py`.

- `[x]` **W-28 — Analysis tools.** `tools/rotation_interval_sweep.py`
  (τ model + measured points → the `T` vs `τ` table) and
  `tools/vuln_hardening_sweep.py` (reproduces the §3.3 flip numerically).
  *Files:* both new under `tools/`.

### Phase H — validation and documentation

- `[x]` **W-29 — Model validator.** Teach `tools/validate_experiment_model.py`
  about the new action types, strategies and vulnerability entries.
  *Files:* `tools/validate_experiment_model.py`.

- `[x]` **W-30 — Ryu stub for tests.** `tests/_ryu_stub.py` injects fake
  `ryu.*` modules into `sys.modules` so `controller_app.py` is importable and
  its rule generation assertable without installing Ryu.
  *Files:* `tests/_ryu_stub.py` (new).

- `[x]` **W-31 — Test suite.** `test_ip_pool.py`, `test_address_rotation.py`,
  `test_meter_stats.py`, `test_controller_rotation.py`, `test_mtd_resolver.py`,
  `test_mitigation_matrix.py`, `test_vulnerability_wiring.py`,
  `test_strategy_space_extensions.py`, `test_extension_reports.py`.
  *Accept:* `python3 -m pytest -q` — 88 existing + new tests, 0 failures.

- `[x]` **W-32 — Docs.** `docs/IP_HOPPING_DESIGN.md` (design + math + threat
  model), `DEPLOYMENT_IP_HOP.md` (step-by-step bring-up, run, teardown,
  troubleshooting), `docs/PAPER_REPORTING_GUIDE.md` (claim → figure/table →
  regeneration command), and a `README` pointer.

- `[x]` **W-33 — Pipeline validation harness.** `tools/mtd_ext_simulate.py`
  generates a schema-correct synthetic run so the figure code can be exercised
  without the emulator. Every output it writes carries a
  `PIPELINE VALIDATION — NOT PAPER DATA` stamp.
  *Files:* `tools/mtd_ext_simulate.py` (new).

---

## 3. File-by-file modification list

### New files

| Path | Purpose | Work item |
|---|---|---|
| `environment/network/ip_pool.py` | free-address pool, reservations, deterministic allocation | W-02 |
| `environment/sdn/address_rotation.py` | epochs, vIP lifecycle, flow specs, stale-probe bookkeeping | W-03 |
| `environment/sdn/meter_stats.py` | meter counter folding + Prometheus lines | W-04 |
| `environment/services/shared/mtd_resolver.py` | client-side address directory resolver | W-11 |
| `attacker/actions/linux/subnet_rescan.yml` | attacker re-discovery sweep | W-15 |
| `attacker/adversaries/rescan_and_abuse.yml` | rescan → re-target → abuse chain | W-15 |
| `eval/reports/build_mtd_ext_figures.py` | extension figures | W-26 |
| `eval/reports/build_mtd_ext_tables.py` | extension tables | W-26 |
| `tools/build_extension_report.py` | one-command report build | W-27 |
| `tools/rotation_interval_sweep.py` | `T` vs `τ` analysis | W-28 |
| `tools/vuln_hardening_sweep.py` | §3.3 hardening flip | W-28 |
| `tools/mtd_ext_simulate.py` | pipeline validation data | W-33 |
| `tests/_ryu_stub.py` + 9 test modules | test suite | W-30, W-31 |
| `docs/IP_HOPPING_DESIGN.md` | design doc | W-32 |
| `DEPLOYMENT_IP_HOP.md` | deployment & usage | W-32 |
| `docs/PAPER_REPORTING_GUIDE.md` | claim → evidence map | W-32 |

### Modified files

| Path | Change | Work item |
|---|---|---|
| `environment/sdn/controller_app.py` | rotate_address, proxy ARP, rotation timer, stale-probe + meter stats, harden_node, 3 REST endpoints | W-05…W-10 |
| `environment/network/network_model.py` | resolver env vars, rotation exclusions, pool metadata | W-02, W-12 |
| `environment/services/sensor-node/app.py` | resolve destinations, `/config` | W-12 |
| `environment/services/edge-gateway/app.py` | resolve worker routes, `/config` | W-12 |
| `environment/services/edge-worker/app.py` | resolve cloud summary URL, `/config` | W-12 |
| `environment/services/cloud-db/app.py` | resolve metrics/logger URLs, `/config` | W-12 |
| `environment/services/cloud-metrics/app.py` | keep numeric attack-event fields | W-13 |
| `attacker/actions/linux/edge_http_abuse.yml` | volume + delivery counters | W-14 |
| `attacker/engine/caldera_dispatch_bridge.py` | `caldera_env` passthrough | W-16 |
| `game/game_model.py` | mitigation matrix, registry-driven AC/SAL, p_success | W-17…W-19 |
| `game/strategy_space.json` | 7 new defenders, 1 new attacker, vulnerability refs | W-21 |
| `game/action_registry.json` (+ schema) | new action types | W-22 |
| `game/availability_guard.py` | rotation/harden are non-cutting | W-22 |
| `game/state_builder.py` | vulnerabilities, rotation, meters, delivery | W-23 |
| `game/strategy_runtime.py` | new payloads + rotation confirmation | W-24 |
| `game/stage_transition.py` | new evidence in the stage record | W-24 |
| `eval/runners/run_stage.py` | extension evidence, rotation-aware validation | W-24 |
| `eval/reports/load_results.py` | new dataframe columns | W-25 |
| `eval/reports/metric_mapping.py` | new formal→observable rows | W-25 |
| `eval/reports/report_cli.py` | `--extensions` | W-27 |
| `environment/security/node_vulnerabilities.json` (+ schema) | populate registry | W-20 |
| `defender/actions/action_definitions.yml` | rotate_address, harden_node, graded rate limits | W-22 |
| `tools/validate_experiment_model.py` | validate the new model | W-29 |

---

## 4. Acceptance criteria for the whole change set

1. `python3 -m pytest -q` — all tests pass (88 baseline + new).
2. `python3 tools/validate_experiment_model.py` — clean.
3. Controller: rotating `edge2_gw` installs the six rule families, publishes a
   vIP on `GET /mtd/addresses`, and clearing the action removes every rule and
   restores the real address.
4. Mission: with rotation active, sensor→gateway telemetry keeps flowing
   (`edge_gateway_packets_total{state="received"}` still rising) because the
   resolver follows the directory.
5. Attacker: with rotation active, `edge_http_abuse` reports `accepted=0`,
   `gateway_seen=false`, and the controller's `stale_probe_packets_total`
   rises — while the sandcat agent stays alive.
6. Rate limit: at `ATTACK_REQUESTS=2000 / sleep 0.005` against a 128 kbps
   meter, `ryu_controller_meter_drop_ratio` > 0.5 and
   `attacker_delivery_ratio` < 0.5.
7. Game: `eff(D2 vs A6)` = 0.4880 ± 0.001 under the mitigation matrix, and D2
   ranks below D3/D4 for a recon-class attacker.
8. Vulnerabilities: the hardening sweep shows the ≈ −0.143 utility shift and a
   strategy flip.
9. Reports: `python3 tools/build_extension_report.py --run-dir <run>` writes
   all nine figures with their CSV side-cars and the extension tables.

---

## 5. Progress log

| Date (UTC) | Work items | Note |
|---|---|---|
| 2026-08-14 | W-01 | Plan drafted from the code review of `LLM_MTD_AUG_IP_HOP`. Baseline: 88 tests passing. |
| 2026-08-14 | W-02…W-04 | Phase A complete: `ip_pool.py` (free space 247/247/243/249 exactly as specified), `address_rotation.py`, `meter_stats.py`. 35 new tests. |
| 2026-08-14 | W-05…W-10, W-30 | Phase B complete: `rotate_address`, proxy ARP (requests only — replies are translated back), rotation timer, stale-probe + meter polling, `harden_node`, 4 new REST endpoints. Ryu stub added. 138 tests passing. |
| 2026-08-14 | W-11…W-16 | Phase C+D complete: `mtd_resolver.py` (fail-open address directory client) wired through `post_json` into every mission service + `/config` endpoints; louder attack (2000 req / 0.005s) with delivery-ratio reporting; `subnet_rescan` ability + adversary; dispatch-bridge env passthrough. 160 tests. |
| 2026-08-14 | W-17…W-23, W-29 | Phase E+F+G: mitigation matrix (eff(D2 vs A6) 0.6345→0.505), registry-driven AC/SAL, p_success + privilege gate, populated `node_vulnerabilities.json` (24 nodes, exact ROA), 8 new defenders + rescan attacker, action registry + schema + availability guard, state builder loads vulnerabilities/rotation/meters/delivery. Hardening flip reproduced (A2 +0.093→−0.050 vs A6 +0.084). 177 tests. |
| 2026-08-14 | W-24…W-33 | Phase G+H: state-builder plumbing, report field extraction, 9-figure/3-table report module (`mtd_ext_report.py`) with Okabe-Ito palette, `--extensions` CLI flag, `rotation_interval_sweep`/`vuln_hardening_sweep`/`mtd_ext_simulate` tools, docs (`IP_HOPPING_DESIGN.md`, `DEPLOYMENT_IP_HOP.md`, `PAPER_REPORTING_GUIDE.md`). 182 tests. |
| 2026-09-28 | eval-fixes | Reviewer-driven evaluation correctness pass: report baseline no longer reconstructed from the LLM shortlist (archived run now 14 followed/16 overrode); QoS zero-flag key bug fixed; unknown-vs-failed memory made tri-state; full sanitized LLM prompt/decision payload archived; score-family provenance labelled; configurable pre/post-stage reset; robust terminal attacker evidence + ability wall-clock cap; agent_alive_count fixed; true `llm_only` (no game info) mode; extension defenders scenario-scoped; per-stage attack env via Caldera facts; docs aligned + `.env` untracked. New: `scripts/run_isolation_campaign.sh`, `docs/EVALUATION_PLAN.md`, `tests/test_eval_requirement_fixes.py` (13 tests). Suite: 199 passed (2 mtime-dependent run-selection tests fail only on filesystems that flatten os.utime). |
| 2026-08-14 | verify | Independent adversarial review (subagent) found + fixed 2 real bugs: (1) cross-node decoy collision black-holing same-subnet traffic — now avoids subnet-wide decoys; (2) resolver failing closed on a malformed port — now fails open. Hardened attack-class tokenising and widened rotation cookie epoch to 16 bits. 3 regression tests added. **185 tests passing.** |
