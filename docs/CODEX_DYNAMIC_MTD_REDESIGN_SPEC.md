# Codex implementation specification: dynamic, rational LLM-guided MTD

Status: implementation directive

Scope: replace the current fixed four-stage, mostly traffic-pressure game with a
state-conditioned, dynamic attack-graph game that preserves laboratory safety,
models the supplied seven paths and node vulnerabilities, prevents irrational
defender choices, and detects self-inflicted service outages.

This specification is intentionally implementation-oriented. A future Codex run
should use it as the source of truth, implement it in phases, keep compatibility
readers during migration, and stop after each phase for test and live-lab
verification. It must not introduce real vulnerability exploit payloads. Caldera
actions must remain benign, authorized emulation actions that emit structured
evidence.

## 1. Executive decision

The current live algorithm must be reformulated as a sequential, partially
observed stochastic security game rather than described as a simultaneous
four-stage game:

1. Observe the pre-action state `s_t_pre`.
2. Compute feasible attacker actions and select one action.
3. Dispatch the selected benign Caldera action.
4. Wait for a bounded, configurable observation window.
5. Build `s_t_attack`, containing evidence produced by that action.
6. Recompute feasible defender actions against the selected attacker action and
   the new frontier.
7. Compute the constrained EGT defender baseline.
8. Give only safe, effective, nondominated candidates to the LLM.
9. Validate the LLM choice with deterministic feasibility, effectiveness, and
   mission-availability guards.
10. Apply the defense through Ryu.
11. Build `s_t_post`, update the residual attack graph and service graph, update
    calibrated outcomes, persist eligible populations, and emit alerts.

The LLM is not an independent optimizer and must not be allowed to invent action
gain or cost. The system computes all quantitative candidate fields. The LLM may
choose only among a deterministic safe shortlist and must explain a choice or a
bounded override of the EGT baseline.

## 2. Confirmed defects in the current repository

### 2.1 Defender targets behind the attacker remain active

`game/strategy_manager.py` currently checks whether a defender target occurs
anywhere in `current_path`. It does not check the target's position relative to
the confirmed attacker frontier. Consequently, after the attacker reaches an
edge worker or cloud service, `D1_quarantine_sen4` and
`D2_rate_limit_sen4` remain candidates merely because `sen4` is the first path
node.

Required correction: calculate the confirmed frontier and reject a defense whose
enforcement scope cannot affect the selected attacker action from that frontier.
A target behind the frontier is not automatically useful.

### 2.2 Action effectiveness is hard-coded rather than causal

`game/game_model.py` gives `rate_limit` a fixed action bonus even when the selected
attacker action is discovery or an exploit simulation that is not bandwidth
sensitive. Current Caldera actions perform discovery, a bounded HTTP load, and
read-only health probes. They do not exploit the CVEs in the MulVAL model.

Required correction: replace action-name bonuses with an explicit attack-action
versus defense-effect model and outcome calibration. Rate limiting is feasible
only for actions marked bandwidth sensitive or when measured traffic exceeds a
defined threshold.

### 2.3 The attacker path is static

The state builder loads a scenario seed path or one MulVAL path. The attacker
selects a pre-registered path-shaped strategy; it does not maintain discovered
nodes, blocked edges, alternative paths, or a current foothold set. Except for a
single special-case dual-homed flag, a defense does not cause replanning.

Required correction: maintain a residual graph, discovered subgraph, compromised
nodes, current footholds, and available path set. Reconnaissance becomes a real
attacker action with cost and information value.

### 2.4 Reaching `cloud_db` is incorrectly terminal

The current model has only entry, gateway, worker, and cloud states. The supplied
model instead defines `host1`, `host2`, and target database `host3` inside the
cloud. Reaching `host1` is cloud ingress, not attack completion.

Required correction: replace the fixed `0..3` state with node/frontier state and
normalized progress over variable-length paths. Target success requires confirmed
access to `host3` and, if configured, a separate benign objective-confirmation
event.

### 2.5 No mission-availability guard exists

Ryu isolation installs drop rules for a target across all switches. The system
does not simulate required legitimate flows before applying the action. It can
therefore report security containment while the complete mission service is
unavailable.

Required correction: maintain a separate legitimate-service graph, run a
pre-commit reachability check, reject unsafe actions by default, and emit a
critical `SELF_INFLICTED_SERVICE_OUTAGE` alert if post-commit monitoring finds
that every required service route is unavailable.

### 2.6 The LLM reasons over stale timing

The live runner dispatches the attacker and immediately prompts the LLM using the
pre-dispatch state plus dispatch status. Newly produced movement evidence is
collected only after the defense.

Required correction: add a bounded post-dispatch observation window and construct
`s_t_attack` before defender filtering, EGT defender ranking, and LLM prompting.

### 2.7 Supplied paths do not match the current topology

The following supplied identifiers are absent from the current emulation:

- `host1`, `host2`, and `host3`;
- `edge2_vm_s3`;
- `edge3_vm_s5`.

The code uses `ryu_controller`, while the supplied paths use `ryu_ctrl`. Ryu is an
external controller process, not a data-plane pivot host. `sen4` is connected only
to Edge 2, while `P_edge3` assumes a path from `sen4` to Edge 3.

Required correction: no supplied path may be activated until topology validation
proves that all nodes and directed edges exist. Implement the topology migration
in Section 8 before enabling the seven-path experiment.

## 3. Canonical terminology and separation of concerns

Use these definitions consistently in code, schemas, reports, and prompts:

- Scenario: experiment initial conditions, target objective, allowed entry nodes,
  evidence policy, mission flows, and safety limits. A scenario is not an
  attacker choice.
- Attack graph: the full directed graph of possible reachability/exploit
  transitions supported by topology and vulnerability assumptions.
- Named path: a reproducible route through the attack graph used for analysis and
  reporting. A path is not an atomic action.
- Attacker action: one state-local decision such as recon, benign exploit
  emulation, pivot, traffic pressure, target access, or wait.
- Defender action: one state-local enforcement decision with explicit target,
  scope, compatible attack effects, and legitimate-service impact.
- Frontier: the set of furthest confirmed attacker footholds, not a single global
  integer stage.
- Compromised node: a node with explicit, correlated exploit/pivot success
  evidence. Reachability or HTTP 200 alone is not compromise.
- Discovered node/edge: learned through recon but not necessarily compromised.
- Containment: no feasible target-reaching attack continuation in the residual
  graph from any current foothold.
- Service outage: one or more required legitimate mission flows have no available
  route. It is not equivalent to successful containment.

## 4. Canonical data model

### 4.1 Scenario schema v2

Create `attacker/scenarios/scenario.schema.json` and migrate
`attacker/scenarios/attack_scenarios.json` to version 2. Each scenario must contain:

```json
{
  "schema_version": "llm-mtd-scenario-v2",
  "scenario_id": "sen4_to_host3",
  "entry_nodes": ["sen4"],
  "initial_compromised_nodes": ["sen4"],
  "target_node": "host3",
  "objective": "confirm_authorized_target_access",
  "allowed_path_ids": [
    "P_main", "P_ctrl", "P_shortcut", "P_lat_edge",
    "P_ctrl_direct", "P_edge3"
  ],
  "mission_flow_profile": "patient_telemetry_to_host3",
  "strict_mulval": true,
  "max_attack_steps": 20,
  "post_dispatch_observation_seconds": 3.0,
  "outage_policy": {
    "reject_total_outage": true,
    "max_unreachable_critical_flows": 0,
    "break_glass_allowed": false
  }
}
```

The `sen1_to_host3` scenario uses entry `sen1` and `P_edge1`. Do not duplicate
complete path definitions inside scenarios.

### 4.2 Named path registry

Create `attacker/scenarios/attack_paths.json` with exactly one record per supplied
path:

| ID | Node sequence |
|---|---|
| `P_main` | `sen4 -> edge2_gw -> edge2_vm_s4 -> host1 -> host2 -> host3` |
| `P_ctrl` | `sen4 -> edge2_gw -> ryu_ctrl -> edge2_vm_s4 -> host1 -> host3` |
| `P_shortcut` | `sen4 -> edge2_gw -> edge2_vm_s4 -> host1 -> host3` |
| `P_edge1` | `sen1 -> edge1_gw -> edge1_vm_s1 -> host1 -> host2 -> host3` |
| `P_lat_edge` | `sen4 -> edge2_gw -> edge2_vm_s3 -> edge2_vm_s4 -> host1 -> host2 -> host3` |
| `P_ctrl_direct` | `sen4 -> edge2_gw -> ryu_ctrl -> host1 -> host2 -> host3` |
| `P_edge3` | `sen4 -> edge3_gw -> edge3_vm_s5 -> host1 -> host2 -> host3` |

Each record must include `path_id`, `nodes`, derived directed `edges`, entry,
target, hop count, source (`user_defined` or `mulval`), enabled flag, and topology
validation result. Hop count must be computed as `len(nodes) - 1`, not copied.

### 4.3 Vulnerability registry

Create `environment/security/node_vulnerabilities.json` and a JSON Schema. Preserve
the supplied values, but represent risk and mission value separately:

```json
{
  "node_id": "edge2_vm_s4",
  "layer": "edge_vm",
  "role_software": "Tomcat+Spring4Shell+Log4j",
  "vulnerabilities": [{
    "vulnerability_id": "CVE-2021-44228",
    "service": "edge_worker_api",
    "protocol": "tcp",
    "port": 8000,
    "risk_reward": 23.40,
    "attack_cost": 2.0,
    "return_on_attack": 11.70,
    "exploit_class": "remote_exploit_emulation",
    "required_privilege": "foothold_on_predecessor",
    "source_status": "requires_reference_validation"
  }],
  "mission_value": {"confidentiality": 0.7, "integrity": 0.7, "availability": 0.8}
}
```

Populate records for all supplied nodes: `sen1` through `sen4`, three gateways,
the supplied edge VMs, `ryu_ctrl`, `host1`, `host2`, and `host3`. Validate:

- every vulnerability node exists in `ARCHITECTURE_NODE_MAP`;
- every named-path node has a vulnerability/profile record or an explicit
  `not_exploitable_transit` declaration;
- `return_on_attack` equals `risk_reward / attack_cost` within tolerance;
- CIA values are in `[0,1]`;
- every CVE/source identifier has provenance status and can be excluded from
  publication until externally verified;
- the registry contains no actual exploit command or payload.

### 4.4 Unified action registry

Replace split cost/action truth across `game/strategy_space.json` and
`defender/actions/action_definitions.yml` with
`game/action_registry.json` plus JSON Schema. Compatibility loaders may read the
old files for one migration release, but all runtime and evaluation code must use
the canonical registry.

Attacker action types:

- `recon_neighbors`;
- `recon_services`;
- `attempt_exploit`;
- `pivot_to_node`;
- `traffic_pressure`;
- `probe_target_access`;
- `confirm_objective`;
- `wait`.

Required attacker fields include source, target, vulnerability, prerequisites,
produced evidence, bandwidth sensitivity, required path edge, base cost,
detection cost, information cost/reward, and Caldera executor.

Defender action types:

- `observe`;
- `rate_limit_flow`;
- `block_edge`;
- `quarantine_node`;
- `reroute_legitimate_flow`;
- `move_service` or `rotate_address` only after executable semantics exist;
- `release_policy`.

Normalize `isolate_sensor` and `quarantine_sensor` into the canonical
`quarantine_node`. Preserve aliases only at API boundaries.

Each defender action must declare:

- enforcement scope (`node`, `edge`, `flow`, or `service`);
- effect classes it can mitigate;
- target position policy (`frontier`, `next_hop`, `future_cut`, or explicit
  dependency exception);
- reversible action;
- security cost, controller cost, and QoS/availability cost;
- whether a mission-reachability precheck is mandatory;
- Ryu payload template.

### 4.5 State schema v3

Create `game/schemas/dynamic_state.schema.json`. The authoritative state must
contain:

```json
{
  "schema_version": "llm-mtd-dynamic-state-v3",
  "scenario_id": "sen4_to_host3",
  "target_node": "host3",
  "initial_entry_nodes": ["sen4"],
  "compromised_nodes": ["sen4", "edge2_gw"],
  "current_footholds": ["edge2_gw"],
  "frontier_nodes": ["edge2_gw"],
  "discovered_nodes": ["sen4", "edge2_gw", "edge2_vm_s4", "ryu_ctrl"],
  "discovered_edges": [["sen4", "edge2_gw"], ["edge2_gw", "edge2_vm_s4"]],
  "blocked_nodes": [],
  "blocked_edges": [],
  "available_path_ids": ["P_main", "P_ctrl", "P_shortcut"],
  "selected_path_id": "P_main",
  "progress": {
    "current_node": "edge2_gw",
    "confirmed_hops": 1,
    "selected_path_hops": 5,
    "normalized": 0.2,
    "layer_label": "edge_gateway"
  },
  "target_status": {
    "reached": false,
    "compromised": false,
    "objective_confirmed": false
  },
  "active_defenses": [],
  "service_availability": {},
  "telemetry_confidence": "high"
}
```

Retain derived `path_stage` only as a backwards-compatible reporting field. It
must not drive feasibility or utility in the new algorithm.

## 5. Dynamic attacker model

### 5.1 Residual and discovered graphs

Let the validated base attack graph be `G=(V,E)`. At time `t`, create the residual
graph:

`G_res(t) = G - blocked_nodes(t) - blocked_edges(t)`.

The attacker may choose only actions supported by its discovered graph
`G_hat(t)`, except `recon_*`, which expands `G_hat(t)`. Available target paths are
all validated residual paths from any current foothold to `host3`. Use a bounded
`k`-shortest-simple-path computation with deterministic tie ordering; retain the
supplied path IDs when a path exactly matches a named path.

When a defense blocks the selected path:

1. Remove affected nodes/edges from `G_res`.
2. Recompute paths from every current foothold.
3. If a discovered alternative exists, activate pivot/exploit actions for it.
4. If alternatives exist in `G_res` but are undiscovered, activate reconnaissance.
5. If no residual target path exists, declare attacker containment.
6. Independently evaluate legitimate-service reachability; containment must not
   hide a self-inflicted outage.

### 5.2 Reconnaissance is a first-class strategy

Reconnaissance must not be an informal ability hidden inside every adversary. It
must be selectable and pay a real cost.

For recon action `r`, use:

`U_A(r,s) = lambda_I * InformationGain(r,s) - C_recon(r) - D_recon(r,s)`.

Information gain is the reduction in uncertainty over reachable nodes, candidate
paths, services, or vulnerabilities. Start with a deterministic count-based
metric and version it:

`InformationGain = newly_discovered_weight / undiscovered_relevant_weight`.

Recon is rational when the current path is blocked, when no known exploit action
is feasible, or when the expected value of discovering a lower-cost path exceeds
its cost.

### 5.3 Benign exploit and pivot emulation

Do not add real exploit payloads. Add lab-only Caldera abilities that:

1. run a reachability/service check from the authorized source agent;
2. submit an `attempt_exploit` request containing scenario, source, target, and
   vulnerability ID to a local lab evidence endpoint;
3. let a deterministic/seeded emulator evaluate prerequisites, defense state, and
   configured success probability;
4. emit signed/structured `exploit_attempt`, `exploit_success`, and `pivot_success`
   events;
5. never change privileges outside the emulated state store.

An HTTP 200 health check proves reachability only. It must never set
`compromised_nodes`.

### 5.4 Attacker utility

For non-recon action `a=(u,v,cve)` use a versioned utility with explicit units:

`U_A = p_success * (V_v + lambda_F * FuturePathValue(v))`

`      - omega_C * AttackCost(a) - omega_D * DetectionCost(a)`

`      - omega_M * MitigationEffect(a,d,s)`.

`V_v` is derived from the vulnerability risk reward and mission CIA value.
`FuturePathValue` is zero at dead ends and increases when the target becomes
closer in the residual graph. Do not reward mere path length. Normalize every
component and log the unweighted values.

`p_success` must initially come from an explicitly documented prior and later from
a Beta posterior keyed by `(attack_action_type, vulnerability_id,
defense_action_type, topology_version)`. It is not the same as HTTP reachability.

### 5.5 State-conditioned attacker populations

Do not carry one population across incompatible action sets without context.
Persist populations under a context key containing:

- scenario ID;
- frontier/foothold signature;
- discovered-graph hash;
- residual-path signature;
- active-action IDs;
- action-registry version.

When the context changes, initialize new actions from a configured prior and
retain only compatible historical evidence. Log population migration explicitly.

For a rational one-step baseline, select maximum expected utility. For stochastic
experiments, sample from a temperature-controlled softmax of constrained utility
or from evolved state-conditioned shares. `dominant` population selection must
not be described as stochastic.

## 6. Rational defender model

### 6.1 Frontier-aware feasibility

Create `game/defense_effects.py`. A defender candidate is feasible only if all of
the following hold:

1. Formal preconditions pass.
2. Controller and required service endpoints are reachable.
3. The action target exists and is controllable.
4. The action is not already active.
5. The action affects the selected attacker action or at least one residual path
   from a current foothold to the target.
6. The target is the current frontier, the attacker's next hop, or a future cut
   node/edge. A target behind the frontier is rejected unless the attacker action
   explicitly depends on continued communication with it.
7. Predicted mission availability remains within policy.
8. Cost and disruption budgets pass.

Return machine-readable exclusion reasons such as:

- `target_behind_attacker_frontier`;
- `attack_action_not_bandwidth_sensitive`;
- `does_not_cut_any_residual_path`;
- `controller_unreachable`;
- `would_cause_total_service_outage`;
- `already_active`;
- `formal_precondition_failed:<id>`.

Example: when the confirmed foothold is `edge2_gw`, quarantining `sen4` is removed
unless the selected attacker action declares `requires_source_continuity=sen4`.
When the foothold is `edge2_vm_s4`, rate limiting traffic sourced from `sen4` is
removed for an exploit from `edge2_vm_s4` to `host1`.

### 6.2 Attack-defense compatibility

Implement a canonical effect matrix. Minimum initial rules:

| Attack action | Rate limit | Block edge | Quarantine current node | Reroute |
|---|---:|---:|---:|---:|
| `recon_neighbors` | 0 unless scan-rate threshold exceeded | high on scanned edge | high at recon source | medium if it changes reachable edge |
| `recon_services` | low/0 | high | high | medium |
| `attempt_exploit` | 0 unless exploit is bandwidth dependent | high on exploit edge | high at source or target | medium/high when exploit route changes |
| `pivot_to_node` | 0 | high | high | high when alternative legitimate route exists |
| `traffic_pressure` | high | high | high | medium |
| `probe_target_access` | low | high | high | medium |

The table is a prior. Update effectiveness using confirmed outcomes. Do not let a
constant action bonus claim that rate limiting stopped a read-only exploit probe.

### 6.3 Coverage and timing

For defender `d`, compute:

- `selected_action_coverage`: whether it blocks/changes the selected attacker
  transition;
- `path_cut_fraction`: fraction of residual attacker paths cut;
- `frontier_distance`: distance from a foothold to the defended node/edge;
- `behind_frontier`: whether the target precedes every frontier on the selected
  path;
- `legitimate_flow_loss_fraction`;
- `calibrated_success_probability`.

Set effectiveness to zero when the defense cannot affect the selected action.
Filter zero-effect candidates except `observe`.

### 6.4 Defender utility

Replace the current fixed action bonus with:

`U_D = SecurityBenefit - omega_Q*QoSCost - omega_C*ControllerCost`

`      - omega_O*OutageRisk - omega_R*OperationalRisk`.

`SecurityBenefit` uses selected-action coverage, path-cut fraction, target mission
value, calibrated success probability, and evidence confidence. `OutageRisk`
must dominate ordinary security reward when a critical mission flow would be
lost. Store every component in the payoff trace.

Before ranking, eliminate strictly dominated candidates: if one candidate has no
lower security benefit and strictly lower QoS/outage/controller cost than another,
the dominated candidate must not reach the LLM prompt.

## 7. LLM decision redesign

### 7.1 Correct timing

Refactor `eval/runners/run_stage.py` into explicit phases:

- `build_pre_attack_state`;
- `select_and_dispatch_attacker`;
- `observe_attack_window`;
- `build_attack_state`;
- `rank_safe_defenders`;
- `select_llm_defender`;
- `apply_and_confirm_defense`;
- `build_post_defense_state`.

Defender utilities and the LLM prompt use `s_t_attack`, not `s_t_pre`.

### 7.2 Prompt contract

The LLM receives:

- selected attacker action, source, target, vulnerability, and dependency class;
- confirmed footholds/frontier and evidence timestamps;
- residual named paths and next hops;
- active blocked nodes/edges;
- system-computed candidate utility components;
- action-effect compatibility;
- service-availability prediction;
- EGT constrained baseline;
- previous outcome calibration and stage memory;
- telemetry confidence;
- allowed defender IDs after all hard filters.

Remove free-form LLM-generated `expected_security_gain`, `expected_qos_impact`, and
`expected_controller_cost` as authoritative fields. The LLM may echo the
system-provided values by candidate ID, but the parser must compare them to the
system record and ignore discrepancies.

Required LLM output:

```json
{
  "selected_defender_strategy_id": "D_block_edge2gw_edge2vms4",
  "baseline_alignment": "followed",
  "override_reason_code": "",
  "evidence_ids_used": ["evt-..."],
  "reasoning_summary": "...",
  "uncertainty": "low",
  "ranked_allowed_ids": ["...", "..."]
}
```

### 7.3 Deterministic rationality guard

After parsing, independently require:

- selected ID is in the allowed shortlist;
- selected action remains feasible against the latest state version;
- no optimistic concurrency conflict occurred while the LLM was running;
- predicted outage is within policy;
- the candidate is not dominated;
- utility regret against the constrained baseline is below configurable `delta`,
  unless an allowed override reason cites evidence not represented in the payoff;
- high-urgency actions meet minimum selected-action coverage.

Fallback order:

1. constrained EGT baseline;
2. highest-utility nondisruptive safe candidate;
3. observe only when it is safe;
4. otherwise emit `NO_SAFE_DEFENSE_AVAILABLE` and require operator action.

Do not silently map an invalid aggressive action to a different action type.
Record raw choice, rejection reason, and final executed choice separately.

## 8. Topology and cloud-depth migration

### 8.1 Required nodes

Modify `environment/network/network_model.py` and topology/service construction to
add:

- `edge2_vm_s3` on Edge 2;
- `edge3_vm_s5` on Edge 3;
- `host1`, cloud ingress/application server;
- `host2`, internal analytics/intermediate host;
- `host3`, target database host.

Decide and document whether existing `cloud_db` becomes an alias for `host3` or is
retired. Preferred migration: run the existing cloud DB service under canonical
node `host3`, support `cloud_db -> host3` as an input alias for one compatibility
release, and use only `host3` in new evidence.

Add service images/specifications and IPs without colliding with existing cloud
services. A suggested cloud allocation is `host1=.20`, `host2=.21`, `host3=.22`,
subject to repository validation.

### 8.2 Controller-path safety

Do not use the actual Ryu enforcement process as an attack pivot while it is also
trusted to enforce defenses. Choose one:

1. Preferred: create an emulated `ryu_ctrl` management-plane service/decoy node
   whose compromise state is part of the experiment but is separate from the
   actual Ryu process.
2. Advanced: containerize Ryu and explicitly model control-plane compromise,
   loss of enforcement authority, and an out-of-band safety controller.

The preferred option keeps the experiment safe and avoids circular trust. Add a
canonical alias validator so `ryu_controller` and `ryu_ctrl` cannot silently refer
to different entities.

### 8.3 Edge 3 path from `sen4`

The supplied `P_edge3` requires a real directed route. Either:

- make `sen4` dual-homed to Edge 2 and Edge 3 and add an Edge 3 destination; or
- represent an explicit routed cross-edge transition and demonstrate it in the
  emulation.

Do not enable `P_edge3` using attack-graph metadata alone while the emulated route
is absent.

### 8.4 Variable-length progress

Replace `k/3` with:

`progress(path) = confirmed_hops / max(path_hops, 1)`.

For multiple paths, store per-path progress and use current footholds rather than
forcing all paths into one ordinal. Layer labels may include:

- `entry`;
- `edge_gateway`;
- `edge_worker`;
- `control_plane`;
- `cloud_ingress_host1`;
- `cloud_internal_host2`;
- `target_host3`;
- `objective_confirmed`.

Reaching `host1` must never set target success. Reaching `host3` sets
`target_reached`; a separate benign confirmation sets `objective_confirmed`.

## 9. Mission availability and outage protection

Create `environment/security/mission_flows.json`. This is separate from attack
paths. Define required legitimate communications and minimum redundancy, for
example:

- each protected sensor to an assigned gateway;
- gateway to assigned worker;
- worker/application path to `host1`;
- required internal service path from `host1` through the configured application
  workflow to `host3`;
- Ryu to managed switches;
- logger/metrics paths required for trustworthy evaluation.

Create `game/availability_guard.py` with two checks.

### 9.1 Pre-commit prediction

Simulate the proposed Ryu action on the legitimate-service graph and calculate:

- reachable critical flows;
- unreachable critical flows;
- service path redundancy before/after;
- affected nodes/tenants;
- total-outage Boolean;
- degraded-service ratio.

Reject an action when it violates policy. Return a less disruptive safe
candidate when possible.

### 9.2 Post-commit confirmation

After Ryu acknowledges installation, actively confirm required health paths.
If all required cloud/database service paths are lost, emit:

```json
{
  "event_type": "SELF_INFLICTED_SERVICE_OUTAGE",
  "severity": "critical",
  "scenario_id": "...",
  "defender_action_id": "...",
  "unreachable_critical_flows": ["..."],
  "attack_paths_blocked": ["..."],
  "automatic_rollback_attempted": true,
  "automatic_rollback_success": true,
  "operator_action_required": true
}
```

Attempt automatic rollback for reversible actions unless a configured break-glass
policy forbids it. A run with total mission outage must be classified as defender
failure/self-denial, not security success.

## 10. MulVAL integration

MulVAL remains the base plausibility engine, not the live attack executor.

Required changes:

1. Export the canonical vulnerability registry instead of generating generic
   weakness classes for every node role.
2. Validate all topology nodes, services, directed connectivity, entry facts, and
   target facts before generation.
3. Parse attack-graph prerequisites and vulnerability IDs, not only mentioned
   hosts and `hacl` edges.
4. Preserve multiple paths and named-path matches.
5. Replace the path-length risk heuristic with a versioned risk computation using
   vulnerability/mission values and calibrated exploit priors.
6. Store provenance: topology checksum, vulnerability checksum, MulVAL input
   checksum, graph checksum, parser version, and generation timestamp.
7. In strict experiments, fail closed when the exact topology/version does not
   match. Scenario-seed fallback is allowed only in explicit development mode and
   must make the run ineligible for paper-quality results.
8. At runtime, derive the residual graph by subtracting active defenses. External
   MulVAL need not be rerun for every OpenFlow change if the base graph is version
   matched; periodically validate incremental results against a fresh MulVAL run.

## 11. Caldera and evidence contract

Create one benign ability family for each attacker action type. Each result must
include:

```json
{
  "event_schema": "llm-mtd-attack-evidence-v2",
  "event_id": "...",
  "scenario_id": "...",
  "action_id": "...",
  "action_type": "attempt_exploit",
  "path_id": "P_main",
  "source_node": "edge2_gw",
  "target_node": "edge2_vm_s4",
  "vulnerability_id": "CVE-2021-44228",
  "operation_id": "...",
  "ability_id": "...",
  "started_at": "...",
  "completed_at": "...",
  "prerequisites": {"source_compromised": true, "edge_reachable": true},
  "defense_interference": {"blocked": false, "rate_limited": false},
  "result": "success",
  "newly_compromised_node": "edge2_vm_s4"
}
```

Reject evidence when source/target/path/version do not match the dispatched
action. Separate `reachable`, `ability_executed`, `exploit_emulation_succeeded`,
and `objective_confirmed`. Never infer compromise solely from request counters.

## 12. Section 11 remediation matrix

| Report finding | Mandatory correction | Primary files |
|---|---|---|
| Textual preconditions are not executable | Add schema-backed precondition DSL and evaluator; reject unknown predicates | `game/preconditions.py`, action registry/schema, `strategy_manager.py` |
| `requires_controller` checked only in strict mode | Always enforce it for executable Ryu actions; strict mode controls MulVAL only | `strategy_manager.py`, `constraint_guard.py` |
| LLM uses pre-attack state | Add bounded post-dispatch observation and `s_t_attack` | `eval/runners/run_stage.py`, `state_builder.py` |
| Live runner ignores action definitions | Load one canonical action registry in every pipeline | action registry loader, `run_stage.py`, `run_trial.py` |
| Costs differ across registries | Remove duplicate cost sources; schema validates one definition | action registry, migration tool |
| Generic actions omit isolate alias | Normalize aliases at API boundary to `quarantine_node` | controller, adapters, schemas |
| Generic hybrid shortlist is placeholder | Make both runners use the same strategy manager, game model, safe shortlist, and LLM selector | `run_trial.py`, `run_stage.py` |
| Batch runner unimplemented | Implement deterministic matrix runner, seeds, repeats, manifests, resume, and failure isolation | `eval/runners/run_batch.py`, CLI |
| LLM gains are uncalibrated | System computes values and outcome posteriors; LLM cannot invent authoritative numbers | `defender_selector.py`, calibration store |
| Temporary-directory test issue | Use repository-local configured test temp directory in CI and document it | test configuration/CI |

## 13. File-by-file implementation plan

### New files

- `attacker/scenarios/attack_paths.json`
- `attacker/scenarios/attack_paths.schema.json`
- `attacker/scenarios/scenario.schema.json`
- `environment/security/node_vulnerabilities.json`
- `environment/security/node_vulnerabilities.schema.json`
- `environment/security/mission_flows.json`
- `game/action_registry.json`
- `game/schemas/action_registry.schema.json`
- `game/schemas/dynamic_state.schema.json`
- `game/preconditions.py`
- `game/attack_graph.py`
- `game/attacker_planner.py`
- `game/defense_effects.py`
- `game/availability_guard.py`
- `game/outcome_calibration.py`
- `game/state_context.py`
- `tools/migrate_strategy_registry_v2.py`
- `tools/validate_experiment_model.py`

### Existing files to modify

- `environment/network/network_model.py`: add missing nodes, interfaces, aliases,
  resources, service dependencies, and canonical target naming.
- `environment/network/topology.py`: instantiate new edge/cloud hosts and validate
  every named path against live topology.
- `environment/sdn/controller_app.py`: add edge/flow-specific block semantics,
  availability preflight token, state-version precondition, rollback metadata, and
  consistent canonical aliases.
- `attacker/mulval/topology_export.py`: use canonical vulnerabilities and target.
- `attacker/mulval/mulval_input_builder.py`: emit CVE/service prerequisites and
  provenance.
- `attacker/mulval/parser.py`: preserve multiple paths, vulnerabilities, and
  provenance; remove path-length-only risk.
- `attacker/engine/caldera_dispatch_bridge.py`: validate state/action/version and
  return structured action evidence.
- `attacker/actions/linux/*.yml`: split recon, exploit emulation, pivot, pressure,
  and target confirmation; keep all actions benign.
- `game/state_builder.py`: build dynamic frontier state and separate reachability
  from compromise.
- `game/strategy_manager.py`: use formal preconditions, frontier/effect filters,
  residual paths, always-on controller checks, and availability prediction.
- `game/game_model.py`: state/action causal utilities and calibrated effects.
- `game/policy_selector.py`: explicit rational best response and stochastic modes;
  context-keyed population handling.
- `game/strategy_runtime.py`: no unconditional pre-stage policy clearing for a
  continuous episode; make reset an episode boundary or explicit experimental
  control.
- `defender/actions/action_definitions.yml`: migrate/remove after compatibility
  period.
- `defender/actions/constraint_guard.py`: use canonical registry plus frontier,
  effect, availability, and state-version guards.
- `defender/decision/defender_selector.py`: safe shortlist, system-computed values,
  rationality guard, and explicit fallback.
- `eval/runners/run_stage.py`: sequential timing and three-state stage record.
- `eval/runners/run_trial.py`: use the same algorithm rather than placeholder
  hybrid logic.
- `eval/runners/run_batch.py`: implement matrix execution.
- reports/dashboard: display frontier, residual paths, service availability,
  selected action coverage, rejected candidates, raw/final LLM choice, and alerts.

## 14. Testing and acceptance criteria

### 14.1 Model validation tests

- Every path node exists.
- Every path edge exists and is directed correctly.
- Hop counts are derived correctly.
- Every vulnerability node exists and RoA is consistent.
- `ryu_ctrl` identity is unambiguous.
- `P_edge3` remains disabled until its route is physically valid.
- Scenario, topology, vulnerability, action, and MulVAL checksums match.

### 14.2 Frontier-aware defense tests

- At frontier `edge2_gw`, quarantine `sen4` is filtered unless source continuity is
  an explicit dependency.
- At frontier `edge2_vm_s4`, rate limit `sen4` is filtered for an exploit action
  from the worker to `host1`.
- `block_edge(edge2_vm_s4,host1)` remains feasible for that action.
- A defense targeting a next hop or valid future cut is retained.
- A zero-effect defense never reaches EGT or LLM candidate lists.

### 14.3 Rate-limit causality tests

- Rate limit receives zero effectiveness for ordinary recon/exploit emulation.
- It is active and effective for `traffic_pressure`.
- It may become feasible for high-rate scanning only after the scan-rate threshold
  is observed.
- Installation without outcome evidence is not counted as mitigation success.

### 14.4 Dynamic path tests

- Blocking `P_main` causes discovery/selection of `P_shortcut`, `P_ctrl`, or another
  valid path according to discovered state.
- If alternatives are not yet discovered, recon becomes feasible and pays cost.
- If no residual target path exists, attacker containment is true.
- Populations are keyed/migrated when the action set changes.
- Path selection is reproducible under a fixed seed.

### 14.5 Cloud-depth tests

- Reaching `host1` does not mark target reached.
- `host2` compromise is required only on paths containing it.
- Shortcut paths can reach `host3` without `host2` only when their prerequisites
  are satisfied.
- `host3` reach and objective confirmation are separate events.
- Progress normalization is correct for four-, five-, and six-hop paths.

### 14.6 Availability tests

- A proposed action that blocks every critical mission route is rejected.
- A less disruptive safe fallback is selected where available.
- Unexpected post-commit total outage emits the critical alert and attempts
  rollback.
- Self-inflicted outage is classified as defender failure.
- Blocking every attacker route while retaining a legitimate mission route is
  classified as successful containment.

### 14.7 LLM tests

- Prompt contains post-dispatch evidence, not only dispatch status.
- Only feasible, effective, nondominated candidates are present.
- Invalid/obsolete/behind-frontier IDs are rejected.
- LLM-provided numeric estimates cannot modify system utility.
- Excess-regret override without an allowed evidence reason falls back.
- State-version change during inference forces revalidation/retry.
- High-urgency no-safe-defense state emits an operator alert instead of silently
  observing.

### 14.8 Integration and reproducibility tests

- Dry-run end-to-end seven-path episode.
- Linux/Containernet route and Ryu enforcement verification for each enabled path.
- Caldera evidence correlation for every action type.
- Deterministic batch repetitions and resume behavior.
- Raw records contain all checksums, seeds, state versions, candidate exclusion
  reasons, utility components, and service-health results.
- Old v1 output remains readable by reports during the migration window.

## 15. Delivery phases and complexity

Do not implement this as one unreviewable change.

| Phase | Deliverable | Estimated complexity |
|---|---|---:|
| 0 | Schemas, validators, terminology, compatibility loaders | 4-6 engineering days |
| 1 | Topology migration, `host1..3`, missing edge nodes, controller model | 6-10 days |
| 2 | Dynamic state, residual graph, seven paths, recon/planner | 8-12 days |
| 3 | Canonical action registry, preconditions, causal effectiveness, utilities | 7-10 days |
| 4 | Sequential runner, rational LLM shortlist/guard, outcome calibration | 7-11 days |
| 5 | Availability guard, alerts, rollback, dashboard/report fields | 5-8 days |
| 6 | Caldera benign action evidence, batch runner, integration and paper tests | 7-12 days |

Expected total: approximately 44-69 focused engineering days, preferably 7-10
reviewable pull requests. Linux/Containernet integration and empirical calibration
are the main uncertainty. Schema and pure-Python graph/game work can be completed
and tested independently before the live environment is available.

## 16. Required implementation order

1. Add schemas and validation without changing runtime behavior.
2. Add the missing topology and service model; keep new paths disabled until live
   validation passes.
3. Add dynamic state and residual graph behind a feature flag.
4. Add benign recon/exploit/pivot evidence actions.
5. Add frontier-aware attacker/defender feasibility and causal utilities.
6. Add sequential post-dispatch defender timing.
7. Add the LLM safe shortlist and rationality guard.
8. Add availability precheck, postcheck, alert, and rollback.
9. Unify live and generic runners.
10. Implement batch experiments and calibration.
11. Switch the feature flag on only after equivalence, safety, and integration
    tests pass.
12. Regenerate the mathematical report from the implemented v2 algorithm; do not
    describe planned behavior as implemented behavior.

## 17. Definition of done

The redesign is complete only when all of the following are true:

- the supplied enabled paths correspond to real emulated nodes and edges;
- `host3` is the target and cloud ingress is not terminal;
- reconnaissance, exploit emulation, pivot, and traffic pressure are distinct
  attacker actions;
- the attacker replans after every graph-changing defense;
- defenses behind the attacker are absent unless a declared dependency makes them
  causally relevant;
- rate limiting is not credited against non-bandwidth attacks;
- EGT ranks only feasible causal actions using auditable components;
- the LLM sees post-dispatch evidence and only a safe nondominated shortlist;
- every LLM choice is deterministically revalidated;
- complete mission outage is predicted, rejected by default, detected after
  commit, alerted, and rolled back when possible;
- MulVAL, Caldera, Ryu, state, utilities, and reports share versioned identifiers
  and evidence contracts;
- batch experiments are reproducible and all required unit/integration tests pass;
- the updated report matches executable behavior.

