# How the LLM_MTD algorithm works — step by step, with a worked numerical example

Every number in this document was produced by running the project's own code
(`game/strategy_manager.py`, `game/game_model.py`, `game/policy_selector.py`) on
one concrete state, not by hand. You can reproduce it with the script in
Appendix A.

---

## 0. One stage of the loop

A "stage" is one attacker–defender round. `game.strategy_runtime` does steps
1–6 and 8–10; `eval.cli run-stage` does the same but inserts step 7.

| # | Step | Code |
|---|---|---|
| 1 | Read telemetry, build the state `s_t` (evidence → path stage) | `game/state_builder.py` |
| 2 | Filter the strategy lists to what is *feasible right now* | `game/strategy_manager.py` |
| 3 | Compute the payoff matrix over the surviving pairs | `game/game_model.py` |
| 4 | Compute expected utility of each strategy against the opponent population | `expected_utilities()` |
| 5 | Update populations with replicator dynamics | `replicator_update()` |
| 6 | Select the attacker and defender strategy | `game/policy_selector.py` |
| 7 | *(hybrid only)* Show the ranked candidates to the LLM, take its choice | `defender/decision/*`, `eval/runners/run_stage.py` |
| 8 | Dispatch the attacker through the Caldera bridge | `attacker/engine/caldera_dispatch_bridge.py` |
| 9 | Push the defense to Ryu over REST | `environment/sdn/controller_app.py` |
| 10 | Observe `s_{t+1}`, classify the stage, log it | `game/stage_transition.py` |

---

## 1. Step 1 — Building the state: how "where the attacker is" is decided

The path stage is **not** tracked by the attacker. It is *inferred from
telemetry counters* in `state_builder.py`:

```
raw_path_stage = 3 if cloud_seen else 2 if worker_seen else 1 if gateway_seen else 0
```

| Flag | Set when |
|---|---|
| `gateway_seen` | logger reports it, **or** attack context exists and `edge2_gw.sensors.sen4.received > 0` |
| `worker_seen` | logger reports it, **or** attack context exists and `edge2_vm_s4.requests_total > 0` |
| `cloud_seen` | `cloud_exfil_confirmations > 0` (conf. 0.98), or logger `cloud_seen` **and** abilities ran (0.90), or cloud summary rate change (0.78), or `cloud_storage_delta` over threshold (0.70) |

Then the defender's own enforcement is subtracted:

```
ρ = 1 if drop_rules_active
ρ = 2 if counters_stopped                      (takes the max)
ρ ≥ 1 if defense_success and not attack_effect_success
effective_path_stage = max(0, raw_path_stage − ρ)
```

**This is the single most important line to understand in the whole system.**
Installing a drop rule lowers the recorded stage by 2 whether or not the
attacker actually lost ground. Everything downstream — `path_regressed`,
`defense_success`, the EGT reward — inherits that.

### Our worked state `s_t`

```
scenario_id  = sen4_edge2_clouddb
path_stage   = 2        (gateway_seen = worker_seen = true, cloud_seen = false)
current_path = [sen4, edge2_gw, edge2_vm_s4, cloud_db]
attack_active = true,  attack_effect_success = true
drop_rules_active = counters_stopped = false      (no defense yet)
mulval.current_path_risk = 0.82
qos = {sensor→edge 12 ms, edge→cloud 6 ms, loss 0}
overhead = {apply 2.5 ms, 0 new flow rules, 0 meters}
```

---

## 2. Step 2 — Filtering the strategy lists

`strategy_space.json` holds **9 attacker** and **10 defender** strategies. Each
carries an `activation` block. A strategy survives only if *all* of these hold:

1. `scenario_id` matches the current scenario (or is `*`)
2. `min_path_stage ≤ path_stage ≤ max_path_stage`
3. every `required_flags` is true; at least one `required_any_flags` is true
4. no `blocked_flags` is true
5. if `target_in_path`, the defense target is a node of `current_path`
6. if `requires_mulval_path`, the strategy's path must be plausible in the
   MulVAL policy

Run on `s_t`:

```
ACTIVE ATTACKERS: A2_sensor_http_abuse_sen4, A6_sen4_edge_to_cloud_probe
ACTIVE DEFENDERS: D0_observe, D1_quarantine_sen4, D2_rate_limit_sen4,
                  D3_isolate_edge2_gw_for_sen4, D4_isolate_edge2_vm_s4

filtered attackers: A1 -> activation_constraints   (max_path_stage = 1, we are at 2)
                    A3,A4,A5,A7,A8,A9 -> scenario_mismatch
filtered defenders: D5,D6,D7,D8,D9 -> scenario_mismatch
```

So the 9×10 game collapses to a **2×5 game**. This is the mechanism that makes
the strategy set state-dependent.

---

## 3. Step 3 — The payoff matrix

Two utilities, with the weights from `strategy_space.json → game_parameters`:

```
U_attacker = SAL − ω_ac·AC − ω_gp·G_p          ω_ac = 0.65, ω_gp = 0.25
U_defender = SAP + ω_r·R  − ω_dc·DC            ω_r  = 0.25, ω_dc = 0.40
```

### 3.1 The building blocks, computed for A6 vs D1

**`target_match`** — how well the defense aims at this attacker:

```
+0.35 if defender target == attacker entry node   (sen4 == sen4)      ✓
+0.20 if defender target == target asset          (sen4 ≠ cloud_db)   ✗
+0.35 if defender target is anywhere in the path  (sen4 ∈ path)       ✓
+0.10 if the scenario matches                                          ✓
                                              target_match = 0.80
```

**`action_effectiveness`** — a fixed per-action table, *not* causal:

```
action_bonus = {observe 0.05, rate_limit 0.42, reroute 0.62,
                isolate_sensor 0.74, quarantine_sensor 0.78}

eff = 0.45·base_reward + 0.35·action_bonus + 0.20·target_match + stage_bonus
    = 0.45·0.75 + 0.35·0.78 + 0.20·0.80 + 0.08              (stage_bonus, stage ≥ 1)
    = 0.3375 + 0.2730 + 0.1600 + 0.08 = 0.8505
```

**`SAL`** (Security Attribute Loss — the attacker's gain):

```
θ            = max(0.10 + 0.25·stage, stage/3) = max(0.60, 0.667) = 0.667
criticality  = max(target_criticality, mulval_risk) = max(0.82, 0.82) = 0.82
lateral      = 1 + 0.04·(len(path) − 2) = 1 + 0.04·2 = 1.08
raw          = (0.65·0.82 + 0.35·0.82)·(0.30 + 0.70·0.667) = 0.82·0.7667 = 0.6287
SAL          = (0.6287·1.08 + 0.12) · (1 − 0.62·0.8505)
             = 0.799 · 0.4727 = 0.3777
```
The `0.12` is the impact bonus for `attack_effect_success`; the last factor is
the defense reduction — **this is where the defense hurts the attacker**.

**`AC`** (attack cost) and **`G_p`** (detection penalty):

```
AC  = 0.55·base_cost + 0.45·mean(time,resource,knowledge,risk,detectability)
    = 0.55·0.45 + 0.45·0.196 = 0.3357
G_p = β·θ_raw·(1 + risk) = 0.16·0.60·1 = 0.096
U_attacker(A6, D1) = 0.3777 − 0.65·0.3357 − 0.25·0.096 = +0.135
```

**`SAP`** (protection) and **`DC`** (defense cost):

```
pressure = 0.20 + 0.55·0.667 + 0.15(effect) + 0.10(active) = 0.8167
SAP      = 0.82 · 0.8167 · (0.45 + 0.55·0.8505) + 0 = 0.6146
DC_raw   = 0.50·0.20 + 0.25·0.2667 + 0.15·(2.5/100) + 0.05·0 + 0.05·0.036 = 0.1723
DC       = DC_raw·(1 − 0.5·urgency) = 0.1723·(1 − 0.333) = 0.1148
U_defender(A6, D1) = 0.6146 + 0.25·0.09 − 0.40·0.1148 = +0.591
```

### 3.2 The full 2×5 matrix (attacker U / defender U)

|                | D0 observe | D1 quarantine sen4 | D2 rate-limit sen4 | D3 isolate gw | D4 isolate worker |
|----------------|-----------:|-------------------:|-------------------:|--------------:|------------------:|
| **A2** http abuse | +0.412 / +0.270 | +0.122 / +0.426 | +0.210 / +0.380 | +0.143 / +0.368 | +0.142 / +0.389 |
| **A6** cloud probe | +0.487 / +0.364 | +0.135 / **+0.591** | +0.242 / +0.523 | +0.161 / +0.528 | +0.179 / +0.535 |

Read it as a game: the attacker's best row is A6 (higher payoff in every
column); the defender's best column against A6 is D1. Observing (D0) is the
worst defense and the best outcome for the attacker.

---

## 4. Step 4 — Expected utility against the opponent population

Each side does not know the opponent's choice, so it averages over the
opponent's **population share** `p`:

```
E[U_A(a)] = Σ_d  p_defender(d) · U_A(a,d)
E[U_D(d)] = Σ_a  p_attacker(a) · U_D(a,d)
```

First stage → uniform populations (attackers 0.5/0.5, defenders 0.2 each):

```
E[U] attacker : A2 = 0.2059   A6 = 0.2412           mean ū_A = 0.2235
E[U] defender : D0 = 0.3171   D1 = 0.5087   D2 = 0.4513
                D3 = 0.4482   D4 = 0.4621            mean ū_D = 0.4375
```

---

## 5. Step 5 — Replicator update (this is "the learning")

```
p'(k) = p(k) + η · p(k) · ( E[U(k)] − ū )        η_att = 0.18, η_def = 0.22
then a floor of 0.01 per strategy and renormalise to 1
```

```
A6 : 0.5 + 0.18·0.5·(0.2412 − 0.2235) = 0.5 + 0.00159 = 0.5016   ↑
A2 : 0.5 + 0.18·0.5·(0.2059 − 0.2235) = 0.5 − 0.00158 = 0.4984   ↓
D1 : 0.2 + 0.22·0.2·(0.5087 − 0.4375) = 0.2 + 0.00313 = 0.2030   ↑
D0 : 0.2 + 0.22·0.2·(0.3171 − 0.4375) = 0.2 − 0.00530 = 0.1950   ↓
```

Strategies that beat the average grow; the rest shrink. Because η is small the
motion per stage is small — that is why the population curves in the report
drift slowly rather than jumping.

---

## 6. Step 6 — Selection

`policy_selector.select_pair(mode="dominant")` takes the **largest population
share**, breaking ties by utility:

```
SELECTED ATTACKER : A6_sen4_edge_to_cloud_probe   p = 0.5016   U = 0.2412
SELECTED DEFENDER : D1_quarantine_sen4            p = 0.2030   U = 0.5087
```

Other modes exist: `best_utility` (greedy on E[U]) and `sample` (roulette wheel
over the population).

> In the pure EGT run this is the final answer. The stage now goes to execution.

---

## 7. Step 7 — What the LLM adds (hybrid path only)

The LLM never sees the raw network. It receives a compact JSON state plus the
**ranked candidate list the EGT step just produced**, each candidate annotated
with numbers the system computed:

```json
{"id": "D1_quarantine_sen4", "rank": 1, "utility": 0.5087,
 "expected_security_gain": 0.80, "expected_qos_impact": 0.66,
 "expected_controller_cost": 0.45, "expected_tradeoff": -0.31}
```

It must return a strategy **id from that list** plus `urgency_level`,
`telemetry_confidence`, `override_reason`, and the `why_not_*` fields. If it
returns anything else, `response_parser.py` rejects it and the system falls back
to the EGT choice (`fallback_used = true`). In the 13 August run this never
happened: 161/161 parsed, 0 fallbacks.

So the LLM is a **constrained re-ranker**, not an optimiser: it can pick
candidate #3 instead of #1, but it cannot invent an action, change a target, or
alter any cost number. In our example it would choose among D0…D4, and the run
data shows it picks rank 1 about 78 % of the time.

---

## 8. Step 8 — How the attacker actually moves in the emulation

This is the part that surprises people: **there is no exploitation**. The
attacker "moves" by generating benign HTTP traffic that makes the telemetry
counters cross a threshold, which raises the inferred path stage, which unlocks
the next strategy.

```
A6 selected
   ↓  POST plan to  http://127.0.0.1:9000/caldera/dispatch
bridge: find a live agent whose host == entry node (sen4)
        re-scope its group → create Caldera operation with adversary
        "edge_to_cloud" (7a0bcb0f-…) → reply 202, poll in background
   ↓
sandcat agent inside container mn.sen4 runs the ability shell script
```

What the three abilities actually execute:

| Ability | What it runs | Evidence it creates |
|---|---|---|
| `sensor_probe` (T1016) | `hostname`, `ip -br addr`, `ip route`, `curl -m3 http://10.0.2.1:8000/health` | gateway request counter +1 → `gateway_seen` |
| `edge_http_abuse` (T1499) | 10 × `POST http://10.0.2.1:8000/telemetry` with a 130-byte JSON body, 0.1 s apart | gateway `sensors.sen4.received` ↑, worker `requests_total` ↑ → `worker_seen` |
| `cloud_db_probe` (T1046) | `curl` against the cloud DB API | `storage_confirmations_total` ↑ → `cloud_seen` |

Each ability also POSTs `attack_start` / `attack_result` JSON to
`cloud_logger:8000/attack/event`, which is where `attack_metrics` come from.

Then the **next** stage's `state_builder` reads those counters and computes
`raw_path_stage`. Rising stage unlocks the deeper strategy:

```
stage 0–1 : A1_sensor_probe_sen4        (min 0, max 1)
stage 0–2 : A2_sensor_http_abuse_sen4   (min 0, max 2)
stage 2–3 : A6_sen4_edge_to_cloud_probe (min 2, max 3)   ← needs the worker seen first
```

That gate — `min_path_stage` — *is* the lateral-movement model. There is no
credential theft, no privilege escalation, no shell.

> **Caveat from the 13 August run:** `caldera_abilities_ran = 0` and
> `links_collected = 0` in all 211 stages, because the runtime reads the
> operation before Caldera has created any link and never re-polls. So on that
> run the stage transitions were driven by residual counters, not by verified
> ability execution.

---

## 9. Step 9 — What the defense does at the switch

`POST http://127.0.0.1:8080/mtd/action` with the strategy's `action_payload`.

| Action | Ryu implementation | Rules installed | Effect flags produced |
|---|---|---|---|
| `observe` | nothing, logged only | 0 | `strategy_context_recorded` |
| `quarantine_sensor` / `isolate_sensor` | `_install_ip_drop` on **every switch**, for every IP of the target, both directions (IPv4 + ARP) | 20 per single-homed target, 40 for dual-homed sen6 | `drop_rules_active`, `counters_stopped` |
| `rate_limit` | `OFPMeterMod` with a drop band at `kbps`, plus one flow per switch matching `ipv4_src = target` → meter → normal forwarding | 5 flows + 1 meter | `throttled_traffic`, `lower_gateway_queue` |
| `reroute_traffic` | dual-homed path steering for sen6 | varies | `edge3_path_blocked` |

---

## 10. Step 10 — Observe, classify, log

After a configurable observation delay the runtime rebuilds the state, and
`stage_transition.py` records `defense_executed`, `defense_confirmed`,
`defense_effects_confirmed` (did the *expected_effects* of the chosen action
actually appear?), `path_regressed`, `defense_success`, plus QoS and controller
deltas. Those records are the JSONL files the evaluation report reads.

---

## 11. The three scenarios and their strategy sets

A scenario fixes the entry node, the target, and therefore which strategies are
even eligible (`scenario_id` filter in step 2).

| Scenario | Entry | Path | Attacker strategies (min–max stage) | Defender strategies |
|---|---|---|---|---|
| `sen4_edge2_clouddb` | sen4 | sen4 → edge2_gw → edge2_vm_s4 → cloud_db | A1 (0–1), A2 (0–2), A6 (2–3) | D1 quarantine sen4, D2 rate-limit sen4, D3 isolate edge2_gw, D4 isolate edge2_vm_s4 |
| `sen6_edge3_clouddb` | sen6 (dual-homed) | sen6 → edge3_gw → edge3_vm_s6 → cloud_db | A3, A7, A8 (all 0–3) | D5 quarantine sen6, D6 reroute sen6→edge2, D7 rate-limit sen6 |
| `edge2_gateway_clouddb` | edge2_gw | edge2_gw → edge2_vm_s4 → cloud_db | A4 (0–2), A5 (0–3), A9 (0–3) | D8 rate-limit edge2_gw, D9 isolate edge2_gw |

`D0_observe` has `scenario_id = "*"` and is therefore always available.

Two design consequences worth knowing:

* The **sen6 scenario is the interesting one** — sen6 is dual-homed
  (10.0.2.16 on Edge 2, 10.0.3.16 on Edge 3), so blocking one path leaves the
  other, and D6 exists to steer traffic rather than drop it. This is also why
  quarantining sen6 installs 40 flow rules instead of 20.
* The **edge2_gateway scenario starts the attacker already inside the gateway**,
  so sensor-level defenses (D1, D2) are not in its list at all. Its only
  defenses are rate-limiting or isolating the gateway itself — which is exactly
  the node all Edge-2 mission telemetry flows through. That is why this scenario
  shows the worst containment in the evaluation.

---

## 12. Does the node vulnerability list help the attacker?

**No. At runtime it does nothing at all.**

`environment/security/node_vulnerabilities.json` (schema
`llm-mtd-node-vulnerabilities-v2`, with `attack_cost`, `risk_reward`,
`return_on_attack`, `mission_value` per node) is imported by exactly two files:

```
tools/validate_experiment_model.py     ← the Phase-0 semantic validator
tests/test_dynamic_model_phase0.py     ← a consistency unit test
```

It is **not** imported by `game/`, `attacker/`, `defender/`, `eval/` or
`environment/`. Editing a CVE, an `attack_cost` or a `return_on_attack` in that
file changes nothing in a run. It is staged data for the dynamic redesign
described in `docs/CODEX_DYNAMIC_MTD_REDESIGN_SPEC.md`, not a live input.

### What *does* stand in for vulnerability today

Three things, none of them per-node CVE data:

1. **Activation gates** in `strategy_space.json` (`min_path_stage`,
   `blocked_flags`, `requires_mulval_path`) — these decide what the attacker may
   attempt.
2. **The MulVAL path risk.** `attacker/mulval/outputs/base_edge2_policy.json`
   carries `path_risk_scores = {"sen4->edge2_gw->edge2_vm_s4->cloud_db": 0.82}`.
   That single number enters the attacker's utility through
   `criticality = max(target_criticality, mulval_risk)` in `SAL`. It is the only
   place "how vulnerable is this path" influences a decision.
3. **The MulVAL weaknesses themselves are hardcoded assumptions**, generated in
   `attacker/mulval/topology_export.py::_add_weakness_assumptions` — every
   sensor gets `sensor_node_exposed`, every gateway `weak_auth_on_gateway`,
   every worker `worker_service_exposed`, every cloud node
   `cloud_api_reachable`. They are uniform: no node is harder to compromise than
   any other.

### If you want vulnerabilities to actually matter

You need to close this chain, none of which exists yet:

```
node_vulnerabilities.json
   → topology_export weaknesses (per-node, with real exploitability values)
   → MulVAL attack graph
   → per-edge path_risk_scores
   → SAL / criticality  and  attacker action preconditions
   → attacker utility and feasibility
```

Plus a success probability on the attacker action, so that attacking a hardened
node can *fail*. Right now every Caldera ability succeeds deterministically, so
the attacker has no notion of difficulty at all.

---

## 13. Does rate-limiting a node actually slow the attacker?

Mechanically it works; practically, on the current attack traffic, **it does
almost nothing**. Here is the arithmetic.

**What D2 installs.** `kbps = 128`, so Ryu creates one meter with
`OFPMeterBandDrop(rate=128, flags=OFPMF_KBPS)` and one flow per switch matching
`ipv4_src = 10.0.2.14` → meter → normal forwarding. Five flows, one meter.

**What the attacker sends.** `edge_http_abuse` with defaults:

```
ATTACK_REQUESTS      = 10
ATTACK_SLEEP_SECONDS = 0.1
body                ≈ 130 bytes JSON, ≈ 300 bytes on the wire with headers
```

```
total bytes ≈ 10 × 300 B          = 3 000 B
duration    ≈ 10 × 0.1 s + RTT    ≈ 1.2 s
rate        ≈ 3 000 · 8 / 1.2     ≈ 20 kbit/s
```

**20 kbit/s against a 128 kbit/s meter → zero packets dropped.** The meter is
about 6× too generous to touch the attack. `sensor_probe` and `cloud_db_probe`
are smaller still (a few `curl` calls). D8 on the gateway is 256 kbps — even
looser.

This matches the measured data: in the 13 August run `rate_limit` produced
containment in **0 of 6** hybrid live stages and 5 of 11 EGT stages, while the
blocking actions produced it in 45 of 45 and 34 of 34.

### What rate limiting *can* do, and how to make it bite

* It is the only action that **degrades without disconnecting** — mission
  telemetry keeps flowing, which is why its `negative_service_impact` is 0.18
  versus 0.64 for isolating a gateway.
* It only throttles traffic **sourced from the target IP**. Rate-limiting sen4
  does not touch the gateway→worker→cloud hops, so it cannot stop an attacker
  that has already pivoted past the sensor. Against A6 (cloud probe launched
  from `edge2_vm_s4`) it is structurally useless — yet the game still scores it
  0.42 `action_bonus`, because effectiveness is a fixed table and not causal.
* To make it a real control, either lower the band to roughly the attack rate
  (8–16 kbps for the sensor) or raise the attack volume
  (`ATTACK_REQUESTS = 500`, `ATTACK_SLEEP_SECONDS = 0.01` ⇒ ~1.2 Mbit/s) so the
  meter drops a measurable fraction. Then `throttled_traffic` and
  `lower_gateway_queue` would be earned rather than assumed.

---

## 14. The honest summary of the causal chain

```
telemetry counters → path stage → feasible strategy set → payoff matrix
   → population update → selection → (LLM re-rank) → Ryu rule → telemetry counters
```

Two links in that loop are currently weak, and both were quantified in the
evaluation report:

1. **The attacker link is open.** The Caldera abilities are benign HTTP traffic
   and never verified to have run, so "the attacker advanced" really means "a
   counter moved".
2. **The success link is circular.** The defense's own drop rules lower the
   path stage, which is what "defense success" is measured from — so a blocking
   action scores a win by construction, and rate limiting, which installs no
   drop rules, scores a loss almost by construction.

Fixing those two turns the rest of the machinery — which is sound — into a
defensible experiment.

---

## Appendix A — reproduce the numbers

```python
import json, sys
sys.path.insert(0, '.')                       # run from the project root
from game.strategy_manager import StrategyManager, strategy_id
from game import game_model as gm
from game.policy_selector import select_pair

state = {
 "scenario_id": "sen4_edge2_clouddb", "path_stage": 2, "raw_path_stage": 2,
 "current_path": ["sen4", "edge2_gw", "edge2_vm_s4", "cloud_db"],
 "entry_node": "sen4", "target_asset": "cloud_db",
 "attack_active": True, "attack_effect_success": True,
 "gateway_seen": True, "worker_seen": True, "cloud_seen": False,
 "drop_rules_active": False, "counters_stopped": False, "rate_limit_active": False,
 "defense_active": False, "defense_success": False, "controller_reachable": True,
 "mulval": {"current_path_risk": 0.82,
            "plausible_paths": [["sen4", "edge2_gw", "edge2_vm_s4", "cloud_db"]]},
 "overhead": {"controller_apply_ms": 2.5, "flow_rules_installed_delta": 0,
              "active_mtd_flow_count": 0, "flow_delete_commands": 0, "meters_added_delta": 0},
 "qos": {"sensor_to_edge_latency_ms": 12.0, "edge_to_cloud_latency_ms": 6.0, "loss_rate": 0.0},
 "path_evidence": {"gateway_seen": True, "worker_seen": True, "cloud_seen": False},
}

mgr = StrategyManager.from_file()
al  = mgr.active_lists(state, strict_preconditions=False)
A, D = al["attackers"], al["defenders"]
res = gm.evolutionary_step(A, D, state)
sel = select_pair(A, D, res, mode="dominant")

print(al["attacker_ids"], al["defender_ids"])
print(res["attacker_utilities"], res["defender_utilities"])
print(res["attacker_population"], res["defender_population"])
print(sel["attacker"]["id"], sel["defender"]["id"])
```
