# Paper reporting guide — MTD extensions

This maps every claim the three extensions let you make to the exact figure or
table that supports it and the command that regenerates it. It also states,
for each artefact, whether it is **analytical** (a deterministic output of the
committed model — paper-valid with no run needed) or **empirical** (needs a live
run; a synthetic run only validates the plotting pipeline and is watermarked).

Build everything at once:

```bash
# analytical figures + tables only (no run needed)
python3 tools/build_extension_report.py --out output/reports/mtd_ext

# add empirical figures from a live run
python3 tools/build_extension_report.py --run-dir output/runs/<id> --out output/reports/mtd_ext

# validate the whole pipeline on synthetic data first (clearly watermarked)
python3 tools/mtd_ext_simulate.py --out output/runs/synthetic-mtd-ext
python3 tools/build_extension_report.py --run-dir output/runs/synthetic-mtd-ext --out output/reports/mtd_ext_check
```

Or through the evaluator CLI: `python3 -m eval.cli build-report --extensions --run-dir <id>`.

---

## Extension 1 — IP shuffling / hopping

| Claim | Artefact | Kind | Regenerate |
|---|---|---|---|
| Rotation confuses the attacker: probes pile up on dark/expired addresses while the attacker's path stage never rises. | `f_ip1_rotation_timeline.png` | empirical | build with `--run-dir` |
| Rotate faster than the attacker can rescan (`T < τ`); T=30 s beats ≤2 probes/s and loses to ≥5. | `f_ip2_rotation_tradeoff.png` | analytical | `tools/rotation_interval_sweep.py` |
| Free address space per domain (247/247/243/249) drives τ. | `t_address_pool.csv` | analytical | in the report build |
| Rotation's mission cost (0.08) is far below isolation's (0.64). | `t_defender_strategies.csv` | analytical | in the report build |
| The mission survives rotation because services follow the directory. | resolver counters `mtd_resolver_rewrites_total`, gateway `edge_gateway_packets_total{state="received"}` still rising | empirical | scrape `/metrics` during a run |

The asymmetry headline — attacker reachability degrades (`accepted=0`,
`stale_probe_packets_total` rising) while the sandcat agent stays alive and the
operation completes — is read from the run's attack-result events and the
controller `/mtd/rotations` counters.

---

## Extension 2 — rate limiting that bites and that the game notices

| Claim | Artefact | Kind | Regenerate |
|---|---|---|---|
| The old attack (~20 kbit/s) never crossed a 128 kbps meter; the new one (~480 kbit/s) sheds ~73 %. | `f_rl3_meter_drop_model.png` | analytical | in the report build |
| Both sides agree the meter bit: attacker delivery ratio falls, controller meter drop ratio rises. | `f_rl1_delivery_ratio.png` | empirical | build with `--run-dir` |
| `attacker_delivery_ratio` is attacker-side, so it escapes the circularity in the evaluation report. | `metric_mapping.py` formal→observable row; per-stage `attacker_delivery` in state | analytical + empirical | — |
| The mitigation matrix reprices rate limiting: worthless vs recon (0.05), strong vs traffic pressure (0.85). | `f_gm1_mitigation_matrix.png` | analytical | in the report build |
| The model stops recommending rate limiting against a recon probe and starts recommending it against pressure. | `f_gm2_defender_ranking_shift.png` | analytical | in the report build |

Numeric anchor (design doc §2.3): under the matrix, `action_effectiveness(D2 vs
A6)` falls from **0.6345** to **0.505** for the recon probe. (The design note
prints 0.4880; that is an arithmetic slip — with `base_reward=0.55`,
`target-match=0.80` and the `+0.08` stage bonus, only the action-bonus term
changes, `0.42 → 0.05`, giving `0.45·0.55 + 0.35·0.05 + 0.20·0.80 + 0.08 =
0.505`. The paper should quote 0.505.) The reordering is the point:
`test_mitigation_matrix.py` asserts D2 drops below D3/D4 for recon and rises
above them for pressure.

To make the meter bite in a live run set, on the attacker ability env:
`ATTACK_REQUESTS=2000`, `ATTACK_SLEEP_SECONDS=0.005`.

---

## Extension 3 — vulnerabilities drive the attacker's cost

| Claim | Artefact | Kind | Regenerate |
|---|---|---|---|
| The registry now feeds attacker cost/reward/probability for every live node. | `t_vulnerability_registry.csv` | analytical | in the report build |
| Hardening one node (attack_cost 2.0→6.0) shifts its utility by −0.143. | design-doc arithmetic, `test_vulnerability_wiring.py` | analytical | `tools/vuln_hardening_sweep.py` |
| That shift is 4× the 0.035 gap between the attacker's two live strategies, so hardening **flips** which path the replicator dynamics grows. | `f_vu1_hardening_sweep.png` | analytical | `tools/vuln_hardening_sweep.py` |
| Exploits can now fail (p_success) and are gated on the required foothold. | per-stage `attacker_delivery`/`success_probability`, `test_vulnerability_wiring.py` | analytical + empirical | — |

Numeric anchors (design doc §3.2/§3.3, reproduced exactly by the code):

```
AC(soft edge2_vm_s4, attack_cost 2.0) = 0.198
AC(hardened,          attack_cost 6.0) = 0.418
Δ contribution to U_attacker (−0.65·AC) = −0.143
```

Hardening sweep (from `tools/vuln_hardening_sweep.py`):

```
eff cost   U(A2 soft)   U(A6 alt)   dominant
    2.0       0.0930      0.0837     A2 (soft)
    3.0       0.0573      0.0837     A6 (alt)   <- flip
    6.0      -0.0500      0.0837     A6 (alt)
```

This is the fix for issue #1 in the evaluation report: defence success now has
two **attacker-derived** definitions — *the exploit attempt failed* (p_success →
containment) or *the attacker's expected return fell below its next-best
alternative* (the flip) — instead of the circular
`defense_success = path_regressed = drop_rules_active`.

---

## Provenance discipline

* **Analytical** figures are recomputed from `game/game_model.py`,
  `game/strategy_space.json`, `environment/network/ip_pool.py` and
  `environment/security/node_vulnerabilities.json` every build. They are the same
  numbers the emulator uses, so they are paper-valid without a run.
* **Empirical** figures require a run directory. When the data is synthetic
  (from `tools/mtd_ext_simulate.py`) the manifest sets
  `synthetic_empirical_data: true` and every such figure is stamped
  `PIPELINE VALIDATION - NOT PAPER DATA`. Never put a watermarked figure in the
  paper.
* Every vulnerability entry carries a `source_status`
  (`requires_reference_validation` / `lab_estimate_requires_reference_validation`)
  so the reviewer can see which numbers still need an external citation before
  publication.


---

## 2026-09 evaluation-correctness update (read before quoting numbers)

- **Follow/override counts.** The report loader now trusts the recorded
  `baseline_top_defender_strategy_id` instead of reconstructing the baseline
  from the LLM-ranked shortlist. On the archived comparative run
  `20260824T054854Z` the corrected count is **14 followed / 16 overrode** (the
  earlier exported 16/14 was the shortlist-reconstruction artefact). All
  overrides still select a lower-utility action under the archived game model,
  so this is evidence of an active decision role, **not** an effectiveness win.
- **Score provenance.** Candidate rows now carry `utility_provenance`
  (`game_model_utility`), `expected_score_provenance` (`model_claimed` for the
  LLM's own estimates, `prompt_heuristic` for the fixed priors the system put in
  the prompt) and `is_observed_security_outcome=False`. None of these three
  families is a measured containment result and none may be used as the outcome
  label.
- **QoS "probe failure" flag.** `all_qos_deltas_zero_possible_probe_failure` was
  a key-name bug (always True); it is now only True when the deltas are present
  and all ~0. Do not read the old flag as evidence of probe failure or of
  service availability — application-completion metrics are still required.
- **Unknown ≠ failure.** Prior-defense outcome is now tri-state
  (success/failure/unknown) in both the prompt and the policy input.
- Full plan and the P0–P3 required-vs-deferred analysis:
  [`EVALUATION_PLAN.md`](EVALUATION_PLAN.md).
