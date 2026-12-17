# Dynamic MTD model: Phase 0 contract

Phase 0 adds versioned model data and validation without activating the dynamic
runtime. The existing fixed-stage runtime continues to read
`attack_scenarios.v1.compat.json` through the compatibility loader while
`LLM_MTD_DYNAMIC_MODEL` is unset or false.

The canonical terms are:

- A scenario defines initial conditions, objective, permitted named paths,
  evidence policy, mission-flow profile, and safety limits. It is not an action.
- A named path is a reproducible route through the attack graph. It is not an
  atomic attacker decision.
- An attacker or defender action is a state-local decision from the canonical
  action registry.
- The frontier is the set of furthest evidence-confirmed footholds.
- Compromise requires correlated exploit or pivot success evidence; reachability
  alone is insufficient.
- Containment means no residual target-reaching attack continuation exists.
- A service outage means required legitimate mission communication is
  unreachable and is evaluated independently from containment.

Run the Phase 0 semantic validator with:

```bash
python3 tools/validate_experiment_model.py
```

The command succeeds with explicit Phase 1 warnings. It must fail closed with:

```bash
python3 tools/validate_experiment_model.py --strict-topology
```

until every enabled path has real emulated nodes and directed edges. All seven
paths therefore remain disabled in Phase 0. The dynamic feature flag must not be
enabled for live or paper-quality runs before the topology, controller-decoy,
service, and route validation gates pass.
