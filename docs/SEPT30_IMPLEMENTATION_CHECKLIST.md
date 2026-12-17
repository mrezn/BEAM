# September 30 repair checklist

Status values distinguish offline verification from checks that still require
the isolated live lab. A unit test does not close a live-evidence item.

| Audited defect/control | Implementation | Regression/offline check | Live check | Status |
|---|---|---|---|---|
| Empty Caldera operation counted as failure | Terminal zero-link operations remain unknown in `game/strategy_runtime.py` | `test_finished_empty_operation_is_unknown_not_failure` | Re-run one ability after resource sync | offline complete; live pending |
| Foreign/stale logger attribution | v3 event contract, exact ID/window reconciliation, quarantine reasons | foreign, stale, duplicate, out-of-order, epoch and mapping tests | Inspect cloud-logger quarantine | offline complete; live pending |
| Pre-check reused after defense | Fresh post-commit and fresh confirmation operations | raw audit checks operation reuse | Pilot must show distinct operation/correlation IDs | offline complete; live pending |
| Caldera links treated as capability loss | Only correlated capability-observation events classify outcome | failed-link regression updated | Verify target/request observations | offline complete; live pending |
| Cross-condition memory | Memory keyed by condition, trial and episode | cross-scope rejection/within-episode acceptance | Multi-condition pilot | offline complete; live pending |
| LLM-only merged with hybrid | `model_mode()` preserves `llm_only`; reports prefer `condition_id` | configuration/report tests | Pilot condition counts | offline complete; live pending |
| Masked prompt leaked game/hidden inputs | Game fields and selected attack/path labels removed; non-game fields retained; alignment external | serialized prompt tests and independent prompt audit | Archive/inspect pilot prompts | offline complete; live pending |
| Game-dependent fallback in ablation | Common deterministic contextual fallback | selector regressions | Deliberate LLM-failure diagnostic | offline complete; live pending |
| Trial schedule/order not saved | Deterministic counterbalanced schedule with state/population/memory hashes | schedule/oracle tests | Pilot schedule-to-stage reconciliation | offline complete; live pending |
| Dirty-source provenance | v3 manifest records clean flag, changed-path count and status hash | readiness command | Clean, committed checkout required | implemented; current checkout blocked |
| Legitimate delivery unmeasured | Independent request ledger through gateway, worker and cloud summary | retry/timeout/accounting tests | Rebuild images and run pilot workload | offline complete; live pending |
| Stage-level IID reporting | New trial-level outcome table with attempted/eligible/unknown/invalid counts and Wilson interval | report tests | Pilot report | offline complete; live pending |
| Audit trusted pipeline validity flags | Independent raw-artifact audit and defective fixture | deliberate defective-run test | Audit must pass before campaign | offline complete; live pending |
| Unsafe campaign continuation | v3 pilot/campaign scripts use `set -e`; readiness and audit failures block | shell syntax/readiness checks | Operator gate | offline complete; live pending |
| Forced MTD mixed with selector comparison | extension script requires explicit diagnostic label and separate output root | shell check | Forced diagnostic only | implemented |
| Proactive prevention | No deployable implementation added | none | matched control protocol required | not implemented |
| Observable-only EGT priors/eligibility | Prompt leak removed; legacy game computation still requires audit/refactor | limitation recorded in matrix/readiness | information-flow audit | incomplete; blocks corresponding claim |
| Constrained/bursty/delayed-telemetry factorial | configuration not yet implemented | none | later claim-focused experiment | not implemented |
| Real hardening efficacy | analytical sweep remains explicitly analytical | existing sweep tests | real actuator/exploit test required | not implemented |

The unavailable `relatedworks/review_2026-09-30/` and `output_new/` artifacts
could not be treated as source evidence. The available September 29 run is
audited as a legacy replay into `evaluation_replays_v3/`; historical records
are not rewritten.
