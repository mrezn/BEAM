# Method information matrix

The primary deployable comparison uses the same actuator catalog, resource
caps, benign workload, observation windows, and defender-observable telemetry.
The `oracle_diagnostic` condition is never included in the primary comparison.

| condition_id | Selector | Observable telemetry | Game prior | LLM | Extra trusted information |
|---|---|---:|---:|---:|---:|
| `no_defense` | none | yes | no | no | no |
| `contextual_rule` | deterministic contextual | yes | no | no | no |
| `game_only` | bounded EGT | yes | yes | no | no |
| `llm_no_game` | bounded LLM selector | yes | no | yes | no |
| `game_plus_llm` | bounded EGT + LLM | yes | yes | yes | no |
| `oracle_diagnostic` | diagnostic only | yes | yes | yes | explicit oracle fields |

`llm_no_game` receives the identical ordered action catalog and all non-game
fields used by `game_plus_llm`. Only utilities, populations, game ranking and
game recommendation are removed. Alignment is calculated outside the model.
Both LLM conditions use the same deterministic contextual fallback.

Current stop condition: the existing EGT implementation still derives part of
its candidate eligibility/payoff state from the scenario path model. Until an
audit proves those fields are derived only from timestamped defender-visible
observations, `game_only` and `game_plus_llm` are suitable for the repair pilot
but not for a claim that hidden ground truth was completely excluded.
