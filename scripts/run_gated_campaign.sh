#!/usr/bin/env bash
# Full comparative campaign entry point.  Requires a passing repaired-pilot
# audit and otherwise refuses to launch.  DIAGNOSTIC_RUN=1 keeps failures
# explicitly labelled and is never paper-eligible.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

test -n "${PILOT_AUDIT:-}" || {
  echo "Set PILOT_AUDIT to a passing independent_audit_v1.json from run_repaired_pilot.sh" >&2
  exit 2
}

export RUN_KIND=campaign
export SCENARIOS="${SCENARIOS:-sen4_edge2_clouddb sen6_edge3_clouddb edge2_gateway_clouddb}"
export SEEDS="${SEEDS:-42 43 44 45 46}"
export STAGES_PER_EPISODE="${STAGES_PER_EPISODE:-1}"
exec bash scripts/run_repaired_pilot.sh
