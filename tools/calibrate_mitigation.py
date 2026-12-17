#!/usr/bin/env python3
"""Calibrate the class-conditional mitigation table from emulation outcomes.

For every (defence action, attack class) the testbed measures how often the
action stopped the attacker's capability in the stage it was applied
(steps.csv category ``contained`` vs ``continuing``; ``observe`` and steps
pre-blocked by an earlier defence are not attributable and are skipped).  The
estimate is shrunk towards the base profile with a Beta prior of weight k:

    m = (k * m_base + contained) / (k + n)

so cells with little data stay near the design value.  Classes the testbed
never exercised (pivot) keep the base value.  Use data from *calibration*
seeds only and evaluate on different seeds (no leakage).

  python3 tools/calibrate_mitigation.py --steps emulation_reports/journal/steps.csv \
      --base calibrated_v2 --name calibrated_v3_emu --out game/mitigation_profiles/calibrated_v3_emu.json
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from game.game_model import ATTACK_CLASSES, canonical_defense_action, mitigation_table  # noqa: E402


def calibrate(step_files: list[Path], base: str, k: float, seeds: set[str] | None = None) -> dict:
    counts: dict[tuple[str, str], list[int]] = defaultdict(lambda: [0, 0])  # contained, n
    used_seeds: set[str] = set()
    for path in step_files:
        with path.open(encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                if seeds and str(row.get("seed")) not in seeds:
                    continue
                if row.get("category") not in {"contained", "continuing"}:
                    continue
                action = canonical_defense_action(row.get("action") or "")
                truth = row.get("truth") or ""
                if action == "observe" or truth not in ATTACK_CLASSES:
                    continue
                cell = counts[(action, truth)]
                cell[0] += int(row["category"] == "contained")
                cell[1] += 1
                used_seeds.add(str(row.get("seed")))
    table = {}
    evidence = {}
    for action, row in mitigation_table(base).items():
        values = []
        for index, attack_class in enumerate(ATTACK_CLASSES):
            contained, n = counts.get((action, attack_class), (0, 0))
            prior = float(row[index])
            value = (k * prior + contained) / (k + n) if n else prior
            values.append(round(value, 3))
            if n:
                evidence[f"{action}|{attack_class}"] = {"contained": contained, "n": n,
                                                         "empirical": round(contained / n, 3),
                                                         "base": prior, "calibrated": round(value, 3)}
        table[action] = values
    return {"table": table, "evidence": evidence, "seeds": sorted(used_seeds, key=lambda s: int(s) if s.isdigit() else s)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--steps", nargs="+", required=True, help="steps.csv file(s) from journal_report emulation")
    parser.add_argument("--base", default="calibrated_v2")
    parser.add_argument("--name", default="calibrated_v3_emu")
    parser.add_argument("--prior-weight", type=float, default=4.0)
    parser.add_argument("--seeds", nargs="*", help="restrict to these seeds (calibration split)")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    result = calibrate([Path(p) for p in args.steps], args.base, args.prior_weight, set(args.seeds or []) or None)
    payload = {
        "schema_version": "llm-mtd-mitigation-profile-v1",
        "name": args.name,
        "columns": list(ATTACK_CLASSES),
        "base_profile": args.base,
        "prior_weight": args.prior_weight,
        "calibration_seeds": result["seeds"],
        "source_steps": [str(p) for p in args.steps],
        "created_at": datetime.now(timezone.utc).isoformat(),
        "table": result["table"],
        "evidence": result["evidence"],
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {args.out}  (calibration seeds: {', '.join(result['seeds'])})")
    print(f"{'cell':34s} {'n':>4s} {'emp':>6s} {'base':>6s} {'new':>6s}")
    for cell, info in sorted(result["evidence"].items()):
        print(f"{cell:34s} {info['n']:>4d} {info['empirical']:>6.2f} {info['base']:>6.2f} {info['calibrated']:>6.2f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
