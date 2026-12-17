#!/usr/bin/env python3
"""Vulnerability hardening sweep -- reproduces MTD_EXTENSIONS_DESIGN.md 3.3.

Raises the ``attack_cost`` of the soft node (``edge2_vm_s4``, CVE-2021-44228)
and prints how the attacker's expected utility on that path falls, until it
drops below the alternate path (``A6 -> cloud_db``) and the replicator dynamics
would grow a different strategy.  Analytical: reads the committed game model and
strategy space.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from eval.reports.mtd_ext_report import hardening_sweep_points  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--multipliers", default="1.0,1.5,2.0,2.5,3.0,3.5,4.0")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    multipliers = [float(x) for x in args.multipliers.split(",") if x.strip()]
    points = hardening_sweep_points(multipliers)

    crossover = None
    for i in range(1, len(points)):
        soft_prev = points[i - 1]["u_attacker_A2_soft_node"] - points[i - 1]["u_attacker_A6_alternate"]
        soft_now = points[i]["u_attacker_A2_soft_node"] - points[i]["u_attacker_A6_alternate"]
        if soft_prev > 0 >= soft_now:
            crossover = points[i]["effective_attack_cost"]
            break

    if args.json:
        json.dump({"points": points, "crossover_attack_cost": crossover}, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0

    print(f"{'x mult':>7}  {'eff cost':>8}  {'U(A2 soft)':>11}  {'U(A6 alt)':>10}  dominant")
    for p in points:
        dominant = "A2 (soft)" if p["u_attacker_A2_soft_node"] >= p["u_attacker_A6_alternate"] else "A6 (alt)"
        print(f"{p['multiplier']:>7}  {p['effective_attack_cost']:>8.1f}  "
              f"{p['u_attacker_A2_soft_node']:>11.4f}  {p['u_attacker_A6_alternate']:>10.4f}  {dominant}")
    if crossover is not None:
        print(f"\nStrategy flip at effective attack_cost ~= {crossover:.1f}: the attacker abandons "
              f"the hardened path and re-plans onto cloud_db.")
    else:
        print("\nNo flip in the tested range.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
