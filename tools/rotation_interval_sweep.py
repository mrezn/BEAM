#!/usr/bin/env python3
"""Rotation interval T vs attacker rescan time tau.

The classic MTD condition is ``T < tau``: rotate the address faster than the
attacker can sweep the subnet to relocate it.  With ``tau ~= (free/2) / rate``
this prints, per probe rate, the expected rescan time and which rotation
intervals defeat it.  Analytical -- it reads the real address pool, so the
numbers are the ones the emulator would produce.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from environment.network.ip_pool import default_pool, SUBNETS  # noqa: E402


def sweep(subnet: str, probe_rates, intervals):
    pool = default_pool()
    rows = []
    for rate in probe_rates:
        tau = pool.rescan_seconds(subnet, rate)
        rows.append({
            "probe_rate_per_second": rate,
            "rescan_seconds_tau": round(tau, 3),
            "defeated_by": [T for T in intervals if T < tau],
        })
    return {
        "subnet": subnet,
        "pool_size": pool.pool_size(subnet),
        "intervals_tested": list(intervals),
        "rows": rows,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--subnet", default=SUBNETS["edge2"])
    parser.add_argument("--probe-rates", default="0.5,1,2,5,10,20,50")
    parser.add_argument("--intervals", default="10,30,120")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    args = parser.parse_args(argv)

    probe_rates = [float(x) for x in args.probe_rates.split(",") if x.strip()]
    intervals = [float(x) for x in args.intervals.split(",") if x.strip()]
    result = sweep(args.subnet, probe_rates, intervals)

    if args.json:
        json.dump(result, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0

    print(f"subnet {result['subnet']}  free addresses {result['pool_size']}")
    print(f"{'probe/s':>8}  {'tau (s)':>9}  rotation intervals that defeat this scanner")
    for row in result["rows"]:
        defeated = ", ".join(f"T={int(T)}s" for T in row["defeated_by"]) or "(none)"
        print(f"{row['probe_rate_per_second']:>8}  {row['rescan_seconds_tau']:>9}  {defeated}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
