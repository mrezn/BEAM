#!/usr/bin/env python3
"""Build the full MTD-extension figure+table set in one command.

Usage:

    # analytical figures only (paper-valid; no run needed)
    python3 tools/build_extension_report.py --out output/reports/mtd_ext

    # include empirical figures from a live run
    python3 tools/build_extension_report.py --run-dir output/runs/<id> --out output/reports/mtd_ext

    # exercise the whole pipeline on synthetic data first
    python3 tools/mtd_ext_simulate.py --out output/runs/synthetic-mtd-ext
    python3 tools/build_extension_report.py --run-dir output/runs/synthetic-mtd-ext --out output/reports/mtd_ext_check
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from eval.reports.mtd_ext_report import build_all  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", default="output/reports/mtd_ext")
    parser.add_argument("--run-dir", default=None, help="live (or synthetic) run directory for empirical figures")
    args = parser.parse_args(argv)

    out_dir = (PROJECT_ROOT / args.out) if not Path(args.out).is_absolute() else Path(args.out)
    run_dir = None
    if args.run_dir:
        run_dir = (PROJECT_ROOT / args.run_dir) if not Path(args.run_dir).is_absolute() else Path(args.run_dir)

    produced = build_all(out_dir, run_dir)
    print(f"report written to {out_dir}")
    print(json.dumps({
        "analytical_figures": sorted(produced["analytical"].keys()),
        "empirical_figures": sorted(produced["empirical"].keys()),
        "tables": sorted(produced["tables"].keys()),
        "manifest": produced["manifest"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
