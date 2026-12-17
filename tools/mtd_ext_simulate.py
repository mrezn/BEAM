#!/usr/bin/env python3
"""Pipeline-validation harness for the MTD-extension report.

Writes a schema-correct synthetic run directory so the *empirical* figures
(rotation timeline, delivery ratio) can be exercised without the live emulator.
Every stage is stamped ``"synthetic": true`` and the report banner marks the
figures ``PIPELINE VALIDATION - NOT PAPER DATA``.

This exists ONLY to prove the plotting code runs end to end.  It fabricates no
scientific claim: the numbers are a smooth illustrative curve, not a
measurement, and they can never be mistaken for one because of the stamp.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def synthetic_stage(stage_id: int, *, rotating: bool, rate_limited: bool) -> dict:
    # illustrative, monotone curves -- NOT measurements
    epoch = stage_id if rotating else 0
    stale = int(40 * stage_id * (1.0 - math.exp(-stage_id / 6.0))) if rotating else 0
    # under rotation the attacker never re-reaches the gateway -> path stage flat at 0/1
    raw_path_stage = 1 if (not rotating and stage_id > 2) else 0
    delivery = round(max(0.05, 1.0 - 0.9 * (1 - math.exp(-stage_id / 5.0))), 4) if rate_limited else 1.0
    drop_ratio = round(1.0 - delivery, 4) if rate_limited else 0.0
    next_state = {
        "rotation": {
            "epoch": epoch,
            "stale_probe_packets_total": stale,
            "dark_real_ip_probe_packets": int(stale * 0.6),
            "expired_virtual_ip_probe_packets": int(stale * 0.4),
            "active": rotating,
        },
        "meters": {
            "meter_count": 1 if rate_limited else 0,
            "drop_ratio_overall": drop_ratio,
        },
        "attacker_delivery": {
            "attacker_delivery_ratio": delivery if rate_limited else None,
            "has_delivery_evidence": rate_limited,
        },
        "path_evidence": {"raw_path_stage": raw_path_stage, "gateway_seen": raw_path_stage >= 1},
        "raw_path_stage": raw_path_stage,
    }
    return {
        "stage_id": stage_id,
        "synthetic": True,
        "scenario_id": "sen4_edge2_clouddb",
        "model_mode": "egt",
        "selection": {
            "defender": {
                "id": "D10_rotate_edge2_gw_address" if rotating else "D2B_rate_limit_sen4_hard",
                "action": "rotate_address" if rotating else "rate_limit",
                "action_payload": {"kbps": 64} if rate_limited else {"ttl_seconds": 30},
            },
            "attacker": {"id": "A10_subnet_rescan_edge2" if rotating else "A2_sensor_http_abuse_sen4"},
        },
        "next_state": next_state,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="output/runs/synthetic-mtd-ext")
    parser.add_argument("--stages", type=int, default=20)
    args = parser.parse_args(argv)

    run_dir = (PROJECT_ROOT / args.out) if not Path(args.out).is_absolute() else Path(args.out)
    raw = run_dir / "raw"
    raw.mkdir(parents=True, exist_ok=True)

    rows = []
    for stage_id in range(1, args.stages + 1):
        # first half rotates, second half rate-limits, so both empirical figures populate
        rotating = stage_id <= args.stages // 2
        rows.append(synthetic_stage(stage_id, rotating=rotating, rate_limited=not rotating))

    stage_path = raw / "live_stage_history.jsonl"
    stage_path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")

    (run_dir / "reports").mkdir(parents=True, exist_ok=True)
    (run_dir / "reports" / "mtd_ext_manifest.json").write_text(
        json.dumps({"synthetic": True, "note": "PIPELINE VALIDATION - NOT PAPER DATA"}, indent=2),
        encoding="utf-8",
    )
    print(f"wrote {len(rows)} synthetic stages to {stage_path}")
    print("This is a PIPELINE VALIDATION run -- NOT PAPER DATA.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
