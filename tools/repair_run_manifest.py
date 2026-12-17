#!/usr/bin/env python3
"""Rebuild a run's manifest.json after it was truncated (e.g. by a full disk).

Every stage rewrites manifest.json; if the disk is full at that moment the
file is left empty and every later stage fails with exit 1 (JSONDecodeError).
This rebuilds it from what the run directory still holds:
  * run_id / git revision from the directory name,
  * the strategy-space snapshot in configurations/ that the recorded stages
    were bound to (verified against the stage history),
  * the configuration copies in configurations/.
The repair is recorded in the manifest ("repaired") so it is visible in audits.

  python3 tools/repair_run_manifest.py --run-dir evaluation_runs_journal/runs/<id> [--dry-run]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path


def _first_history_line(run: Path) -> str:
    path = run / "raw" / "live_stage_history.jsonl"
    if not path.exists():
        return ""
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if line.strip():
                return line
    return ""


def build_manifest(run: Path) -> dict:
    first = _first_history_line(run)
    created_at = ""
    if first:
        try:
            created_at = str((json.loads(first).get("timing") or {}).get("stage_started_at") or "")
        except json.JSONDecodeError:
            pass
    if not created_at and (run / "schedule.json").exists():
        created_at = datetime.fromtimestamp((run / "schedule.json").stat().st_mtime, timezone.utc).isoformat()

    configs = run / "configurations"
    snapshots = []
    for path in sorted(configs.glob("strategy_space-*.json")):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        snapshots.append((path, digest, digest in first or digest[:16] in first))
    bound = [s for s in snapshots if s[2]] or snapshots
    if not bound:
        raise SystemExit(f"no configurations/strategy_space-*.json in {run}; cannot rebuild the strategy binding")
    if len(bound) > 1:
        raise SystemExit(f"several strategy snapshots match: {[str(s[0]) for s in bound]}")
    snapshot_path, digest, verified = bound[0]

    manifest = {
        "schema_version": "llm-mtd-run-manifest-v3",
        "run_id": run.name,
        "created_at": created_at,
        "git_revision": run.name.split("-", 1)[1] if "-" in run.name else "nogit",
        "git_worktree": {"available": False, "clean": False, "status_sha256": "", "changed_path_count": None},
        "configuration_fingerprint": "",
        "config_path": "",
        "software": {"python": sys.version, "platform": platform.platform()},
        "environment_overrides": {},
        "configuration_copies": sorted(str(p) for p in configs.glob("*.yaml")),
        "strategy_space_snapshot": {
            "schema_version": "llm-mtd-strategy-space-snapshot-v1",
            "sha256": digest,
            "checksum16": digest[:16],
            "source_path": "game/strategy_space_journal.json",
            "snapshot_path": str(snapshot_path.relative_to(run)),
            "bound_at": created_at,
        },
        "repaired": {
            "at": datetime.now(timezone.utc).isoformat(),
            "reason": "manifest.json was empty/unreadable (truncated while the disk was full); rebuilt by tools/repair_run_manifest.py",
            "strategy_snapshot_verified_against_stage_history": bool(verified),
        },
    }
    current = Path("game/strategy_space_journal.json")
    if current.exists() and hashlib.sha256(current.read_bytes()).hexdigest() != digest:
        print("WARNING: game/strategy_space_journal.json differs from the run's snapshot; "
              "strict stages will refuse to run until the original file is restored.", file=sys.stderr)
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--force", action="store_true", help="rebuild even if the manifest is readable")
    args = parser.parse_args(argv)
    run = Path(args.run_dir)
    manifest_path = run / "manifest.json"
    try:
        json.loads(manifest_path.read_text(encoding="utf-8"))
        if not args.force:
            print(f"{manifest_path} is readable; nothing to repair (use --force to rebuild anyway)")
            return 0
    except (OSError, json.JSONDecodeError):
        pass
    manifest = build_manifest(run)
    text = json.dumps(manifest, indent=2, sort_keys=True)
    if args.dry_run:
        print(text)
        return 0
    if manifest_path.exists():
        manifest_path.replace(manifest_path.with_name("manifest.json.broken"))
    tmp = manifest_path.with_name("manifest.json.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, manifest_path)
    snap = manifest["strategy_space_snapshot"]
    print(f"rebuilt {manifest_path} (strategy snapshot {snap['checksum16']}, "
          f"verified against stage history: {manifest['repaired']['strategy_snapshot_verified_against_stage_history']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
