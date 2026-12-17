#!/usr/bin/env python3
"""Convert canonical stage JSONL records into a concise human-readable log."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def discover_latest_run(output_root: Path = PROJECT_ROOT / "outputs") -> Path | None:
    runs_root = output_root / "runs"
    candidates = []
    if runs_root.is_dir():
        for run_dir in runs_root.iterdir():
            summaries = run_dir / "raw" / "stage_summaries.jsonl"
            if (run_dir / "manifest.json").is_file() and summaries.is_file():
                candidates.append((summaries.stat().st_mtime_ns, run_dir.name, run_dir.resolve()))
    return max(candidates)[2] if candidates else None


def resolve_paths(input_path: Path | None, output_path: Path | None, run_dir: Path | None) -> tuple[Path, Path]:
    selected_run = run_dir
    if selected_run is not None and str(selected_run).strip().lower() == "latest":
        selected_run = discover_latest_run()
        if selected_run is None:
            raise ValueError("No isolated run containing raw/stage_summaries.jsonl was found under outputs/runs.")
    if selected_run is not None:
        selected_run = selected_run.expanduser().resolve()
        if not (selected_run / "manifest.json").is_file():
            raise ValueError(f"Not an isolated run directory: {selected_run}")
        return (
            input_path or selected_run / "raw" / "stage_summaries.jsonl",
            output_path or selected_run / "logs.txt",
        )
    if input_path is not None:
        return input_path, output_path or Path("outputs/logs.txt")
    selected_run = discover_latest_run()
    if selected_run is not None:
        return selected_run / "raw" / "stage_summaries.jsonl", output_path or selected_run / "logs.txt"
    return Path("outputs/raw/stage_summaries.jsonl"), output_path or Path("outputs/logs.txt")


def nested(row: dict[str, Any], *keys: str, default: Any = None) -> Any:
    value: Any = row
    for key in keys:
        if not isinstance(value, dict):
            return default
        value = value.get(key)
    return default if value is None else value


def format_stage(row: dict[str, Any]) -> str:
    validation = row.get("stage_validation") or {}
    execution = row.get("execution") or {}
    security = row.get("security_outcome") or {}
    qos = row.get("qos_delta") or {}
    return (
        f"stage={row.get('stage_id', '?')} "
        f"scenario={row.get('scenario_id', '')} "
        f"attacker={row.get('attacker_strategy_id') or nested(row, 'selection', 'attacker', 'id', default='')} "
        f"defender={row.get('defender_strategy_id') or nested(row, 'selection', 'defender', 'id', default='')} "
        f"path_stage={validation.get('path_stage_after', nested(row, 'state_summary', 'path_stage', default=''))} "
        f"defense_confirmed={execution.get('defense_confirmed', validation.get('defense_confirmed', False))} "
        f"defense_success={security.get('defense_success', False)} "
        f"attack_success={security.get('attack_effect_success', False)} "
        f"qos_sensor_delta={qos.get('sensor_to_edge_latency_ms', '')} "
        f"qos_cloud_delta={qos.get('edge_to_cloud_latency_ms', '')} "
        f"qos_throughput_delta={qos.get('throughput_bytes_per_second', '')}"
    )


def convert(source: Path, output: Path) -> tuple[int, Path, Path]:
    if not source.is_file():
        # Legacy convenience: fall back to the newest isolated run rather than
        # failing on a path that the run-isolation change made obsolete.
        latest = discover_latest_run()
        if latest is None:
            raise FileNotFoundError(f"Stage-summary input not found: {source}.")
        print(
            f"warning: {source} not found; using the newest isolated run instead: {latest}",
            file=sys.stderr,
        )
        source = latest / "raw" / "stage_summaries.jsonl"
        if str(output) in ("outputs/logs.txt", "output/logs.txt"):
            output = latest / "logs.txt"
    lines = []
    for raw_line in source.read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(raw_line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            lines.append(format_stage(row))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return len(lines), source, output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--run-dir", type=Path, default=None, help="Isolated run directory or 'latest'.")
    args = parser.parse_args()
    try:
        input_path, output_path = resolve_paths(args.input, args.output, args.run_dir)
        count, input_path, output_path = convert(input_path, output_path)
    except (FileNotFoundError, ValueError) as exc:
        parser.error(str(exc))
    print(f"wrote {count} stages from {input_path} to {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
