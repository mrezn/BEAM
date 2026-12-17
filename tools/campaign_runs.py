#!/usr/bin/env python3
"""Inspect and repair journal-campaign run directories.

status  progress of every run under a runs root, its wall-clock span, and
        whether two campaigns ran at the same time (on one testbed, that
        contaminates both: two attackers and two defenders share the SDN).
prune   remove whole trials (episodes) from a run so that
        RESUME_RUN_DIR=<run> bash scripts/run_journal_campaign.sh reruns them
        from step 1.  raw/ is backed up first; nothing else is deleted.

Examples:
  python3 tools/campaign_runs.py status
  python3 tools/campaign_runs.py prune --run-dir evaluation_runs_journal/runs/<id> \
      --drop-incomplete --drop-window 2026-11-25T13:26:00Z 2026-11-25T14:10:00Z --dry-run
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SELF_OVERLAP_TOLERANCE_S = 2.0
DISPATCH_FAILURE_MARKERS = ("no alive trusted Caldera agent",)


def _ts(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _fmt(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%SZ") if value else "-"


def _trial(row: dict[str, Any]) -> str:
    identity = row.get("experimental_identity") or {}
    return str(identity.get("trial_id") or row.get("trial_id") or "")


def _read(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not path.exists():
        return rows
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip().strip("\x00")
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _iter_lines(path: Path):
    """Yield (raw_line, row_or_None) one line at a time.

    Stage-history rows are 1-2 MB each and a full campaign is ~1 GB; loading
    the whole file (read_text) gets the process OOM-killed on the node."""
    if not path.exists():
        return
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            stripped = line.strip().strip("\x00")
            if not stripped:
                continue
            try:
                row = json.loads(stripped)
            except json.JSONDecodeError:
                row = None
            yield stripped, (row if isinstance(row, dict) else None)


def _span(row: dict[str, Any]) -> tuple[datetime | None, datetime | None]:
    timing = row.get("timing") or {}
    end = _ts(row.get("recorded_at"))
    start = _ts(timing.get("stage_started_at")) or end
    return start, end


def _self_overlapping_trials(spans_in: list[tuple[datetime, datetime, str]]) -> set[str]:
    """Trials whose stages overlap in time with another stage of the same run.

    One campaign loop runs stages strictly one after another, so overlap means
    two processes were writing into the same run directory."""
    spans = sorted(spans_in, key=lambda item: item[0])
    flagged: set[str] = set()
    for index, (start, end, trial) in enumerate(spans):
        for other_start, other_end, other_trial in spans[index + 1:]:
            if (other_start - end).total_seconds() >= -SELF_OVERLAP_TOLERANCE_S:
                break
            flagged.update({trial, other_trial})
    return flagged


def _history_facts(run: Path) -> list[dict[str, Any]]:
    """Small per-stage facts from the stage history, read one row at a time."""
    facts: list[dict[str, Any]] = []
    for line, row in _iter_lines(run / "raw" / "live_stage_history.jsonl"):
        if row is None:
            continue
        start, end = _span(row)
        journal = row.get("journal") or {}
        failed = any(marker in line for marker in DISPATCH_FAILURE_MARKERS)
        facts.append({
            "trial": _trial(row), "start": start, "end": end,
            "recorded_at": str(row.get("recorded_at") or ""),
            "step": int(journal.get("episode_step") or 0),
            "action": str(journal.get("executed_action") or "?"),
            "dispatch_failed": failed,
            "where": sorted({p.split("[")[0].rsplit(".", 1)[0] for p in _marker_paths(row)})[:3] if failed else [],
        })
    return facts


def summarize(run: Path, facts: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    schedule_path = run / "schedule.json"
    schedule = json.loads(schedule_path.read_text(encoding="utf-8")) if schedule_path.exists() else {"rows": []}
    expected: dict[str, int] = defaultdict(int)
    for row in schedule.get("rows", []):
        trial = str(row["trial_id"])
        expected[trial] = max(expected[trial], int(row["stage_index"]))
    facts = _history_facts(run) if facts is None else facts
    done: dict[str, int] = defaultdict(int)
    for fact in facts:
        done[fact["trial"]] += 1
    starts = [f["start"] for f in facts if f["start"]]
    ends = [f["end"] for f in facts if f["end"]]
    return {
        "run": run,
        "facts": facts,
        "scheduled_stages": len(schedule.get("rows", [])),
        "scheduled_trials": len(expected),
        "stages_done": len(facts),
        "complete_trials": sorted(t for t, n in expected.items() if done.get(t, 0) >= n),
        "partial_trials": sorted(t for t, n in expected.items() if 0 < done.get(t, 0) < n),
        "over_trials": sorted(t for t, n in expected.items() if done.get(t, 0) > n),
        "unstarted_trials": sorted(t for t, n in expected.items() if done.get(t, 0) == 0),
        "failed_stage_records": sum(1 for _ in _iter_lines(run / "logs" / "failed_stages.jsonl")),
        "container_restart_trials": sorted({str(r.get("trial_id")) for _, r in _iter_lines(run / "logs" / "container_restarts.jsonl") if r}),
        "self_overlap_trials": sorted(_self_overlapping_trials(
            [(f["start"], f["end"], f["trial"]) for f in facts if f["start"] and f["end"]])),
        "dispatch_failures": sorted((f["recorded_at"], f["trial"]) for f in facts if f["dispatch_failed"]),
        "first_start": min(starts) if starts else None,
        "last_end": max(ends) if ends else None,
    }


def cmd_status(args: argparse.Namespace) -> int:
    root = Path(args.runs_root)
    runs = sorted(p for p in root.iterdir() if p.is_dir() and (p / "schedule.json").exists()) if root.exists() else []
    if not runs:
        print(f"no campaign runs under {root}")
        return 1
    summaries = [summarize(run) for run in runs]
    for s in summaries:
        print(f"{s['run'].name}")
        print(f"  stages done      : {s['stages_done']}/{s['scheduled_stages']}  "
              f"(complete episodes {len(s['complete_trials'])}/{s['scheduled_trials']}, partial {len(s['partial_trials'])})")
        print(f"  first/last stage : {_fmt(s['first_start'])}  ->  {_fmt(s['last_end'])}")
        print(f"  failed stages    : {s['failed_stage_records']}")
        if s["partial_trials"]:
            print(f"  partial episodes : {', '.join(s['partial_trials'])}")
        if s["over_trials"]:
            print(f"  !! episodes with MORE rows than steps (double-written): {', '.join(s['over_trials'])}")
        if s["self_overlap_trials"]:
            print(f"  !! {len(s['self_overlap_trials'])} episodes overlap in time inside this run "
                  f"(two processes wrote here): {', '.join(s['self_overlap_trials'][:12])}"
                  + (" ..." if len(s["self_overlap_trials"]) > 12 else ""))
        if s["dispatch_failures"]:
            first, last = s["dispatch_failures"][0][0], s["dispatch_failures"][-1][0]
            trials = sorted({t for _, t in s["dispatch_failures"]})
            print(f"  !! {len(s['dispatch_failures'])} stages with NO trusted Caldera agent (attack not executed), "
                  f"{len(trials)} episodes, {first[:19]} -> {last[:19]}")
        if s["container_restart_trials"]:
            print(f"  !! container ports changed during: {', '.join(s['container_restart_trials'])}")
    print()
    clashes = 0
    for i, a in enumerate(summaries):
        for b in summaries[i + 1:]:
            if not (a["first_start"] and a["last_end"] and b["first_start"] and b["last_end"]):
                continue
            lo, hi = max(a["first_start"], b["first_start"]), min(a["last_end"], b["last_end"])
            if lo < hi:
                clashes += 1
                print(f"!! {a['run'].name} and {b['run'].name} ran at the same time: {_fmt(lo)} -> {_fmt(hi)}")
    if not clashes:
        print("no two runs overlap in time")
    return 0


def _log_matches(name: str, trials: set[str]) -> bool:
    for trial in trials:
        escaped = re.escape(trial)
        if re.fullmatch(rf"(stage|workload)-{escaped}-\d+\.log(\.gz)?", name) or name == f"reset-{trial}.log":
            return True
    return False


def cmd_prune(args: argparse.Namespace) -> int:
    run = Path(args.run_dir)
    if not (run / "schedule.json").exists():
        print(f"{run} is not a campaign run (no schedule.json)", file=sys.stderr)
        return 2
    summary = summarize(run)
    facts = summary["facts"]
    drop: dict[str, str] = {}
    for trial in args.drop_trials or []:
        drop.setdefault(trial, "listed")
    if args.drop_incomplete:
        for trial in summary["partial_trials"] + summary["over_trials"]:
            drop.setdefault(trial, "incomplete/over-written episode")
        # Episodes with no finished step can still have leftover rows from failed
        # attempts (benign ledger, decision trace); clear them so the rerun is clean.
        for trial in summary["unstarted_trials"]:
            drop.setdefault(trial, "not finished (clearing leftovers of failed attempts)")
    if args.drop_self_overlap:
        for trial in summary["self_overlap_trials"]:
            drop.setdefault(trial, "overlapping stages in this run")
    if args.drop_restarted:
        for trial in summary["container_restart_trials"]:
            drop.setdefault(trial, "container ports changed mid-episode")
    if args.drop_dispatch_failures:
        for _, trial in summary["dispatch_failures"]:
            drop.setdefault(trial, "attack not executed (no trusted Caldera agent)")
    if args.drop_window:
        lo = _ts(args.drop_window[0])
        hi = _ts(args.drop_window[1]) if len(args.drop_window) > 1 else None
        if lo is None or (len(args.drop_window) > 1 and hi is None):
            print("--drop-window needs ISO times, e.g. 2026-11-25T13:26:00Z [2026-11-25T14:10:00Z]", file=sys.stderr)
            return 2
        for fact in facts:
            start, end = fact["start"], fact["end"]
            if end and end >= lo and (hi is None or (start or end) <= hi):
                drop.setdefault(fact["trial"], f"stage inside window {_fmt(lo)} -> {_fmt(hi) if hi else 'now'}")
    drop.pop("", None)

    by_reason: dict[str, list[str]] = defaultdict(list)
    for trial, reason in drop.items():
        by_reason[reason].append(trial)
    rows_hit = sum(1 for fact in facts if fact["trial"] in drop)
    print(f"run              : {run}")
    print(f"stages done now  : {summary['stages_done']}/{summary['scheduled_stages']}")
    print(f"episodes to drop : {len(drop)}  ({rows_hit} stage rows will be re-run)")
    for reason, trials in sorted(by_reason.items()):
        print(f"  - {reason}: {len(trials)}")
        if len(trials) <= 25 or args.verbose:
            for trial in sorted(trials):
                print(f"      {trial}")
    print(f"stages done after: {summary['stages_done'] - rows_hit}/{summary['scheduled_stages']}")
    if not drop:
        print("nothing to prune")
        return 0
    if args.dry_run:
        print("(dry run: nothing changed)")
        return 0

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = run / f"raw.bak-{stamp}"
    shutil.copytree(run / "raw", backup)
    trials = set(drop)
    for path in sorted((run / "raw").glob("*.jsonl")):
        removed, broken = 0, 0
        tmp = path.with_suffix(path.suffix + ".tmp")
        with tmp.open("w", encoding="utf-8") as out:
            for line, row in _iter_lines(path):
                if row is None:
                    broken += 1  # e.g. a line cut off when the disk filled up
                    continue
                if _trial(row) in trials:
                    removed += 1
                    continue
                out.write(line + "\n")
        tmp.replace(path)
        print(f"  {path.name}: removed {removed} rows" + (f", dropped {broken} unreadable lines" if broken else ""))

    logs = run / "logs"
    pruned = logs / f"pruned-{stamp}"
    moved = 0
    if logs.exists():
        for path in list(logs.iterdir()):
            if path.is_file() and _log_matches(path.name, trials):
                pruned.mkdir(parents=True, exist_ok=True)
                shutil.move(str(path), pruned / path.name)
                moved += 1
        for name in ("failed_stages.jsonl", "container_restarts.jsonl"):
            path = logs / name
            if path.exists():
                pruned.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, pruned / name)
                rows = [r for r in _read(path) if str(r.get("trial_id")) not in trials]
                path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    print(f"  moved {moved} stage/workload/reset logs to {pruned}")
    print(f"backup of raw/   : {backup}")
    print(f"next: RESUME_RUN_DIR={run} bash scripts/run_journal_campaign.sh")
    return 0


def _marker_paths(value: Any, prefix: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            found += _marker_paths(item, f"{prefix}.{key}" if prefix else str(key))
    elif isinstance(value, list):
        for index, item in enumerate(value[:50]):
            found += _marker_paths(item, f"{prefix}[{index}]")
    elif isinstance(value, str) and any(marker in value for marker in DISPATCH_FAILURE_MARKERS):
        found.append(prefix)
    return found


def cmd_dispatch(args: argparse.Namespace) -> int:
    """Explain each stage whose attack found no trusted Caldera agent.

    The agents beacon to Caldera over the docker0 bridge, which the SDN
    actions (quarantine, isolate, reroute) do not touch, so these failures are
    testbed faults (agent untrusted after missed beacons), not defense effects."""
    by_trial: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for fact in _history_facts(Path(args.run_dir)):
        by_trial[fact["trial"]].append(fact)
    print("time                 step  trial                                         earlier actions -> this step's action | where")
    counts: dict[str, int] = defaultdict(int)
    for trial, facts in sorted(by_trial.items()):
        facts.sort(key=lambda f: f["recorded_at"])
        earlier: list[str] = []
        for fact in facts:
            if fact["dispatch_failed"]:
                step = fact["step"] or len(earlier) + 1
                counts["step1" if step == 1 else "later"] += 1
                print(f"{fact['recorded_at'][:19]}  {step:>4}  {trial:<45} "
                      f"{' > '.join(earlier) or '-'} -> {fact['action']} | {', '.join(fact['where'])}")
            earlier.append(fact["action"])
    print(f"\n{counts['step1'] + counts['later']} stages without a trusted agent "
          f"(step 1: {counts['step1']}, later steps: {counts['later']}); rerun them with prune --drop-dispatch-failures")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    status = sub.add_parser("status")
    status.add_argument("--runs-root", default="evaluation_runs_journal/runs")
    prune = sub.add_parser("prune")
    prune.add_argument("--run-dir", required=True)
    prune.add_argument("--drop-trials", nargs="*")
    prune.add_argument("--drop-incomplete", action="store_true", help="episodes with only some steps done")
    prune.add_argument("--drop-self-overlap", action="store_true", help="episodes written by two processes at once")
    prune.add_argument("--drop-restarted", action="store_true", help="episodes during which container ports changed")
    prune.add_argument("--drop-dispatch-failures", action="store_true",
                       help="episodes with a stage whose attack found no trusted Caldera agent")
    prune.add_argument("--drop-window", nargs="+", metavar="ISO_TIME", help="START [END]; END omitted = until now")
    prune.add_argument("--dry-run", action="store_true")
    prune.add_argument("--verbose", action="store_true", help="list every dropped episode")
    dispatch = sub.add_parser("dispatch")
    dispatch.add_argument("--run-dir", required=True)
    args = parser.parse_args(argv)
    return {"status": cmd_status, "prune": cmd_prune, "dispatch": cmd_dispatch}[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
