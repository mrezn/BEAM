#!/usr/bin/env python3
"""Run the Tier A simulation experiments.

Experiments (each writes <out>/<experiment>/episodes.csv and manifest.json):

  main        all conditions x attacker classes A1-A4 x seeds
  heldout     belief conditions on the held-out alert format (zeek_json)
  formats     belief conditions on further unseen formats (default: cef ecs_json netflow), one sub-run per format
  lambda      belief-weight sweep (dose-response) for the LLM / keyword / oracle beliefs
  noise       evidence-quality sweep (detection / confusion / decoy rates)
  ladder      model ladder for game_llm_belief (e.g. haiku sonnet opus, or an ollama model)
  mission     omega_mission sensitivity (mission-aware penalty)
  all         main + heldout + lambda + noise + mission (ladder is separate: it costs the most calls)

Examples:
  python3 -m sim.run main --out sim_results --model sonnet
  python3 -m sim.run ladder --out sim_results --models haiku sonnet opus
  python3 -m sim.run formats --out sim_results --formats cef ecs_json netflow
  python3 -m sim.run ladder --out sim_results --ladder-name ladder_local --llm-provider ollama \
      --models llama3.2:latest gemma4:e4b --workers 1 --llm-timeout 180
  python3 -m sim.run main --out sim_smoke --episodes 30 --seeds 1 --classes A1 --llm-provider mock
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.beliefs import NaiveBayesBelief  # noqa: E402
from sim.simulate import CONDITIONS, LLM_CONDITIONS, SimSettings, Simulator  # noqa: E402

BELIEF_SET = ("game_only", "game_keyword_belief", "game_classifier_belief", "game_placebo_belief",
              "game_llm_belief", "game_oracle_belief")


def _llm(args: argparse.Namespace, model: str | None = None) -> dict[str, Any]:
    provider = args.llm_provider
    config: dict[str, Any] = {"provider": provider, "model_name": model or args.model, "timeout_seconds": args.llm_timeout,
                              "max_retries": 1, "strict_json": True}
    if provider == "claude_cli":
        config["effort"] = args.effort
    if provider == "ollama":
        config["base_url"] = args.ollama_url
    if provider == "anthropic":
        config["temperature"] = 0.0
    return config


def _write_rows(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    keys: list[str] = []
    for row in rows:
        for key in row:
            if key not in keys:
                keys.append(key)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=keys)
        writer.writeheader()
        writer.writerows(rows)


def _run_grid(name: str, out: Path, settings: SimSettings, conditions: list[str], classes: list[str], seeds: list[int],
              workers: int, extra: dict[str, Any] | None = None, classifier: NaiveBayesBelief | None = None) -> Path:
    sim = Simulator(settings, classifier=classifier)
    jobs = [(c, a, s) for c in conditions for a in classes for s in seeds]
    rows: list[dict[str, Any]] = []
    started = time.time()
    llm_jobs = [j for j in jobs if j[0] in LLM_CONDITIONS]
    plain_jobs = [j for j in jobs if j[0] not in LLM_CONDITIONS]
    print(f"[{name}] {len(jobs)} runs ({len(llm_jobs)} with LLM), {settings.episodes} episodes each", flush=True)
    for condition, attacker_class, seed in plain_jobs:
        rows.extend({**r, **(extra or {})} for r in sim.run(condition, attacker_class, seed))
    if llm_jobs:
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futures = {pool.submit(sim.run, c, a, s): (c, a, s) for c, a, s in llm_jobs}
            for done, future in enumerate(as_completed(futures), start=1):
                rows.extend({**r, **(extra or {})} for r in future.result())
                print(f"  [{name}] LLM run {done}/{len(llm_jobs)} done; calls={sim.llm_calls} "
                      f"cache_hits={sim.cache.hits} failures={sim.llm_failures}", flush=True)
    target = out / name
    _write_rows(target / "episodes.csv", rows)
    validity: dict[str, Any] = {}
    for condition in sorted({r["condition"] for r in rows if r["condition"] in LLM_CONDITIONS}):
        flags = [r.get("llm_ok") for r in rows if r["condition"] == condition and r.get("llm_ok") is not None]
        validity[condition] = round(sum(1 for f in flags if f is True) / len(flags), 4) if flags else None
    if sim.failure_log:
        with (target / "llm_failures.jsonl").open("w", encoding="utf-8") as handle:
            for item in sim.failure_log:
                handle.write(json.dumps(item) + "\n")
    bad = {c: v for c, v in validity.items() if v is not None and v < 0.98}
    if bad or sim.llm_budget_exhausted:
        print(f"  !! [{name}] LLM validity below 98%: {bad}; budget exhausted {sim.llm_budget_exhausted} times. "
              f"Re-run this experiment (successful answers are cached). Errors: {target / 'llm_failures.jsonl'}", flush=True)
    latencies = sorted(sim.llm_latency_ms)
    manifest = {
        "experiment": name,
        "settings": {k: (list(v) if isinstance(v, tuple) else v) for k, v in asdict(settings).items()},
        "conditions": conditions, "attacker_classes": classes, "seeds": seeds, "extra": extra or {},
        "llm_calls": sim.llm_calls, "llm_failures": sim.llm_failures,
        "llm_budget_exhausted": sim.llm_budget_exhausted, "llm_valid_fraction": validity,
        "llm_cache_hits": sim.cache.hits, "llm_cache_misses": sim.cache.misses,
        "llm_latency_ms_median": latencies[len(latencies) // 2] if latencies else None,
        "llm_latency_ms_p95": latencies[int(0.95 * (len(latencies) - 1))] if latencies else None,
        "wall_clock_seconds": round(time.time() - started, 1),
        "python": platform.python_version(),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    (target / "manifest.json").write_text(json.dumps(manifest, indent=2, default=str) + "\n", encoding="utf-8")
    print(f"[{name}] wrote {len(rows)} rows to {target}", flush=True)
    return target


def _append(name: str, out: Path, rows_from: list[Path]) -> None:
    """Concatenate sweep parts into one episodes.csv."""
    rows: list[dict[str, Any]] = []
    for part in rows_from:
        with (part / "episodes.csv").open(encoding="utf-8") as handle:
            rows.extend(csv.DictReader(handle))
    _write_rows(out / name / "episodes.csv", rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("experiment", choices=["main", "heldout", "formats", "lambda", "noise", "ladder", "mission", "all"])
    parser.add_argument("--out", default="sim_results")
    parser.add_argument("--episodes", type=int, default=200)
    parser.add_argument("--seeds", type=int, default=5, help="number of seeds (1..N)")
    parser.add_argument("--classes", nargs="+", default=["A1", "A2", "A3", "A4"])
    parser.add_argument("--conditions", nargs="+", default=None)
    parser.add_argument("--llm-provider", default="claude_cli", choices=["claude_cli", "anthropic", "ollama", "mock"])
    parser.add_argument("--model", default="sonnet")
    parser.add_argument("--models", nargs="+", default=["haiku", "sonnet", "opus"])
    parser.add_argument("--effort", default="low")
    parser.add_argument("--llm-timeout", type=float, default=90.0)
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    parser.add_argument("--workers", type=int, default=4, help="parallel LLM runs")
    parser.add_argument("--formats", nargs="+", default=["cef", "ecs_json", "netflow"],
                        help="held-out evidence formats for the 'formats' experiment")
    parser.add_argument("--ladder-name", default="ladder",
                        help="output folder of the ladder experiment (use ladder_local for Ollama models)")
    parser.add_argument("--no-cache", action="store_true")
    parser.add_argument("--max-llm-calls", type=int, default=100000)
    parser.add_argument("--no-llm", action="store_true", help="skip LLM conditions (baselines only)")
    parser.add_argument("--mitigation-profile", default="calibrated_v2", choices=sorted(__import__("game.game_model", fromlist=["x"]).MITIGATION_PROFILES),
                        help="game_model mitigation profile (legacy reproduces the pre-journal matrix)")
    args = parser.parse_args(argv)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    seeds = list(range(1, args.seeds + 1))
    cache_dir = out / "llm_cache"

    def settings_for(model: str | None = None, **overrides: Any) -> SimSettings:
        llm = _llm(args, model)
        cache = None if args.no_cache else str(cache_dir / f"{llm['provider']}_{str(llm['model_name']).replace(':', '_')}.jsonl")
        base = SimSettings(episodes=args.episodes, llm=llm, llm_cache_path=cache, llm_cache_enabled=not args.no_cache,
                           max_llm_calls=args.max_llm_calls)
        base.game_parameters["mitigation_profile"] = args.mitigation_profile
        if "game_parameters" in overrides:
            overrides["game_parameters"] = {**overrides["game_parameters"], "mitigation_profile": args.mitigation_profile}
        return replace(base, **overrides)

    def pick(conditions: list[str] | tuple[str, ...]) -> list[str]:
        chosen = list(args.conditions or conditions)
        if args.no_llm:
            chosen = [c for c in chosen if c not in LLM_CONDITIONS]
        return chosen

    classifier = NaiveBayesBelief()
    experiments = [args.experiment] if args.experiment != "all" else ["main", "heldout", "lambda", "noise", "mission"]
    for experiment in experiments:
        if experiment == "main":
            _run_grid("main", out, settings_for(), pick(CONDITIONS), args.classes, seeds, args.workers, classifier=classifier)
        elif experiment == "heldout":
            _run_grid("heldout", out, settings_for(evidence_styles=("zeek_json",)), pick(BELIEF_SET + ("llm_only",)),
                      args.classes, seeds, args.workers, extra={"evidence_regime": "heldout_zeek_json"}, classifier=classifier)
        elif experiment == "formats":
            parts = []
            for style in args.formats:
                parts.append(_run_grid(f"formats/{style}", out, settings_for(evidence_styles=(style,)),
                                       pick(BELIEF_SET + ("llm_only",)), args.classes, seeds, args.workers,
                                       extra={"evidence_regime": f"heldout_{style}", "evidence_format": style},
                                       classifier=classifier))
            _append("formats_all", out, parts)
        elif experiment == "lambda":
            parts = []
            for weight in (0.0, 0.25, 0.5, 0.75, 1.0, 1.5):
                parts.append(_run_grid(f"lambda/w{weight}", out, settings_for(belief_weight=weight),
                                       pick(("game_keyword_belief", "game_llm_belief", "game_oracle_belief")),
                                       args.classes, seeds, args.workers, extra={"belief_weight": weight}, classifier=classifier))
            _append("lambda_all", out, parts)
        elif experiment == "noise":
            parts = []
            for detection, confusion, decoy in ((0.95, 0.05, 0.1), (0.9, 0.1, 0.25), (0.6, 0.3, 0.5)):
                tag = f"d{detection}_c{confusion}_y{decoy}"
                parts.append(_run_grid(f"noise/{tag}", out,
                                       settings_for(detection_rate=detection, confusion_rate=confusion, decoy_rate=decoy),
                                       pick(("game_only", "game_keyword_belief", "game_classifier_belief", "game_llm_belief", "game_oracle_belief")),
                                       args.classes, seeds, args.workers,
                                       extra={"detection_rate": detection, "confusion_rate": confusion, "decoy_rate": decoy},
                                       classifier=classifier))
            _append("noise_all", out, parts)
        elif experiment == "mission":
            parts = []
            for omega in (0.0, 0.03, 0.06, 0.12):
                base = SimSettings().game_parameters
                parts.append(_run_grid(f"mission/w{omega}", out, settings_for(game_parameters={**base, "omega_mission": omega}),
                                       pick(("rule", "game_only", "game_llm_belief", "game_oracle_belief")),
                                       args.classes, seeds, args.workers, extra={"omega_mission": omega}, classifier=classifier))
            _append("mission_all", out, parts)
        elif experiment == "ladder":
            parts = []
            for model in args.models:
                parts.append(_run_grid(f"{args.ladder_name}/{model.replace(':', '_')}", out, settings_for(model=model),
                                       list(args.conditions or ["game_llm_belief"]), args.classes, seeds, args.workers,
                                       extra={"llm_model": model}, classifier=classifier))
            _append(f"{args.ladder_name}_all", out, parts)
    print("done:", out.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
