#!/usr/bin/env python3
"""Attack-class inference on REAL traffic (public dataset), and its decision impact.

External-validity check for LLM-MTD's belief step.  Flow records from a public
IDS dataset (CIC-IDS2017, MachineLearningCVE CSVs) are grouped into evidence
windows of K flows with the same ground-truth label and rendered as plain
flow-record text - a format none of the belief sources was designed for.
Each belief source (keyword matcher, Naive-Bayes classifier trained on the
synthetic Suricata/syslog feed, Claude models, local Ollama models) returns a
belief over {benign, recon, traffic_pressure, exploit, pivot}.

Reported per source:
  * accuracy, macro-F1, per-class recall, Brier score, mean p(truth);
  * LLM validity and latency (median / p95);
  * decision quality: the game (same game_model and strategy library as the
    simulator) chooses a defense under that belief; we report the expected
    loss  E[p_succ*SAL] + 0.4*DC + omega_M*F  of that choice against the TRUE
    class, next to the oracle belief and the game without belief.

Label mapping (CIC-IDS2017 -> class; override with --map LABEL=class, drop with --exclude):
  BENIGN -> benign; PortScan -> recon; DoS Hulk/GoldenEye/slowloris/Slowhttptest, DDoS -> traffic_pressure;
  Web Attack (Brute Force/XSS/Sql Injection), Heartbleed, FTP-Patator, SSH-Patator -> exploit;
  Infiltration -> pivot; Bot -> excluded (C2 beaconing has no class here).

Get the data: https://www.unb.ca/cic/datasets/ids-2017.html.  Preferred: "GeneratedLabelledFlows.zip"
(folder TrafficLabelling/, flows WITH Source IP and Timestamp): windows are then the flows of ONE
source host within one time bucket (--bucket-seconds, default 120 s), pure-label groups only, and all
IP addresses are replaced by consistent pseudonyms (no dataset-specific addresses reach the LLM).
Fallback: "MachineLearningCSV.zip" (no IPs/timestamps): windows are K random flows of the same label,
which mixes unrelated connections (benign windows can look like scans) - use only if the other is absent.

Examples:
  python3 tools/realdata_belief_eval.py --data-dir ~/datasets/MachineLearningCVE --out realdata_results \\
      --sources keyword classifier claude:sonnet claude:haiku --per-class 60
  python3 tools/realdata_belief_eval.py --data-dir ~/datasets/MachineLearningCVE --out realdata_results \\
      --sources ollama:gemma4:e4b ollama:llama3.2:latest --ollama-url http://127.0.0.1:11434 --workers 1
  (results of several invocations into the same --out are merged; LLM answers are cached)
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from defender.decision.action_semantics import HYPOTHESIS_CLASSES  # noqa: E402
from defender.decision.belief import belief_top, keyword_belief, normalize_belief, oracle_belief  # noqa: E402
from game import game_model as gm  # noqa: E402

DEFAULT_MAP = {
    "BENIGN": "benign",
    "PortScan": "recon",
    "DoS Hulk": "traffic_pressure", "DoS GoldenEye": "traffic_pressure", "DoS slowloris": "traffic_pressure",
    "DoS Slowhttptest": "traffic_pressure", "DDoS": "traffic_pressure",
    "Web Attack Brute Force": "exploit", "Web Attack XSS": "exploit", "Web Attack Sql Injection": "exploit",
    "Heartbleed": "exploit", "FTP-Patator": "exploit", "SSH-Patator": "exploit",
    "Infiltration": "pivot",
}
COLUMNS = {
    "Destination Port": "dport", "Flow Duration": "dur_us", "Total Fwd Packets": "pkts_out",
    "Total Backward Packets": "pkts_in", "Total Length of Fwd Packets": "bytes_out",
    "Total Length of Bwd Packets": "bytes_in", "Flow Packets/s": "pps", "Flow Bytes/s": "bps",
    "SYN Flag Count": "syn", "RST Flag Count": "rst", "PSH Flag Count": "psh", "ACK Flag Count": "ack",
    "FIN Flag Count": "fin", "Fwd Packet Length Max": "max_fwd_pkt", "Label": "label",
}


def _norm_label(value: str) -> str:
    """Normalise CIC labels; 'Web Attack \x96 XSS' (cp1252 dash read as latin-1) -> 'Web Attack XSS'."""
    import re

    text = " ".join(str(value).strip().split())
    match = re.match(r"Web Attack\W+(.*)$", text)
    return f"Web Attack {match.group(1)}" if match else text


def load_flows(data_dir: Path, mapping: dict[str, str], cap_per_label: int, seed: int) -> dict[str, list[dict[str, Any]]]:
    """Reservoir-sample up to cap_per_label flows per raw label (memory-safe, chunked)."""
    import pandas as pd

    rng = random.Random(seed)
    pools: dict[str, list[dict[str, Any]]] = defaultdict(list)
    seen: Counter = Counter()
    files = sorted(data_dir.glob("*.csv"))
    if not files:
        raise SystemExit(f"no CSV files in {data_dir}")
    for path in files:
        for chunk in pd.read_csv(path, chunksize=200_000, low_memory=False, encoding="latin-1"):
            chunk.columns = [str(c).strip() for c in chunk.columns]
            keep = [c for c in COLUMNS if c in chunk.columns]
            chunk = chunk[keep].rename(columns=COLUMNS)
            chunk["label"] = chunk["label"].map(_norm_label)
            chunk = chunk[chunk["label"].isin(mapping)]
            for record in chunk.to_dict("records"):
                label = record["label"]
                seen[label] += 1
                pool = pools[label]
                if len(pool) < cap_per_label:
                    pool.append(record)
                else:
                    slot = rng.randrange(seen[label])
                    if slot < cap_per_label:
                        pool[slot] = record
        print(f"  read {path.name}: labels so far {dict(seen)}", flush=True)
    return pools


GROUP_COLUMNS = {"Source IP": "src_ip", "Destination IP": "dst_ip", "Timestamp": "ts"}


def _has_hosts(data_dir: Path) -> bool:
    import pandas as pd

    for path in sorted(data_dir.glob("*.csv")):
        header = [str(c).strip() for c in pd.read_csv(path, nrows=0, encoding="latin-1").columns]
        return all(col in header for col in GROUP_COLUMNS)
    return False


def load_host_windows(data_dir: Path, mapping: dict[str, str], k: int, min_flows: int, bucket_s: int,
                      cap_groups_per_label: int, seed: int) -> dict[str, list[list[dict[str, Any]]]]:
    """Pure-label groups of flows from one source IP within one time bucket (GeneratedLabelledFlows)."""
    import pandas as pd

    rng = random.Random(seed)
    groups_by_label: dict[str, list[list[dict[str, Any]]]] = defaultdict(list)
    seen: Counter = Counter()
    wanted = {**COLUMNS, **GROUP_COLUMNS}
    for path in sorted(data_dir.glob("*.csv")):
        frame = pd.read_csv(path, low_memory=False, encoding="latin-1",
                            usecols=lambda column: str(column).strip() in wanted)   # only ~17 of 85 columns
        frame.columns = [str(c).strip() for c in frame.columns]
        frame = frame[[c for c in wanted if c in frame.columns]].rename(columns=wanted)
        frame = frame.dropna(subset=["label", "src_ip", "ts"])
        frame["label"] = frame["label"].map(_norm_label)
        frame = frame[frame["label"].isin(mapping)]
        frame["ts"] = pd.to_datetime(frame["ts"], dayfirst=True, errors="coerce")
        frame = frame.dropna(subset=["ts"])
        frame["bucket"] = frame["ts"].dt.floor(f"{bucket_s}s")
        stats = frame.groupby(["src_ip", "bucket"]).agg(n=("label", "size"), labels=("label", "nunique"), label=("label", "first"))
        stats = stats[(stats["labels"] == 1) & (stats["n"] >= min_flows)].reset_index()
        picked = []
        for label, part in stats.groupby("label"):
            keys = list(zip(part["src_ip"], part["bucket"]))
            seen[label] += len(keys)
            rng.shuffle(keys)
            picked.extend((label, key) for key in keys[:cap_groups_per_label])
        if picked:
            index = frame.set_index(["src_ip", "bucket"]).sort_index()
            for label, key in picked:
                rows = index.loc[key]
                rows = rows.reset_index().sort_values("ts") if hasattr(rows, "reset_index") else rows
                records = rows.head(k).to_dict("records")
                for record in records:
                    record["src_ip"], record["bucket"] = key
                groups_by_label[label].append(records)
        print(f"  read {path.name}: pure host/time groups so far {dict(seen)}", flush=True)
        del frame
    return groups_by_label


def _pseudonymise(records: list[dict[str, Any]]) -> dict[str, str]:
    """Consistent per-window pseudonyms; private vs public address kept apart."""
    import ipaddress

    names: dict[str, str] = {}
    internal, external = 0, 0
    for record in records:
        for field in ("src_ip", "dst_ip"):
            address = str(record.get(field) or "")
            if not address or address in names:
                continue
            try:
                private = ipaddress.ip_address(address).is_private
            except ValueError:
                private = True
            if private:
                internal += 1
                names[address] = f"10.20.0.{internal}"
            else:
                external += 1
                names[address] = f"198.51.100.{external}"
    return names


def build_host_windows(groups: dict[str, list[list[dict[str, Any]]]], mapping: dict[str, str], per_class: int,
                       seed: int) -> list[dict[str, Any]]:
    rng = random.Random(seed + 1)
    by_class: dict[str, list[str]] = defaultdict(list)
    for label in groups:
        by_class[mapping[label]].append(label)
    windows = []
    for klass in HYPOTHESIS_CLASSES:
        labels = sorted(label for label in by_class.get(klass, []) if groups[label])
        if not labels:
            print(f"  ! no host/time groups for class {klass}", flush=True)
            continue
        pools = {label: rng.sample(groups[label], len(groups[label])) for label in labels}
        index = 0
        while len([w for w in windows if w["truth"] == klass]) < per_class and any(pools.values()):
            label = labels[index % len(labels)]
            index += 1
            if not pools[label]:
                continue
            records = pools[label].pop()
            names = _pseudonymise(records)
            alerts = [render_flow(r, names.get(str(r.get("src_ip")), "10.20.0.1"), names.get(str(r.get("dst_ip")), "10.20.0.2"))
                      for r in records]
            windows.append({"window_id": f"{klass}-{len(windows):04d}", "truth": klass, "raw_label": label,
                            "evidence": {"feed": "public_dataset_flow_records", "alert_format": "netflow_cicids2017_hostwindow",
                                         "alerts": alerts, "ops_notes": [], "cti_advisories": [], "telemetry_signals": {}}})
        have = len([w for w in windows if w["truth"] == klass])
        if have < per_class:
            print(f"  ! class {klass}: only {have} windows available", flush=True)
    return windows


def _num(value: Any, digits: int = 0) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "0"
    if math.isnan(number) or math.isinf(number):
        return "0"
    return f"{number:.{digits}f}"


def render_flow(flow: dict[str, Any], src: str, dst: str) -> str:
    return (f"flow src={src} dst={dst} dport={_num(flow.get('dport'))} proto=6 dur_ms={_num(float(flow.get('dur_us') or 0) / 1000.0)} "
            f"pkts_out={_num(flow.get('pkts_out'))} pkts_in={_num(flow.get('pkts_in'))} bytes_out={_num(flow.get('bytes_out'))} "
            f"bytes_in={_num(flow.get('bytes_in'))} pps={_num(flow.get('pps'))} max_fwd_pkt={_num(flow.get('max_fwd_pkt'))} "
            f"flags=SYN:{_num(flow.get('syn'))},FIN:{_num(flow.get('fin'))},RST:{_num(flow.get('rst'))},"
            f"PSH:{_num(flow.get('psh'))},ACK:{_num(flow.get('ack'))}")


def build_windows(pools: dict[str, list[dict[str, Any]]], mapping: dict[str, str], per_class: int, k: int,
                  seed: int) -> list[dict[str, Any]]:
    rng = random.Random(seed + 1)
    by_class: dict[str, list[str]] = defaultdict(list)
    for label in pools:
        by_class[mapping[label]].append(label)
    windows = []
    for klass in HYPOTHESIS_CLASSES:
        labels = sorted(by_class.get(klass, []))
        if not labels:
            print(f"  ! no data for class {klass}", flush=True)
            continue
        for index in range(per_class):
            label = labels[index % len(labels)]          # balance sub-labels within the class
            flows = rng.sample(pools[label], k=min(k, len(pools[label])))
            src, dst = "10.0.2.14", "10.0.2.24"
            evidence = {
                "feed": "public_dataset_flow_records",
                "alert_format": "netflow_cicids2017",
                "alerts": [render_flow(flow, src, dst) for flow in flows],
                "ops_notes": [], "cti_advisories": [], "telemetry_signals": {},
            }
            windows.append({"window_id": f"{klass}-{index:04d}", "truth": klass, "raw_label": label, "evidence": evidence})
    return windows


# --------------------------------------------------------------------------- decision quality
def _decision_context():
    from sim.library import attacker_library, defender_library

    attackers = [a for a in attacker_library(include_novel=False) if a.get("path_id") == "P1"]
    defenders = defender_library()
    state = {"scenario_id": "sim", "path_stage": 1, "attack_active": True, "entry_node": "sen4",
             "current_path": ["sen4", "edge2_gw", "edge2_vm_s4", "cloud_db"], "confirmed_compromised_nodes": ["sen4"],
             "mitigation_profile": "calibrated_v2"}
    params = {"eta_attacker": 0.18, "eta_defender": 0.25, "omega_ac": 0.65, "omega_gp": 0.25, "omega_dc": 0.40,
              "omega_r": 0.25, "regulatory_beta": 0.18, "population_floor": 0.01, "omega_mission": 0.06,
              "mission_compromised_discount": 0.5, "mitigation_profile": "calibrated_v2"}
    return attackers, defenders, state, params


def choose_defense(belief: dict[str, float] | None, context) -> dict[str, Any]:
    attackers, defenders, state, params = context
    step = gm.evolutionary_step(attackers, defenders, state, parameters=params,
                                attack_class_belief=belief, belief_weight=1.0 if belief else 0.0)
    utilities = step["defender_utilities"]
    best = max(defenders, key=lambda d: utilities.get(d["id"], -1e9))
    return best


def expected_loss(defender: dict[str, Any], truth: str, context) -> float:
    attackers, _, state, params = context
    cost = 0.4 * gm.dc_proxy(defender, state) + params["omega_mission"] * gm.critical_flows_cut(
        defender, state["confirmed_compromised_nodes"], params["mission_compromised_discount"])
    if truth == "benign":
        return cost
    matching = [a for a in attackers if gm.attack_class_of(a) == truth]
    if not matching:
        return cost
    damage = sum(gm.success_probability(a, defender, state) * gm.sal_proxy(a, defender, state) for a in matching) / len(matching)
    return damage + cost


# --------------------------------------------------------------------------- belief sources
def make_source(spec: str, args: argparse.Namespace, cache_dir: Path):
    if spec == "keyword":
        return lambda ev: (keyword_belief(ev), {"ok": True, "latency_ms": 0.0})
    if spec == "classifier":
        from sim.beliefs import NaiveBayesBelief

        model = NaiveBayesBelief()
        return lambda ev: (model(ev), {"ok": True, "latency_ms": 0.0})
    if spec in {"oracle", "none"}:
        return None
    provider, _, model = spec.partition(":")
    if provider not in {"claude", "ollama"} or not model:
        raise SystemExit(f"unknown source {spec!r} (use keyword, classifier, claude:<model>, ollama:<model>)")
    from defender.decision.defender_selector import infer_attack_belief
    from sim.beliefs import LLMCache

    config: dict[str, Any] = {"provider": "claude_cli" if provider == "claude" else "ollama", "model_name": model,
                              "timeout_seconds": args.llm_timeout, "max_retries": 1, "strict_json": True, "temperature": 0.0}
    if provider == "claude":
        config["effort"] = args.effort
    else:
        config["base_url"] = args.ollama_url
        config["ollama_keep_alive"] = "30m"
    cache = LLMCache(cache_dir / f"{config['provider']}_{model.replace(':', '_')}.jsonl", enabled=not args.no_cache)

    errors: dict[str, str] = {}

    def run(evidence: dict[str, Any]):
        key = LLMCache.make_key("realdata-belief", config["provider"], model, config.get("effort"), evidence)

        def compute():
            result = infer_attack_belief(llm_config=config, live_state={"defender_evidence": evidence, "attack_active": True,
                                                                        "episode_history": []})
            latency = float(getattr(result.get("trace"), "latency_ms", 0.0) or 0.0)
            if not result["ok"]:
                errors[key] = str(result.get("error") or "unparseable answer")[:300]
                if len(errors) <= 3:
                    print(f"  [{spec}] LLM failure: {errors[key]}", flush=True)
                return None                       # failures are not cached: a re-run retries them
            return {"belief": result["belief"], "latency_ms": latency}

        value, hit = cache.get_or_compute(key, compute)
        if not value or not value.get("belief"):
            return normalize_belief({}), {"ok": False, "latency_ms": 0.0, "cache_hit": hit, "error": errors.get(key, "")}
        return dict(value["belief"]), {"ok": True, "latency_ms": value.get("latency_ms", 0.0), "cache_hit": hit}

    run.workers = args.workers  # type: ignore[attr-defined]
    return run


def metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    classes = [c for c in HYPOTHESIS_CLASSES if any(r["truth"] == c for r in rows)]
    n = len(rows)
    correct = sum(r["top"] == r["truth"] for r in rows)
    f1s, recalls = [], {}
    for c in classes:
        tp = sum(r["top"] == c and r["truth"] == c for r in rows)
        fp = sum(r["top"] == c and r["truth"] != c for r in rows)
        fn = sum(r["top"] != c and r["truth"] == c for r in rows)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        recalls[c] = recall
        f1s.append(2 * precision * recall / (precision + recall) if precision + recall else 0.0)
    brier = sum(sum((r["belief"].get(c, 0.0) - (1.0 if r["truth"] == c else 0.0)) ** 2 for c in HYPOTHESIS_CLASSES) for r in rows) / max(n, 1)
    latencies = sorted(r["latency_ms"] for r in rows if r["latency_ms"] > 0)
    return {
        "n": n, "accuracy": correct / max(n, 1), "macro_f1": sum(f1s) / max(len(f1s), 1), "brier": brier,
        "mean_p_truth": sum(r["belief"].get(r["truth"], 0.0) for r in rows) / max(n, 1),
        **{f"recall_{c}": recalls.get(c, float("nan")) for c in HYPOTHESIS_CLASSES},
        "valid": sum(r["ok"] for r in rows) / max(n, 1),
        "latency_median_s": latencies[len(latencies) // 2] / 1000 if latencies else 0.0,
        "latency_p95_s": latencies[int(0.95 * (len(latencies) - 1))] / 1000 if latencies else 0.0,
        "decision_loss": sum(r["decision_loss"] for r in rows) / max(n, 1),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--out", default="realdata_results")
    parser.add_argument("--sources", nargs="+", default=["keyword", "classifier", "claude:sonnet"])
    parser.add_argument("--per-class", type=int, default=60, help="evidence windows per class")
    parser.add_argument("--flows-per-window", type=int, default=8)
    parser.add_argument("--cap-per-label", type=int, default=3000)
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--bucket-seconds", type=int, default=120, help="time bucket of a host window")
    parser.add_argument("--min-flows", type=int, default=3, help="minimum flows in a host window")
    parser.add_argument("--cap-groups-per-label", type=int, default=400)
    parser.add_argument("--mixed-windows", action="store_true", help="force the old K-random-flows windows")
    parser.add_argument("--map", nargs="*", default=[], help="override LABEL=class")
    parser.add_argument("--exclude", nargs="*", default=[], help="drop these raw labels")
    parser.add_argument("--effort", default="low")
    parser.add_argument("--llm-timeout", type=float, default=180.0)
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--no-cache", action="store_true")
    args = parser.parse_args(argv)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    mapping = dict(DEFAULT_MAP)
    for item in args.map:
        label, _, klass = item.partition("=")
        mapping[_norm_label(label)] = klass
    for label in args.exclude:
        mapping.pop(_norm_label(label), None)

    windows_path = out / "windows.jsonl"
    if windows_path.exists():                       # same windows for every source / invocation
        windows = [json.loads(line) for line in windows_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        print(f"reusing {len(windows)} windows from {windows_path}")
    else:
        data_dir = Path(args.data_dir).expanduser()
        if _has_hosts(data_dir) and not args.mixed_windows:
            print("host/time windows (GeneratedLabelledFlows)", flush=True)
            groups = load_host_windows(data_dir, mapping, args.flows_per_window, args.min_flows, args.bucket_seconds,
                                       args.cap_groups_per_label, args.seed)
            windows = build_host_windows(groups, mapping, args.per_class, args.seed)
        else:
            print("mixed windows (no Source IP/Timestamp columns): K random flows of the same label", flush=True)
            pools = load_flows(data_dir, mapping, args.cap_per_label, args.seed)
            windows = build_windows(pools, mapping, args.per_class, args.flows_per_window, args.seed)
        windows_path.write_text("".join(json.dumps(w) + "\n" for w in windows), encoding="utf-8")
        (out / "label_mapping.json").write_text(json.dumps(mapping, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"built {len(windows)} windows ({Counter(w['truth'] for w in windows)})")

    context = _decision_context()
    predictions_path = out / "predictions.csv"
    import csv

    existing: list[dict[str, Any]] = []
    if predictions_path.exists():
        with predictions_path.open(encoding="utf-8") as handle:
            existing = [r for r in csv.DictReader(handle) if r["source"] not in set(args.sources) | {"oracle", "none"}]

    results: dict[str, list[dict[str, Any]]] = {}
    for spec in ["none", "oracle"] + list(args.sources):
        source = make_source(spec, args, out / "llm_cache")
        rows: list[dict[str, Any]] = []
        started = time.time()

        def evaluate(window):
            if spec == "none":
                belief, meta = None, {"ok": True, "latency_ms": 0.0}
            elif spec == "oracle":
                belief, meta = oracle_belief(window["truth"]), {"ok": True, "latency_ms": 0.0}
            else:
                belief, meta = source(window["evidence"])
            chosen = choose_defense(belief, context)
            shown = belief or normalize_belief({})
            return {"window_id": window["window_id"], "truth": window["truth"], "raw_label": window["raw_label"],
                    "source": spec, "top": belief_top(belief) if belief and meta.get("ok", True) else "", "belief": shown,
                    "ok": bool(meta.get("ok")), "latency_ms": float(meta.get("latency_ms") or 0.0),
                    "action": chosen["id"], "decision_loss": expected_loss(chosen, window["truth"], context),
                    "error": str(meta.get("error") or "")}

        workers = getattr(source, "workers", 1) if source else 1
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futures = [pool.submit(evaluate, w) for w in windows]
            for done, future in enumerate(as_completed(futures), start=1):
                rows.append(future.result())
                if done % 50 == 0:
                    print(f"  [{spec}] {done}/{len(windows)}", flush=True)
        results[spec] = rows
        print(f"[{spec}] done in {time.time() - started:.0f}s", flush=True)

    fields = ["window_id", "truth", "raw_label", "source", "top", "p_truth", "ok", "latency_ms", "action", "decision_loss", "error", "belief"]
    with predictions_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in existing:
            writer.writerow({k: row.get(k, "") for k in fields})
        for rows in results.values():
            for r in rows:
                writer.writerow({**{k: r[k] for k in fields if k in r}, "p_truth": r["belief"].get(r["truth"], 0.0),
                                 "belief": json.dumps(r["belief"], sort_keys=True)})

    # summary over everything in predictions.csv (merged across invocations)
    with predictions_path.open(encoding="utf-8") as handle:
        all_rows = list(csv.DictReader(handle))
    by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in all_rows:
        by_source[r["source"]].append({**r, "belief": json.loads(r["belief"]), "ok": r["ok"] == "True",
                                       "latency_ms": float(r["latency_ms"] or 0), "decision_loss": float(r["decision_loss"])})
    summary = []
    for spec, rows in by_source.items():
        m = metrics(rows)
        if spec == "none":
            for key in ("accuracy", "macro_f1", "brier", "mean_p_truth", *[f"recall_{c}" for c in HYPOTHESIS_CLASSES]):
                m[key] = float("nan")
        summary.append({"source": spec, **m})
    summary.sort(key=lambda r: r["decision_loss"])
    with (out / "summary.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(summary[0].keys()))
        writer.writeheader()
        writer.writerows(summary)
    for spec, rows in by_source.items():
        if spec == "none":
            continue
        confusion = Counter((r["truth"], r["top"]) for r in rows)
        with (out / f"confusion_{spec.replace(':', '_')}.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["truth \\ predicted"] + list(HYPOTHESIS_CLASSES))
            for t in HYPOTHESIS_CLASSES:
                writer.writerow([t] + [confusion.get((t, p), 0) for p in HYPOTHESIS_CLASSES])
    lines = ["# Real-traffic belief evaluation (CIC-IDS2017 flow windows)", "",
             f"Windows: {len(windows)} ({dict(Counter(w['truth'] for w in windows))}), {args.flows_per_window} flows each.",
             "`none` = game without belief, `oracle` = true class. decision_loss = expected loss of the defense the game picks.", "",
             "| source | acc | macro-F1 | Brier | recall recon | traffic | exploit | pivot | benign | valid | latency med/p95 (s) | decision loss |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in summary:
        f = lambda v: "--" if isinstance(v, float) and math.isnan(v) else f"{v:.3f}"
        lines.append(f"| {r['source']} | {f(r['accuracy'])} | {f(r['macro_f1'])} | {f(r['brier'])} | {f(r['recall_recon'])} | "
                     f"{f(r['recall_traffic_pressure'])} | {f(r['recall_exploit'])} | {f(r['recall_pivot'])} | {f(r['recall_benign'])} | "
                     f"{r['valid']:.3f} | {r['latency_median_s']:.1f}/{r['latency_p95_s']:.1f} | {r['decision_loss']:.3f} |")
    (out / "SUMMARY.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
