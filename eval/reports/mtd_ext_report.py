"""Figures and tables for the three MTD extensions.

Two kinds of artefact are produced, and they are kept strictly separate:

* **Analytical** results are deterministic functions of the *committed model*
  (``game/game_model.py``, ``game/strategy_space.json``,
  ``environment/network/ip_pool.py``, ``environment/security/node_vulnerabilities.json``).
  They are genuine paper results -- the mitigation-matrix heatmap, the defender
  ranking shift, the ``T`` vs ``tau`` break-even, and the hardening sweep are
  computed here from the same code the emulator runs.

* **Empirical** results need measurements from a live run directory
  (``output/runs/<id>/raw/live_stage_history.jsonl`` etc.): the rotation
  timeline, stale-probe accumulation, meter drop ratio over time, and the
  attacker delivery ratio.  When no run is supplied these render as an explicit
  placeholder rather than inventing numbers, and the pipeline-validation harness
  (``tools/mtd_ext_simulate.py``) can supply a *clearly stamped* synthetic run
  to exercise the plotting code.

Every empirical figure drawn from synthetic data carries a
``PIPELINE VALIDATION - NOT PAPER DATA`` banner so it can never be mistaken for a
measurement.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

from environment.network.ip_pool import default_pool  # noqa: E402
from game.game_model import (  # noqa: E402
    ATTACK_CLASSES,
    MITIGATION,
    ac_proxy,
    attacker_utility,
    defender_utility,
)
from game.state_builder import build_state, load_node_vulnerabilities  # noqa: E402
from game.strategy_manager import StrategyManager  # noqa: E402


# --- colours: Okabe-Ito, colourblind-safe by construction, fixed order --------
OKABE_ITO = [
    "#0072B2",  # blue
    "#E69F00",  # orange
    "#009E73",  # green
    "#D55E00",  # vermillion
    "#CC79A7",  # purple
    "#56B4E9",  # sky
    "#F0E442",  # yellow
    "#000000",  # black
]
INK = "#1a1a1a"
MUTED = "#6b6b6b"
GRID = "#d9d9d9"
GOOD = "#009E73"
BAD = "#D55E00"
NEUTRAL = "#9a9a9a"
BANNER = "PIPELINE VALIDATION - NOT PAPER DATA"


def _style() -> None:
    plt.rcParams.update({
        "figure.dpi": 130,
        "savefig.dpi": 200,
        "font.size": 10,
        "axes.edgecolor": MUTED,
        "axes.labelcolor": INK,
        "axes.titlecolor": INK,
        "axes.grid": True,
        "axes.axisbelow": True,
        "grid.color": GRID,
        "grid.linewidth": 0.6,
        "xtick.color": MUTED,
        "ytick.color": MUTED,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "legend.frameon": False,
    })


def _save(fig, path: Path, *, synthetic: bool = False) -> Path:
    if synthetic:
        fig.text(0.5, 0.5, BANNER, fontsize=22, color="#c0392b", alpha=0.14,
                 ha="center", va="center", rotation=24, weight="bold", zorder=0)
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    return path


def _write_csv(path: Path, header: List[str], rows: Iterable[Iterable[Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [",".join(header)]
    for row in rows:
        lines.append(",".join("" if value is None else str(value) for value in row))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


# ===========================================================================
# Analytical inputs (deterministic model outputs -> paper results)
# ===========================================================================


def _scenario_state(path_stage: int = 2) -> Dict[str, Any]:
    state = build_state(core_url=None, mtd_metrics_url=None, mtd_status_url=None,
                        scenario_id="sen4_edge2_clouddb")
    state["path_stage"] = path_stage
    state["attack_active"] = True
    state["confirmed_compromised_nodes"] = ["sen4", "edge2_gw", "edge2_vm_s4"]
    return state


def _active(state: Dict[str, Any]) -> Dict[str, Any]:
    manager = StrategyManager.from_file()
    return manager.active_lists(state, strict_preconditions=False)


# ---- F-GM1: mitigation matrix heatmap --------------------------------------


def figure_mitigation_matrix(out_dir: Path) -> Dict[str, Path]:
    _style()
    actions = list(MITIGATION.keys())
    matrix = np.array([MITIGATION[a] for a in actions])

    fig, ax = plt.subplots(figsize=(6.4, 4.2))
    # sequential single hue (magnitude), light -> dark
    im = ax.imshow(matrix, cmap="Blues", vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(len(ATTACK_CLASSES)))
    ax.set_xticklabels([c.replace("_", "\n") for c in ATTACK_CLASSES])
    ax.set_yticks(range(len(actions)))
    ax.set_yticklabels(actions)
    ax.set_title("Defence effectiveness by attacker action class", loc="left", weight="bold")
    for i in range(len(actions)):
        for j in range(len(ATTACK_CLASSES)):
            value = matrix[i, j]
            ax.text(j, i, f"{value:.2f}", ha="center", va="center",
                    color="white" if value > 0.55 else INK, fontsize=9)
    ax.grid(False)
    cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.03)
    cbar.set_label("mitigation (1 = fully blunted)")
    png = _save(fig, out_dir / "f_gm1_mitigation_matrix.png")

    csv = _write_csv(
        out_dir / "f_gm1_mitigation_matrix.csv",
        ["defense_action", *ATTACK_CLASSES],
        [[a, *MITIGATION[a]] for a in actions],
    )
    return {"png": png, "csv": csv}


# ---- F-GM2: defender ranking shift (recon vs traffic pressure) --------------


def figure_defender_ranking_shift(out_dir: Path) -> Dict[str, Path]:
    _style()
    state = _scenario_state()
    active = _active(state)
    defenders = {d["id"]: d for d in active["defenders"]}
    attackers = {a["id"]: a for a in active["attackers"]}

    focus = [d for d in ("D2_rate_limit_sen4", "D3_isolate_edge2_gw_for_sen4",
                         "D4_isolate_edge2_vm_s4", "D10_rotate_edge2_gw_address") if d in defenders]
    recon = attackers.get("A6_sen4_edge_to_cloud_probe")
    pressure = attackers.get("A2_sensor_http_abuse_sen4")

    recon_u = [defender_utility(recon, defenders[d], state) for d in focus]
    press_u = [defender_utility(pressure, defenders[d], state) for d in focus]

    labels = [d.split("_")[0] for d in focus]
    x = np.arange(len(focus))
    width = 0.38
    fig, ax = plt.subplots(figsize=(6.8, 4.0))
    ax.bar(x - width / 2, recon_u, width, label="vs recon probe (A6)", color=OKABE_ITO[0])
    ax.bar(x + width / 2, press_u, width, label="vs traffic pressure (A2)", color=OKABE_ITO[1])
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("defender utility")
    ax.set_title("Rate limiting is repriced by the mitigation matrix", loc="left", weight="bold")
    ax.legend(loc="upper right")
    ax.axhline(0, color=MUTED, linewidth=0.8)
    png = _save(fig, out_dir / "f_gm2_defender_ranking_shift.png")

    csv = _write_csv(
        out_dir / "f_gm2_defender_ranking_shift.csv",
        ["defender", "utility_vs_recon_A6", "utility_vs_pressure_A2"],
        [[d, round(r, 4), round(p, 4)] for d, r, p in zip(focus, recon_u, press_u)],
    )
    return {"png": png, "csv": csv}


# ---- F-VU1: hardening sweep flips the attacker's choice ---------------------


def hardening_sweep_points(multipliers: Iterable[float]) -> List[Dict[str, float]]:
    """U_attacker for the soft-node path (A2) vs the alternate (A6) as the
    hardening multiplier on edge2_vm_s4 rises."""
    import copy

    state = _scenario_state()
    active = _active(state)
    attackers = {a["id"]: a for a in active["attackers"]}
    defenders = {d["id"]: d for d in active["defenders"]}
    a2 = attackers["A2_sensor_http_abuse_sen4"]
    a6 = attackers["A6_sen4_edge_to_cloud_probe"]
    observe = defenders["D0_observe"]

    points = []
    for multiplier in multipliers:
        hardened = copy.deepcopy(state)
        hardened["node_hardening"] = {"edge2_vm_s4": {"attack_cost_multiplier": multiplier}}
        base_cost = 2.0 * multiplier
        points.append({
            "multiplier": multiplier,
            "effective_attack_cost": base_cost,
            "u_attacker_A2_soft_node": attacker_utility(a2, observe, hardened),
            "u_attacker_A6_alternate": attacker_utility(a6, observe, hardened),
        })
    return points


def figure_hardening_sweep(out_dir: Path) -> Dict[str, Path]:
    _style()
    multipliers = [1.0, 1.5, 2.0, 2.5, 3.0, 3.5, 4.0, 4.5, 5.0]
    points = hardening_sweep_points(multipliers)
    costs = [p["effective_attack_cost"] for p in points]
    a2 = [p["u_attacker_A2_soft_node"] for p in points]
    a6 = [p["u_attacker_A6_alternate"] for p in points]

    fig, ax = plt.subplots(figsize=(6.8, 4.2))
    ax.plot(costs, a2, "-o", color=OKABE_ITO[3], linewidth=2, markersize=5,
            label="A2 -> edge2_vm_s4 (hardened path)")
    ax.plot(costs, a6, "-s", color=OKABE_ITO[0], linewidth=2, markersize=5,
            label="A6 -> cloud_db (alternate path)")

    # mark the crossover
    cross = None
    for i in range(1, len(costs)):
        if (a2[i - 1] - a6[i - 1]) * (a2[i] - a6[i]) <= 0:
            cross = costs[i]
            ax.axvline(cross, color=MUTED, linestyle="--", linewidth=1)
            ax.annotate("attacker\nre-plans", (cross, min(a2 + a6)),
                        textcoords="offset points", xytext=(6, 8), color=INK, fontsize=8)
            break
    ax.set_xlabel("effective attack_cost on edge2_vm_s4 (registry x hardening)")
    ax.set_ylabel("expected attacker utility")
    ax.set_title("Hardening one node flips which path the attacker grows",
                 loc="left", weight="bold")
    ax.legend(loc="upper right")
    ax.axhline(0, color=MUTED, linewidth=0.8)
    png = _save(fig, out_dir / "f_vu1_hardening_sweep.png")

    csv = _write_csv(
        out_dir / "f_vu1_hardening_sweep.csv",
        ["multiplier", "effective_attack_cost", "u_attacker_A2_soft_node", "u_attacker_A6_alternate"],
        [[p["multiplier"], p["effective_attack_cost"], round(p["u_attacker_A2_soft_node"], 4),
          round(p["u_attacker_A6_alternate"], 4)] for p in points],
    )
    return {"png": png, "csv": csv, "crossover_attack_cost": cross}


# ---- F-IP2: rotation interval T vs attacker rescan time tau -----------------


def rotation_tradeoff_points(probe_rates: Iterable[float], subnet: str = "10.0.2.0/24") -> List[Dict[str, float]]:
    pool = default_pool()
    rows = []
    for rate in probe_rates:
        rows.append({
            "probe_rate_per_second": rate,
            "rescan_seconds_tau": pool.rescan_seconds(subnet, rate),
            "pool_size": pool.pool_size(subnet),
        })
    return rows


def figure_rotation_tradeoff(out_dir: Path) -> Dict[str, Path]:
    _style()
    rates = [0.5, 1, 2, 5, 10, 15, 20, 30, 50]
    rows = rotation_tradeoff_points(rates)
    taus = [r["rescan_seconds_tau"] for r in rows]

    fig, ax = plt.subplots(figsize=(6.8, 4.2))
    ax.plot(rates, taus, "-o", color=OKABE_ITO[0], linewidth=2, markersize=5,
            label=r"attacker rescan time $\tau$")

    for ttl, colour, name in [(10, OKABE_ITO[3], "T=10s (fast)"),
                              (30, OKABE_ITO[1], "T=30s"),
                              (120, OKABE_ITO[2], "T=120s (slow)")]:
        ax.axhline(ttl, color=colour, linestyle="--", linewidth=1.4, label=f"rotation interval {name}")

    ax.set_xlabel("attacker probe rate (probes / second)")
    ax.set_ylabel("seconds")
    ax.set_yscale("log")
    ax.set_title(r"MTD condition: rotate faster than the attacker can rescan",
                 loc="left", weight="bold")
    ax.legend(loc="lower left", fontsize=8)
    ax.annotate("below a line -> that\nrotation defeats this scanner",
                (rates[-1], 8), textcoords="offset points", xytext=(-150, -6),
                color=MUTED, fontsize=8)
    png = _save(fig, out_dir / "f_ip2_rotation_tradeoff.png")

    csv = _write_csv(
        out_dir / "f_ip2_rotation_tradeoff.csv",
        ["probe_rate_per_second", "rescan_seconds_tau", "defeats_T10", "defeats_T30", "defeats_T120"],
        [[r["probe_rate_per_second"], round(r["rescan_seconds_tau"], 3),
          10 < r["rescan_seconds_tau"], 30 < r["rescan_seconds_tau"], 120 < r["rescan_seconds_tau"]]
         for r in rows],
    )
    return {"png": png, "csv": csv}


# ---- F-RL3: analytic meter drop-ratio curve --------------------------------


def figure_meter_drop_model(out_dir: Path) -> Dict[str, Path]:
    from environment.sdn.meter_stats import expected_drop_ratio

    _style()
    offered = np.linspace(0, 700, 80)
    fig, ax = plt.subplots(figsize=(6.8, 4.2))
    for kbps, colour in [(256, OKABE_ITO[5]), (128, OKABE_ITO[0]), (64, OKABE_ITO[1]), (16, OKABE_ITO[3])]:
        ratios = [expected_drop_ratio(o, kbps) for o in offered]
        ax.plot(offered, ratios, linewidth=2, color=colour, label=f"meter = {kbps} kbps")
    ax.axvline(480, color=MUTED, linestyle="--", linewidth=1)
    ax.annotate("loud attack\n~480 kbit/s", (480, 0.1), textcoords="offset points",
                xytext=(8, 0), color=INK, fontsize=8)
    ax.axvline(20, color=NEUTRAL, linestyle=":", linewidth=1)
    ax.annotate("old attack ~20 kbit/s\n(never bit)", (20, 0.6), textcoords="offset points",
                xytext=(8, 0), color=MUTED, fontsize=8)
    ax.set_xlabel("offered attack traffic (kbit/s)")
    ax.set_ylabel("fraction dropped by the meter")
    ax.set_title("Why the meter now bites: attack volume vs meter rate",
                 loc="left", weight="bold")
    ax.legend(loc="lower right", fontsize=8)
    png = _save(fig, out_dir / "f_rl3_meter_drop_model.png")

    csv = _write_csv(
        out_dir / "f_rl3_meter_drop_model.csv",
        ["offered_kbps", "drop_ratio_256", "drop_ratio_128", "drop_ratio_64", "drop_ratio_16"],
        [[round(o, 1), round(expected_drop_ratio(o, 256), 4), round(expected_drop_ratio(o, 128), 4),
          round(expected_drop_ratio(o, 64), 4), round(expected_drop_ratio(o, 16), 4)]
         for o in offered],
    )
    return {"png": png, "csv": csv}


# ===========================================================================
# Empirical inputs (need a run directory)
# ===========================================================================


def _read_jsonl(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


@dataclass
class RunEvidence:
    stages: List[Dict[str, Any]]
    synthetic: bool
    label: str


def load_run_evidence(run_dir: Optional[Path]) -> RunEvidence:
    if run_dir is None:
        return RunEvidence([], synthetic=True, label="no run supplied")
    stage_path = run_dir / "raw" / "live_stage_history.jsonl"
    stages = _read_jsonl(stage_path)
    manifest = run_dir / "reports" / "mtd_ext_manifest.json"
    synthetic = False
    if manifest.exists():
        try:
            synthetic = bool(json.loads(manifest.read_text()).get("synthetic"))
        except json.JSONDecodeError:
            synthetic = False
    # a run written by the simulation harness marks itself synthetic
    if stages and any(row.get("synthetic") for row in stages):
        synthetic = True
    return RunEvidence(stages, synthetic=synthetic, label=str(run_dir.name))


def _placeholder(out_dir: Path, name: str, message: str) -> Dict[str, Path]:
    _style()
    fig, ax = plt.subplots(figsize=(6.8, 3.4))
    ax.axis("off")
    ax.text(0.5, 0.5, message, ha="center", va="center", wrap=True, color=MUTED, fontsize=10)
    png = _save(fig, out_dir / f"{name}.png")
    csv = _write_csv(out_dir / f"{name}.csv", ["note"], [[message.replace(",", ";")]])
    return {"png": png, "csv": csv}


def _extract_rotation_series(stages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    series = []
    for row in stages:
        state = row.get("next_state") or row.get("previous_state") or row.get("state_summary") or {}
        rotation = state.get("rotation") or {}
        evidence = state.get("path_evidence") or {}
        series.append({
            "stage_id": row.get("stage_id"),
            "epoch": rotation.get("epoch", 0),
            "stale_probe_packets_total": rotation.get("stale_probe_packets_total", 0),
            "dark_real_ip": rotation.get("dark_real_ip_probe_packets", 0),
            "expired_vip": rotation.get("expired_virtual_ip_probe_packets", 0),
            "raw_path_stage": evidence.get("raw_path_stage", state.get("raw_path_stage", 0)),
            "gateway_seen": bool(evidence.get("gateway_seen")),
        })
    return series


def figure_rotation_timeline(out_dir: Path, evidence: RunEvidence) -> Dict[str, Path]:
    series = _extract_rotation_series(evidence.stages)
    if not series:
        return _placeholder(out_dir, "f_ip1_rotation_timeline",
                            "No run supplied. Generate a pipeline check with\n"
                            "tools/mtd_ext_simulate.py, or point --run-dir at a live run.")
    _style()
    stages = [s["stage_id"] for s in series]
    stale = [s["stale_probe_packets_total"] for s in series]
    epoch = [s["epoch"] for s in series]
    path_stage = [s["raw_path_stage"] for s in series]

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(7.0, 5.0), sharex=True,
                                   gridspec_kw={"height_ratios": [2, 1]})
    ax1.plot(stages, stale, "-o", color=OKABE_ITO[3], linewidth=2, markersize=4,
             label="stale probes (wasted attacker packets)")
    ax1.set_ylabel("stale probe packets")
    ax1.legend(loc="upper left", fontsize=8)
    ax1.set_title("Attacker confusion accumulates as the address rotates",
                  loc="left", weight="bold")

    ax2.step(stages, epoch, where="post", color=OKABE_ITO[0], linewidth=1.6, label="rotation epoch")
    ax2.step(stages, path_stage, where="post", color=OKABE_ITO[2], linewidth=1.6,
             linestyle="--", label="attacker path stage")
    ax2.set_xlabel("stage")
    ax2.set_ylabel("epoch / stage")
    ax2.legend(loc="upper left", fontsize=8)
    png = _save(fig, out_dir / "f_ip1_rotation_timeline.png", synthetic=evidence.synthetic)

    csv = _write_csv(
        out_dir / "f_ip1_rotation_timeline.csv",
        ["stage_id", "epoch", "stale_probe_packets_total", "dark_real_ip", "expired_vip", "raw_path_stage"],
        [[s["stage_id"], s["epoch"], s["stale_probe_packets_total"], s["dark_real_ip"],
          s["expired_vip"], s["raw_path_stage"]] for s in series],
    )
    return {"png": png, "csv": csv}


def figure_delivery_ratio(out_dir: Path, evidence: RunEvidence) -> Dict[str, Path]:
    rows = []
    for row in evidence.stages:
        state = row.get("next_state") or row.get("previous_state") or {}
        delivery = state.get("attacker_delivery") or {}
        meters = state.get("meters") or {}
        if delivery.get("attacker_delivery_ratio") is None and not meters.get("meter_count"):
            continue
        rows.append({
            "stage_id": row.get("stage_id"),
            "delivery_ratio": delivery.get("attacker_delivery_ratio"),
            "meter_drop_ratio": meters.get("drop_ratio_overall"),
            "kbps": (row.get("selection", {}).get("defender", {}).get("action_payload", {}) or {}).get("kbps"),
        })
    if not rows:
        return _placeholder(out_dir, "f_rl1_delivery_ratio",
                            "No delivery/meter evidence in the run.\n"
                            "Needs a live rate-limit stage (or the simulation harness).")
    _style()
    stages = [r["stage_id"] for r in rows]
    delivery = [r["delivery_ratio"] for r in rows]
    drop = [r["meter_drop_ratio"] for r in rows]

    fig, ax = plt.subplots(figsize=(7.0, 4.2))
    ax.plot(stages, delivery, "-o", color=OKABE_ITO[0], linewidth=2, markersize=4,
            label="attacker delivery ratio (attacker-side)")
    ax.plot(stages, drop, "-s", color=OKABE_ITO[3], linewidth=2, markersize=4,
            label="meter drop ratio (controller-side)")
    ax.set_ylim(0, 1.02)
    ax.set_xlabel("stage")
    ax.set_ylabel("ratio")
    ax.set_title("Rate limiting, measured from both sides", loc="left", weight="bold")
    ax.legend(loc="center right", fontsize=8)
    png = _save(fig, out_dir / "f_rl1_delivery_ratio.png", synthetic=evidence.synthetic)

    csv = _write_csv(
        out_dir / "f_rl1_delivery_ratio.csv",
        ["stage_id", "attacker_delivery_ratio", "meter_drop_ratio", "kbps"],
        [[r["stage_id"], r["delivery_ratio"], r["meter_drop_ratio"], r["kbps"]] for r in rows],
    )
    return {"png": png, "csv": csv}


# ===========================================================================
# Tables
# ===========================================================================


def table_address_pool(out_dir: Path) -> Path:
    from environment.network.ip_pool import describe_pools

    rows = describe_pools()
    return _write_csv(
        out_dir / "t_address_pool.csv",
        ["domain", "subnet", "usable_hosts", "reserved", "free_addresses", "gateway"],
        [[r["domain"], r["subnet"], r["usable_hosts"], r["reserved"], r["free_addresses"], r["gateway"]]
         for r in rows],
    )


def table_vulnerability_registry(out_dir: Path) -> Path:
    data = load_node_vulnerabilities()
    rows = []
    for node_id, vulns in sorted(data["vulnerabilities"].items()):
        for vuln in vulns:
            rows.append([
                node_id, vuln["vulnerability_id"], vuln["attack_cost"], vuln["risk_reward"],
                vuln["return_on_attack"], vuln["exploit_class"], vuln["required_privilege"],
                vuln["source_status"],
            ])
    return _write_csv(
        out_dir / "t_vulnerability_registry.csv",
        ["node_id", "vulnerability_id", "attack_cost", "risk_reward", "return_on_attack",
         "exploit_class", "required_privilege", "source_status"],
        rows,
    )


def table_strategy_catalogue(out_dir: Path) -> Path:
    space = json.loads((PROJECT_ROOT / "game" / "strategy_space.json").read_text(encoding="utf-8"))
    rows = []
    for defender in space["defender_strategies"]:
        payload = defender.get("action_payload", {})
        rows.append([
            defender["id"], defender.get("action"), defender.get("target"),
            payload.get("kbps", ""), payload.get("ttl_seconds", ""),
            defender.get("defense_cost", {}).get("negative_service_impact", ""),
        ])
    return _write_csv(
        out_dir / "t_defender_strategies.csv",
        ["id", "action", "target", "kbps", "ttl_seconds", "negative_service_impact"],
        rows,
    )


# ===========================================================================
# Orchestration
# ===========================================================================


def build_all(out_dir: Path, run_dir: Optional[Path] = None) -> Dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    evidence = load_run_evidence(run_dir)

    produced: Dict[str, Any] = {"analytical": {}, "empirical": {}, "tables": {}}
    produced["analytical"]["mitigation_matrix"] = figure_mitigation_matrix(out_dir)
    produced["analytical"]["defender_ranking_shift"] = figure_defender_ranking_shift(out_dir)
    produced["analytical"]["hardening_sweep"] = figure_hardening_sweep(out_dir)
    produced["analytical"]["rotation_tradeoff"] = figure_rotation_tradeoff(out_dir)
    produced["analytical"]["meter_drop_model"] = figure_meter_drop_model(out_dir)

    produced["empirical"]["rotation_timeline"] = figure_rotation_timeline(out_dir, evidence)
    produced["empirical"]["delivery_ratio"] = figure_delivery_ratio(out_dir, evidence)

    produced["tables"]["address_pool"] = str(table_address_pool(out_dir))
    produced["tables"]["vulnerability_registry"] = str(table_vulnerability_registry(out_dir))
    produced["tables"]["defender_strategies"] = str(table_strategy_catalogue(out_dir))

    manifest = {
        "run_dir": str(run_dir) if run_dir else None,
        "run_label": evidence.label,
        "synthetic_empirical_data": evidence.synthetic,
        "figures": {
            group: {name: {k: str(v) for k, v in art.items()} for name, art in items.items()}
            for group, items in (("analytical", produced["analytical"]),
                                 ("empirical", produced["empirical"]))
        },
        "tables": produced["tables"],
        "note": (
            "Analytical figures are deterministic outputs of the committed model and are "
            "paper-valid. Empirical figures require a live run; when synthetic_empirical_data "
            "is true they were drawn from tools/mtd_ext_simulate.py and are stamped "
            "'PIPELINE VALIDATION - NOT PAPER DATA'."
        ),
    }
    (out_dir / "mtd_ext_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    produced["manifest"] = str(out_dir / "mtd_ext_manifest.json")
    return produced


__all__ = ["build_all", "hardening_sweep_points", "rotation_tradeoff_points", "load_run_evidence"]
