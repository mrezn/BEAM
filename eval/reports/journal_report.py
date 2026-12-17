"""Journal report: tables (LaTeX + CSV), pgfplots data and PNG figures.

    python3 -m eval.reports.journal_report simulation --sim-dir sim_results
    python3 -m eval.reports.journal_report emulation  --run-dir evaluation_runs_journal/runs/<id>

Every comparison is paired (same attacker class and seed in the simulator; same
scenario and seed on the testbed), reported with a bootstrap 95% CI, a
two-sided test (Wilcoxon signed-rank for continuous, exact McNemar for binary
outcomes) and Holm correction across the conditions compared with the
reference condition.
"""

from __future__ import annotations

import argparse
import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

import pandas as pd

from eval.reports.journal_stats import (
    bootstrap_ci, cliffs_delta, holm, mcnemar_exact, mean, percentile, std, wilcoxon_signed_rank,
)

try:  # figures are optional (headless nodes without matplotlib still get tables)
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
except Exception:  # pragma: no cover
    plt = None

PRETTY = {
    "no_defense": "No defense",
    "rule": "Rule",
    "contextual_rule": "Rule",
    "game_only": "EGT (game only)",
    "game_keyword_belief": "EGT + keyword belief",
    "game_classifier_belief": "EGT + classifier belief",
    "game_placebo_belief": "EGT + placebo belief",
    "bandit": "Thompson bandit",
    "llm_only": "LLM only",
    "llm_no_game": "LLM only",
    "game_plus_llm": "EGT + LLM selector",
    "game_llm_belief": "LLM-MTD (EGT + LLM belief)",
    "game_llm_belief_pool": "LLM-MTD + pool mgmt",
    "game_llm_belief_haiku": "LLM-MTD (Haiku)",
    "game_llm_belief_opus": "LLM-MTD (Opus)",
    "game_llm_belief_local": "LLM-MTD (local model)",
    "game_oracle_belief": "Oracle belief (diagnostic)",
}


def pretty(name: str) -> str:
    return PRETTY.get(name, name)


def fmt(value: Any, digits: int = 3) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return str(value)
    if math.isnan(number):
        return "--"
    return f"{number:.{digits}f}"


def pfmt(p: float) -> str:
    if p is None or (isinstance(p, float) and math.isnan(p)):
        return "--"
    return "<0.001" if p < 0.001 else f"{p:.3f}"


def write_table(out: Path, name: str, frame: pd.DataFrame, caption: str, label: str) -> None:
    out.mkdir(parents=True, exist_ok=True)
    frame.to_csv(out / f"{name}.csv", index=False)
    columns = list(frame.columns)
    lines = [
        "\\begin{table*}[t]", "\\centering", f"\\caption{{{caption}}}", f"\\label{{{label}}}", "\\footnotesize",
        "\\begin{tabular}{" + "l" + "c" * (len(columns) - 1) + "}", "\\toprule",
        " & ".join(str(c).replace("_", "\\_").replace("%", "\\%") for c in columns) + " \\\\", "\\midrule",
    ]
    for _, row in frame.iterrows():
        lines.append(" & ".join(str(row[c]).replace("_", "\\_").replace("%", "\\%") for c in columns) + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table*}"]
    (out / f"{name}.tex").write_text("\n".join(lines) + "\n", encoding="utf-8")


def save_fig(fig, out: Path, name: str) -> None:
    if plt is None:
        return
    out.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(out / f"{name}.png", dpi=160)
    fig.savefig(out / f"{name}.pdf")
    plt.close(fig)


def paired_comparison(units: pd.DataFrame, metric: str, reference: str, conditions: Iterable[str],
                      key: list[str], binary: bool = False, lower_is_better: bool = True) -> pd.DataFrame:
    """units: one row per (condition, *key) with the metric aggregated over the unit."""
    ref = units[units["condition"] == reference].set_index(key)[metric]
    rows, pvalues = [], {}
    for condition in conditions:
        current = units[units["condition"] == condition].set_index(key)[metric]
        joined = pd.concat([current.rename("x"), ref.rename("r")], axis=1, join="inner").dropna()
        values = list(current.dropna())
        lo, hi = bootstrap_ci(values)
        row = {"condition": condition, "n": len(values), "mean": mean(values), "std": std(values),
               "ci_low": lo, "ci_high": hi}
        if condition != reference and len(joined):
            diff = list(joined["x"] - joined["r"])
            row["delta_vs_ref"] = mean(diff)
            row["delta_ci_low"], row["delta_ci_high"] = bootstrap_ci(diff)
            if binary:
                b = int(((joined["x"] >= 0.5) & (joined["r"] < 0.5)).sum())
                c = int(((joined["x"] < 0.5) & (joined["r"] >= 0.5)).sum())
                p = mcnemar_exact(b, c)
            else:
                _, p = wilcoxon_signed_rank(diff)
            row["p"] = p
            row["cliffs_delta"] = cliffs_delta(list(joined["x"]), list(joined["r"]))
            pvalues[condition] = p
        rows.append(row)
    adjusted = holm(pvalues) if pvalues else {}
    for row in rows:
        row["p_holm"] = adjusted.get(row["condition"], float("nan"))
    return pd.DataFrame(rows)


# =========================================================================== simulation
SIM_METRICS = [("realized_loss", "Realized loss", True), ("SAL", "SAL", True), ("SAP", "SAP", False),
               ("U_D", "U_D", False), ("U_A", "U_A", True), ("AC", "AC", False), ("DC", "DC", True),
               ("attack_success", "Attack success", True), ("mission_cut", "Critical flows cut", True)]
SIM_ORDER = ["no_defense", "rule", "bandit", "game_only", "game_placebo_belief", "game_keyword_belief",
             "game_classifier_belief", "llm_only", "game_plus_llm", "game_llm_belief", "game_llm_belief_pool",
             "game_oracle_belief"]


def _load_csv(path: Path) -> pd.DataFrame | None:
    if not path.exists():
        return None
    frame = pd.read_csv(path)
    for column in ("attack_success", "belief_correct", "llm_cache_hit", "novel_phase"):
        if column in frame:
            frame[column] = frame[column].map(lambda v: 1.0 if str(v) == "True" else (0.0 if str(v) == "False" else float("nan")))
    return frame


def _ordered(conditions: Iterable[str]) -> list[str]:
    present = list(dict.fromkeys(conditions))
    return [c for c in SIM_ORDER if c in present] + [c for c in present if c not in SIM_ORDER]


def simulation_report(sim_dir: Path, out: Path, reference: str = "game_only") -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    tables, figures, pgf = out / "tables", out / "figures", out / "pgf"
    for directory in (tables, figures, pgf):
        directory.mkdir(parents=True, exist_ok=True)
    summary: dict[str, Any] = {"sim_dir": str(sim_dir)}
    main = _load_csv(sim_dir / "main" / "episodes.csv")
    if main is None:
        raise SystemExit(f"no simulation results at {sim_dir}/main/episodes.csv")
    conditions = _ordered(main["condition"].unique())
    key = ["attacker_class", "seed"]
    units = main.groupby(["condition"] + key).agg(
        **{m: (m, "mean") for m, _, _ in SIM_METRICS},
        belief_acc=("belief_correct", "mean"),
        SAL_cum=("SAL", "sum"),
    ).reset_index()

    # ---- main table (mean +- std per run, delta vs EGT, CI, Holm p)
    comparisons = {m: paired_comparison(units, m, reference, conditions, key) for m, _, _ in SIM_METRICS}
    rows = []
    for condition in conditions:
        row = {"Condition": pretty(condition)}
        for metric, label, _ in SIM_METRICS[:7]:
            c = comparisons[metric].set_index("condition").loc[condition]
            row[label] = f"{fmt(c['mean'])} $\\pm$ {fmt(c['std'])}"
        loss = comparisons["realized_loss"].set_index("condition").loc[condition]
        row["$\\Delta$ loss vs EGT [95% CI]"] = (
            "--" if condition == reference else f"{fmt(loss['delta_vs_ref'])} [{fmt(loss['delta_ci_low'])}, {fmt(loss['delta_ci_high'])}]")
        row["p (Holm)"] = "--" if condition == reference else pfmt(loss["p_holm"])
        acc = units[units["condition"] == condition]["belief_acc"].dropna()
        row["Belief acc."] = fmt(acc.mean()) if len(acc) else "--"
        ok = main[(main["condition"] == condition)]["llm_ok"] if "llm_ok" in main else pd.Series(dtype=object)
        ok = ok[ok.notna()].astype(str)
        row["LLM valid"] = fmt((ok == "True").mean(), 3) if len(ok) else "--"
        if len(ok) and (ok == "True").mean() < 0.98:
            summary.setdefault("warnings", []).append(
                f"{condition}: only {(ok == 'True').mean():.1%} of LLM answers valid; re-run before using these numbers")
        rows.append(row)
    write_table(tables, "sim_main_comparison", pd.DataFrame(rows),
                "Simulation: per-episode means ($\\pm$ std across runs) over attacker classes A1--A4 and seeds. "
                "$\\Delta$ is paired against the EGT baseline (same class and seed); p is a two-sided Wilcoxon "
                "signed-rank test with Holm correction.", "tab:sim_main")
    pd.concat([df.assign(metric=m) for m, df in comparisons.items()]).to_csv(tables / "sim_main_statistics.csv", index=False)
    summary["main"] = {c: {m: float(comparisons[m].set_index("condition").loc[c, "mean"]) for m, _, _ in SIM_METRICS}
                       for c in conditions}

    # ---- gap closed to the oracle
    if "game_oracle_belief" in conditions and reference in conditions:
        oracle = comparisons["realized_loss"].set_index("condition").loc["game_oracle_belief", "mean"]
        base = comparisons["realized_loss"].set_index("condition").loc[reference, "mean"]
        gaps = []
        for condition in conditions:
            value = comparisons["realized_loss"].set_index("condition").loc[condition, "mean"]
            gap = (base - value) / (base - oracle) if abs(base - oracle) > 1e-9 else float("nan")
            gaps.append({"condition": condition, "gap_closed": gap})
        gap_frame = pd.DataFrame(gaps)
        gap_frame.to_csv(pgf / "gap_closed.csv", index=False)
        summary["gap_closed_to_oracle"] = dict(zip(gap_frame["condition"], gap_frame["gap_closed"]))
        if plt is not None:
            fig, ax = plt.subplots(figsize=(7, 3.2))
            subset = gap_frame[~gap_frame["condition"].isin(["no_defense", reference, "game_oracle_belief"])]
            ax.bar([pretty(c) for c in subset["condition"]], subset["gap_closed"], color="#4C72B0")
            ax.axhline(0, color="black", linewidth=0.8)
            ax.set_ylabel("Gap to oracle closed")
            ax.tick_params(axis="x", rotation=35, labelsize=7)
            save_fig(fig, figures, "sim_gap_closed_to_oracle")

    # ---- robustness across attacker classes (old-paper boxplot of SAL_cum)
    box_rows = []
    for condition in conditions:
        for attacker_class in sorted(main["attacker_class"].unique()):
            values = list(units[(units["condition"] == condition) & (units["attacker_class"] == attacker_class)]["SAL_cum"])
            if values:
                box_rows.append({"condition": condition, "attacker_class": attacker_class,
                                 "lower_whisker": min(values), "lower_quartile": percentile(values, 0.25),
                                 "median": percentile(values, 0.5), "upper_quartile": percentile(values, 0.75),
                                 "upper_whisker": max(values)})
    pd.DataFrame(box_rows).to_csv(pgf.joinpath("sal_cum_boxplot.csv"), index=False)
    if plt is not None:
        focus = [c for c in ("game_only", "game_keyword_belief", "game_llm_belief", "game_oracle_belief") if c in conditions]
        classes = sorted(main["attacker_class"].unique())
        fig, ax = plt.subplots(figsize=(7, 3.2))
        width = 0.8 / max(len(focus), 1)
        for index, condition in enumerate(focus):
            data = [list(units[(units["condition"] == condition) & (units["attacker_class"] == a)]["SAL_cum"]) for a in classes]
            positions = [i + index * width for i in range(len(classes))]
            parts = ax.boxplot(data, positions=positions, widths=width * 0.9, patch_artist=True, manage_ticks=False)
            for patch in parts["boxes"]:
                patch.set_facecolor(f"C{index}")
            ax.plot([], [], color=f"C{index}", label=pretty(condition))
        ax.set_xticks([i + width * (len(focus) - 1) / 2 for i in range(len(classes))], classes)
        ax.set_ylabel("$SAL_{cum}$")
        ax.legend(fontsize=6)
        save_fig(fig, figures, "sim_robustness_boxplot")

    # ---- episode traces (old-paper figures) averaged over seeds and classes
    trace_conditions = [c for c in ("game_only", "game_keyword_belief", "game_llm_belief", "game_llm_belief_pool", "game_oracle_belief") if c in conditions]
    trace = main[main["condition"].isin(trace_conditions)].groupby(["condition", "episode"]).mean(numeric_only=True).reset_index()
    for condition in trace_conditions:
        part = trace[trace["condition"] == condition]
        q_cols = [c for c in part.columns if c.startswith("q_GD")]
        p_cols = [c for c in part.columns if c.startswith("p_GA")] + ["s_P1", "s_P2"]
        part[["episode", "active_size", "pool_size"]].to_csv(pgf / f"active_pool_{condition}.csv", index=False)
        part[["episode"] + q_cols].to_csv(pgf / f"defender_q_{condition}.csv", index=False)
        part[["episode"] + p_cols].to_csv(pgf / f"attacker_p_{condition}.csv", index=False)
        part[["episode", "SAL", "SAP", "U_A", "U_D", "realized_loss"]].to_csv(pgf / f"security_payoff_{condition}.csv", index=False)
        part[["episode", "DC_ASSC", "DC_NC", "DC_AIC", "AC"]].to_csv(pgf / f"costs_{condition}.csv", index=False)
        part[["episode", "xi_total", "EA_mean", "ED_mean"]].to_csv(pgf / f"xi_payoffs_{condition}.csv", index=False)
    if plt is not None and trace_conditions:
        main_condition = "game_llm_belief" if "game_llm_belief" in trace_conditions else trace_conditions[0]
        part = trace[trace["condition"] == main_condition]
        settings = json.loads((sim_dir / "main" / "manifest.json").read_text()).get("settings", {}) if (sim_dir / "main" / "manifest.json").exists() else {}
        episodes = int(settings.get("episodes", part["episode"].max()))
        switches = [int(f * episodes) for f in settings.get("regime_switches", [])]
        novel = int(settings.get("novel_at", 0) * episodes) if settings.get("novel_at") else None

        def markers(ax):
            for x in switches:
                ax.axvline(x, color="grey", linestyle=":", linewidth=0.8)
            if novel:
                ax.axvline(novel, color="red", linestyle=":", linewidth=0.8)

        for name, columns, ylabel in (
            ("active_pool", ["active_size", "pool_size"], "size"),
            ("defender_q", [c for c in part.columns if c.startswith("q_GD")], r"$\bar q$"),
            ("attacker_p", [c for c in part.columns if c.startswith("p_GA")] + ["s_P1", "s_P2"], "probability"),
            ("sal_sap", ["SAL", "SAP"], "value"),
            ("utilities", ["U_A", "U_D"], "value"),
            ("costs", ["DC_ASSC", "DC_NC", "DC_AIC", "AC"], "cost"),
            ("xi_payoffs", ["xi_total", "EA_mean", "ED_mean"], "value"),
        ):
            fig, ax = plt.subplots(figsize=(6, 2.8))
            for column in columns:
                ax.plot(part["episode"], part[column].rolling(5, min_periods=1).mean(), label=column, linewidth=1)
            markers(ax)
            ax.set_xlabel("episode")
            ax.set_ylabel(ylabel)
            ax.legend(fontsize=6, ncol=3)
            save_fig(fig, figures, f"sim_{name}_{main_condition}")
        fig, ax = plt.subplots(figsize=(6.5, 3))
        for condition in trace_conditions:
            series = trace[trace["condition"] == condition]
            ax.plot(series["episode"], series["realized_loss"].rolling(10, min_periods=1).mean(), label=pretty(condition), linewidth=1)
        markers(ax)
        ax.set_xlabel("episode")
        ax.set_ylabel("realized loss (rolling 10)")
        ax.legend(fontsize=6)
        save_fig(fig, figures, "sim_loss_over_episodes")

        # recovery after each regime switch
        recovery_rows = []
        for switch in switches + ([novel] if novel else []):
            window = main[(main["episode"] > switch) & (main["episode"] <= switch + 20)]
            for condition in conditions:
                values = window[window["condition"] == condition].groupby(key)["realized_loss"].mean()
                recovery_rows.append({"switch_episode": switch, "condition": condition,
                                      "loss_20_after": mean(list(values)), "ci": bootstrap_ci(list(values))})
        if recovery_rows:
            frame = pd.DataFrame(recovery_rows)
            frame.to_csv(tables / "sim_recovery_after_switch.csv", index=False)
            table = frame.pivot(index="condition", columns="switch_episode", values="loss_20_after").reset_index()
            table["condition"] = table["condition"].map(pretty)
            table.columns = ["Condition"] + [f"ep {c}" for c in table.columns[1:]]
            write_table(tables, "sim_recovery", table.round(3),
                        "Mean realized loss in the 20 episodes after each regime switch (last column: novel exploit).",
                        "tab:sim_recovery")

    # ---- AC / SAL by episode range (old-paper table)
    ranges = [(1, 10), (int(main["episode"].max() / 2), int(main["episode"].max() / 2) + 10), (int(main["episode"].max()) - 9, int(main["episode"].max()))]
    rows = []
    for condition in [c for c in ("game_only", "game_llm_belief") if c in conditions]:
        for low, high in ranges:
            part = main[(main["condition"] == condition) & (main["episode"].between(low, high))]
            rows.append({"Condition": pretty(condition), "Episodes": f"{low}--{high}",
                         "E[AC]": f"{fmt(part['AC'].mean())} $\\pm$ {fmt(part['AC'].std())}",
                         "E[SAL]": f"{fmt(part['SAL'].mean())} $\\pm$ {fmt(part['SAL'].std())}",
                         "P95(SAL)": fmt(part["SAL"].quantile(0.95))})
    write_table(tables, "sim_ac_sal_ranges", pd.DataFrame(rows), "AC and SAL over training-episode ranges.", "tab:sim_ac_sal")

    # ---- belief quality (per evidence format)
    belief = main[main["belief_top"].notna() & (main["belief_top"].astype(str) != "")]
    if len(belief):
        quality = belief.groupby(["condition", "evidence_style"])["belief_correct"].mean().unstack().reset_index()
        quality["condition"] = quality["condition"].map(pretty)
        write_table(tables, "sim_belief_accuracy", quality.round(3), "Attack-class accuracy of each belief source by alert format.", "tab:sim_belief")

    # ---- held-out evidence format
    heldout = _load_csv(sim_dir / "heldout" / "episodes.csv")
    if heldout is not None:
        hunits = heldout.groupby(["condition"] + key).agg(realized_loss=("realized_loss", "mean"), belief_acc=("belief_correct", "mean"),
                                                          attack_success=("attack_success", "mean")).reset_index()
        hcond = _ordered(heldout["condition"].unique())
        comp = paired_comparison(hunits, "realized_loss", reference, hcond, key)
        acc = hunits.groupby("condition")["belief_acc"].mean()
        frame = pd.DataFrame([{
            "Condition": pretty(r["condition"]), "Loss": f"{fmt(r['mean'])} $\\pm$ {fmt(r['std'])}",
            "$\\Delta$ vs EGT [95% CI]": "--" if r["condition"] == reference else f"{fmt(r['delta_vs_ref'])} [{fmt(r['delta_ci_low'])}, {fmt(r['delta_ci_high'])}]",
            "p (Holm)": "--" if r["condition"] == reference else pfmt(r["p_holm"]),
            "Belief acc.": fmt(acc.get(r["condition"], float("nan"))),
        } for _, r in comp.iterrows()])
        write_table(tables, "sim_heldout", frame, "Held-out alert format (zeek\\_json): the keyword rules and the classifier were built on the other formats.", "tab:sim_heldout")
        summary["heldout"] = {r["condition"]: float(r["mean"]) for _, r in comp.iterrows()}

    # ---- all unseen formats: zeek_json (heldout) + formats/<style> (cef, ecs_json, netflow, ...)
    format_frames = []
    if heldout is not None:
        format_frames.append(heldout.assign(evidence_format="zeek_json"))
    for part in sorted((sim_dir / "formats").glob("*/episodes.csv")):
        frame = _load_csv(part)
        if frame is not None:
            format_frames.append(frame.assign(evidence_format=part.parent.name))
    if format_frames:
        allf = pd.concat(format_frames, ignore_index=True)
        rows, long_rows = [], []
        for fmt_name, part in allf.groupby("evidence_format"):
            units_f = part.groupby(["condition"] + key).agg(realized_loss=("realized_loss", "mean"),
                                                             belief_acc=("belief_correct", "mean")).reset_index()
            comp = paired_comparison(units_f, "realized_loss", reference, _ordered(part["condition"].unique()), key)
            acc = units_f.groupby("condition")["belief_acc"].mean()
            for _, r in comp.iterrows():
                long_rows.append({"format": fmt_name, "condition": r["condition"], "loss": r["mean"], "loss_std": r["std"],
                                  "delta_vs_egt": r.get("delta_vs_ref"), "delta_ci_low": r.get("delta_ci_low"),
                                  "delta_ci_high": r.get("delta_ci_high"), "p_holm": r.get("p_holm"),
                                  "belief_acc": acc.get(r["condition"], float("nan"))})
        long = pd.DataFrame(long_rows)
        long.to_csv(tables / "sim_formats_long.csv", index=False)
        for condition in _ordered(long["condition"].unique()):
            row = {"Condition": pretty(condition)}
            for fmt_name in sorted(long["format"].unique()):
                hit = long[(long["format"] == fmt_name) & (long["condition"] == condition)]
                if len(hit):
                    h = hit.iloc[0]
                    star = "" if condition == reference or pd.isna(h["p_holm"]) or h["p_holm"] >= 0.05 else "*"
                    accs = "" if pd.isna(h["belief_acc"]) else f" / {fmt(h['belief_acc'], 2)}"
                    row[fmt_name] = f"{fmt(h['loss'])}{star}{accs}"
                else:
                    row[fmt_name] = "--"
            rows.append(row)
        write_table(tables, "sim_formats", pd.DataFrame(rows),
                    "Unseen evidence formats: realized loss / belief accuracy per format (* Holm p<0.05 vs EGT). "
                    "Keyword rules and the classifier were built on Suricata/syslog only.", "tab:sim_formats")
        summary["formats"] = {f"{r['format']}:{r['condition']}": float(r["loss"]) for r in long_rows}
        if plt is not None:
            fig, ax = plt.subplots(figsize=(6, 3.2))
            for condition, part in long.groupby("condition"):
                if condition == "game_placebo_belief":
                    continue
                ax.plot(part["format"], part["belief_acc"] if condition != reference else [float("nan")] * len(part),
                        marker="o", label=pretty(condition))
            ax.set_ylabel("belief accuracy")
            ax.set_xlabel("unseen evidence format")
            ax.legend(fontsize=6)
            save_fig(fig, figures, "sim_formats_accuracy")

    # ---- lambda (belief-weight) dose-response
    lam = _load_csv(sim_dir / "lambda_all" / "episodes.csv")
    if lam is not None and "belief_weight" in lam:
        curve = lam.groupby(["condition", "belief_weight"])["realized_loss"].agg(["mean", "std", "count"]).reset_index()
        curve.to_csv(pgf / "lambda_sweep.csv", index=False)
        summary["lambda"] = {f"{r['condition']}@{r['belief_weight']}": float(r["mean"]) for _, r in curve.iterrows()}
        if plt is not None:
            fig, ax = plt.subplots(figsize=(5, 3))
            for condition, part in curve.groupby("condition"):
                ax.errorbar(part["belief_weight"], part["mean"], yerr=part["std"] / part["count"] ** 0.5, label=pretty(condition), marker="o", capsize=2)
            ax.set_xlabel(r"belief weight $\lambda_b$")
            ax.set_ylabel("realized loss")
            ax.legend(fontsize=6)
            save_fig(fig, figures, "sim_lambda_sweep")

    # ---- evidence-quality sweep
    noise = _load_csv(sim_dir / "noise_all" / "episodes.csv")
    if noise is not None and "detection_rate" in noise:
        curve = noise.groupby(["condition", "detection_rate"]).agg(loss=("realized_loss", "mean"), acc=("belief_correct", "mean")).reset_index()
        curve.to_csv(pgf / "noise_sweep.csv", index=False)
        if plt is not None:
            fig, ax = plt.subplots(figsize=(5, 3))
            for condition, part in curve.groupby("condition"):
                ax.plot(part["detection_rate"], part["loss"], marker="o", label=pretty(condition))
            ax.set_xlabel("detection rate (lower = noisier evidence)")
            ax.set_ylabel("realized loss")
            ax.invert_xaxis()
            ax.legend(fontsize=6)
            save_fig(fig, figures, "sim_noise_sweep")

    # ---- mission-weight sensitivity
    mission = _load_csv(sim_dir / "mission_all" / "episodes.csv")
    if mission is not None and "omega_mission" in mission:
        curve = mission.groupby(["condition", "omega_mission"]).agg(loss=("realized_loss", "mean"), mission_cut=("mission_cut", "mean"),
                                                                     success=("attack_success", "mean")).reset_index()
        curve.to_csv(tables / "sim_mission_sensitivity.csv", index=False)

    # ---- model ladder (old-paper backend table, now with latency)
    ladder_parts = [f for f in (_load_csv(sim_dir / "ladder_all" / "episodes.csv"),
                                _load_csv(sim_dir / "ladder_local_all" / "episodes.csv")) if f is not None]
    ladder = pd.concat(ladder_parts, ignore_index=True) if ladder_parts else None
    if ladder is not None and "llm_model" in ladder:
        rows = []
        manifests = {}
        for part in list((sim_dir / "ladder").glob("*/manifest.json")) + list((sim_dir / "ladder_local").glob("*/manifest.json")):
            data = json.loads(part.read_text())
            manifests[str((data.get("extra") or {}).get("llm_model"))] = data
        for model, part in ladder.groupby("llm_model"):
            manifest = manifests.get(str(model), {})
            rows.append({"Model": model,
                         "Belief acc.": fmt(part["belief_correct"].mean()),
                         "Loss": f"{fmt(part['realized_loss'].mean())} $\\pm$ {fmt(part['realized_loss'].std())}",
                         "SAL": fmt(part["SAL"].mean()), "P95 SAL": fmt(part["SAL"].quantile(0.95)),
                         "U_D": fmt(part["U_D"].mean()), "DC": fmt(part["DC"].mean()),
                         "Median latency (s)": fmt((manifest.get("llm_latency_ms_median") or float("nan")) / 1000.0, 2),
                         "LLM calls": manifest.get("llm_calls", "--")})
        write_table(tables, "sim_model_ladder", pd.DataFrame(rows),
                    "Model comparison for LLM-MTD (same simulator, seeds and prompts; only the model changes).", "tab:sim_ladder")
        if plt is not None and rows:
            fig, ax = plt.subplots(figsize=(4.5, 3))
            for row in rows:
                try:
                    ax.scatter(float(row["Median latency (s)"]), float(row["Loss"].split(" ")[0]))
                    ax.annotate(str(row["Model"]), (float(row["Median latency (s)"]), float(row["Loss"].split(" ")[0])), fontsize=7)
                except ValueError:
                    continue
            ax.set_xlabel("median LLM latency (s)")
            ax.set_ylabel("realized loss")
            save_fig(fig, figures, "sim_model_ladder")

    (out / "summary.json").write_text(json.dumps(summary, indent=2, default=float) + "\n", encoding="utf-8")
    _write_summary_md(out, summary, "simulation")
    return summary


# =========================================================================== emulation
EMU_ORDER = ["no_defense", "contextual_rule", "game_only", "game_keyword_belief", "llm_no_game", "game_plus_llm",
             "game_llm_belief", "game_llm_belief_haiku", "game_llm_belief_opus", "game_llm_belief_local", "game_oracle_belief"]


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def _iter_jsonl(path: Path):
    """Stream a JSONL file row by row (stage-history rows are ~1-2 MB each and
    a full campaign is ~1 GB: loading it at once exhausts the node's memory)."""
    if not path.exists():
        return
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip().strip("\x00")
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                yield row


def _identity(row: dict[str, Any], key: str) -> str:
    return str((row.get("experimental_identity") or {}).get(key) or row.get(key) or "")


def _step_category(journal: dict[str, Any]) -> str:
    """Per-step attacker outcome.

    Only observed outcomes count: ``contained`` (capability lost after the
    defense) and ``pre_blocked`` (an earlier defense of the episode already
    blocks the new attempt) are security successes; ``continuing`` is a
    failure; ``no_attack_attempted`` and ``unknown`` are excluded from the
    security endpoints instead of being counted as containment.
    """
    if not journal.get("attacker_strategy_id"):
        return "no_attack_attempted"
    if journal.get("precheck_outcome") == "verified_failure":
        return "pre_blocked"
    outcome = journal.get("containment_outcome")
    if outcome == "verified_capability_loss":
        return "contained"
    if outcome == "continuing_attack":
        return "continuing"
    return "unknown"


def emulation_report(run_dir: Path, out: Path, reference: str = "game_only", benign_threshold: float = 0.95,
                     telemetry_threshold: float = 0.8) -> dict[str, Any]:
    history_path = run_dir / "raw" / "live_stage_history.jsonl"
    if not history_path.exists() or history_path.stat().st_size == 0:
        raise SystemExit(f"no stage history in {history_path}")
    out.mkdir(parents=True, exist_ok=True)
    tables, figures = out / "tables", out / "figures"
    for directory in (tables, figures):
        directory.mkdir(parents=True, exist_ok=True)
    steps = []
    for row in _iter_jsonl(history_path):
        journal = row.get("journal") or {}
        before, after = journal.get("telemetry_before") or {}, journal.get("telemetry_after") or {}
        generated = float(after.get("generated_total", 0) or 0) - float(before.get("generated_total", 0) or 0)
        forwarded = float(after.get("gateway_forwarded", 0) or 0) - float(before.get("gateway_forwarded", 0) or 0)
        hypothesis = (journal.get("belief") or {}).get("belief") or journal.get("llm_attack_hypothesis") or {}
        top = max(hypothesis.items(), key=lambda kv: kv[1])[0] if hypothesis else ""
        trial = _identity(row, "trial_id")
        scenario = trial.split("-seed")[0] if "-seed" in trial else str((row.get("state_summary") or {}).get("scenario_id") or "")
        seed = trial.split("-seed")[1].split("-")[0] if "-seed" in trial else ""
        steps.append({
            "condition": _identity(row, "condition_id"), "trial_id": trial, "scenario": scenario, "seed": seed,
            "step": int(journal.get("episode_step") or 0), "category": _step_category(journal),
            "attacker": journal.get("attacker_strategy_id", ""), "truth": journal.get("attack_class_truth", ""),
            "action": journal.get("executed_action", ""), "defender": journal.get("executed_defender_strategy_id", ""),
            "flows_cut": len((journal.get("critical_flows_affected") or {}).get("cut") or []),
            "telemetry_generated": generated, "telemetry_forwarded": forwarded,
            "decision_latency_ms": float(journal.get("decision_latency_ms") or 0.0),
            "belief_top": top, "belief_correct": (top == journal.get("attack_class_truth")) if top else None,
            "llm_cost_usd": float(((journal.get("llm_usage") or {}).get("total_cost_usd") or 0.0) or 0.0)
                            + float((((journal.get("belief") or {}).get("usage") or {}).get("total_cost_usd") or 0.0) or 0.0),
            "path_stage_after": int(((row.get("next_state") or {}).get("path_stage") or 0) if isinstance(row.get("next_state"), dict) else 0),
            "state_refreshed": bool(journal.get("state_refreshed_after_precheck")),
            "belief_llm_ok": (journal.get("belief") or {}).get("ok") if (journal.get("belief") or {}).get("source") == "llm" else None,
        })
    frame = pd.DataFrame(steps)
    frame.to_csv(out / "steps.csv", index=False)

    ledger = pd.DataFrame(_read_jsonl(run_dir / "raw" / "benign_request_ledger.jsonl"))
    benign = {}
    if len(ledger):
        ledger["deadline_ok"] = (ledger.get("status") == "completed") & (ledger.get("latency_ms", 0) <= ledger.get("deadline_ms", 1000))
        latest = ledger.sort_values("attempt").groupby(["trial_id", "request_id"]).tail(1)
        benign = latest.groupby("trial_id").agg(benign_completion=("status", lambda s: (s == "completed").mean()),
                                                benign_deadline=("deadline_ok", "mean")).to_dict("index")

    episodes = []
    for (condition, trial), part in frame.groupby(["condition", "trial_id"]):
        part = part.sort_values("step")
        categories = list(part["category"])
        observed = [c for c in categories if c in {"contained", "pre_blocked", "continuing"}]
        continuing = categories.count("continuing")
        blocked_steps = [i + 1 for i, c in enumerate(categories) if c in {"contained", "pre_blocked"}]
        # Security endpoints use observed steps only; an episode without any
        # observed attacker outcome is excluded (NaN), never scored as contained.
        final_contained = (observed[-1] in {"contained", "pre_blocked"}) if observed else float("nan")
        first_contained = blocked_steps[0] if blocked_steps else (len(categories) + 1 if observed else float("nan"))
        generated = part["telemetry_generated"].clip(lower=0).sum()
        forwarded = part["telemetry_forwarded"].clip(lower=0).sum()
        continuity = forwarded / generated if generated > 0 else float("nan")
        service = benign.get(trial, {})
        flows_cut = int(part["flows_cut"].sum())
        if isinstance(final_contained, float) and math.isnan(final_contained):
            mpc = float("nan")
        else:
            # Telemetry continuity is NOT part of MPC: its two counters come from
            # different sources (workload generator vs. gateway forwarding of all
            # sensors), so the ratio exceeds 1 and is zero-denominator in >50% of
            # steps.  It is kept in episodes.csv as a diagnostic only.
            mpc = float(bool(final_contained and flows_cut == 0 and service.get("benign_deadline", 1.0) >= benign_threshold))
        episodes.append({
            "condition": condition, "trial_id": trial, "scenario": part["scenario"].iloc[0], "seed": part["seed"].iloc[0],
            "steps": len(part), "observed_steps": len(observed), "attack_success_steps": continuing,
            "attack_success_rate": continuing / len(observed) if observed else float("nan"),
            "contained_final": float(final_contained), "time_to_containment": first_contained,
            "max_path_stage": int(part["path_stage_after"].max()), "critical_flows_cut": flows_cut,
            "telemetry_continuity": continuity, "benign_completion": service.get("benign_completion", float("nan")),
            "benign_deadline": service.get("benign_deadline", float("nan")), "mission_preserving_containment": float(mpc),
            "decision_latency_s": part["decision_latency_ms"].mean() / 1000.0,
            "belief_accuracy": part["belief_correct"].dropna().mean() if part["belief_correct"].notna().any() else float("nan"),
            "llm_cost_usd": part["llm_cost_usd"].sum(),
            "actions": ";".join(part["action"].astype(str)),
        })
    ep = pd.DataFrame(episodes)
    ep.to_csv(out / "episodes.csv", index=False)
    conditions = [c for c in EMU_ORDER if c in set(ep["condition"])] + sorted(set(ep["condition"]) - set(EMU_ORDER))
    key = ["scenario", "seed"]
    metrics = [("mission_preserving_containment", "MPC", True), ("contained_final", "Contained (final step)", True),
               ("attack_success_rate", "Attack success / step", False), ("time_to_containment", "Steps to containment", False),
               ("critical_flows_cut", "Critical flows cut", False),
               ("benign_deadline", "Benign deadline rate", False), ("decision_latency_s", "Decision latency (s)", False)]
    comparisons = {m: paired_comparison(ep, m, reference, conditions, key, binary=b) for m, _, b in metrics}
    table_rows = []
    for condition in conditions:
        row = {"Condition": pretty(condition), "n": int((ep["condition"] == condition).sum())}
        for metric, label, binary in metrics:
            c = comparisons[metric].set_index("condition").loc[condition]
            row[label] = fmt(c["mean"], 2) + ("" if condition == reference or math.isnan(c.get("p_holm", float("nan"))) else
                                               f" (p={pfmt(c['p_holm'])})")
        acc = ep[ep["condition"] == condition]["belief_accuracy"].dropna()
        row["Belief acc."] = fmt(acc.mean(), 2) if len(acc) else "--"
        table_rows.append(row)
    write_table(tables, "emu_main_comparison", pd.DataFrame(table_rows),
                "Live emulation: episode-level outcomes (multi-step adaptive attacker). MPC = attacker objective stopped by "
                "the last step, no critical flow cut, benign deadline rate $\\geq$ "
                f"{benign_threshold:.2f}. "
                "p: paired vs EGT on scenario and seed (exact McNemar for binary, Wilcoxon otherwise), Holm-corrected.",
                "tab:emu_main")
    pd.concat([df.assign(metric=m) for m, df in comparisons.items()]).to_csv(tables / "emu_statistics.csv", index=False)

    per_scenario = ep.groupby(["scenario", "condition"]).agg(MPC=("mission_preserving_containment", "mean"),
                                                             contained=("contained_final", "mean"),
                                                             flows_cut=("critical_flows_cut", "mean"),
                                                             n=("trial_id", "count")).reset_index()
    per_scenario["condition"] = per_scenario["condition"].map(pretty)
    write_table(tables, "emu_per_scenario", per_scenario.round(3), "Live emulation outcomes per scenario.", "tab:emu_scenario")

    actions = frame.groupby(["condition", "action"]).size().unstack(fill_value=0).reset_index()
    actions["condition"] = actions["condition"].map(pretty)
    write_table(tables, "emu_action_distribution", actions, "Executed action families per condition (all steps).", "tab:emu_actions")
    categories = frame.groupby(["condition", "category"]).size().unstack(fill_value=0).reset_index()
    categories["condition"] = categories["condition"].map(pretty)
    write_table(tables, "emu_step_outcomes", categories, "Step outcomes: contained, continuing, pre-blocked by an earlier defense, no attack possible, unknown.", "tab:emu_steps")

    if plt is not None:
        fig, ax = plt.subplots(figsize=(5, 3.5))
        summary_points = ep.groupby("condition").agg(security=("contained_final", "mean"), service=("benign_deadline", "mean"))
        for condition, point in summary_points.iterrows():
            ax.scatter(point["service"], point["security"])
            ax.annotate(pretty(condition), (point["service"], point["security"]), fontsize=6)
        ax.set_xlabel("benign requests within deadline (service)")
        ax.set_ylabel("contained by final step (security)")
        save_fig(fig, figures, "emu_security_service")
        fig, ax = plt.subplots(figsize=(6, 3))
        data = [list(frame[frame["condition"] == c]["decision_latency_ms"] / 1000.0) for c in conditions]
        try:
            ax.boxplot(data, tick_labels=[pretty(c) for c in conditions])
        except TypeError:  # matplotlib < 3.9
            ax.boxplot(data, labels=[pretty(c) for c in conditions])
        ax.set_ylabel("decision latency (s)")
        ax.tick_params(axis="x", rotation=40, labelsize=6)
        save_fig(fig, figures, "emu_decision_latency")

    summary = {
        "run_dir": str(run_dir),
        "episodes": int(len(ep)), "steps": int(len(frame)),
        "by_condition": {c: {m: float(comparisons[m].set_index("condition").loc[c, "mean"]) for m, _, _ in metrics} for c in conditions},
        "state_refresh_rate": float(frame["state_refreshed"].mean()) if len(frame) else 0.0,
        "observed_step_fraction": float(frame["category"].isin(["contained", "pre_blocked", "continuing"]).mean()) if len(frame) else 0.0,
    }
    if summary["observed_step_fraction"] < 0.8:
        summary.setdefault("warnings", []).append(
            f"only {summary['observed_step_fraction']:.0%} of steps have an observed attacker outcome; "
            "check emu_step_outcomes (no_attack_attempted / unknown) before using these numbers")
    llm_rows = frame[frame["belief_llm_ok"].notna()]
    if len(llm_rows):
        for condition, part in llm_rows.groupby("condition"):
            valid = float((part["belief_llm_ok"] == True).mean())  # noqa: E712
            summary.setdefault("llm_valid_fraction", {})[condition] = valid
            if valid < 0.98:
                summary.setdefault("warnings", []).append(
                    f"{condition}: only {valid:.1%} of LLM belief calls succeeded (fallback = game only)")
    (out / "summary.json").write_text(json.dumps(summary, indent=2, default=float) + "\n", encoding="utf-8")
    _write_summary_md(out, summary, "emulation")
    return summary


def _write_summary_md(out: Path, summary: dict[str, Any], kind: str) -> None:
    lines = [f"# Journal report ({kind})", "", "Tables (LaTeX + CSV): `tables/`. Figures (PNG + PDF): `figures/`."]
    for warning in summary.get("warnings", []):
        lines.append(f"\n**WARNING:** {warning}")
    if kind == "simulation":
        lines.append("pgfplots data for the old-paper style figures: `pgf/`.")
        main = summary.get("main", {})
        if main:
            lines += ["", "| Condition | realized loss | SAL | attack success | DC |", "|---|---|---|---|---|"]
            for condition, values in main.items():
                lines.append(f"| {pretty(condition)} | {fmt(values['realized_loss'])} | {fmt(values['SAL'])} | "
                             f"{fmt(values['attack_success'])} | {fmt(values['DC'])} |")
        if summary.get("gap_closed_to_oracle"):
            lines += ["", "Gap to oracle closed (realized loss): " + ", ".join(
                f"{pretty(c)}={fmt(v, 2)}" for c, v in summary["gap_closed_to_oracle"].items())]
    else:
        lines += ["", f"Episodes: {summary.get('episodes')}, steps: {summary.get('steps')}", "",
                  "| Condition | MPC | contained | flows cut | latency (s) |", "|---|---|---|---|---|"]
        for condition, values in summary.get("by_condition", {}).items():
            lines.append(f"| {pretty(condition)} | {fmt(values['mission_preserving_containment'], 2)} | "
                         f"{fmt(values['contained_final'], 2)} | {fmt(values['critical_flows_cut'], 2)} | "
                         f"{fmt(values['decision_latency_s'], 2)} |")
    (out / "SUMMARY.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="kind", required=True)
    sim = sub.add_parser("simulation")
    sim.add_argument("--sim-dir", required=True, type=Path)
    sim.add_argument("--out", type=Path, default=None)
    sim.add_argument("--reference", default="game_only")
    emu = sub.add_parser("emulation")
    emu.add_argument("--run-dir", required=True, type=Path)
    emu.add_argument("--out", type=Path, default=None)
    emu.add_argument("--reference", default="game_only")
    emu.add_argument("--benign-threshold", type=float, default=0.95)
    emu.add_argument("--telemetry-threshold", type=float, default=0.8)
    args = parser.parse_args(argv)
    if args.kind == "simulation":
        out = args.out or args.sim_dir / "report"
        simulation_report(args.sim_dir, out, args.reference)
    else:
        out = args.out or args.run_dir / "reports" / "journal"
        emulation_report(args.run_dir, out, args.reference, args.benign_threshold, args.telemetry_threshold)
    print(f"report written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
