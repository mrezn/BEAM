"""The extension report pipeline runs end-to-end and keeps paper/synthetic apart."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from eval.reports.mtd_ext_report import (
    build_all,
    hardening_sweep_points,
    rotation_tradeoff_points,
)


def test_analytical_figures_build_without_a_run(tmp_path):
    produced = build_all(tmp_path / "report", run_dir=None)
    for name in ("mitigation_matrix", "defender_ranking_shift", "hardening_sweep",
                 "rotation_tradeoff", "meter_drop_model"):
        art = produced["analytical"][name]
        assert Path(art["png"]).exists()
        assert Path(art["csv"]).exists()
    manifest = json.loads(Path(produced["manifest"]).read_text())
    # with no run the empirical figures are placeholders, not fabricated data
    assert manifest["run_dir"] is None


def test_hardening_sweep_flips_the_dominant_strategy():
    points = hardening_sweep_points([1.0, 2.0, 3.0])
    soft_at_1 = points[0]["u_attacker_A2_soft_node"]
    alt_at_1 = points[0]["u_attacker_A6_alternate"]
    soft_at_3 = points[-1]["u_attacker_A2_soft_node"]
    alt_at_3 = points[-1]["u_attacker_A6_alternate"]
    assert soft_at_1 > alt_at_1, "soft node dominates before hardening"
    assert alt_at_3 > soft_at_3, "alternate path dominates after hardening"
    # the alternate path is untouched by hardening the soft node
    assert alt_at_1 == pytest.approx(alt_at_3, abs=1e-9)


def test_rotation_tradeoff_matches_the_pool_model():
    rows = {r["probe_rate_per_second"]: r for r in rotation_tradeoff_points([1, 20])}
    assert rows[1]["rescan_seconds_tau"] == pytest.approx(123.5, abs=0.1)
    assert rows[20]["rescan_seconds_tau"] == pytest.approx(6.175, abs=0.01)


def test_synthetic_run_is_flagged_and_watermarked(tmp_path):
    # build a synthetic run the way tools/mtd_ext_simulate.py does
    run_dir = tmp_path / "run"
    raw = run_dir / "raw"
    raw.mkdir(parents=True)
    stages = [
        {
            "stage_id": i,
            "synthetic": True,
            "next_state": {
                "rotation": {"epoch": i, "stale_probe_packets_total": 10 * i,
                             "dark_real_ip_probe_packets": 6 * i, "expired_virtual_ip_probe_packets": 4 * i},
                "meters": {"meter_count": 1, "drop_ratio_overall": 0.7},
                "attacker_delivery": {"attacker_delivery_ratio": 0.3, "has_delivery_evidence": True},
                "path_evidence": {"raw_path_stage": 0},
            },
            "selection": {"defender": {"action_payload": {"kbps": 64}}},
        }
        for i in range(1, 6)
    ]
    (raw / "live_stage_history.jsonl").write_text(
        "\n".join(json.dumps(s) for s in stages) + "\n", encoding="utf-8"
    )

    produced = build_all(tmp_path / "report", run_dir=run_dir)
    manifest = json.loads(Path(produced["manifest"]).read_text())
    assert manifest["synthetic_empirical_data"] is True
    # the empirical figures actually plotted the synthetic series
    assert Path(produced["empirical"]["rotation_timeline"]["png"]).exists()
    assert Path(produced["empirical"]["delivery_ratio"]["png"]).exists()


def test_tables_are_paper_ready(tmp_path):
    produced = build_all(tmp_path / "report", run_dir=None)
    pool_csv = Path(produced["tables"]["address_pool"]).read_text()
    assert "edge2" in pool_csv and "247" in pool_csv
    vuln_csv = Path(produced["tables"]["vulnerability_registry"]).read_text()
    assert "CVE-2021-44228" in vuln_csv
    assert "edge2_vm_s4" in vuln_csv
