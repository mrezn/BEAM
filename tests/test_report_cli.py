from __future__ import annotations

from argparse import Namespace
import os
from pathlib import Path

import pytest

from eval.reports import report_cli
from eval.cli import main
from eval.reports.report_cli import _infer_emo_root, _resolve_run_dir, build_report_from_args


def test_infer_emo_root_accepts_modular_repo(tmp_path):
    project = tmp_path / "LLM_MTD_modular"
    (project / "environment" / "network").mkdir(parents=True)
    (project / "environment" / "network" / "network_model.py").write_text("# stub\n", encoding="utf-8")
    stage_log = project / "outputs" / "raw" / "live_stage_history.jsonl"
    stage_log.parent.mkdir(parents=True)
    stage_log.write_text("", encoding="utf-8")
    assert _infer_emo_root(None, stage_log) == project


def _report_args(tmp_path: Path, **overrides) -> Namespace:
    values = {
        "run_dir": None,
        "eval_stage_history": str(tmp_path / "live_stage_history.jsonl"),
        "eval_decision_trace": None,
        "eval_stage_summaries": None,
        "eval_population": None,
        "baseline_stage_history": None,
        "baseline_decision_trace": None,
        "baseline_population": None,
        "output_dir": str(tmp_path / "reports"),
        "historical_filter": None,
        "scenario_filter": None,
        "format": "png",
        "paper_mode": False,
        "include_debug_stages": False,
    }
    values.update(overrides)
    return Namespace(**values)


def test_explicit_report_inputs_do_not_require_historical_filter(tmp_path, monkeypatch):
    stage_history = tmp_path / "live_stage_history.jsonl"
    stage_history.write_text("", encoding="utf-8")
    received = {}

    def fake_build_report(**kwargs):
        received.update(kwargs)
        return {"ok": True}

    monkeypatch.setattr(report_cli, "build_report", fake_build_report)

    assert build_report_from_args(_report_args(tmp_path)) == {"ok": True}
    assert received["eval_stage_history"] == stage_history


def test_explicit_report_inputs_reject_missing_files(tmp_path):
    with pytest.raises(FileNotFoundError, match=r"--eval-stage-history=.*live_stage_history\.jsonl"):
        build_report_from_args(_report_args(tmp_path))


def test_run_extensions_are_written_inside_the_run_bundle(tmp_path, monkeypatch):
    run_dir = tmp_path / "outputs" / "runs" / "study-1"
    run_dir.mkdir(parents=True)
    (run_dir / "manifest.json").write_text("{}", encoding="utf-8")
    received = {}

    def fake_extension_report(args, output_dir):
        received["extension_output_dir"] = output_dir
        return {"output_dir": str(output_dir / "mtd_ext")}

    def fake_main_report(**kwargs):
        received["main_output_dir"] = kwargs["output_dir"]
        return {"ok": True}

    monkeypatch.setattr(report_cli, "_build_extension_report", fake_extension_report)
    monkeypatch.setattr(report_cli, "build_report_from_run_dir", fake_main_report)

    result = build_report_from_args(
        _report_args(tmp_path, run_dir=str(run_dir), extensions=True)
    )

    assert received["extension_output_dir"] == run_dir / "reports"
    assert received["main_output_dir"] == run_dir / "reports"
    assert result["mtd_extensions"]["output_dir"] == str(run_dir / "reports/mtd_ext")


def test_report_cli_explains_how_to_handle_missing_legacy_inputs(tmp_path, capsys):
    missing_history = tmp_path / "live_stage_history.jsonl"

    with pytest.raises(SystemExit) as exc_info:
        main(["build-report", "--eval-stage-history", str(missing_history)])

    assert exc_info.value.code == 2
    stderr = capsys.readouterr().err
    assert "Report input file(s) not found" in stderr
    assert "use --run-dir RUN_DIRECTORY" in stderr
    assert "Traceback" not in stderr


def test_latest_run_dir_resolves_most_recent_stage_file(tmp_path):
    outputs = tmp_path / "outputs"
    older = outputs / "runs" / "older"
    newer = outputs / "runs" / "newer"
    for timestamp, run_dir in ((1_000, older), (2_000, newer)):
        raw = run_dir / "raw"
        raw.mkdir(parents=True)
        (run_dir / "manifest.json").write_text("{}", encoding="utf-8")
        history = raw / "live_stage_history.jsonl"
        history.write_text("{}\n", encoding="utf-8")
        history.touch()
        os.utime(history, ns=(timestamp, timestamp))

    assert _resolve_run_dir(Path("latest"), output_root=outputs) == newer
