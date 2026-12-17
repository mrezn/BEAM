import json

from tools.jsonl_to_logs_txt import convert, resolve_paths


def test_jsonl_converter_writes_readable_stage_line(tmp_path):
    source = tmp_path / "stages.jsonl"
    output = tmp_path / "logs.txt"
    source.write_text(json.dumps({"stage_id": 3, "scenario_id": "s", "attacker_strategy_id": "A1", "defender_strategy_id": "D0"}) + "\n", encoding="utf-8")
    count, resolved_source, resolved_output = convert(source, output)
    assert count == 1
    assert (resolved_source, resolved_output) == (source, output)
    assert "stage=3" in output.read_text(encoding="utf-8")


def test_converter_resolves_isolated_run_defaults(tmp_path):
    run_dir = tmp_path / "outputs" / "runs" / "run-a"
    raw_dir = run_dir / "raw"
    raw_dir.mkdir(parents=True)
    (run_dir / "manifest.json").write_text("{}", encoding="utf-8")

    source, output = resolve_paths(None, None, run_dir)

    assert source == raw_dir / "stage_summaries.jsonl"
    assert output == run_dir / "logs.txt"
