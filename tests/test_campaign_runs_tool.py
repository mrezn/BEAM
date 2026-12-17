import json
from pathlib import Path

from tools.campaign_runs import main, summarize


def _row(trial, step, start, end):
    return {"experimental_identity": {"trial_id": trial, "condition_id": trial.split("-")[-1], "episode_id": f"ep-{trial}"},
            "trial_id": trial, "recorded_at": end, "timing": {"stage_started_at": start}, "journal": {"episode_step": step}}


def _make_run(tmp_path: Path) -> Path:
    run = tmp_path / "runs" / "r1"
    (run / "raw").mkdir(parents=True)
    (run / "logs").mkdir()
    trials = ["s-seed1-a", "s-seed1-b", "s-seed1-c"]
    (run / "schedule.json").write_text(json.dumps({"rows": [
        {"trial_id": t, "stage_index": i, "condition_id": "x", "episode_id": "e", "scenario_id": "s", "seed": 1}
        for t in trials for i in (1, 2, 3)]}))
    rows = [
        _row("s-seed1-a", 1, "2026-11-25T10:00:00Z", "2026-11-25T10:01:15Z"),
        _row("s-seed1-a", 2, "2026-11-25T10:01:20Z", "2026-11-25T10:02:35Z"),
        _row("s-seed1-a", 3, "2026-11-25T10:02:40Z", "2026-11-25T10:03:55Z"),
        _row("s-seed1-b", 1, "2026-11-25T11:00:00Z", "2026-11-25T11:01:15Z"),
        _row("s-seed1-b", 2, "2026-11-25T11:01:20Z", "2026-11-25T11:02:35Z"),
        # c overlaps a in time -> written by a second process
        _row("s-seed1-c", 1, "2026-11-25T10:01:00Z", "2026-11-25T10:02:10Z"),
    ]
    (run / "raw" / "live_stage_history.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    (run / "raw" / "benign_request_ledger.jsonl").write_text(
        json.dumps({"trial_id": "s-seed1-b", "request_id": 1}) + "\n" + json.dumps({"trial_id": "s-seed1-a", "request_id": 2}) + "\n")
    for name in ("stage-s-seed1-b-1.log", "workload-s-seed1-b-2.log", "reset-s-seed1-b.log", "stage-s-seed1-a-1.log"):
        (run / "logs" / name).write_text("x")
    return run


def test_status_detects_partial_and_overlap(tmp_path):
    run = _make_run(tmp_path)
    s = summarize(run)
    assert s["stages_done"] == 6
    assert s["complete_trials"] == ["s-seed1-a"]
    assert s["partial_trials"] == ["s-seed1-b", "s-seed1-c"]
    assert set(s["self_overlap_trials"]) == {"s-seed1-a", "s-seed1-c"}
    assert main(["status", "--runs-root", str(run.parent)]) == 0


def test_prune_incomplete_rewrites_raw_and_moves_logs(tmp_path):
    run = _make_run(tmp_path)
    assert main(["prune", "--run-dir", str(run), "--drop-incomplete", "--dry-run"]) == 0
    assert len((run / "raw" / "live_stage_history.jsonl").read_text().splitlines()) == 6
    assert main(["prune", "--run-dir", str(run), "--drop-incomplete"]) == 0
    history = [json.loads(l) for l in (run / "raw" / "live_stage_history.jsonl").read_text().splitlines()]
    assert {r["trial_id"] for r in history} == {"s-seed1-a"}
    ledger = [json.loads(l) for l in (run / "raw" / "benign_request_ledger.jsonl").read_text().splitlines()]
    assert [r["trial_id"] for r in ledger] == ["s-seed1-a"]
    assert (run / "logs" / "stage-s-seed1-a-1.log").exists()
    assert not (run / "logs" / "stage-s-seed1-b-1.log").exists()
    assert list(run.glob("raw.bak-*/live_stage_history.jsonl"))


def test_prune_window(tmp_path):
    run = _make_run(tmp_path)
    assert main(["prune", "--run-dir", str(run), "--drop-window", "2026-11-25T10:59:00Z"]) == 0
    history = [json.loads(l) for l in (run / "raw" / "live_stage_history.jsonl").read_text().splitlines()]
    assert {r["trial_id"] for r in history} == {"s-seed1-a", "s-seed1-c"}


def test_dispatch_failures_detected_and_pruned(tmp_path):
    run = _make_run(tmp_path)
    path = run / "raw" / "live_stage_history.jsonl"
    rows = [json.loads(l) for l in path.read_text().splitlines()]
    rows[0]["attacker_execution"] = {"error": "no alive trusted Caldera agent matched the requested target hosts"}
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    s = summarize(run)
    assert [t for _, t in s["dispatch_failures"]] == ["s-seed1-a"]
    assert main(["prune", "--run-dir", str(run), "--drop-dispatch-failures"]) == 0
    assert "s-seed1-a" not in path.read_text()


def test_caldera_ensure_trusted_without_key(monkeypatch):
    from tools.caldera_agents import main as agents_main
    monkeypatch.delenv("CALDERA_API_KEY", raising=False)
    assert agents_main(["ensure-trusted"]) == 2


def test_dispatch_explainer(tmp_path, capsys):
    run = _make_run(tmp_path)
    path = run / "raw" / "live_stage_history.jsonl"
    rows = [json.loads(l) for l in path.read_text().splitlines()]
    rows[0]["journal"]["executed_action"] = "isolate"
    rows[1]["attacker_execution"] = {"error": "no alive trusted Caldera agent matched the requested target hosts"}
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    assert main(["dispatch", "--run-dir", str(run)]) == 0
    out = capsys.readouterr().out
    assert "isolate ->" in out and "later-step failures (likely defense cut the C2 channel): 1" in out
