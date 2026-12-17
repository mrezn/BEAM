"""Tier A simulator, playbook attacker, statistics and the journal report."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from attacker.scenarios.playbook import select_playbook_attacker
from eval.reports.journal_stats import holm, mcnemar_exact, wilcoxon_signed_rank
from sim.beliefs import LLMCache, NaiveBayesBelief
from sim.simulate import SimSettings, Simulator

FAKE = r'''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if args[:2] == ["auth", "status"]:
    print(json.dumps({"authMethod": "oauth_token"})); sys.exit(0)
text = sys.stdin.read().lower()
schema = json.loads(args[args.index("--json-schema") + 1]) if "--json-schema" in args else {}
props = schema.get("properties", {})
h = {"benign": 0.1, "recon": 0.1, "traffic_pressure": 0.1, "exploit": 0.1, "pivot": 0.1}
h["recon" if "scan" in text else "traffic_pressure" if "req/s" in text else "exploit" if "jndi" in text else "benign"] = 0.6
if "selected_defender_strategy_id" in props:
    ids = props["selected_defender_strategy_id"]["enum"]
    out = {"attack_hypothesis": h, "evidence_cited": [], "selected_defender_strategy_id": ids[0], "ranked_candidates": [],
           "reasoning_summary": "", "decision_mode": "uncertainty_limited", "urgency_level": "low", "confidence": 0.5}
    if "baseline_alignment" in props:
        out.update(baseline_alignment="followed", override_reason="")
elif "promote" in props:
    out = {"promote": props["promote"]["enum"][0], "demote": "none", "reasoning_summary": ""}
else:
    out = {"attack_hypothesis": h, "evidence_cited": [], "reasoning_summary": ""}
print(json.dumps({"is_error": False, "structured_output": out, "modelUsage": {"fake": {}}}))
'''


@pytest.fixture()
def fake_cli(tmp_path, monkeypatch):
    path = tmp_path / "claude"
    path.write_text(FAKE)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
    return str(path)


def test_simulator_is_deterministic_and_records_old_paper_metrics():
    settings = SimSettings(episodes=25)
    first = Simulator(settings).run("game_only", "A1", 3)
    second = Simulator(settings).run("game_only", "A1", 3)
    assert first == second and len(first) == 25
    for key in ("SAL", "SAP", "U_A", "U_D", "AC", "DC", "DC_ASSC", "DC_NC", "DC_AIC", "xi_total", "EA_mean",
                "active_size", "pool_size", "q_GD1", "p_GA1", "s_P1"):
        assert key in first[0]


def test_belief_conditions_and_oracle_accuracy():
    sim = Simulator(SimSettings(episodes=20), classifier=NaiveBayesBelief(samples_per_class=40))
    oracle = sim.run("game_oracle_belief", "A2", 1)
    assert all(row["belief_correct"] for row in oracle)
    assert sim.run("game_classifier_belief", "A2", 1)[0]["belief_top"]


def test_llm_conditions_use_cache(fake_cli, tmp_path):
    settings = SimSettings(episodes=15, llm={"provider": "claude_cli", "model_name": "haiku", "cli_path": fake_cli},
                           llm_cache_path=str(tmp_path / "cache.jsonl"))
    sim = Simulator(settings)
    rows = sim.run("game_llm_belief", "A1", 1)
    calls = sim.llm_calls
    assert calls > 0 and all(row["llm_ok"] for row in rows)
    again = Simulator(settings)
    again.run("game_llm_belief", "A1", 1)
    assert again.llm_calls == 0 and again.cache.hits >= len(rows) - 1
    assert Simulator(settings).run("game_llm_belief_pool", "A1", 1)


def test_cache_roundtrip(tmp_path):
    cache = LLMCache(tmp_path / "c.jsonl")
    value, hit = cache.get_or_compute("k", lambda: {"a": 1})
    assert value == {"a": 1} and not hit
    assert LLMCache(tmp_path / "c.jsonl").get_or_compute("k", lambda: None) == ({"a": 1}, True)


def test_playbook_switches_after_block_and_never_uses_game():
    eligible = [{"id": "A10_subnet_rescan_edge2"}, {"id": "A2_sensor_http_abuse_sen4"}]
    chosen, record = select_playbook_attacker(
        scenario_id="sen4_edge2_clouddb", eligible_attackers=eligible, episode_step=2,
        previous_attacker_id="A10_subnet_rescan_edge2", previous_outcome="verified_capability_loss",
        seed=1, episode_id="e")
    assert chosen["id"] == "A2_sensor_http_abuse_sen4" and record["reason"] == "switch_after_block"
    none, record = select_playbook_attacker(scenario_id="sen4_edge2_clouddb", eligible_attackers=[], episode_step=1,
                                            previous_attacker_id="", previous_outcome="", seed=1, episode_id="e")
    assert none is None and record["reason"] == "no_eligible_attacker"


def test_statistics_helpers():
    assert mcnemar_exact(0, 0) == 1.0
    assert mcnemar_exact(1, 9) == pytest.approx(0.021484375)
    _, p = wilcoxon_signed_rank([1, 2, 3, 4, 5, -1, 2, 3])
    assert p == pytest.approx(0.0245, abs=1e-3)
    assert holm({"a": 0.01, "b": 0.04, "c": 0.03}) == {"a": 0.03, "c": 0.06, "b": 0.06}


def test_simulation_report_builds_tables(tmp_path):
    from sim.run import main as run_main
    from eval.reports.journal_report import simulation_report

    run_main(["main", "--out", str(tmp_path), "--episodes", "12", "--seeds", "2", "--classes", "A1", "--no-llm"])
    summary = simulation_report(tmp_path, tmp_path / "report")
    assert (tmp_path / "report" / "tables" / "sim_main_comparison.tex").exists()
    assert "game_only" in summary["main"]
