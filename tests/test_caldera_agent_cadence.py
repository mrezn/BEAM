from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_agent_deployment_sets_low_latency_control_channel_cadence() -> None:
    script = (ROOT / "scripts" / "deploy_agents.sh").read_text(encoding="utf-8")

    assert 'CALDERA_AGENT_SLEEP_MIN_SECONDS:-1' in script
    assert 'CALDERA_AGENT_SLEEP_MAX_SECONDS:-2' in script
    assert '\\\"sleep_min\\\":${AGENT_SLEEP_MIN}' in script
    assert '\\\"sleep_max\\\":${AGENT_SLEEP_MAX}' in script


def test_stack_health_rejects_agents_with_slow_result_delivery() -> None:
    script = (ROOT / "scripts" / "check_stack_health.sh").read_text(encoding="utf-8")

    assert 'CALDERA_AGENT_MAX_SLEEP_SECONDS:-5' in script
    assert 'int(agent.get("sleep_max") or 999999) > max_sleep' in script
