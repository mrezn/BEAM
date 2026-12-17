from __future__ import annotations

import base64
import json
from pathlib import Path

from attacker.engine.caldera_dispatch_bridge import (
    CAPABILITY_RESULT_PREFIX,
    CAPABILITY_RESULT_SCHEMA,
    agent_is_trusted,
    caldera_fact_source,
    collect_link_capability_events,
    create_operation_fact_source,
    operation_payload,
    passthrough_env,
    summarize_chain,
    verify_adversary_exists,
    wait_for_link_capability_events,
)


class _FakeSession:
    def __init__(self, payload):
        self.payload = payload

    def request(self, method, path, payload=None, form=None):
        assert method == "GET"
        assert path == "/api/v2/adversaries"
        return {"ok": True, "json": self.payload}


def test_verify_adversary_exists_and_has_abilities():
    result = verify_adversary_exists(_FakeSession([
        {"adversary_id": "abc", "name": "sensor_to_edge", "atomic_ordering": [{"id": "ability-1"}]},
    ]), "abc")
    assert result["exists"] is True
    assert result["has_abilities"] is True


def test_verify_adversary_missing():
    result = verify_adversary_exists(_FakeSession([]), "missing")
    assert result["exists"] is False


def test_only_explicitly_trusted_agents_are_dispatch_ready():
    assert agent_is_trusted({"trusted": True}) is True
    assert agent_is_trusted({"trusted": False}) is False
    assert agent_is_trusted({}) is False


def test_summarize_chain_counts_only_non_cleanup_abilities():
    summary = summarize_chain({
        "chain": [
            {"status": "success", "finish": True, "command": "run"},
            {"status": "success", "finish": True, "cleanup": True, "command": "cleanup"},
        ]
    })
    assert summary["ability_link_count"] == 1
    assert summary["successful_link_count"] == 1


def _evidence_plan():
    return {
        "strategy_id": "A1_sensor_probe_sen4",
        "caldera_adversary_yaml_id": "adv-1",
        "caldera_env": {
            "ATTACK_MAX_SECONDS": "20",
            "RESCAN_MAX_SECONDS": "20",
            "EVIDENCE_RUN_ID": "run-1",
            "EVIDENCE_OPERATION_ID": "dispatch-1",
        },
    }


def test_caldera_fact_source_has_unique_id_and_whitelisted_traits():
    source = caldera_fact_source(_evidence_plan())
    assert source["id"].startswith("llm-mtd-")
    assert source["name"] == source["id"]
    facts = {fact["trait"]: fact["value"] for fact in source["facts"]}
    assert facts["env.evidence_run_id"] == "run-1"
    assert facts["env.attack_max_seconds"] == "20"
    assert facts["env.rescan_max_seconds"] == "20"
    assert source["rules"] == []
    assert source["relationships"] == []


class _FactSourceSession:
    def __init__(self):
        self.calls = []

    def request(self, method, path, payload=None, form=None):
        self.calls.append((method, path, payload))
        if method == "POST" and path == "/api/v2/sources":
            return {"ok": True, "status": 200, "json": dict(payload)}
        if path == "/api/v2/obfuscators":
            return {"ok": True, "json": [{"id": "plain-text", "name": "plain-text"}]}
        if path == "/api/v2/planners":
            return {"ok": True, "json": [{"id": "atomic", "name": "atomic"}]}
        if path == "/api/v2/adversaries":
            return {"ok": True, "json": [{"adversary_id": "adv-1", "name": "test"}]}
        raise AssertionError((method, path, payload))


def test_created_fact_source_is_bound_by_id_not_ignored_top_level_facts():
    session = _FactSourceSession()
    created = create_operation_fact_source(session, _evidence_plan())
    assert created["ok"] is True
    source = created["source"]
    payload = operation_payload(session, _evidence_plan(), "run-group", fact_source=source)
    assert payload["source"] == {"id": source["id"]}
    assert "facts" not in payload
    assert payload["llm_mtd_attack_env"]["EVIDENCE_OPERATION_ID"] == "dispatch-1"


def test_fact_defaults_schedule_only_the_selected_adversary_profile():
    probe = {
        **_evidence_plan(),
        "caldera_adversary": "sensor_to_edge",
        "evidence_context": {"target_id": "edge2_gw"},
        "caldera_env": {
            "ATTACK_SENSOR_ID": "sen4",
            "EVIDENCE_RUN_ID": "run-1",
            "EVIDENCE_OPERATION_ID": "dispatch-1",
        },
    }
    probe_facts = passthrough_env(probe)
    assert "ATTACK_REQUESTS" not in probe_facts
    assert "TARGET_GATEWAYS" not in probe_facts

    abuse = {
        **probe,
        "strategy_id": "A2_sensor_http_abuse_sen4",
        "evidence_context": {"target_id": "edge2_vm_s4"},
    }
    abuse_facts = passthrough_env(abuse)
    assert abuse_facts["ATTACK_REQUESTS"] == "2000"
    assert abuse_facts["ATTACK_MAX_SECONDS"] == "20"
    assert abuse_facts["ATTACK_SENSOR_ID"] == "sen4"
    assert abuse_facts["TARGET_GATEWAYS"] == "http://10.0.2.1:8000/telemetry"

    rescan = {
        **probe,
        "caldera_adversary": "rescan_and_abuse",
        "evidence_context": {"target_id": "edge2_gw"},
    }
    rescan_facts = passthrough_env(rescan)
    assert rescan_facts["RESCAN_MAX_SECONDS"] == "20"
    assert rescan_facts["RESCAN_MAX_PROBES"] == "254"
    assert rescan_facts["RESCAN_SUBNET_PREFIX"] == "10.0.2"
    assert rescan_facts["RESCAN_HOST_START"] == "1"
    assert rescan_facts["RESCAN_MATCH"] == "edge-gateway"
    assert "ATTACK_REQUESTS" not in rescan_facts


def test_sensor_probe_emits_only_complete_v3_capability_evidence():
    ability = (
        Path(__file__).resolve().parents[1]
        / "attacker" / "actions" / "linux" / "sensor_probe.yml"
    ).read_text(encoding="utf-8")
    for required in (
        'schema_version\\\":\\\"llm-mtd-event-v3',
        'evidence_role\\\":\\\"capability_observation',
        'attempt_observed\\\":true',
        'outcome_observed\\\":true',
        'capability_succeeded\\\":${gateway_seen}',
        '#{env.evidence_operation_id}',
    ):
        assert required in ability
    assert '\\"event_type\\":\\"attack_start\\"' not in ability


def test_caldera_shell_commands_have_no_flattened_comments_or_legacy_start_posts():
    actions = Path(__file__).resolve().parents[1] / "attacker" / "actions" / "linux"
    for name in ("sensor_probe.yml", "edge_http_abuse.yml", "subnet_rescan.yml", "cloud_db_probe.yml"):
        ability = (actions / name).read_text(encoding="utf-8")
        assert "\n          #" not in ability
        assert '\\"event_type\\":\\"attack_start\\"' not in ability


class _LinkResultSession:
    api_key = "test-api-key"

    def __init__(self, stdout: str):
        self.stdout = stdout
        self.calls = []

    def request(self, method, path, payload=None, form=None):
        self.calls.append((method, path))
        result = base64.b64encode(json.dumps({
            "stdout": self.stdout,
            "stderr": "",
            "exit_code": "0",
        }).encode()).decode()
        return {"ok": True, "status": 200, "json": {"result": result}}


def _complete_evidence_plan():
    return {
        "strategy_id": "A10_subnet_rescan_edge2",
        "scenario_id": "sen4_edge2_clouddb",
        "evidence_context": {
            "run_id": "run-1",
            "trial_id": "trial-1",
            "episode_id": "episode-1",
            "condition_id": "game_only",
            "stage_id": "1",
            "correlation_id": "corr-1",
            "operation_id": "dispatch-corr-1",
            "capability_id": "A10_subnet_rescan_edge2",
            "target_id": "edge2_gw",
            "observation_phase": "post_defense",
            "identifier_authority": "eval.run_stage",
        },
    }


def test_collect_link_capability_event_binds_identity_to_dispatch_plan():
    marker = {
        "schema_version": CAPABILITY_RESULT_SCHEMA,
        "occurred_at": "2026-10-01T08:33:31Z",
        "capability_succeeded": False,
        "rediscovered": False,
        "rescan_probes_sent": 14,
        "evidence_role": "untrusted-override",
        "operation_id": "untrusted-operation",
    }
    session = _LinkResultSession(
        CAPABILITY_RESULT_PREFIX + json.dumps(marker, separators=(",", ":")) + "\n"
    )
    events = collect_link_capability_events(
        session,
        _complete_evidence_plan(),
        {
            "id": "caldera-op-1",
            "chain": [
                {"id": "link-1", "cleanup": 0},
                {"id": "cleanup-1", "cleanup": 1},
            ],
        },
    )
    assert len(events) == 1
    event = events[0]
    assert event["operation_id"] == "dispatch-corr-1"
    assert event["correlation_id"] == "corr-1"
    assert event["occurred_at"] == "2026-10-01T08:33:31+00:00"
    assert event["provenance"]["authenticated"] is True
    assert event["payload"]["evidence_role"] == "capability_observation"
    assert event["payload"]["capability_succeeded"] is False
    assert event["payload"]["rescan_probes_sent"] == 14
    assert "operation_id" not in event["payload"]
    assert session.calls == [
        (
            "GET",
            "/api/v2/operations/caldera-op-1/links/link-1/result",
        )
    ]


def test_collect_link_capability_event_rejects_unversioned_or_untyped_markers():
    bad_markers = [
        {"capability_succeeded": False},
        {
            "schema_version": CAPABILITY_RESULT_SCHEMA,
            "capability_succeeded": "false",
        },
    ]
    stdout = "\n".join(
        CAPABILITY_RESULT_PREFIX + json.dumps(marker) for marker in bad_markers
    )
    session = _LinkResultSession(stdout)
    assert collect_link_capability_events(
        session,
        _complete_evidence_plan(),
        {"id": "caldera-op-1", "chain": [{"id": "link-1", "cleanup": 0}]},
    ) == []


class _DelayedLinkResultSession(_LinkResultSession):
    def __init__(self, stdout: str):
        super().__init__(stdout)
        self.attempts = 0

    def request(self, method, path, payload=None, form=None):
        self.attempts += 1
        if self.attempts == 1:
            return {"ok": True, "status": 200, "json": {}}
        return super().request(method, path, payload=payload, form=form)


def test_terminal_link_result_is_retried_until_marker_is_available():
    marker = {
        "schema_version": CAPABILITY_RESULT_SCHEMA,
        "capability_succeeded": False,
        "rediscovered": False,
    }
    session = _DelayedLinkResultSession(
        CAPABILITY_RESULT_PREFIX + json.dumps(marker)
    )
    events = wait_for_link_capability_events(
        session,
        _complete_evidence_plan(),
        {"id": "caldera-op-1", "chain": [{"id": "link-1", "cleanup": 0}]},
        interval_seconds=0.001,
        max_seconds=0.2,
    )
    assert session.attempts == 2
    assert len(events) == 1
    assert events[0]["payload"]["capability_succeeded"] is False


def test_all_capability_abilities_emit_versioned_control_channel_marker():
    actions = Path(__file__).resolve().parents[1] / "attacker" / "actions" / "linux"
    for name in (
        "sensor_probe.yml",
        "edge_http_abuse.yml",
        "subnet_rescan.yml",
        "cloud_db_probe.yml",
    ):
        ability = (actions / name).read_text(encoding="utf-8")
        assert CAPABILITY_RESULT_PREFIX in ability
        assert CAPABILITY_RESULT_SCHEMA in ability


def test_subnet_rescan_matches_gateway_identity_and_excludes_attacker_ips():
    ability = (
        Path(__file__).resolve().parents[1]
        / "attacker" / "actions" / "linux" / "subnet_rescan.yml"
    ).read_text(encoding="utf-8")
    assert "RESCAN_MATCH=edge-gateway" in ability
    assert 'own_ips="$(ip -o -4 addr show' in ability
    assert '*" ${candidate} "*) host=$((host + 1)); continue' in ability
