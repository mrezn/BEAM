from defender.decision.defender_selector import select_non_llm_defender_strategy


def test_no_defense_control_selects_observe_regardless_of_candidate_order() -> None:
    defenders = [
        {
            "id": "D1_quarantine_sen4",
            "action": "quarantine_sensor",
            "target": "sen4",
            "action_payload": {"action": "quarantine_sensor", "target": "sen4"},
        },
        {
            "id": "D0_observe",
            "action": "observe",
            "target": "",
            "action_payload": {"action": "observe"},
        },
    ]

    result = select_non_llm_defender_strategy(
        mode="none",
        live_state={"attack_active": True, "path_stage": 3},
        active_defenders=defenders,
        game_result={
            "defender_utilities": {"D1_quarantine_sen4": 1.0, "D0_observe": 0.0},
            "defender_population": {"D1_quarantine_sen4": 1.0, "D0_observe": 0.0},
        },
    )

    assert result.selection["id"] == "D0_observe"
    assert result.selection["action"] == "observe"
    assert result.executed_decision_source == "no_defense_control"
