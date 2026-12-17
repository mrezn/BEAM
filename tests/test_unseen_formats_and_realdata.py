import csv
import json

import pytest

from defender.decision.belief import keyword_belief
from defender.decision.evidence import HELDOUT_STYLES, TEMPLATES, build_defender_evidence
from tools.realdata_belief_eval import _norm_label, main as realdata_main

STRATEGIES = {
    "recon": {"attack_class": "recon", "entry_node": "sen4", "target_asset": "edge2_gw"},
    "traffic_pressure": {"attack_class": "traffic_pressure", "entry_node": "sen4", "target_asset": "edge2_vm_s4"},
    "exploit": {"attack_class": "exploit", "entry_node": "sen4", "target_asset": "edge2_vm_s4"},
    "pivot": {"attack_class": "pivot", "entry_node": "edge2_vm_s4", "target_asset": "cloud_db"},
}


@pytest.mark.parametrize("style", HELDOUT_STYLES)
def test_every_heldout_style_renders_every_class(style):
    for klass, strategy in list(STRATEGIES.items()) + [("benign", None)]:
        assert TEMPLATES[klass][style]
        bundle = build_defender_evidence(live_state={}, attacker_strategy=strategy, attacker_dispatched=strategy is not None,
                                         seed=3, stage_index=1, config={"style": style, "detection_rate": 1.0,
                                                                         "confusion_rate": 0.0, "decoy_rate": 0.0,
                                                                         "false_alert_rate": 0.0})
        evidence = bundle["evidence"]
        assert evidence["alert_format"] == style and evidence["alerts"]
        text = json.dumps(evidence).lower()
        for label in ("traffic_pressure", "attack_class", "ground_truth"):
            assert label not in text                      # never leak the class label
        if style.endswith("json"):
            for line in evidence["alerts"]:
                json.loads(line)                           # JSON formats are valid JSON
        keyword_belief(evidence)                           # baselines run on every format


def test_cic_label_normalisation():
    assert _norm_label("Web Attack \x96 Brute Force") == "Web Attack Brute Force"
    assert _norm_label(" BENIGN ") == "BENIGN"


def test_realdata_tool_end_to_end(tmp_path):
    data = tmp_path / "cic"
    data.mkdir()
    header = [" Destination Port", " Flow Duration", " Total Fwd Packets", " Total Backward Packets",
              "Total Length of Fwd Packets", " Total Length of Bwd Packets", " Flow Packets/s", " SYN Flag Count", " Label"]
    labels = ["BENIGN", "PortScan", "DDoS", "SSH-Patator", "Infiltration", "Bot"]
    with (data / "day.csv").open("w", newline="", encoding="latin-1") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        for i in range(240):
            writer.writerow([80, 1000 * i, 3, 2, 120, 80, 50.0, 1, labels[i % len(labels)]])
    out = tmp_path / "out"
    assert realdata_main(["--data-dir", str(data), "--out", str(out), "--sources", "keyword", "classifier",
                          "--per-class", "4", "--flows-per-window", "3"]) == 0
    with (out / "summary.csv").open() as handle:
        summary = {row["source"]: row for row in csv.DictReader(handle)}
    assert {"none", "oracle", "keyword", "classifier"} <= set(summary)
    assert float(summary["oracle"]["accuracy"]) == 1.0
    assert float(summary["oracle"]["decision_loss"]) <= float(summary["none"]["decision_loss"]) + 1e-9
    assert (out / "windows.jsonl").exists() and (out / "confusion_keyword.csv").exists()
