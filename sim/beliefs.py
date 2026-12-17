"""Attack-class belief sources for the simulator, plus the LLM cache.

* keyword     - fixed rule set (defender.decision.belief.keyword_belief)
* classifier  - multinomial naive Bayes trained on the in-distribution alert
                formats (suricata, syslog); never sees the held-out format
* placebo     - random Dirichlet belief (rules out "any belief helps")
* oracle      - true class (diagnostic upper bound)
* llm         - Claude (or another provider) through infer_attack_belief(),
                the same prompt used on the live testbed
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import re
import threading
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Callable

from defender.decision.action_semantics import HYPOTHESIS_CLASSES
from defender.decision.belief import keyword_belief, normalize_belief, oracle_belief
from defender.decision.evidence import build_defender_evidence

_TOKEN = re.compile(r"[a-z][a-z_\-/\.]+")


def tokens(evidence: dict[str, Any]) -> list[str]:
    text = " ".join([str(x) for x in evidence.get("alerts") or []] + [str(x) for x in evidence.get("ops_notes") or []]).lower()
    return _TOKEN.findall(text)


class NaiveBayesBelief:
    """Multinomial NB over alert tokens, trained on in-distribution formats only."""

    def __init__(self, styles: tuple[str, ...] = ("suricata", "syslog"), samples_per_class: int = 400, seed: int = 2026):
        self.counts: dict[str, Counter] = defaultdict(Counter)
        self.totals: Counter = Counter()
        self.prior: Counter = Counter()
        rng = random.Random(seed)
        vocab: set[str] = set()
        strategies = {
            "recon": {"attack_class": "recon", "entry_node": "sen4", "target_asset": "edge2_gw", "path": ["sen4", "edge2_gw"]},
            "traffic_pressure": {"attack_class": "traffic_pressure", "entry_node": "sen4", "target_asset": "edge2_vm_s4", "path": ["sen4", "edge2_gw", "edge2_vm_s4"]},
            "exploit": {"attack_class": "exploit", "entry_node": "sen4", "target_asset": "edge2_vm_s4", "path": ["sen4", "edge2_gw", "edge2_vm_s4"]},
            "pivot": {"attack_class": "pivot", "entry_node": "edge2_vm_s4", "target_asset": "cloud_db", "path": ["edge2_vm_s4", "cloud_db"]},
        }
        for label in HYPOTHESIS_CLASSES:
            for index in range(samples_per_class):
                style = styles[index % len(styles)]
                bundle = build_defender_evidence(
                    live_state={}, attacker_strategy=strategies.get(label), attacker_dispatched=label != "benign",
                    seed=rng.random(), stage_index=index, config={"style": style, "detection_rate": 1.0, "confusion_rate": 0.0},
                )
                words = tokens(bundle["evidence"])
                self.counts[label].update(words)
                self.totals[label] += len(words)
                self.prior[label] += 1
                vocab.update(words)
        self.vocab_size = max(len(vocab), 1)
        self.n = sum(self.prior.values())

    def __call__(self, evidence: dict[str, Any]) -> dict[str, float]:
        words = tokens(evidence)
        logp: dict[str, float] = {}
        for label in HYPOTHESIS_CLASSES:
            value = math.log((self.prior[label] + 1) / (self.n + len(HYPOTHESIS_CLASSES)))
            denominator = self.totals[label] + self.vocab_size
            for word in words:
                value += math.log((self.counts[label][word] + 1) / denominator)
            logp[label] = value
        peak = max(logp.values())
        return normalize_belief({label: math.exp(value - peak) for label, value in logp.items()})


def placebo_belief(rng: random.Random) -> dict[str, float]:
    draws = {label: rng.gammavariate(1.0, 1.0) for label in HYPOTHESIS_CLASSES}
    return normalize_belief(draws)


def evidence_skeleton(evidence: dict[str, Any]) -> str:
    """Evidence with numbers masked: identical alert patterns share an LLM verdict."""
    masked = {
        "alerts": sorted(re.sub(r"\d+", "#", str(x)) for x in evidence.get("alerts") or []),
        "ops_notes": sorted(re.sub(r"\d+", "#", str(x)) for x in evidence.get("ops_notes") or []),
        "cti": sorted(str((x or {}).get("id")) for x in evidence.get("cti_advisories") or []),
        "format": evidence.get("alert_format"),
    }
    return json.dumps(masked, sort_keys=True)


class LLMCache:
    """Append-only JSONL cache shared by all runs of a model."""

    def __init__(self, path: str | Path | None, enabled: bool = True):
        self.path = Path(path) if path else None
        self.enabled = enabled and self.path is not None
        self.store: dict[str, Any] = {}
        self.hits = 0
        self.misses = 0
        self._lock = threading.Lock()
        if self.enabled and self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                try:
                    row = json.loads(line)
                    self.store[row["key"]] = row["value"]
                except (json.JSONDecodeError, KeyError):
                    continue

    @staticmethod
    def make_key(*parts: Any) -> str:
        return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode("utf-8")).hexdigest()

    def get_or_compute(self, key: str, compute: Callable[[], Any]) -> tuple[Any, bool]:
        if self.enabled and key in self.store:
            self.hits += 1
            return self.store[key], True
        value = compute()
        self.misses += 1
        if self.enabled and value is not None:
            with self._lock:
                self.store[key] = value
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps({"key": key, "value": value}, sort_keys=True, default=str) + "\n")
        return value, False


__all__ = [
    "NaiveBayesBelief", "LLMCache", "evidence_skeleton", "keyword_belief", "oracle_belief", "placebo_belief", "tokens",
]
