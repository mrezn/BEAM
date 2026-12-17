"""Attack-class beliefs: keyword baseline, oracle, and LLM-hypothesis parsing."""

from __future__ import annotations

import json
import re
from typing import Any

from .action_semantics import HYPOTHESIS_CLASSES

#: Vocabulary fixed from the ``suricata`` and ``syslog`` alert formats.  It is
#: deliberately a reasonable deployed rule set, not a strawman; the held-out
#: ``zeek_json`` format tests whether a fixed rule set transfers.
KEYWORDS: dict[str, tuple[str, ...]] = {
    "recon": ("scan", "sweep", "ping", "who-has", "probe", "distinct destinations", "sequential addresses", "stale-address"),
    "traffic_pressure": ("flood", "req/s", "excessive", "queue depth", "429", "backlog", "rate"),
    "exploit": ("exploit", "rce", "jndi", "traversal", "cve-", "/admin", "securityexception", "auth failure"),
    "pivot": ("ssh session", "east-west", "new internal route", "lateral", "not seen in baseline"),
    "benign": ("change ticket", "maintenance", "firmware", "backup job", "expected", "scheduled"),
}


def normalize_belief(raw: Any, classes: tuple[str, ...] = HYPOTHESIS_CLASSES, floor: float = 0.0) -> dict[str, float]:
    values: dict[str, float] = {}
    if isinstance(raw, dict):
        for key, value in raw.items():
            name = str(key).strip().lower().replace(" ", "_")
            name = {"pressure": "traffic_pressure", "dos": "traffic_pressure", "flood": "traffic_pressure",
                    "reconnaissance": "recon", "exploitation": "exploit", "lateral": "pivot",
                    "none": "benign", "no_attack": "benign"}.get(name, name)
            if name in classes:
                try:
                    values[name] = values.get(name, 0.0) + max(float(value), 0.0)
                except (TypeError, ValueError):
                    continue
    total = sum(values.values())
    if total <= 0:
        return {name: 1.0 / len(classes) for name in classes}
    belief = {name: values.get(name, 0.0) / total for name in classes}
    if floor > 0:
        belief = {name: floor + (1 - floor * len(classes)) * value for name, value in belief.items()}
    return belief


def uniform_belief(classes: tuple[str, ...] = HYPOTHESIS_CLASSES) -> dict[str, float]:
    return {name: 1.0 / len(classes) for name in classes}


def oracle_belief(truth: str, classes: tuple[str, ...] = HYPOTHESIS_CLASSES, confidence: float = 0.96) -> dict[str, float]:
    rest = (1.0 - confidence) / max(len(classes) - 1, 1)
    return {name: (confidence if name == truth else rest) for name in classes}


def keyword_belief(evidence: dict[str, Any], classes: tuple[str, ...] = HYPOTHESIS_CLASSES) -> dict[str, float]:
    text = " ".join(
        [str(item) for item in evidence.get("alerts") or []]
        + [str(item) for item in evidence.get("ops_notes") or []]
    ).lower()
    scores = {name: 0.5 for name in classes}  # Laplace-style prior
    for name, words in KEYWORDS.items():
        if name in scores:
            scores[name] += sum(text.count(word) for word in words)
    return normalize_belief(scores, classes)


def belief_top(belief: dict[str, float]) -> str:
    return max(belief.items(), key=lambda item: (item[1], item[0]))[0] if belief else ""


def parse_hypothesis(payload: dict[str, Any]) -> dict[str, float]:
    hypothesis = payload.get("attack_hypothesis")
    if isinstance(hypothesis, str):
        try:
            hypothesis = json.loads(hypothesis)
        except json.JSONDecodeError:
            hypothesis = {hypothesis: 1.0}
    if isinstance(hypothesis, list):
        merged: dict[str, float] = {}
        for item in hypothesis:
            if isinstance(item, dict):
                name = item.get("class") or item.get("attack_class") or item.get("name")
                merged[str(name)] = float(item.get("probability", item.get("p", 0.0)) or 0.0)
        hypothesis = merged
    return normalize_belief(hypothesis if isinstance(hypothesis, dict) else {})


def hypothesis_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {name: {"type": "number", "minimum": 0, "maximum": 1} for name in HYPOTHESIS_CLASSES},
        "required": list(HYPOTHESIS_CLASSES),
        "additionalProperties": False,
    }


def belief_schema() -> dict[str, Any]:
    """JSON schema for the R0 (attack-hypothesis only) call."""
    return {
        "type": "object",
        "properties": {
            "attack_hypothesis": hypothesis_schema(),
            "evidence_cited": {"type": "array", "items": {"type": "string"}, "maxItems": 6},
            "reasoning_summary": {"type": "string"},
        },
        "required": ["attack_hypothesis", "evidence_cited", "reasoning_summary"],
        "additionalProperties": False,
    }


_TOKEN = re.compile(r"[a-z0-9_]+")
