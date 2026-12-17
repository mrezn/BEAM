"""Adaptive attacker policy that is independent of the defender's game.

In the original runner the executed attacker was the argmax share of the same
evolutionary step whose utilities ranked the defenses, so the "Game" baseline
effectively knew the attacker.  This policy decides from the attacker's own
playbook, a seeded RNG and what the attacker itself observed in the previous
step of the episode (was its last capability blocked?).
"""

from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PLAYBOOK_PATH = PROJECT_ROOT / "attacker" / "scenarios" / "adaptive_playbooks.json"


def load_playbooks(path: str | Path | None = None) -> dict[str, Any]:
    try:
        return json.loads(Path(path or DEFAULT_PLAYBOOK_PATH).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _rng(seed: Any, episode_id: str, step: int) -> random.Random:
    digest = hashlib.sha256(f"attacker|{seed}|{episode_id}|{step}".encode("utf-8")).hexdigest()
    return random.Random(int(digest[:16], 16))


def _weighted_choice(rng: random.Random, weights: dict[str, float]) -> str:
    items = [(key, max(float(value), 0.0)) for key, value in weights.items()]
    total = sum(weight for _, weight in items)
    if total <= 0:
        return items[0][0] if items else ""
    draw = rng.random() * total
    for key, weight in items:
        draw -= weight
        if draw <= 0:
            return key
    return items[-1][0]


def select_playbook_attacker(
    *,
    scenario_id: str,
    eligible_attackers: list[dict[str, Any]],
    episode_step: int,
    previous_attacker_id: str,
    previous_outcome: str,
    seed: Any,
    episode_id: str,
    playbooks: dict[str, Any] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Return ``(attacker_strategy_or_None, decision_record)``.

    ``previous_outcome`` is the attacker's own observation of its last attempt:
    ``verified_capability_loss`` (blocked), ``continuing_attack`` (worked) or
    anything else (unknown).
    """
    book_root = playbooks if playbooks is not None else load_playbooks()
    book = (book_root.get("playbooks") or {}).get(scenario_id) or {}
    by_id = {str(item.get("id") or ""): item for item in eligible_attackers}
    rng = _rng(seed, episode_id, episode_step)
    record: dict[str, Any] = {
        "policy": "playbook",
        "episode_step": episode_step,
        "previous_attacker_id": previous_attacker_id,
        "previous_outcome": previous_outcome,
        "eligible_attacker_ids": sorted(by_id),
    }
    if not by_id:
        record.update(intended="", chosen="", reason="no_eligible_attacker")
        return None, record

    if episode_step <= 1 or not previous_attacker_id:
        intended = _weighted_choice(rng, dict(book.get("opening") or {}))
        reason = "opening"
    elif previous_outcome == "verified_capability_loss":
        intended = str((book.get("on_blocked") or {}).get(previous_attacker_id) or "")
        reason = "switch_after_block"
    else:
        persist = rng.random() < float(book_root.get("persist_probability", 0.35))
        if persist:
            intended, reason = previous_attacker_id, "persist"
        else:
            intended = str((book.get("on_success") or {}).get(previous_attacker_id) or previous_attacker_id)
            reason = "escalate"

    chosen = intended if intended in by_id else ""
    if not chosen:
        for candidate in list(book.get("fallback_order") or []):
            if candidate in by_id and candidate != previous_attacker_id:
                chosen, reason = candidate, f"{reason}_fallback_ineligible"
                break
    if not chosen:
        chosen, reason = sorted(by_id)[0], f"{reason}_fallback_first_eligible"
    record.update(intended=intended, chosen=chosen, reason=reason)
    return by_id[chosen], record
