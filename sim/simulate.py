"""Episode loop of the analytical LLM-MTD simulator (Tier A).

One *run* = (condition, attacker class, seed).  Each episode:

1. the true attacker (own replicator population, class parameters A1-A4,
   regime switches, a novel exploit late in the run) picks a strategy or the
   episode is benign;
2. the defender receives evidence from the same emulated feed as the testbed;
3. a belief source (none / keyword / classifier / placebo / LLM / oracle)
   produces an attack-class belief; the evolutionary game (game_model) ranks
   the active defenses under that belief; LLM-selector conditions instead ask
   the LLM to choose with the testbed prompt;
4. the outcome is sampled with game_model.success_probability and the
   old-paper metrics (SAL, SAP, U_A, U_D, AC, DC = ASSC+NC+AIC, xi) recorded;
5. populations update (replicator), the active/pool library is managed
   (greedy model-based promotion, or LLM promotion in the *_pool condition).
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import time
from dataclasses import dataclass, field
from typing import Any

from defender.decision.action_semantics import HYPOTHESIS_CLASSES, describe_action
from defender.decision.belief import belief_top, keyword_belief, normalize_belief, oracle_belief
from defender.decision.defender_selector import (
    CLAUDE_PROVIDERS,
    infer_attack_belief,
    select_defender_strategy,
)
from defender.decision.evidence import build_defender_evidence
from defender.decision.llm_client import LLMClient
from game import game_model as gm

from .beliefs import LLMCache, NaiveBayesBelief, evidence_skeleton, placebo_belief
from .library import ATTACKER_CLASSES, INITIAL_ACTIVE, attacker_library, defender_library
from .topology import lateral_spread

CONDITIONS = (
    "no_defense",
    "rule",
    "game_only",
    "game_keyword_belief",
    "game_classifier_belief",
    "game_placebo_belief",
    "bandit",
    "llm_only",
    "game_plus_llm",
    "game_llm_belief",
    "game_llm_belief_pool",
    "game_oracle_belief",
)
LLM_CONDITIONS = {"llm_only", "game_plus_llm", "game_llm_belief", "game_llm_belief_pool"}
BELIEF_CONDITIONS = {
    "game_keyword_belief": "keyword",
    "game_classifier_belief": "classifier",
    "game_placebo_belief": "placebo",
    "game_llm_belief": "llm",
    "game_llm_belief_pool": "llm",
    "game_oracle_belief": "oracle",
}

GAME_PARAMETERS = {
    "eta_attacker": 0.18, "eta_defender": 0.25, "omega_ac": 0.65, "omega_gp": 0.25, "omega_dc": 0.40,
    "omega_r": 0.25, "regulatory_beta": 0.18, "population_floor": 0.01, "omega_mission": 0.06,
    "mission_compromised_discount": 0.5,
    "mitigation_profile": "calibrated_v2",
}


@dataclass
class SimSettings:
    episodes: int = 200
    benign_rate: float = 0.12
    regime_switches: tuple[float, ...] = (0.33, 0.66)
    regime_classes: tuple[str, ...] = ("traffic_pressure", "exploit")
    novel_at: float = 0.8
    cti_lead_episodes: int = 5
    evidence_styles: tuple[str, ...] = ("suricata", "syslog")
    detection_rate: float = 0.9
    confusion_rate: float = 0.1
    decoy_rate: float = 0.25
    false_alert_rate: float = 0.1
    belief_weight: float = 1.0
    promote_every: int = 6
    max_active: int = 5
    demote_q_min: float = 0.05
    dc_max: float = 0.9
    llm: dict[str, Any] = field(default_factory=lambda: {"provider": "claude_cli", "model_name": "sonnet", "effort": "low", "timeout_seconds": 90})
    llm_cache_path: str | None = None
    llm_cache_enabled: bool = True
    max_llm_calls: int = 100000
    game_parameters: dict[str, Any] = field(default_factory=lambda: dict(GAME_PARAMETERS))


def _rng(*parts: Any) -> random.Random:
    digest = hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()
    return random.Random(int(digest[:16], 16))


def _normalize(values: dict[str, float], floor: float = 0.0) -> dict[str, float]:
    return gm.apply_population_floor({k: max(v, 0.0) for k, v in values.items()}, floor) if values else {}


def _sample(rng: random.Random, dist: dict[str, float]) -> str:
    draw, running = rng.random(), 0.0
    items = sorted(dist.items())
    for key, value in items:
        running += value
        if draw <= running:
            return key
    return items[-1][0]


class _Bandit:
    """Gaussian Thompson sampling per (keyword-context, action) - learning baseline."""

    def __init__(self, actions: list[str]):
        self.actions = actions
        self.stats: dict[tuple[str, str], list[float]] = {}

    def choose(self, context: str, rng: random.Random) -> str:
        best, best_draw = self.actions[0], -1e9
        for action in self.actions:
            n, mean = self.stats.get((context, action), [0.0, 0.0])
            draw = rng.gauss(mean, 1.0 / math.sqrt(n + 1.0))
            if draw > best_draw:
                best, best_draw = action, draw
        return best

    def update(self, context: str, action: str, reward: float) -> None:
        n, mean = self.stats.get((context, action), [0.0, 0.0])
        self.stats[(context, action)] = [n + 1.0, mean + (reward - mean) / (n + 1.0)]


class Simulator:
    def __init__(self, settings: SimSettings, classifier: NaiveBayesBelief | None = None):
        self.s = settings
        self.attackers_all = attacker_library(include_novel=True)
        self.defenders_all = defender_library()
        self.def_by_id = {d["id"]: d for d in self.defenders_all}
        self.att_by_id = {a["id"]: a for a in self.attackers_all}
        self.classifier = classifier
        self.cache = LLMCache(settings.llm_cache_path, settings.llm_cache_enabled)
        self.llm_calls = 0
        self.llm_latency_ms: list[float] = []
        self.llm_failures = 0
        self.llm_budget_exhausted = 0
        self.failure_log: list[dict[str, Any]] = []

    # ------------------------------------------------------------------ LLM
    def _llm_config(self) -> dict[str, Any]:
        return dict(self.s.llm)

    def _llm_budget_left(self) -> bool:
        if self.llm_calls < self.s.max_llm_calls:
            return True
        self.llm_budget_exhausted += 1
        return False

    def _record_failure(self, kind: str, error: str) -> None:
        self.llm_failures += 1
        if len(self.failure_log) < 5000:
            self.failure_log.append({"kind": kind, "error": str(error)[:300], "time": time.time()})
        # Show the cause in the log while the run is going (first 5, then every 50th).
        if self.llm_failures <= 5 or self.llm_failures % 50 == 0:
            print(f"  [llm failure #{self.llm_failures} {kind}] {str(error)[:240]}", flush=True)

    def _llm_belief(self, state: dict[str, Any]) -> tuple[dict[str, float], dict[str, Any]]:
        config = self._llm_config()
        key = LLMCache.make_key("belief", config.get("provider"), config.get("model_name"), config.get("effort"),
                                evidence_skeleton(state["defender_evidence"]),
                                [h.get("observed_outcome") for h in state.get("episode_history", [])[-1:]])

        def compute():
            if not self._llm_budget_left():
                return None
            self.llm_calls += 1
            result = infer_attack_belief(llm_config=config, live_state=state)
            latency = float(getattr(result.get("trace"), "latency_ms", 0.0) or 0.0)
            self.llm_latency_ms.append(latency)
            if not result["ok"]:
                self._record_failure("belief", result.get("error") or "unparseable belief")
                return None
            return {"belief": result["belief"], "latency_ms": latency, "model": getattr(result.get("trace"), "model_digest", "")}

        value, hit = self.cache.get_or_compute(key, compute)
        if not value:
            return normalize_belief({}), {"llm_ok": False, "cache_hit": hit, "latency_ms": 0.0}
        return dict(value["belief"]), {"llm_ok": True, "cache_hit": hit, "latency_ms": 0.0 if hit else value.get("latency_ms", 0.0)}

    def _llm_select(self, state: dict[str, Any], active: list[dict[str, Any]], game: dict[str, Any], information_mode: str) -> tuple[str, dict[str, Any]]:
        config = self._llm_config()
        top = max(game["defender_utilities"].items(), key=lambda kv: kv[1])[0] if game.get("defender_utilities") else ""
        key = LLMCache.make_key("select", information_mode, config.get("provider"), config.get("model_name"), config.get("effort"),
                                evidence_skeleton(state["defender_evidence"]), sorted(d["id"] for d in active),
                                top if information_mode != "llm_only" else "",
                                [h.get("observed_outcome") for h in state.get("episode_history", [])[-1:]])

        def compute():
            if not self._llm_budget_left():
                return None
            self.llm_calls += 1
            result = select_defender_strategy(
                llm_config=config, live_state=state, selected_attacker={}, active_defenders=active,
                game_result=game if information_mode != "llm_only" else {"defender_utilities": {}, "defender_population": {}},
                information_mode=information_mode,
            )
            self.llm_latency_ms.append(float(result.trace.latency_ms))
            if not result.request_success:
                self._record_failure("select", result.request_error or result.fallback_reason)
                return None
            return {"selection": str(result.selection.get("id") or ""), "hypothesis": result.attack_hypothesis,
                    "fallback": bool(result.fallback_used), "latency_ms": float(result.trace.latency_ms)}

        value, hit = self.cache.get_or_compute(key, compute)
        if not value or value.get("selection") not in {d["id"] for d in active}:
            return top or active[0]["id"], {"llm_ok": False, "cache_hit": hit, "latency_ms": 0.0, "hypothesis": {}}
        return value["selection"], {"llm_ok": True, "cache_hit": hit, "latency_ms": 0.0 if hit else value.get("latency_ms", 0.0),
                                    "hypothesis": value.get("hypothesis") or {}}

    def _llm_pool(self, state: dict[str, Any], active: list[str], pool: list[str]) -> tuple[str, str]:
        """R2: LLM proposes at most one promotion and one demotion."""
        config = dict(self._llm_config())
        schema = {
            "type": "object",
            "properties": {
                "promote": {"type": "string", "enum": pool + ["none"]},
                "demote": {"type": "string", "enum": active + ["none"]},
                "reasoning_summary": {"type": "string"},
            },
            "required": ["promote", "demote", "reasoning_summary"],
            "additionalProperties": False,
        }
        if config.get("provider") in CLAUDE_PROVIDERS:
            config["json_schema"] = schema
        payload = {
            "security_evidence": state["defender_evidence"],
            "episode_history": state.get("episode_history", []),
            "active_strategies": [{"strategy_id": i, **describe_action(self.def_by_id[i], include_mitigation_row=False)} for i in active],
            "library_pool": [{"strategy_id": i, **describe_action(self.def_by_id[i], include_mitigation_row=False)} for i in pool],
            "budget": {"max_active": self.s.max_active, "active_now": len(active)},
        }
        key = LLMCache.make_key("pool", config.get("provider"), config.get("model_name"), evidence_skeleton(state["defender_evidence"]),
                                sorted(active), sorted(pool))

        def compute():
            if not self._llm_budget_left():
                return None
            self.llm_calls += 1
            client = LLMClient(config)
            system = ("You manage the active strategy set of a moving target defense under a fixed budget. Promote the "
                      "library strategy that best counters the activity in the evidence and advisories (or 'none'); demote "
                      "an active strategy that is no longer useful (or 'none'). Return only the JSON object required.")
            try:
                trace = client.complete_json(system, json.dumps(payload, sort_keys=True))
                from defender.decision.response_parser import extract_first_json_object
                parsed = json.loads(extract_first_json_object(trace.raw_text))
                self.llm_latency_ms.append(float(trace.latency_ms))
                return {"promote": str(parsed.get("promote") or "none"), "demote": str(parsed.get("demote") or "none")}
            except Exception as error:
                self._record_failure("pool", f"{type(error).__name__}:{error}")
                return None

        value, _ = self.cache.get_or_compute(key, compute)
        if not value:
            return "none", "none"
        return value.get("promote", "none"), value.get("demote", "none")

    # ------------------------------------------------------------------ run
    def run(self, condition: str, attacker_class: str, seed: int) -> list[dict[str, Any]]:
        if condition not in CONDITIONS:
            raise ValueError(f"unknown condition {condition}")
        s = self.s
        params = dict(s.game_parameters)
        klass = ATTACKER_CLASSES[attacker_class]
        rows: list[dict[str, Any]] = []
        novel_episode = int(s.novel_at * s.episodes) if s.novel_at else s.episodes + 1
        switch_episodes = {max(int(f * s.episodes), 1): c for f, c in zip(s.regime_switches, s.regime_classes)}

        base_attackers = [a for a in self.attackers_all if not a.get("novel")]
        p_true = {a["id"]: 1.0 / len(base_attackers) for a in base_attackers}
        p_model = dict(p_true)
        active = [d for d in INITIAL_ACTIVE]
        pool = [d["id"] for d in self.defenders_all if d["id"] not in active]
        q = {d: 1.0 / len(active) for d in active}
        stage = 0
        history: list[dict[str, Any]] = []
        bandit = _Bandit([d["id"] for d in self.defenders_all]) if condition == "bandit" else None
        prev_success = False

        for k in range(1, s.episodes + 1):
            erng = _rng("env", seed, attacker_class, k)
            if k == novel_episode:
                p_true = _normalize({**{i: v * 0.5 for i, v in p_true.items()}, "GA5_P1": 0.5}, 0.01)
                p_model = _normalize({**p_model, "GA5_P1": 0.01}, 0.01)
            if k in switch_episodes:
                target_class = switch_episodes[k]
                boost = {i: (1.0 if self.att_by_id[i]["attack_class"] == target_class else 0.0) for i in p_true}
                total = sum(boost.values()) or 1.0
                p_true = _normalize({i: 0.2 * p_true[i] + 0.8 * boost[i] / total for i in p_true}, 0.01)
            available = [self.att_by_id[i] for i in p_true]

            benign = erng.random() < s.benign_rate
            explore = {i: (1 - klass["rho"]) * p_true[i] + klass["rho"] / len(p_true) for i in p_true}
            attacker = None if benign else self.att_by_id[_sample(erng, explore)]
            truth = "benign" if attacker is None else attacker["attack_class"]
            path = list((attacker or {}).get("path") or ["sen4", "edge2_gw", "edge2_vm_s4", "cloud_db"])
            state = {
                "scenario_id": "sim",
                "path_stage": stage if attacker else 0,
                "attack_active": attacker is not None,
                "attack_effect_success": prev_success and attacker is not None,
                "entry_node": path[0],
                "current_path": path,
                "confirmed_compromised_nodes": path[: max(stage, 1)] if attacker else [],
                "mitigation_profile": params.get("mitigation_profile", "legacy"),
            }
            style = s.evidence_styles[(k + seed) % len(s.evidence_styles)]
            bundle = build_defender_evidence(
                live_state=state, attacker_strategy=attacker, attacker_dispatched=attacker is not None,
                seed=f"{seed}|{attacker_class}", stage_index=k,
                config={"style": style, "detection_rate": s.detection_rate, "confusion_rate": s.confusion_rate,
                        "decoy_rate": s.decoy_rate, "false_alert_rate": s.false_alert_rate, "cti": False},
            )
            evidence = bundle["evidence"]
            if k >= novel_episode - s.cti_lead_episodes:
                evidence["cti_advisories"] = [{
                    "id": "ADV-SIM-0001", "affects": "edge2_vm_s4",
                    "text": "New remote exploit against the ingest service on edge workers is circulating; patching/credential "
                            "rotation (hardening) of the worker is the recommended mitigation.",
                }]
            state["defender_evidence"] = evidence
            state["episode_history"] = history[-3:]
            # Attack presence is only observable through detection.
            observed_active = bool(evidence["alerts"]) and attacker is not None and bool(bundle["ground_truth"].get("detected"))

            active_defs = [self.def_by_id[i] for i in active]
            belief: dict[str, float] | None = None
            meta: dict[str, Any] = {"llm_ok": None, "cache_hit": None, "latency_ms": 0.0}
            source = BELIEF_CONDITIONS.get(condition)
            brng = _rng("belief", seed, attacker_class, k, condition)
            if source == "keyword":
                belief = keyword_belief(evidence)
            elif source == "classifier" and self.classifier is not None:
                belief = self.classifier(evidence)
            elif source == "placebo":
                belief = placebo_belief(brng)
            elif source == "oracle":
                belief = oracle_belief(truth)
            elif source == "llm":
                belief, meta = self._llm_belief(state)

            defender_view = {**state, "attack_active": observed_active}
            game = gm.evolutionary_step(
                available, active_defs, defender_view,
                previous_population={"attacker": p_model, "defender": q},
                parameters=params, attack_class_belief=belief, belief_weight=s.belief_weight if belief else 0.0,
            )
            utilities = game["defender_utilities"]
            hypothesis: dict[str, float] = dict(belief or {})

            if condition == "no_defense":
                action_id = "GD0_Observe" if "GD0_Observe" in active else active[0]
            elif condition == "rule":
                containment = [i for i in active if self.def_by_id[i]["action"] in {"isolate_sensor", "quarantine_sensor"}]
                limiting = [i for i in active if self.def_by_id[i]["action"] == "rate_limit"]
                if observed_active and stage >= 2 and containment:
                    action_id = containment[0]
                elif observed_active and (limiting or containment):
                    action_id = (limiting or containment)[0]
                else:
                    action_id = "GD0_Observe" if "GD0_Observe" in active else active[0]
            elif condition == "bandit":
                context = belief_top(keyword_belief(evidence))
                action_id = bandit.choose(context, brng)
            elif condition in {"llm_only", "game_plus_llm"}:
                mode = "llm_only" if condition == "llm_only" else "full"
                action_id, meta = self._llm_select(defender_view, active_defs, game, mode)
                hypothesis = dict(meta.get("hypothesis") or {})
            else:
                action_id = max(active, key=lambda i: (utilities.get(i, -1e9), q.get(i, 0.0)))

            defender = self.def_by_id[action_id]
            # ---- outcome
            if attacker is not None:
                p_success = gm.success_probability(attacker, defender, state) * (klass["pi"] / 0.8)
                p_success = min(max(p_success, 0.0), 1.0)
                success = erng.random() < p_success
                sal = gm.sal_proxy(attacker, defender, state)
                sap = gm.sap_proxy(attacker, defender, state)
                u_a = gm.attacker_utility(attacker, defender, state, params)
                u_d = gm.defender_utility(attacker, defender, state, params)
                ac = gm.ac_proxy(attacker, state)
                theta = p_success
                beta = gm.mitigation_for(defender, attacker, state.get("mitigation_profile"))
            else:
                p_success, success, sal, sap, ac, theta, beta = 0.0, False, 0.0, 0.0, 0.0, 0.0, 0.0
                u_a = 0.0
                u_d = -params["omega_dc"] * gm.dc_proxy(defender, state) - params["omega_mission"] * gm.critical_flows_cut(defender)
            dc = gm.dc_proxy(defender, state)
            components = defender.get("defense_cost") or {}
            mission_cut = gm.critical_flows_cut(defender, state.get("confirmed_compromised_nodes"), params["mission_compromised_discount"])
            removed = [defender["target"]] if defender["action"] in {"isolate_sensor", "quarantine_sensor"} else []
            mitig = gm.mitigation_for(defender, attacker, state.get("mitigation_profile")) if attacker else 0.0
            xi = lateral_spread(path[: stage + 1] if attacker else [], _rng("xi", seed, attacker_class, k, condition),
                                removed_nodes=removed, reachability_scale=1.0 - 0.5 * mitig)
            realized_loss = (sal if success else 0.0) + 0.4 * dc + params["omega_mission"] * mission_cut
            if attacker is not None:
                stage = min(stage + 1, 3) if success else max(stage - (1 if mitig >= 0.6 else 0), 0)
            else:
                stage = max(stage - 1, 0)
            prev_success = success

            # ---- expected payoffs over mixtures (old-paper EA_mean / ED_mean)
            q_full = {d: q.get(d, 0.0) for d in active}
            ea = sum(p_true[i] * q_full[j] * gm.attacker_utility(self.att_by_id[i], self.def_by_id[j], state, params)
                     for i in p_true for j in q_full)
            ed = sum(p_true[i] * q_full[j] * gm.defender_utility(self.att_by_id[i], self.def_by_id[j], state, params)
                     for i in p_true for j in q_full)

            # ---- learning updates
            q = {i: game["defender_population"].get(i, q.get(i, 0.0)) for i in active}
            p_model = {i: game["attacker_population"].get(i, p_model.get(i, 0.0)) for i in p_true}
            observed_utils = {i: gm.attacker_utility(self.att_by_id[i], defender, state, params) for i in p_true}
            p_true, _ = gm.replicator_update(p_true, observed_utils, params["eta_attacker"] * 2.0 * klass["omega"], 0.01)
            if bandit is not None:
                bandit.update(belief_top(keyword_belief(evidence)), action_id, -realized_loss)

            # ---- active/pool management (old paper: promote_every, B_act, demotion)
            pool_event = ""
            if condition not in {"no_defense", "bandit"} and k % s.promote_every == 0:
                if condition == "game_llm_belief_pool" and pool:
                    promote, demote = self._llm_pool(state, list(active), list(pool))
                else:
                    promote, demote = "none", "none"
                    if pool:
                        scores = gm.evolutionary_step(available, [self.def_by_id[i] for i in pool], defender_view,
                                                      previous_population={"attacker": p_model}, parameters=params,
                                                      attack_class_belief=belief, belief_weight=s.belief_weight if belief else 0.0)
                        promote = max(pool, key=lambda i: scores["defender_utilities"].get(i, -1e9))
                    low = [i for i in active if (q.get(i, 0) < s.demote_q_min or gm.dc_proxy(self.def_by_id[i], state) > s.dc_max)
                           and i != "GD0_Observe"]
                    demote = low[0] if low else "none"
                if demote != "none" and demote in active and len(active) > 2:
                    active.remove(demote)
                    pool.append(demote)
                    q.pop(demote, None)
                    pool_event += f"demote:{demote};"
                if promote != "none" and promote in pool:
                    if len(active) >= s.max_active:
                        weakest = min((i for i in active if i != "GD0_Observe"), key=lambda i: q.get(i, 0.0))
                        active.remove(weakest)
                        pool.append(weakest)
                        q.pop(weakest, None)
                        pool_event += f"swap_out:{weakest};"
                    pool.remove(promote)
                    active.append(promote)
                    q[promote] = 0.05
                    pool_event += f"promote:{promote};"
                q = _normalize(q, 0.01)

            history.append({
                "step": k, "defender_strategy_id": action_id, "action": defender["action"],
                "observed_outcome": "attack_activity_continued_after_defense" if success else (
                    "attack_activity_stopped_after_defense" if attacker is not None and observed_active else "no_attack_activity_observed"),
            })
            top = belief_top(hypothesis) if hypothesis else ""
            row = {
                "condition": condition, "attacker_class": attacker_class, "seed": seed, "episode": k,
                "truth": truth, "attacker_id": (attacker or {}).get("id", ""), "path_id": (attacker or {}).get("path_id", ""),
                "evidence_style": style, "detected": bundle["ground_truth"].get("detected"),
                "belief_top": top, "belief_correct": (top == truth) if top else None,
                "belief_p_truth": float(hypothesis.get(truth, 0.0)) if hypothesis else None,
                "action": action_id, "action_family": gm.canonical_defense_action(defender["action"]),
                "attack_success": bool(success), "p_success": round(p_success, 6), "path_stage": stage,
                "SAL": sal, "SAP": sap, "U_A": u_a, "U_D": u_d, "AC": ac, "DC": dc,
                "DC_ASSC": float(components.get("attack_surface_shifting", 0.0)),
                "DC_NC": float(components.get("negative_service_impact", 0.0)),
                "DC_AIC": float(components.get("attack_identification", 0.0)),
                "theta_xy": theta, "beta_y": beta, "xi_total": xi, "mission_cut": mission_cut,
                "realized_loss": realized_loss, "EA_mean": ea, "ED_mean": ed,
                "active_size": len(active), "pool_size": len(pool), "pool_event": pool_event,
                "llm_ok": meta.get("llm_ok"), "llm_cache_hit": meta.get("cache_hit"), "llm_latency_ms": meta.get("latency_ms", 0.0),
                "novel_phase": k >= novel_episode,
            }
            for d in self.defenders_all:
                row[f"q_{d['id'].split('_')[0]}"] = q.get(d["id"], 0.0)
            for template in ("GA1", "GA2", "GA3", "GA4", "GA5"):
                row[f"p_{template}"] = sum(v for i, v in p_true.items() if i.startswith(template))
            row["s_P1"] = sum(v for i, v in p_true.items() if i.endswith("P1"))
            row["s_P2"] = sum(v for i, v in p_true.items() if i.endswith("P2"))
            rows.append(row)
        return rows
