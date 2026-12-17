"""Tier A analytical simulator for LLM-MTD (journal revision).

The simulator reuses the live game model (``game/game_model.py``): the same
mitigation matrix, SAL/SAP/AC/DC proxies, replicator dynamics, mission penalty
and attack-class belief weighting.  The LLM is called through the same
prompts and client as the live testbed (``defender/decision``).
"""
