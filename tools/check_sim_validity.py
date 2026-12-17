#!/usr/bin/env python3
"""Fraction of simulator LLM decisions that got a real Claude answer.

    python3 tools/check_sim_validity.py sim_results

Rows where the call failed (usage limit, timeout, call budget) fell back to a
uniform belief / the game's choice.  Re-run any experiment below 98%: the
successful answers are cached, so only the failed ones are requested again.
"""

import sys
from pathlib import Path

import pandas as pd

LLM_CONDITIONS = {"llm_only", "game_plus_llm", "game_llm_belief", "game_llm_belief_pool"}
root = Path(sys.argv[1] if len(sys.argv) > 1 else "sim_results")
bad = []
for csv in sorted(root.glob("**/episodes.csv")):
    if "report" in csv.parts:
        continue
    # Read everything as text: a callable usecols + mixed column types trips a
    # pandas bug on large files (IndexError in _concatenate_chunks).
    frame = pd.read_csv(csv, dtype=str, low_memory=False)
    if "condition" not in frame or "llm_ok" not in frame:
        continue
    frame = frame[frame["condition"].isin(LLM_CONDITIONS)]
    if frame.empty:
        continue
    for condition, part in frame.groupby("condition"):
        valid = (part["llm_ok"].astype(str) == "True").mean()
        flag = "OK " if valid >= 0.98 else "RERUN"
        if valid < 0.98:
            bad.append(str(csv.parent.relative_to(root)))
        print(f"{flag} {str(csv.parent.relative_to(root)):32s} {condition:24s} valid={valid:6.1%} n={len(part)}")
print("\nExperiments to re-run:", sorted(set(p.split("/")[0] for p in bad)) or "none")
