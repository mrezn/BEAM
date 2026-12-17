#!/usr/bin/env python3
"""Progress and ETA of a running simulation (re)run.

    python3 tools/sim_progress.py                 # reads sim_rerun.log
    python3 tools/sim_progress.py my.log

Run it twice a few minutes apart: the ETA uses the progress made between calls
(state kept in tmp/sim_progress_state.json).  The ETA is rough: runs that need
many new Claude calls are slower than runs served from the cache.
"""

import json
import re
import subprocess
import sys
import time
from pathlib import Path

LOG = Path(sys.argv[1] if len(sys.argv) > 1 else "sim_rerun.log")
# Phases the whole job will run (the rerun job: main, heldout, lambda, ladder).
ALL_PHASES = (sys.argv[2] if len(sys.argv) > 2 else "main heldout lambda ladder").split()
STATE = Path("tmp/sim_progress_state.json")
# LLM runs per experiment with the default 5 seeds x 4 classes
PLAN = {"main": 80, "heldout": 40, "lambda": 120, "noise": 60, "mission": 80, "ladder": 60, "legacy": 80}

text = LOG.read_text(encoding="utf-8", errors="replace") if LOG.exists() else ""
phases = re.findall(r"^=== (\w+) ", text, re.M)
if not phases:
    sys.exit(f"no '=== <phase>' header in {LOG} yet")
progress = {}
for name, done, total in re.findall(r"\[([\w./-]+)\] LLM run (\d+)/(\d+) done", text):
    progress[name] = (int(done), int(total))
last_counts = re.findall(r"calls=(\d+) cache_hits=(\d+) failures=(\d+)", text)

planned = sum(PLAN.get(p, 0) for p in dict.fromkeys(list(phases) + ALL_PHASES))
done_runs = 0
for phase in phases:
    parts = {k: v for k, v in progress.items() if k == phase or k.startswith(phase + "/")}
    done_runs += sum(d for d, _ in parts.values())
current = phases[-1]
finished = "done:" in text.split(f"=== {current} ")[-1] and "report written" in text

alive = subprocess.run(["pgrep", "-f", "[s]im[.]run"], capture_output=True).returncode == 0
in_flight = subprocess.run(["pgrep", "-fc", "[c]laude -p"], capture_output=True, text=True).stdout.strip() or "0"
print(f"log            : {LOG}")
print(f"simulator alive: {alive}   claude calls in flight: {in_flight}")
print(f"phases started : {', '.join(phases)}  (current: {current})")
for name, (d, t) in list(progress.items())[-3:]:
    print(f"  {name:28s} {d}/{t}")
if last_counts:
    c, h, f = map(int, last_counts[-1])
    print(f"last counters  : calls={c} cache_hits={h} failures={f}" + ("   <-- failures rising: check llm_failures.jsonl" if c and f / max(c, 1) > 0.05 else ""))
print(f"limit waits    : {text.count('usage/rate limit')}")
print(f"LLM runs done  : {done_runs} of ~{planned} planned ({' + '.join(dict.fromkeys(list(phases) + ALL_PHASES))})")

now = time.time()
state = json.loads(STATE.read_text()) if STATE.exists() else {}
if state.get("log") == str(LOG) and done_runs > state.get("done", 0):
    rate = (done_runs - state["done"]) / max(now - state["time"], 1)       # runs per second
    remaining = max(planned - done_runs, 0)
    print(f"rate           : {rate * 3600:.1f} runs/hour  ->  ETA ~{remaining / rate / 3600:.1f} h")
elif state.get("log") == str(LOG):
    print(f"rate           : no new run finished in the last {(now - state['time']) / 60:.0f} min (normal for slow, uncached runs)")
else:
    print("rate           : run this again in 10-20 minutes for an ETA")
if not state or done_runs > state.get("done", 0) or state.get("log") != str(LOG):
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps({"log": str(LOG), "done": done_runs, "time": now}))
if finished and not alive:
    print("\nFINISHED -> python3 tools/check_sim_validity.py sim_results")
