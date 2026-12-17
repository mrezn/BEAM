#!/usr/bin/env python3
"""Keep the required Caldera agents trusted.

Caldera marks an agent *untrusted* when it misses beacons for longer than the
server's untrusted_timer (e.g. while the host is busy).  It never re-trusts it
by itself, and the dispatch bridge refuses untrusted agents, so every later
attack silently fails.  ``ensure-trusted`` re-trusts alive required agents.

  python3 tools/caldera_agents.py ensure-trusted [--hosts "sen4 sen6 edge2_gw"]

Exit 0: every required host has an alive, trusted agent (prints what it fixed).
Exit 1: a required host has no alive agent (redeploy: scripts/deploy_agents.sh).
Exit 2: Caldera unreachable or CALDERA_API_KEY missing/wrong.
Reads CALDERA_BASE_URL (default http://127.0.0.1:8888) and CALDERA_API_KEY.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request


def _request(url: str, key: str, method: str = "GET", body: dict | None = None, timeout: float = 10.0):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method,
                                     headers={"KEY": key, "Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode() or "null")


def ensure_trusted(base_url: str, key: str, hosts: list[str], sleep_min: int, sleep_max: int) -> int:
    try:
        agents = _request(f"{base_url}/api/v2/agents", key)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"caldera: cannot list agents at {base_url} ({exc}); is CALDERA_API_KEY set (source .env)?")
        return 2
    if not isinstance(agents, list):
        print(f"caldera: unexpected agents response (check CALDERA_API_KEY): {str(agents)[:120]}")
        return 2
    fixed, missing = [], []
    for host in hosts:
        alive = [a for a in agents if a.get("host") == host and a.get("status") == "alive" and a.get("paw")]
        if not alive:
            missing.append(host)
            continue
        if any(a.get("trusted") is True for a in alive):
            continue
        for agent in alive:
            try:
                _request(f"{base_url}/api/v2/agents/{agent['paw']}", key, method="PATCH",
                         body={"trusted": True, "sleep_min": sleep_min, "sleep_max": sleep_max})
                fixed.append(f"{host}:{agent['paw']}")
            except (urllib.error.URLError, OSError, ValueError) as exc:
                print(f"caldera: could not re-trust {host}:{agent['paw']} ({exc})")
                return 2
    if fixed:
        print(f"caldera: re-trusted {', '.join(fixed)}")
    if missing:
        print(f"caldera: no alive agent for {', '.join(missing)} (run scripts/deploy_agents.sh)")
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    ensure = sub.add_parser("ensure-trusted")
    ensure.add_argument("--hosts", default=os.environ.get("REQUIRED_CALDERA_AGENTS", "sen4 sen6 edge2_gw"))
    ensure.add_argument("--sleep-min", type=int, default=int(os.environ.get("CALDERA_AGENT_SLEEP_MIN_SECONDS", "1")))
    ensure.add_argument("--sleep-max", type=int, default=int(os.environ.get("CALDERA_AGENT_SLEEP_MAX_SECONDS", "2")))
    args = parser.parse_args(argv)
    key = os.environ.get("CALDERA_API_KEY", "")
    if not key:
        print("caldera: CALDERA_API_KEY is not set (run: set -a; source .env; set +a)")
        return 2
    base = os.environ.get("CALDERA_BASE_URL", "http://127.0.0.1:8888").rstrip("/")
    return ensure_trusted(base, key, args.hosts.split(), args.sleep_min, args.sleep_max)


if __name__ == "__main__":
    raise SystemExit(main())
