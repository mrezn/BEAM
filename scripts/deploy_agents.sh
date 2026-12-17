#!/usr/bin/env bash
# Deploy a Caldera sandcat agent into every scenario entry node.
#
# Without a live agent inside each entry container, Caldera creates operations
# but nothing executes (chain: [], links=0). This deploys one agent per node and
# verifies they register.
#
# Usage:
#   set -a; source .env; set +a
#   bash scripts/deploy_agents.sh                 # sen4 sen6 edge2_gw
#   NODES="sen4 sen6" bash scripts/deploy_agents.sh
#   HOST_IP=172.17.0.1 bash scripts/deploy_agents.sh
set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -z "${CALDERA_API_KEY:-}" ] && [ -f "$ROOT_DIR/.env" ]; then set -a; source "$ROOT_DIR/.env"; set +a; fi
if [ -z "${CALDERA_API_KEY:-}" ]; then
  echo "CALDERA_API_KEY is not set (put it in .env or: set -a; source .env; set +a)" >&2
  exit 2
fi

NODES="${NODES:-sen4 sen6 edge2_gw}"
CALDERA_URL="${CALDERA_BASE_URL:-http://127.0.0.1:8888}"
GROUP="${CALDERA_GROUP:-red}"
AGENT_SLEEP_MIN="${CALDERA_AGENT_SLEEP_MIN_SECONDS:-1}"
AGENT_SLEEP_MAX="${CALDERA_AGENT_SLEEP_MAX_SECONDS:-2}"

case "$AGENT_SLEEP_MIN:$AGENT_SLEEP_MAX" in
  *[!0-9:]*|:|*:|:*:*)
    echo "CALDERA_AGENT_SLEEP_MIN_SECONDS and CALDERA_AGENT_SLEEP_MAX_SECONDS must be integers" >&2
    exit 2
    ;;
esac
if [ "$AGENT_SLEEP_MIN" -gt "$AGENT_SLEEP_MAX" ]; then
  echo "Caldera agent sleep minimum cannot exceed the maximum" >&2
  exit 2
fi

DOCKER="docker"; docker ps >/dev/null 2>&1 || DOCKER="sudo docker"

# Host IP reachable from inside the containers (docker0 bridge).
HOST_IP="${HOST_IP:-$(ip addr show docker0 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1)}"
HOST_IP="${HOST_IP:-172.17.0.1}"
echo "Using Caldera server http://${HOST_IP}:8888 , group ${GROUP}"

# Fetch the sandcat agent once from Caldera.
curl -s -o /tmp/sandcat.go "http://127.0.0.1:8888/file/download" \
  -H "Platform: linux" -H "file: sandcat.go" || { echo "Could not download sandcat.go"; exit 1; }
[ -s /tmp/sandcat.go ] || { echo "sandcat.go is empty - is Caldera running on :8888?"; exit 1; }

for NODE in $NODES; do
  CONTAINER="mn.${NODE}"
  if ! $DOCKER ps --format '{{.Names}}' | grep -Fxq "$CONTAINER"; then
    echo "  skip ${NODE}: container ${CONTAINER} not running"
    continue
  fi
  echo "  deploying agent into ${CONTAINER} ..."
  $DOCKER cp /tmp/sandcat.go "${CONTAINER}:/tmp/sandcat.go"
  $DOCKER exec -d "${CONTAINER}" bash -c "
    chmod +x /tmp/sandcat.go && \
    /tmp/sandcat.go -server http://${HOST_IP}:8888 -group ${GROUP} -v \
      > /tmp/caldera_agent.log 2>&1"
done

echo "Waiting 15s for agents to register ..."
sleep 15
AGENTS_JSON="$(curl -s "${CALDERA_URL}/api/v2/agents" -H "KEY: ${CALDERA_API_KEY:-}")"
mapfile -t TARGET_PAWS < <(printf '%s' "$AGENTS_JSON" | python3 -c "
import sys, json
required = set(sys.argv[1].split())
for agent in json.load(sys.stdin):
    if agent.get('status') == 'alive' and agent.get('host') in required and agent.get('paw'):
        print(agent['paw'])
" "$NODES")

for PAW in "${TARGET_PAWS[@]}"; do
  curl -fsS -X PATCH "${CALDERA_URL}/api/v2/agents/${PAW}" \
    -H "KEY: ${CALDERA_API_KEY:-}" \
    -H 'Content-Type: application/json' \
    -d "{\"group\":\"${GROUP}\",\"trusted\":true,\"sleep_min\":${AGENT_SLEEP_MIN},\"sleep_max\":${AGENT_SLEEP_MAX}}" >/dev/null || {
      echo "Could not trust Caldera agent ${PAW}"
      exit 1
    }
done

curl -s "${CALDERA_URL}/api/v2/agents" -H "KEY: ${CALDERA_API_KEY:-}" | python3 -c "
import sys, json
required = set(sys.argv[1].split())
try:
    agents = json.load(sys.stdin)
except Exception:
    print('Could not read agents (check CALDERA_API_KEY).'); sys.exit(1)
sleep_max = int(sys.argv[2])
ready = [(a.get('host'), a.get('status'), a.get('trusted'), a.get('paw'), a.get('sleep_min'), a.get('sleep_max')) for a in agents if a.get('status') == 'alive' and a.get('host') in required]
print(f'{len(ready)} required alive agent(s):')
for host, status, trusted, paw, sleep_min, configured_sleep_max in ready:
    print(f'  host={host} status={status} trusted={trusted} paw={paw} sleep={sleep_min}-{configured_sleep_max}s')
missing = required - {host for host, status, trusted, paw, sleep_min, configured_sleep_max in ready if trusted is True and int(configured_sleep_max or 999999) <= sleep_max}
if missing:
    print(f'Missing alive trusted low-latency agents: {sorted(missing)}')
    sys.exit(1)
" "$NODES" "$AGENT_SLEEP_MAX"
echo "If a node is missing: sudo docker exec mn.<node> cat /tmp/caldera_agent.log"
