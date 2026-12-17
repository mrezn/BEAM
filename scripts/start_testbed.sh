#!/usr/bin/env bash
# Bring up the whole emulation testbed in one tmux session "mtd".
#
#   CALDERA_DIR=~/caldera bash scripts/start_testbed.sh
#   tmux attach -t mtd          # windows: ryu, topo, caldera, bridge, dashboard
#   bash scripts/stop_testbed.sh
#
# Optional:
#   RYU_ACTIVATE="source ~/ryu-venv/bin/activate"   # if Ryu lives in its own venv/conda env
#   PY_ACTIVATE="conda activate py31"               # env for bridge/dashboard/eval (default: current)
#   SKIP_CALDERA=1                                  # Caldera is already running
set -uo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
SESSION="${SESSION:-mtd}"
CALDERA_DIR="${CALDERA_DIR:-$HOME/caldera}"
RYU_ACTIVATE="${RYU_ACTIVATE:-true}"
PY_ACTIVATE="${PY_ACTIVATE:-true}"
CONDA_HOOK='[ -f "$HOME/anaconda3/etc/profile.d/conda.sh" ] && source "$HOME/anaconda3/etc/profile.d/conda.sh"'
ENV_LOAD="cd '$ROOT_DIR' && set -a && source .env && set +a"

command -v tmux >/dev/null || { echo "install tmux: sudo apt install -y tmux" >&2; exit 2; }
test -f .env || { echo ".env missing in $ROOT_DIR" >&2; exit 2; }
set -a; source .env; set +a
sudo -v || exit 2   # cache sudo for the topology and dashboard

wait_for() {  # name url seconds
  local name="$1" url="$2" limit="$3" i=0
  printf 'waiting for %-10s %s ' "$name" "$url"
  until curl -sf -o /dev/null "$url"; do
    i=$((i + 2)); [ "$i" -ge "$limit" ] && { echo "TIMEOUT"; return 1; }
    printf '.'; sleep 2
  done
  echo " up"
}

tmux has-session -t "$SESSION" 2>/dev/null && { echo "tmux session $SESSION exists; run scripts/stop_testbed.sh first" >&2; exit 2; }

mkdir -p tmp
# 1) Ryu controller (OpenFlow 6653, REST 8080)
tmux new-session -d -s "$SESSION" -n ryu
tmux send-keys -t "$SESSION:ryu" "$CONDA_HOOK; $RYU_ACTIVATE; $ENV_LOAD && ryu-manager --observe-links environment/sdn/controller_app.py 2>&1 | tee tmp/ryu.log" C-m
wait_for ryu http://127.0.0.1:8080/mtd/status 90 || exit 1

# 2) Containernet topology (stays at the containernet> CLI)
tmux new-window -t "$SESSION" -n topo
tmux send-keys -t "$SESSION:topo" "$ENV_LOAD && sudo mn -c >/dev/null 2>&1; sudo -E env PATH=\"\$PATH\" python3 environment/network/topology.py" C-m
printf 'waiting for topology containers '
for i in $(seq 1 90); do
  n="$(sudo docker ps --format '{{.Names}}' | grep -c '^mn\.')"
  [ "$n" -ge 20 ] && break; printf '.'; sleep 2
done
echo " $(sudo docker ps --format '{{.Names}}' | grep -c '^mn\.') containers"
sleep 10   # let the switches connect to Ryu

# 3) Caldera
if [ "${SKIP_CALDERA:-0}" != "1" ]; then
  tmux new-window -t "$SESSION" -n caldera
  tmux send-keys -t "$SESSION:caldera" "$CONDA_HOOK; cd '$CALDERA_DIR' && python3 server.py --insecure" C-m
fi
wait_for caldera "${CALDERA_BASE_URL:-http://127.0.0.1:8888}" 240 || exit 1
sleep 5

# 4) Import abilities/adversaries and deploy sandcat agents into sen4, sen6, edge2_gw
eval "$CONDA_HOOK"; eval "$PY_ACTIVATE"
python3 scripts/sync_caldera_resources.py --caldera-url "${CALDERA_BASE_URL:-http://127.0.0.1:8888}" --api-key "$CALDERA_API_KEY" || exit 1
python3 scripts/check_caldera_adversary.py --adversary-id 5f2b7c8d-9e1a-4b3c-8d7e-6a5f4c3b2a19 || exit 1
bash scripts/deploy_agents.sh || exit 1

# 5) Attacker dispatch bridge (Caldera <-> game engine)
tmux new-window -t "$SESSION" -n bridge
tmux send-keys -t "$SESSION:bridge" "$CONDA_HOOK; $PY_ACTIVATE; $ENV_LOAD && python3 attacker/engine/caldera_dispatch_bridge.py --port 9000 2>&1 | tee tmp/bridge.log" C-m
wait_for bridge http://127.0.0.1:9000/health 60 || exit 1

# 6) Dashboard (+ /core proxy used by the evaluator)
tmux new-window -t "$SESSION" -n dashboard
tmux send-keys -t "$SESSION:dashboard" "$CONDA_HOOK; $PY_ACTIVATE; $ENV_LOAD && sudo -E env PATH=\"\$PATH\" python3 dashboard/dashboard_server.py 2>&1 | tee tmp/dashboard.log" C-m
wait_for dashboard "http://127.0.0.1:${DASHBOARD_PORT:-8088}/" 60 || exit 1

# 7) Full health check with the Claude backend
echo
LLM_HEALTH_BACKEND=claude bash scripts/check_stack_health.sh
echo
echo "Testbed up. Dashboard: http://127.0.0.1:${DASHBOARD_PORT:-8088}/Dashboard.html   (tmux attach -t $SESSION)"
