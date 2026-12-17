#!/usr/bin/env bash
# Stop everything started by scripts/start_testbed.sh.
SESSION="${SESSION:-mtd}"
pkill -f dashboard/dashboard_server.py 2>/dev/null; sudo pkill -f dashboard/dashboard_server.py 2>/dev/null
pkill -f caldera_dispatch_bridge.py 2>/dev/null
tmux send-keys -t "$SESSION:topo" "exit" C-m 2>/dev/null; sleep 5
sudo mn -c >/dev/null 2>&1
pkill -f "ryu-manager" 2>/dev/null
[ "${KEEP_CALDERA:-0}" = "1" ] || pkill -f "server.py --insecure" 2>/dev/null
tmux kill-session -t "$SESSION" 2>/dev/null
echo "testbed stopped"
