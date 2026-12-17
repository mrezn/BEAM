#!/usr/bin/env bash
# Drive the MTD-extension actions against the Ryu controller so their evidence
# (rotation directory, stale probes, meter drops, node hardening) is populated
# and visible on the dashboard and in /mtd/status -- independent of whether the
# game happens to select them.
#
# Use it to *demonstrate* IP shuffling / rate limiting / hardening while a
# scenario runs, and to capture the empirical figures.
#
# Usage:
#   bash scripts/drive_mtd_actions.sh rotate   edge2_gw 30      # start rotation (T=30s)
#   bash scripts/drive_mtd_actions.sh rotate   edge2_vm_s4 10   # fast rotation
#   bash scripts/drive_mtd_actions.sh limit    sen4 128         # rate limit 128 kbps
#   bash scripts/drive_mtd_actions.sh harden   edge2_vm_s4 3.0  # harden (x3 attack cost)
#   bash scripts/drive_mtd_actions.sh clear    edge2_gw         # stop rotation / clear target
#   bash scripts/drive_mtd_actions.sh clear-all
#   bash scripts/drive_mtd_actions.sh status                    # pretty-print /mtd/status
set -uo pipefail

RYU="${DASHBOARD_RYU_URL:-http://127.0.0.1:8080}"
ACTION_URL="${RYU}/mtd/action"

post() { curl -s -X POST "$ACTION_URL" -H 'Content-Type: application/json' -d "$1" | python3 -m json.tool; }

case "${1:-}" in
  rotate)
    TARGET="${2:?target required}"; TTL="${3:-30}"
    post "{\"action\":\"rotate_address\",\"target\":\"${TARGET}\",\"ttl_seconds\":${TTL}}" ;;
  limit)
    TARGET="${2:?target required}"; KBPS="${3:-128}"
    post "{\"action\":\"rate_limit\",\"target\":\"${TARGET}\",\"kbps\":${KBPS}}" ;;
  harden)
    TARGET="${2:?target required}"; MULT="${3:-3.0}"
    post "{\"action\":\"harden_node\",\"target\":\"${TARGET}\",\"attack_cost_multiplier\":${MULT}}" ;;
  clear)
    TARGET="${2:?target required}"
    post "{\"action\":\"clear_target_policy\",\"target\":\"${TARGET}\"}" ;;
  clear-all)
    curl -s -X DELETE "${RYU}/mtd/actions" | python3 -m json.tool ;;
  addresses)
    curl -s "${RYU}/mtd/addresses" | python3 -m json.tool ;;
  meters)
    curl -s "${RYU}/mtd/meters" | python3 -m json.tool ;;
  status)
    curl -s "${RYU}/mtd/status" | python3 -c "
import sys, json
s = json.load(sys.stdin)
rot = s.get('address_rotation', {})
print('rotating interfaces:')
for i in rot.get('rotating_interfaces', []):
    print(f\"  {i['node_id']:14s} {i['real_ip']:12s} -> {i['virtual_ip']:12s} epoch {i['epoch']} next {i['seconds_until_rotation']}s\")
print('rotations_total :', rot.get('rotations_total'))
print('stale probes    :', (rot.get('stale_probes') or {}).get('stale_probe_packets_total'))
print('hardened nodes  :', list((s.get('hardened_nodes') or {}).keys()))
m = s.get('meter_stats', {}).get('totals', {})
print('meter drop ratio:', m.get('packet_drop_ratio'), 'dropped', m.get('dropped_packets'))
" ;;
  *)
    echo "usage: $0 {rotate|limit|harden|clear|clear-all|addresses|meters|status} [target] [value]"; exit 1 ;;
esac
