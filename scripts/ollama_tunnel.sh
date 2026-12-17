#!/usr/bin/env bash
# Keep the SSH tunnel to the GPU server's Ollama alive.
#
#   local 127.0.0.1:${LOCAL_PORT} (default 11435)  ->  GPU server localhost:${REMOTE_PORT} (default 11434)
#
# Every CHECK_SECONDS the watchdog asks Ollama for its model list through the
# tunnel.  If that fails (tunnel process gone, or alive but hung) it kills the
# old tunnel and opens a new one.  Optionally keeps a model loaded on the GPU.
#
# Usage:
#   bash scripts/ollama_tunnel.sh start      # start the watchdog in the background
#   bash scripts/ollama_tunnel.sh status     # tunnel + Ollama reachable?
#   bash scripts/ollama_tunnel.sh stop       # stop watchdog and tunnel
#   bash scripts/ollama_tunnel.sh run        # foreground (what "start" runs)
#
# Settings (environment variables):
#   SSH_HOST=reza@10.180.48.1  SSH_PORT=10500  LOCAL_PORT=11435  REMOTE_PORT=11434
#   CHECK_SECONDS=20  WARM_MODEL=qwen3-coder:30b (empty = no warming)  WARM_EVERY=300
#
# Needs password-less SSH (key) to the GPU server, once:
#   ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519   # only if you have no key yet
#   ssh-copy-id -p 10500 reza@10.180.48.1
set -uo pipefail

SSH_HOST="${SSH_HOST:-reza@10.180.48.1}"
SSH_PORT="${SSH_PORT:-10500}"
LOCAL_PORT="${LOCAL_PORT:-11435}"
REMOTE_PORT="${REMOTE_PORT:-11434}"
CHECK_SECONDS="${CHECK_SECONDS:-20}"
WARM_MODEL="${WARM_MODEL:-qwen3-coder:30b}"
WARM_EVERY="${WARM_EVERY:-300}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_DIR="$ROOT_DIR/tmp"
mkdir -p "$STATE_DIR"
LOG="$STATE_DIR/ollama_tunnel.log"
WATCH_PID_FILE="$STATE_DIR/ollama_tunnel_watchdog.pid"
TUNNEL_PID_FILE="$STATE_DIR/ollama_tunnel_ssh.pid"
URL="http://127.0.0.1:${LOCAL_PORT}"

log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG" >&2; }

ollama_ok() { curl -fsS -m 5 "$URL/api/tags" >/dev/null 2>&1; }

tunnel_pids() {
  pgrep -f "ssh .*-L ${LOCAL_PORT}:localhost:${REMOTE_PORT} .*${SSH_HOST}" 2>/dev/null || true
}

stop_tunnel() {
  local pids
  pids="$(tunnel_pids)"
  if [ -n "$pids" ]; then
    kill $pids 2>/dev/null || true
    sleep 1
    kill -9 $pids 2>/dev/null || true
  fi
  rm -f "$TUNNEL_PID_FILE"
}

start_tunnel() {
  stop_tunnel
  # -N no shell, keepalives detect a dead link in ~45 s, fail fast if the port is busy,
  # BatchMode: never wait for a password (key auth required).
  ssh -N -p "$SSH_PORT" \
      -o BatchMode=yes -o ConnectTimeout=10 \
      -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
      -o ExitOnForwardFailure=yes -o TCPKeepAlive=yes \
      -o StrictHostKeyChecking=accept-new \
      -L "${LOCAL_PORT}:localhost:${REMOTE_PORT}" "$SSH_HOST" >>"$LOG" 2>&1 &
  echo $! >"$TUNNEL_PID_FILE"
  for _ in $(seq 1 15); do
    sleep 1
    if ollama_ok; then
      log "tunnel up (pid $(cat "$TUNNEL_PID_FILE")): $URL -> $SSH_HOST:$REMOTE_PORT"
      return 0
    fi
    kill -0 "$(cat "$TUNNEL_PID_FILE")" 2>/dev/null || break
  done
  log "tunnel start FAILED (see $LOG; is key-based ssh to $SSH_HOST -p $SSH_PORT set up?)"
  return 1
}

warm_model() {
  [ -n "$WARM_MODEL" ] || return 0
  curl -fsS -m 300 "$URL/api/generate" \
    -d "{\"model\":\"$WARM_MODEL\",\"prompt\":\"ok\",\"stream\":false,\"keep_alive\":\"60m\",\"options\":{\"num_predict\":1}}" \
    >/dev/null 2>&1 && log "model $WARM_MODEL warm" || log "warming $WARM_MODEL failed"
}

run_watchdog() {
  exec 9>"$STATE_DIR/ollama_tunnel.lock"
  if ! flock -n 9; then
    echo "watchdog already running (pid $(cat "$WATCH_PID_FILE" 2>/dev/null))" >&2
    exit 1
  fi
  echo $$ >"$WATCH_PID_FILE"
  trap 'stop_tunnel; rm -f "$WATCH_PID_FILE"; log "watchdog stopped"; exit 0' INT TERM
  log "watchdog started: check every ${CHECK_SECONDS}s, warm '${WARM_MODEL}' every ${WARM_EVERY}s"
  ollama_ok && log "Ollama already reachable on $URL" || start_tunnel
  warm_model
  local last_warm failures=0
  last_warm=$(date +%s)
  while true; do
    sleep "$CHECK_SECONDS"
    if ollama_ok; then
      failures=0
    else
      failures=$((failures + 1))
      log "Ollama not reachable through the tunnel (check $failures) - reconnecting"
      if start_tunnel; then
        failures=0
        warm_model
        last_warm=$(date +%s)
      else
        sleep $(( failures < 6 ? failures * 10 : 60 ))   # back off while the server is down
      fi
    fi
    if [ -n "$WARM_MODEL" ] && [ $(( $(date +%s) - last_warm )) -ge "$WARM_EVERY" ]; then
      warm_model
      last_warm=$(date +%s)
    fi
  done
}

case "${1:-status}" in
  run) run_watchdog ;;
  start)
    if [ -f "$WATCH_PID_FILE" ] && kill -0 "$(cat "$WATCH_PID_FILE")" 2>/dev/null; then
      echo "watchdog already running (pid $(cat "$WATCH_PID_FILE"))"; exit 0
    fi
    nohup bash "$0" run >/dev/null 2>&1 &
    disown || true
    sleep 3
    echo "watchdog started (pid $!); log: $LOG"
    tail -3 "$LOG"
    ;;
  stop)
    if [ -f "$WATCH_PID_FILE" ]; then kill "$(cat "$WATCH_PID_FILE")" 2>/dev/null || true; fi
    stop_tunnel
    echo "stopped"
    ;;
  status)
    if [ -f "$WATCH_PID_FILE" ] && kill -0 "$(cat "$WATCH_PID_FILE")" 2>/dev/null; then
      echo "watchdog: running (pid $(cat "$WATCH_PID_FILE"))"; else echo "watchdog: NOT running"; fi
    echo "tunnel  : $(tunnel_pids | tr '\n' ' ')"
    if ollama_ok; then echo "ollama  : reachable on $URL"; curl -s -m 5 "$URL/api/ps"; echo; else echo "ollama  : NOT reachable on $URL"; fi
    tail -5 "$LOG" 2>/dev/null
    ;;
  *) echo "usage: $0 {start|stop|status|run}" >&2; exit 2 ;;
esac
