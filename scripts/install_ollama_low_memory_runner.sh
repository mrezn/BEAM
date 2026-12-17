#!/usr/bin/env bash
# Install or restore the reversible text-only llama-server shim.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR="${OLLAMA_INSTALL_DIR:?set OLLAMA_INSTALL_DIR to the extracted Ollama installation directory}"
RUNNER="$INSTALL_DIR/lib/ollama/llama-server"
ORIGINAL="$RUNNER.real"
SHIM="$ROOT_DIR/tools/ollama_runner_low_memory.py"

if [ "${1:-}" = "--restore" ]; then
  test -x "$ORIGINAL" || { echo "Original runner is missing: $ORIGINAL" >&2; exit 1; }
  rm -f "$RUNNER"
  mv "$ORIGINAL" "$RUNNER"
  echo "Restored original runner: $RUNNER"
  exit 0
fi

test -x "$RUNNER" || { echo "Runner is missing or not executable: $RUNNER" >&2; exit 1; }
test -f "$SHIM" || { echo "Shim is missing: $SHIM" >&2; exit 1; }

if [ ! -e "$ORIGINAL" ]; then
  mv "$RUNNER" "$ORIGINAL"
elif cmp -s "$RUNNER" "$SHIM"; then
  echo "Low-memory runner already installed: $RUNNER"
  exit 0
else
  echo "Refusing to replace $RUNNER because $ORIGINAL already exists" >&2
  exit 1
fi

install -m 0755 "$SHIM" "$RUNNER"
echo "Installed low-memory runner: $RUNNER"
echo "Original retained at: $ORIGINAL"
