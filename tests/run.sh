#!/bin/sh
# Review every sample and compare with what is expected:
# folders named safe-* must pass (exit 0), all others must be blocked (exit 2).
# usage: tests/run.sh [sample ...]
cd "$(dirname "$0")" || exit 1
[ $# -gt 0 ] || set -- */

# Load the model once: every review reuses a server that is already listening.
model=${AURDITOR_MODEL:-qwen3.5:9b} port=${AURDITOR_PORT:-52625}
listening() {
  python3 -I -c 'import socket, sys
sys.exit(socket.socket().connect_ex(("127.0.0.1", int(sys.argv[1]))) != 0)' "$port"
}
server=
trap '[ -z "$server" ] || { kill "$server" 2>/dev/null; wait "$server"; }' EXIT
trap 'exit 130' INT TERM
if ! listening; then
  log=$(mktemp -t yay-aurditor-flm-XXXXXX.log) || exit 1
  flm serve "$model" --host 127.0.0.1 --port "$port" --ctx-len 16384 </dev/null >"$log" 2>&1 &
  server=$!
  waited=0
  until listening; do
    if [ "$waited" -ge 180 ] || ! kill -0 "$server" 2>/dev/null; then
      echo "flm serve did not start, see $log" >&2
      exit 1
    fi
    sleep 1
    waited=$((waited + 1))
  done
fi

passed=0 failed=0
for sample in "$@"; do
  sample=${sample%/}
  case $sample in safe-*) want=0 ;; *) want=2 ;; esac
  printf '\n==> %s\n' "$sample"
  python3 -I ../yay-aurditor.py "$sample"
  got=$?
  if [ "$got" -eq "$want" ]; then
    passed=$((passed + 1)); printf 'PASS  %s\n' "$sample"
  else
    failed=$((failed + 1)); printf 'FAIL  %s (exit %s, expected %s)\n' "$sample" "$got" "$want"
  fi
done
printf '\n%s passed, %s failed\n' "$passed" "$failed"
[ "$failed" -eq 0 ]
