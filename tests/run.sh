#!/bin/sh
# Review every sample and compare with what is expected:
# folders named safe-* must pass (exit 0), all others must be blocked (exit 2).
# usage: tests/run.sh [sample ...]
cd "$(dirname "$0")" || exit 1
[ $# -gt 0 ] || set -- */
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
