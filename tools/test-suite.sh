#!/usr/bin/env bash
set -u

cd "$(dirname "$0")/.." || exit 1

out=$(mktemp)
trap 'rm -f "$out"' EXIT

cargo test --release --features gui -- --test-threads=1 > "$out" 2>&1
status=$?

binaries=$(grep -c '^     Running ' "$out")
summary=$(grep -E '^test result:' "$out" | awk '{p+=$4; f+=$6} END {printf "passed: %d\nfailed: %d", p, f}')

echo "test binaries: $binaries"
printf '%s\n' "$summary"

if grep -qE '^test result: FAILED' "$out"; then
    echo "failing targets:"
    grep -E '^     Running |^test result: FAILED' "$out" | grep -B1 'FAILED' | grep '^     Running ' | sed 's/^     Running //'
    exit 1
fi

if [ "$status" -ne 0 ]; then
    echo "cargo exited $status"
    exit "$status"
fi
exit 0
