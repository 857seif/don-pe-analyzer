#!/usr/bin/env bash
set -u

cd "$(dirname "$0")/.." || exit 1

json=$(mktemp)
trap 'rm -f "$json"' EXIT

if ! cargo test --release --features gui --no-run --message-format=json > "$json" 2>/dev/null; then
    echo "build failed - no suite numbers"
    exit 1
fi

list=$(mktemp)
trap 'rm -f "$json" "$list"' EXIT

jq -r 'select(.reason == "compiler-artifact") | .executable // empty' "$json" \
    | while read -r bin; do
        [ -x "$bin" ] || continue
        name=$(basename "$bin" | sed -E 's/-[0-9a-f]{16}$//')
        printf '%s\t%s\t%s\n' "$name" "$(stat -c %Y "$bin")" "$bin"
    done \
    | sort -t $'\t' -k1,1 -k2,2nr \
    | awk -F'\t' '!seen[$1]++ {print $3}' > "$list"

binaries=0
passed=0
failed=0
noresult=""
failures=""

while read -r bin; do
    out=$("$bin" --test-threads=1 2>&1)
    line=$(printf '%s\n' "$out" | grep -E '^test result:' | tail -1)
    if [ -z "$line" ]; then
        noresult="$noresult $(basename "$bin")"
        continue
    fi
    binaries=$((binaries + 1))
    p=$(printf '%s\n' "$line" | sed -E 's/.* ([0-9]+) passed.*/\1/')
    f=$(printf '%s\n' "$line" | sed -E 's/.* ([0-9]+) failed.*/\1/')
    passed=$((passed + p))
    failed=$((failed + f))
    if [ "$f" != "0" ]; then
        failures="$failures
  $(basename "$bin"): $f failed"
    fi
done < "$list"

echo "test binaries: $binaries"
echo "passed: $passed"
echo "failed: $failed"
if [ -n "$noresult" ]; then
    echo "no test summary (not test binaries):$noresult"
fi
if [ -n "$failures" ]; then
    echo "failures:$failures"
    exit 1
fi
exit 0
