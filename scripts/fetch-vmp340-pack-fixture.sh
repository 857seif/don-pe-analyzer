#!/bin/sh
# Fetch the fixture that makes the unpack gate fire on a real partial result.
#
# The binary is a benign demo program packed by VMProtect 3.4.0. It is not
# committed: the source corpus carries no licence file, so the repository does
# not redistribute it. This script fetches the exact file from the pinned commit,
# checks it against the recorded SHA-256, and puts it where the test looks.
#
# Usage: sh scripts/fetch-vmp340-pack-fixture.sh [--dir DIR]
#   --dir DIR   put the file in DIR instead of tests/fixtures
#
# Exit codes: 0 fetched and verified, 1 download or checksum failed,
#             2 the tools needed are not installed.

set -eu

COMMIT="a6e48cabfa0e4d8694464d7fbc2800524588a9b1"
URL="https://raw.githubusercontent.com/usernombre/VMProtect-Demo-Samples/${COMMIT}/samples/3.4.0/math.3.4.0-pack.exe"
SHA256="f51c3de5c92db85a913bfdd9722d8c7444f7f52770ec05cb432a15ac340e9024"
NAME="vmp340-pack-demo.exe"

DIR="$(dirname "$0")/../tests/fixtures"
while [ $# -gt 0 ]; do
    case "$1" in
        --dir) DIR="$2"; shift 2 ;;
        -h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

if ! command -v curl >/dev/null 2>&1; then
    echo "curl is needed to fetch the fixture" >&2
    exit 2
fi

mkdir -p "$DIR"
OUT="$DIR/$NAME"
TMP="$OUT.part"

echo "fetching $URL"
if ! curl -fsSL -o "$TMP" "$URL"; then
    echo "download failed: $URL" >&2
    rm -f "$TMP"
    exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
    GOT="$(sha256sum "$TMP" | cut -d' ' -f1)"
elif command -v shasum >/dev/null 2>&1; then
    GOT="$(shasum -a 256 "$TMP" | cut -d' ' -f1)"
else
    echo "neither sha256sum nor shasum is installed, so the file cannot be checked" >&2
    rm -f "$TMP"
    exit 2
fi

if [ "$GOT" != "$SHA256" ]; then
    echo "checksum mismatch for $URL" >&2
    echo "  expected $SHA256" >&2
    echo "  got      $GOT" >&2
    rm -f "$TMP"
    exit 1
fi

mv "$TMP" "$OUT"
echo "verified and placed: $OUT"
echo "the partial-unpack test runs on the next 'cargo test'; without this file it skips"
