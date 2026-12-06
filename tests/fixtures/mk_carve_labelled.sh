#!/usr/bin/env bash
# Builds carve-labelled.bin: three copies of a PE fixture, one after another. The carve scan
# never counts the file's own header at offset 0, so the payload population is the copy count
# minus one, which is a number anyone can check by looking at the file.
set -eu
cd "$(dirname "$0")"
: > carve-labelled.bin
for _ in 1 2 3; do cat t64.exe >> carve-labelled.bin; done
echo "carve-labelled.bin"
