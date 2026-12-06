#!/usr/bin/env bash
# Builds archive-labelled.zip: two plain members and one encrypted member, so the archive
# report's triaged line has a population that can be counted by hand. The password is fixed
# and public on purpose: the file holds nothing but the words below.
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf 'hello\n' > "$tmp/plain.txt"
printf 'a,b\n1,2\n' > "$tmp/data.csv"
printf 'topsecret\n' > "$tmp/secret.txt"
rm -f archive-labelled.zip
(cd "$tmp" && zip -q "$OLDPWD/archive-labelled.zip" plain.txt data.csv && zip -q -P fixture "$OLDPWD/archive-labelled.zip" secret.txt)
echo "archive-labelled.zip"
