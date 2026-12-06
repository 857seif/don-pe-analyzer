#!/usr/bin/env bash
# Builds strings-labelled.txt: a run exactly at the six character minimum, a run one byte
# under it, two runs split by a single non-printable byte, and one UTF-16LE run. The minimum
# length comparison is where an off-by-one hides, so the fixture sits on both sides of it.
set -eu
cd "$(dirname "$0")"
{
  printf 'abcdef\n'
  printf 'abcde\n'
  printf 'ghijkl\001mnopqr\n'
  printf 'utf16run' | iconv -f UTF-8 -t UTF-16LE
  printf '\n'
} > strings-labelled.txt
echo "strings-labelled.txt"
