#!/usr/bin/env bash
# Builds switch-sample.exe from switch_sample.c with the system compiler and linker, so the
# fixture is reproducible from source in this folder. -O2 is what turns the switch into a
# jump table; the linker emulation i386pep produces a 64-bit PE.
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
gcc -O2 -c -ffreestanding -fno-pic -fno-stack-protector -fno-ident -mno-red-zone switch_sample.c -o "$tmp/switch_sample.o"
ld -m i386pep --image-base 0x400000 -e switch_entry --subsystem console --no-insert-timestamp -o switch-sample.exe "$tmp/switch_sample.o"
echo "switch-sample.exe"
