#!/usr/bin/env bash
# Builds quiet-elf from quiet_elf.c with the system compiler. The flags are the point: PIE,
# full RELRO with BIND_NOW, a stack canary and FORTIFY give the ELF report a file with no
# findings, and leaving the binary unstripped keeps the symbol table so it is not flagged.
set -eu
cd "$(dirname "$0")"
gcc -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now -o quiet-elf quiet_elf.c
echo "quiet-elf"
