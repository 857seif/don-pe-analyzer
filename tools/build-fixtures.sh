#!/usr/bin/env bash
set -u

cd "$(dirname "$0")/.." || exit 1
cd tests/fixtures || exit 1

if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 is required to build the fixtures"
    exit 1
fi

upx_bin=""
for candidate in "${DON_UPX:-}" upx ../../tools/upx.exe; do
    [ -n "$candidate" ] || continue
    if "$candidate" --version >/dev/null 2>&1; then
        upx_bin="$candidate"
        break
    fi
done

echo "generators"
for g in mk32.py mk32crypt.py mk_inject.py mk_openproc.py; do
    [ -f "$g" ] || continue
    if python3 "$g" >/dev/null 2>&1; then
        echo "  $g"
    else
        echo "  $g failed"
    fi
done

pack() {
    src=$1
    out=$2
    shift 2
    if [ ! -f "$src" ]; then
        echo "  skip $out: $src is missing"
        return
    fi
    if "$upx_bin" -q -f "$@" -o "$out" "$src" >/dev/null 2>&1; then
        echo "  $out"
    else
        echo "  $out failed"
    fi
}

if [ -n "$upx_bin" ]; then
    echo "packing with $upx_bin"
    pack t64.exe t64-upx.exe -9
    pack t64.exe t64-upx-lzma.exe -9 --lzma
    pack c32-plain.exe c32-upx.exe -9
    pack c32-plain.exe c32-upx-lzma.exe -9 --lzma
else
    echo "packing skipped: no working upx (set DON_UPX, put upx on PATH, or use tools/upx.exe on Windows)"
fi

echo "fixture builds that read a packed file"
for g in mk_xoralloc_upx.py mk_upx_variants.py; do
    [ -f "$g" ] || continue
    if python3 "$g" >/dev/null 2>&1; then
        echo "  $g"
    else
        echo "  $g failed"
    fi
done

echo "fixtures the tests read that are still missing"
missing=0
for f in $(grep -rhoE 'tests/fixtures/[A-Za-z0-9._{}:-]+' ../*.rs | sed 's|tests/fixtures/||' | sort -u); do
    case "$f" in
        *'{'*|*'}'*) continue ;;
    esac
    if [ ! -f "$f" ]; then
        echo "  $f"
        missing=$((missing + 1))
    fi
done
if [ "$missing" -eq 0 ]; then
    echo "  none"
fi
