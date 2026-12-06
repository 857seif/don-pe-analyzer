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

echo "fixtures that are t64.exe with patched section names"
if [ -f t64.exe ]; then
    python3 - <<'PYGEN'
import hashlib, struct

base = open('t64.exe', 'rb').read()
pe = struct.unpack_from('<I', base, 0x3c)[0]
nsec = struct.unpack_from('<H', base, pe + 6)[0]
opt = struct.unpack_from('<H', base, pe + 20)[0]
tab = pe + 24 + opt

# Each file is named for the claim its section names make, not for what it is: every one of these
# is t64.exe with the name fields patched, so a test that reads one tests name evidence only.
edits = [
    ('t64-renamed-sections-themida.exe',
     [b'.themida', b'.winlice', b'.data\x00\x00\x00', b'.pdata\x00\x00', b'.rsrc\x00\x00\x00', b'.reloc\x00\x00'],
     None),
    ('t64-renamed-sections-vmprotect.exe',
     [b'.vmp0\x00\x00\x00', b'.vmp1\x00\x00\x00', b'.vmp2\x00\x00\x00', b'.pdata\x00\x00', b'.rsrc\x00\x00\x00', b'.reloc\x00\x00'],
     None),
    ('t64-renamed-sections-obsidium.exe',
     [b'.text\x00\x00\x00', b'.rdata\x00\x00', b'.data\x00\x00\x00', b'.obsid\x00\x00', b'.rsrc\x00\x00\x00', b'.reloc\x00\x00'],
     (0x367c, b'\xe8\x47\x19\x00\x00\x00')),
    ('t64-renamed-sections-aspack.exe',
     [b'.aspack\x00', b'.adata\x00\x00', b'.data\x00\x00\x00', b'.pdata\x00\x00', b'.rsrc\x00\x00\x00', b'.reloc\x00\x00'],
     None),
    ('t64-renamed-sections-enigma.exe',
     [b'.text\x00\x00\x00', b'.enigma1', b'.enigma2', b'.pdata\x00\x00', b'.rsrc\x00\x00\x00', b'.reloc\x00\x00'],
     None),
]
for name, names, patch in edits:
    out = bytearray(base)
    for i, n in enumerate(names):
        off = tab + 40 * i
        out[off:off + 8] = n
    if patch:
        out[patch[0]:patch[0] + len(patch[1])] = patch[1]
    open(name, 'wb').write(bytes(out))
    what = 'section names only'
    if patch:
        what = 'section names plus six bytes at 0x%x in the entry-point stub' % patch[0]
    print('  %s %s (%s)' % (name, hashlib.sha256(out).hexdigest(), what))
PYGEN
else
    echo "  skip: t64.exe is missing"
fi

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

if [ -x mk_switch_sample.sh ]; then
    echo "compiled fixtures"
    ./mk_switch_sample.sh || echo "  mk_switch_sample.sh failed"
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

echo "fixture provenance, per file"
python3 - <<'PYGEN'
import hashlib, os

# published: a third-party binary, shipped as it was published. Every other file in this folder is
# synthetic: built by this script, by a generator it runs, or by the test suite from bytes made here.
# Sample binaries are not committed to git, so a published file that is absent is reported with the
# hash to look for, and the tests that read it skip it.
published = {
    'mpress-real.exe': '2852680c94a9d68cdab285012d9328a1ceca290db60c9e35155c2bb3e46a41b4',
    'themida-7z-real.exe': 'd9f0a77d9459a1051da1439905f557292738703aee57726d318c6f91ad534ff3',
    'vmprotect-x64-test-real.exe': '45bb002770f0b29f6f31608d63174587421ea6fd1df00f08a290a4d23a0ba78b',
    'petite-7z-real.exe': 'b2179e39f4a9201a0cf56d8695da19226cab1c433b8fd2bfe40b5a58295a75a2',
}
# Per-file provenance for the fixtures this script builds by patching t64.exe. Each one is named for
# the claim its section names make, and only obsidium carries a change outside the name fields.
notes = {
    't64-renamed-sections-themida.exe': 'synthetic: t64.exe with the section names patched, nothing else',
    't64-renamed-sections-vmprotect.exe': 'synthetic: t64.exe with the section names patched, nothing else',
    't64-renamed-sections-enigma.exe': 'synthetic: t64.exe with the section names patched, nothing else',
    't64-renamed-sections-aspack.exe': 'synthetic: t64.exe with the section names patched, nothing else',
    't64-renamed-sections-obsidium.exe': 'synthetic: t64.exe with the section names patched and six bytes at 0x367c in the entry-point stub, the only one of the five that is not names-only',
}
skip = ('.py', '.s', '.txt', '.md', '.json', '.sh')
for name in sorted(os.listdir('.')):
    if not os.path.isfile(name) or name.endswith(skip):
        continue
    want = published.get(name)
    if want is None:
        print('  %s: %s' % (name, notes.get(name, 'synthetic')))
        continue
    got = hashlib.sha256(open(name, 'rb').read()).hexdigest()
    if got == want:
        print('  %s: published, sha256 matches' % name)
    else:
        print('  %s: published, sha256 %s does not match the recorded %s' % (name, got, want))
for name in sorted(published):
    if not os.path.isfile(name):
        print('  %s: published, missing here (sha256 %s); the tests that read it skip it' % (name, published[name]))
PYGEN
