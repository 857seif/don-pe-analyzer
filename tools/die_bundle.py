#!/usr/bin/env python3
"""Pack the Detect It Easy PE database (db/PE plus shared top-level scripts) into src/data/die-db-pe.bin.
Usage: die_bundle.py /path/to/Detect-It-Easy/db OUT.bin [PE|Binary]
Format (zlib-compressed): repeated u16 name_len, name, u32 data_len, data. Source: MIT, see assets/DIE-LICENSE.txt."""
import os, struct, sys, zlib
db, out = sys.argv[1], sys.argv[2]
sub = sys.argv[3] if len(sys.argv) > 3 else "PE"
items = []
for n in sorted(os.listdir(db)):
    p = os.path.join(db, n)
    if os.path.isfile(p) and not n.endswith(('.md', '.txt', '.ini')):
        items.append((n, p))
for n in sorted(os.listdir(os.path.join(db, sub))):
    p = os.path.join(db, sub, n)
    if os.path.isfile(p):
        items.append((sub + '/' + n, p))
buf = bytearray()
for name, p in items:
    d = open(p, 'rb').read()
    nb = name.encode()
    buf += struct.pack('<H', len(nb)) + nb + struct.pack('<I', len(d)) + d
open(out, 'wb').write(zlib.compress(bytes(buf), 9))
print(len(items), 'files', len(buf), '->', os.path.getsize(out))
