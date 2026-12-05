import os
import struct

here = os.path.dirname(os.path.abspath(__file__))


def layout(d):
    pe = struct.unpack_from('<I', d, 0x3c)[0]
    n = struct.unpack_from('<H', d, pe + 6)[0]
    opt = struct.unpack_from('<H', d, pe + 20)[0]
    st = pe + 24 + opt
    secs = []
    for i in range(n):
        o = st + i * 40
        vs, va, rs, ro = struct.unpack_from('<IIII', d, o + 8)
        ch = struct.unpack_from('<I', d, o + 36)[0]
        secs.append({'o': o, 'va': va, 'vs': vs, 'ro': ro, 'rs': rs, 'ch': ch})
    ep = struct.unpack_from('<I', d, pe + 24 + 16)[0]
    return pe, secs, ep


def insn_len(b, i):
    op = b[i]
    if 0x50 <= op <= 0x5f or op in (0x60, 0x61, 0x90, 0xcc):
        return 1
    if op in (0x48, 0x4c, 0x66, 0x67):
        return 1 + insn_len(b, i + 1)
    if 0xb8 <= op <= 0xbf:
        return 5
    if op in (0x8d, 0x8b, 0x89, 0x83, 0x80):
        m = b[i + 1]
        mod, rm = m >> 6, m & 7
        n = 2 + (1 if rm == 4 else 0)
        if mod == 0 and rm == 5:
            n += 4
        elif mod == 1:
            n += 1
        elif mod == 2:
            n += 4
        return n + (1 if op == 0x83 else (4 if op == 0x80 else 0))
    raise ValueError('opcode %02x at %d' % (op, i))


def patch_stub_entry(d):
    pe, secs, ep = layout(d)
    src = next(s for s in secs if s['va'] <= ep < s['va'] + max(s['vs'], s['rs']))
    eoff = src['ro'] + (ep - src['va'])
    cut = 0
    while cut < 5:
        cut += insn_len(d, eoff + cut)
    orig = d[eoff:eoff + cut]
    last = max(secs, key=lambda s: s['ro'])
    new_off = (len(d) + 0x1ff) & ~0x1ff
    tramp_va = last['va'] + (new_off - last['ro'])
    back = (ep + cut) - (tramp_va + cut + 5)
    fwd = tramp_va - (ep + 5)
    out = bytearray(d)
    if len(out) < new_off:
        out += b'\0' * (new_off - len(out))
    out += orig + b'\xe9' + struct.pack('<i', back)
    out += b'\0' * (0x200 - (cut + 5))
    out[eoff:eoff + 5] = b'\xe9' + struct.pack('<i', fwd)
    out[eoff + 5:eoff + cut] = b'\x90' * (cut - 5)
    need_raw = new_off + 0x200 - last['ro']
    struct.pack_into('<I', out, last['o'] + 16, need_raw)
    struct.pack_into('<I', out, last['o'] + 8, need_raw)
    struct.pack_into('<I', out, last['o'] + 36, last['ch'] | 0x20000020)
    struct.pack_into('<I', out, pe + 24 + 56, last['va'] + need_raw)
    return bytes(out)


def section_table(d):
    pe = struct.unpack_from('<I', d, 0x3c)[0]
    n = struct.unpack_from('<H', d, pe + 6)[0]
    opt = struct.unpack_from('<H', d, pe + 20)[0]
    return pe, [pe + 24 + opt + i * 40 for i in range(n)]


def rename_sections(d):
    d = bytearray(d)
    pe, secs = section_table(d)
    for i, off in enumerate(secs):
        d[off:off + 8] = (b'.s%02x' % (i + 7)).ljust(8, b'\0')
    return bytes(d)


def clear_magic(d):
    d = bytearray(d)
    i = d.find(b'UPX!')
    while i >= 0:
        d[i:i + 4] = b'\0\0\0\0'
        i = d.find(b'UPX!', i + 4)
    return bytes(d)


def clear_version_string(d):
    d = bytearray(d)
    i = d.find(b'UPX!')
    if i >= 6:
        d[i - 6:i - 1] = b'\0' * 5
    return bytes(d)


def alter_header_fields(d):
    d = bytearray(d)
    i = d.find(b'UPX!')
    if i >= 0:
        d[i + 4] ^= 0x5a
        d[i + 5] ^= 0x33
        d[i + 6] = 0
    return bytes(d)


def zero_header_sizes(d):
    d = bytearray(d)
    i = d.find(b'UPX!')
    if i >= 0:
        d[i + 12:i + 28] = b'\0' * 16
    return bytes(d)


out_dir = os.path.join(here, 'upx-variants')


def variants_for(src_path, prefix):
    os.makedirs(out_dir, exist_ok=True)
    src = open(os.path.join(here, src_path), 'rb').read()
    for name, steps in variant_steps.items():
        d = src
        for s in steps:
            d = s(d)
        open(os.path.join(out_dir, prefix + '-' + name + '.exe'), 'wb').write(d)


variant_steps = {
    'names': [rename_sections],
    'magic': [clear_magic],
    'header': [alter_header_fields],
    'sizes': [zero_header_sizes],
    'all': [rename_sections, clear_magic, clear_version_string],
    'stub': [patch_stub_entry],
    'stuball': [rename_sections, clear_magic, clear_version_string, patch_stub_entry],
}

for src_path, prefix in [
    ('t64-upx.exe', 'upxmod'),
    ('t64-upx-lzma.exe', 'upxlz'),
    ('c32-upx.exe', 'upx32'),
    ('c32-upx-lzma.exe', 'upx32lz'),
]:
    variants_for(src_path, prefix)
