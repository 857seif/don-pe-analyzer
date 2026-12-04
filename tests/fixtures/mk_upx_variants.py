import os
import struct

here = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(here, 't64-upx.exe'), 'rb').read()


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


variants = {
    'upxmod-names': [rename_sections],
    'upxmod-magic': [clear_magic],
    'upxmod-header': [alter_header_fields],
    'upxmod-sizes': [zero_header_sizes],
    'upxmod-all': [rename_sections, clear_magic, clear_version_string],
}

for name, steps in variants.items():
    d = src
    for s in steps:
        d = s(d)
    open(os.path.join(here, name + '.exe'), 'wb').write(d)
