#!/usr/bin/env python3
# Builds dotnet-labelled.exe: a 1536-byte managed assembly written byte by byte, with no
# compiler on the box. It carries one Module row, one TypeDef (Thing), one MethodDef (Run)
# whose body is eight bytes of IL, one user string and three identifier names. Every number
# the dotnet and il reports print for it is written here, so the hand count is the source.
# The metadata root is BSJB with five streams; the tiny method body header is the ECMA-335
# form (code size << 2 | 2).
import struct

def metadata():
    strings = b"\0Labelled\0Thing\0Run\0"
    us = b"\0" + bytes([0x05]) + "hi".encode('utf-16-le') + bytes([0x01])
    blob = b"\0" + bytes([0x03, 0x00, 0x00, 0x01])
    guid = b"\0" * 16
    t = bytearray()
    t += struct.pack('<I', 0)
    t += bytes([2, 0, 0, 1])
    t += struct.pack('<Q', (1 << 0) | (1 << 2) | (1 << 6))
    t += struct.pack('<Q', 0)
    t += struct.pack('<III', 1, 1, 1)
    t += struct.pack('<HHHHH', 0, 1, 1, 0, 0)
    t += struct.pack('<IHHHHH', 0, 10, 0, 0, 1, 1)
    t += struct.pack('<IHHHHH', 0x1300, 0, 0x0006, 16, 1, 1)
    return bytes(t), strings, us, blob, guid

tbl, strings, us, blob, guid = metadata()
streams = [("#~", tbl), ("#Strings", strings), ("#US", us), ("#Blob", blob), ("#GUID", guid)]
hdr = sum(8 + ((len(n) + 1 + 3) & ~3) for n, _ in streams)
root = bytearray()
root += b"BSJB" + struct.pack('<HHII', 1, 1, 0, 12) + b"v4.0.30319\0\0"
root += struct.pack('<HH', 0, len(streams))
pos = len(root) + hdr
where = {}
for n, d in streams:
    where[n] = pos
    pos += (len(d) + 3) & ~3
for n, d in streams:
    root += struct.pack('<II', where[n], len(d)) + n.encode() + b"\0"
    root += b"\0" * (((len(n) + 1 + 3) & ~3) - len(n) - 1)
for n, d in streams:
    root += b"\0" * (where[n] - len(root))
    root += d + b"\0" * (((len(d) + 3) & ~3) - len(d))
md = bytes(root)

il = bytes([0x72, 0x01, 0x00, 0x00, 0x70, 0x26, 0x00, 0x2A])
body = bytes([(len(il) << 2) | 2]) + il

cor = bytearray()
cor += struct.pack('<I', 72)
cor += struct.pack('<HH', 2, 5)
cor += struct.pack('<II', 0x1080, len(md))
cor += struct.pack('<I', 1)
cor += struct.pack('<I', 0)
cor += b"\0" * (72 - len(cor))

text = bytearray(0x400)
text[0:72] = cor
text[0x80:0x80 + len(md)] = md
text[0x300:0x300 + len(body)] = body

f = bytearray(0x200)
f[0:2] = b"MZ"
struct.pack_into('<I', f, 0x3c, 0x40)
f[0x40:0x44] = b"PE\0\0"
f[0x44:0x58] = struct.pack('<HHIIIHH', 0x014c, 1, 0, 0, 0, 224, 0x0102)
opt = bytearray(224)
opt[0:2] = struct.pack('<H', 0x10b)
opt[2] = 8
opt[3] = 0
struct.pack_into('<IIIII', opt, 4, 0x200, 0x200, 0, 0x1000, 0x1000)
struct.pack_into('<I', opt, 24, 0x2000)
struct.pack_into('<I', opt, 28, 0x400000)
struct.pack_into('<II', opt, 32, 0x1000, 0x200)
struct.pack_into('<HHHHHH', opt, 40, 4, 0, 0, 0, 4, 0)
struct.pack_into('<IIII', opt, 52, 0x2000, 0x200, 0, 3)
struct.pack_into('<HH', opt, 68, 0, 0)
struct.pack_into('<IIIIII', opt, 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
struct.pack_into('<II', opt, 96 + 14 * 8, 0x1000, 72)
f[0x58:0x58 + 224] = opt
sec = bytearray(40)
sec[0:8] = b".text\0\0\0"
struct.pack_into('<IIII', sec, 8, 0x400, 0x1000, 0x400, 0x200)
struct.pack_into('<I', sec, 36, 0x60000020)
f[0x138:0x138 + 40] = sec
f += text
open('/tmp/dotnet-scratch.exe', 'wb').write(f)
print('file', len(f), 'md', len(md), 'il', len(il))
