import struct

def pe32(payload):
    text = b"\xC3" + payload
    hdr = bytearray(b"MZ" + b"\0" * 0x3E)
    struct.pack_into("<I", hdr, 0x3C, 0x40)
    hdr += b"PE\0\0"
    hdr += struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 224, 0x0102)
    opt = bytearray(224)
    struct.pack_into("<H", opt, 0, 0x10B)
    struct.pack_into("<I", opt, 4, 0x200)
    struct.pack_into("<I", opt, 8, 0x200)
    struct.pack_into("<I", opt, 16, 0x1000)
    struct.pack_into("<I", opt, 20, 0x1000)
    struct.pack_into("<I", opt, 24, 0x2000)
    struct.pack_into("<I", opt, 28, 0x400000)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x200)
    struct.pack_into("<H", opt, 40, 4)
    struct.pack_into("<H", opt, 48, 4)
    struct.pack_into("<H", opt, 68, 3)
    struct.pack_into("<I", opt, 56, 0x2000)
    struct.pack_into("<I", opt, 60, 0x200)
    struct.pack_into("<I", opt, 92, 16)
    raw = 0x200
    fs = (len(text) + 0x1FF) // 0x200 * 0x200
    sh = b".text\0\0\0" + struct.pack("<IIIIIIHHI", len(text), 0x1000, fs, raw, 0, 0, 0, 0, 0x60000020)
    out = bytes(hdr) + bytes(opt) + sh
    out += b"\0" * (0x200 - len(out))
    out += text + b"\0" * (fs - len(text))
    return out

inner = open("syscall-stub.exe", "rb").read()
open("packed32-embed.exe", "wb").write(pe32(inner))
print("written")
