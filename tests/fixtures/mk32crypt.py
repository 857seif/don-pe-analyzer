import struct

BASE = 0x400000
TEXT_RVA, IDATA_RVA, DATA_RVA = 0x1000, 0x2000, 0x3000
ILT_RVA = IDATA_RVA + 0x40
IAT_RVA = IDATA_RVA + 0x50
DLL_RVA = IDATA_RVA + 0x60
NAMES = ["VirtualAlloc", "ExitProcess"]

def name_rva(i):
    return IDATA_RVA + 0x70 + i * 0x20

def iat(i):
    return BASE + IAT_RVA + 4 * i

def decrypt_loop(blob_len, key=0x5A):
    c = bytearray()
    c += b"\xBE" + struct.pack("<I", BASE + DATA_RVA)
    c += b"\xB9" + struct.pack("<I", blob_len)
    loop = len(c)
    c += b"\x8A\x06"
    c += b"\x34" + bytes([key])
    c += b"\x88\x07"
    c += b"\x46"
    c += b"\x47"
    c += b"\x49"
    back = len(c) + 2 - loop
    c += b"\x75" + bytes([(256 - back) & 0xFF])
    return bytes(c)

def build_stub(blob_len, key=0x5A):
    c = bytearray()
    c += b"\x68" + struct.pack("<I", 0x40)
    c += b"\x68" + struct.pack("<I", 0x3000)
    c += b"\x68" + struct.pack("<I", 0x1000)
    c += b"\x68" + struct.pack("<I", 0)
    c += b"\xFF\x15" + struct.pack("<I", iat(0))
    c += b"\x89\xC7"
    c += decrypt_loop(blob_len, key)
    c += b"\x6A\x00"
    c += b"\xFF\x15" + struct.pack("<I", iat(1))
    return bytes(c)

def build_calls(blob_len, key=0x5A):
    c = bytearray()
    c += b"\x68" + struct.pack("<I", BASE + DATA_RVA + 0x1F0)
    c += b"\xFF\x15" + struct.pack("<I", iat(0))
    c += b"\x68" + struct.pack("<I", 0x40)
    c += b"\x68" + struct.pack("<I", 0x3000)
    c += b"\x68" + struct.pack("<I", 0x1000)
    c += b"\x68" + struct.pack("<I", 0)
    c += b"\xFF\x15" + struct.pack("<I", iat(1))
    c += b"\x89\xC7"
    c += decrypt_loop(blob_len, key)
    c += b"\x6A\x00"
    c += b"\xFF\x15" + struct.pack("<I", iat(2))
    return bytes(c)

def build_ignored(blob_len, key=0x5A):
    c = bytearray()
    c += b"\x6A\x00"
    c += b"\xFF\x15" + struct.pack("<I", iat(0))
    c += b"\x68" + struct.pack("<I", 0x8000)
    c += b"\x6A\x00"
    c += b"\x6A\x00"
    c += b"\xFF\x15" + struct.pack("<I", iat(1))
    c += b"\x68" + struct.pack("<I", 0x40)
    c += b"\x68" + struct.pack("<I", 0x3000)
    c += b"\x68" + struct.pack("<I", 0x1000)
    c += b"\x68" + struct.pack("<I", 0)
    c += b"\xFF\x15" + struct.pack("<I", iat(2))
    c += b"\x89\xC7"
    c += decrypt_loop(blob_len, key)
    c += b"\x6A\x00"
    c += b"\xFF\x15" + struct.pack("<I", iat(3))
    return bytes(c)

def idata_for(names):
    d = bytearray(0x200)
    struct.pack_into("<IIIII", d, 0x00, ILT_RVA, 0, 0, DLL_RVA, IAT_RVA)
    for i in range(len(names)):
        struct.pack_into("<I", d, 0x40 + 4 * i, name_rva(i))
        struct.pack_into("<I", d, 0x50 + 4 * i, name_rva(i))
    d[0x60:0x60 + len(b"kernel32.dll\0")] = b"kernel32.dll\0"
    for i, n in enumerate(names):
        off = 0x70 + i * 0x20
        struct.pack_into("<H", d, off, 0)
        d[off + 2: off + 2 + len(n) + 1] = n.encode() + b"\0"
    return bytes(d)

def pe32(text, data_blob, names):
    hdr = bytearray(b"MZ" + b"\0" * 0x3E)
    struct.pack_into("<I", hdr, 0x3C, 0x40)
    hdr += b"PE\0\0"
    hdr += struct.pack("<HHIIIHH", 0x14C, 3, 0, 0, 0, 224, 0x0102)
    opt = bytearray(224)
    struct.pack_into("<H", opt, 0, 0x10B)
    struct.pack_into("<I", opt, 4, 0x200)
    struct.pack_into("<I", opt, 8, 0x400)
    struct.pack_into("<I", opt, 16, TEXT_RVA)
    struct.pack_into("<I", opt, 20, TEXT_RVA)
    struct.pack_into("<I", opt, 24, IDATA_RVA)
    struct.pack_into("<I", opt, 28, BASE)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x200)
    struct.pack_into("<H", opt, 40, 4)
    struct.pack_into("<H", opt, 48, 4)
    struct.pack_into("<H", opt, 68, 3)
    struct.pack_into("<I", opt, 56, 0x4000)
    struct.pack_into("<I", opt, 60, 0x200)
    struct.pack_into("<I", opt, 92, 16)
    struct.pack_into("<II", opt, 104, IDATA_RVA, 0x100)
    def sec(name, vsize, rva, raw_off, chars):
        return name.ljust(8, b"\0") + struct.pack("<IIIIIIHHI", vsize, rva, vsize, raw_off, 0, 0, 0, 0, chars)
    sh = sec(b".text", len(text), TEXT_RVA, 0x200, 0x60000020)
    sh += sec(b".idata", 0x200, IDATA_RVA, 0x400, 0xC0000040)
    sh += sec(b".data", len(data_blob), DATA_RVA, 0x600, 0xC0000040)
    out = bytes(hdr) + bytes(opt) + sh
    out += b"\0" * (0x200 - len(out))
    out += text.ljust(0x200, b"\0")
    out += idata_for(names)
    out += data_blob.ljust(0x200, b"\0")
    return out

inner = open("syscall-stub.exe", "rb").read()
blob = bytes(b ^ 0x5A for b in inner)
open("crypt32-xor.exe", "wb").write(pe32(build_stub(len(inner)), blob, NAMES))
CALLS = ["GetSystemTimeAsFileTime", "VirtualAlloc", "ExitProcess"]
open("crypt32-calls.exe", "wb").write(pe32(build_calls(len(inner)), blob, CALLS))
IGNORED = ["SetUnhandledExceptionFilter", "VirtualFree", "VirtualAlloc", "ExitProcess"]
open("crypt32-ignored.exe", "wb").write(pe32(build_ignored(len(inner)), blob, IGNORED))
print("written", len(inner))
