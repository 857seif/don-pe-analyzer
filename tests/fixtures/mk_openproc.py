import struct
from mkalloc import pe64_import

BASE = 0x140000000
TEXT_RVA = 0x1000
IDATA_RVA = 0x2000
BLOB_RVA = 0x3000
IMPORTS = ["OpenProcess", "VirtualAlloc", "WriteProcessMemory", "ExitProcess"]

def iat_va(i, n=len(IMPORTS)):
    desc = 20 * 2
    ilt = IDATA_RVA + desc
    iat = ilt + 8 * (n + 1)
    return BASE + iat + 8 * i

def mov_rax(v):
    return b"\x48\xB8" + struct.pack("<Q", v)

def call_rax():
    return b"\xFF\x10"

def mov_imm32(reg, v):
    return reg + struct.pack("<I", v)

RCX = b"\x48\xC7\xC1"
RDX = b"\x48\xC7\xC2"
R8 = b"\x49\xC7\xC0"
R9 = b"\x49\xC7\xC1"

def build(blob, pid=0x844, key=0x5A):
    c = bytearray()
    c += mov_imm32(RCX, 0x1F0FFF)
    c += mov_imm32(RDX, 0)
    c += mov_imm32(R8, pid)
    c += mov_rax(iat_va(0)) + call_rax()
    c += b"\x49\x89\xC4"
    c += b"\x48\x31\xC9"
    c += mov_imm32(RDX, 0x1000)
    c += mov_imm32(R8, 0x3000)
    c += mov_imm32(R9, 0x40)
    c += mov_rax(iat_va(1)) + call_rax()
    c += b"\x48\x89\xC3"
    c += b"\x48\xBE" + struct.pack("<Q", BASE + BLOB_RVA)
    c += mov_imm32(RCX, len(blob))
    loop = len(c)
    c += b"\x8A\x06"
    c += b"\x34" + bytes([key])
    c += b"\x88\x03"
    c += b"\x48\xFF\xC6"
    c += b"\x48\xFF\xC3"
    c += b"\x48\xFF\xC9"
    back = len(c) + 2 - loop
    c += b"\x75" + bytes([(256 - back) & 0xFF])
    c += b"\x48\x81\xEB" + struct.pack("<I", len(blob))
    c += b"\x48\x83\xEC\x28"
    c += b"\x4C\x89\xE1"
    c += mov_imm32(RDX, 0x400000)
    c += b"\x49\x89\xD8"
    c += mov_imm32(R9, len(blob))
    c += b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00"
    c += mov_rax(iat_va(2)) + call_rax()
    c += b"\x48\x83\xC4\x28"
    c += b"\x48\x31\xC9"
    c += mov_rax(iat_va(3)) + call_rax()
    return bytes(c)

inner = pe64_import(
    [(".text", b"\x48\x31\xC9\xFF\x25\x00\x00\x00\x00", 0x60000020, 0x1000), (".idata", b"\0" * 0x100, 0xC0000040, 0x2000)],
    0x1000,
    ("kernel32.dll", ["ExitProcess"], 0x2000),
    image_base=BASE,
)
payload = bytearray(inner)
text = build(payload)
sections = [
    (".text", text, 0x60000020, TEXT_RVA),
    (".idata", b"\0" * 0x200, 0x40000040, IDATA_RVA),
    (".data", bytes(b ^ 0x5A for b in payload), 0xC0000040, BLOB_RVA),
]
img = pe64_import(sections, TEXT_RVA, ("kernel32.dll", IMPORTS, IDATA_RVA), image_base=BASE)
open("inject-openproc.bin", "wb").write(img)
print(len(img), "bytes written to inject-openproc.bin - a .bin, so the OS will not load it as an executable; the parser and the interpreter read it by content")
