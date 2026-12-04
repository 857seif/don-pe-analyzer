import sys, os
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from mkalloc import pe64_import, stub_alloc

base = 0x140000000
inner = open(os.path.join(here, 't64-upx.exe'), 'rb').read()
key = 0x5a
enc = bytes(c ^ key for c in inner)
idata_rva = 0x2000
data_rva = 0x3000
code_va = base + 0x1000
iat_va = base + idata_rva + 20 * 2 + 16
stub = stub_alloc(base + data_rva, len(enc), key, len(enc) + 0x1000, iat_va, code_va)
pe = pe64_import(
    [('.text', stub, 0x60000020, 0x1000), ('.idata', b'\0' * 0x100, 0xC0000040, idata_rva), ('.data', enc, 0xC0000040, data_rva)],
    0x1000,
    ('kernel32.dll', ['VirtualAlloc'], idata_rva),
)
open(os.path.join(here, 'crypt-xoralloc-upx.exe'), 'wb').write(pe)
