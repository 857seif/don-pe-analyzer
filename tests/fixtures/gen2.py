# Harder variants of the same idea, so recovery is not tuned to one sample.
#  enc-key  : zlib(payload) XOR 0xC3            (different key)
#  enc-two  : zlib(payload) XOR 0x5A then XOR with a repeating 8-byte key
#  enc-len  : 4-byte little-endian length + zlib(payload), XOR 0x5A
import struct, zlib, sys
sys.path.insert(0, '/tmp/reddit')
from gen import pe64, payload, BASE, benign  # reuse the builder and the payload

KEY1, KEY2 = 0x5A, 0xC3
KEY8 = bytes([0x13, 0x37, 0xAB, 0x0F, 0x77, 0xE1, 0x42, 0x99])

def xor1(b, k): return bytes(c ^ k for c in b)
def xorrep(b, k): return bytes(c ^ k[i % len(k)] for i, c in enumerate(b))

def stub_xor1(payload_va, n, key):
    b = bytearray(b'\x48\xbe' + struct.pack('<Q', payload_va) + b'\x48\x89\xf7')
    b += b'\xb9' + struct.pack('<I', n)
    loop = len(b)
    b += b'\x8a\x06' + b'\x34' + bytes([key]) + b'\x88\x07' + b'\x48\xff\xc6' + b'\x48\xff\xc7' + b'\xff\xc9'
    b += b'\x75' + struct.pack('<b', loop - (len(b) + 2))
    b += b'\x48\xb8' + struct.pack('<Q', payload_va) + b'\xff\xe0'
    return bytes(b)

def stub_two(payload_va, n, k1, k8):
    b = bytearray(b'\x48\xbe' + struct.pack('<Q', payload_va) + b'\x48\x89\xf7')
    b += b'\xb9' + struct.pack('<I', n)
    loop = len(b)
    b += b'\x8a\x06' + b'\x34' + bytes([k1]) + b'\x88\x07'
    b += b'\x48\xff\xc6' + b'\x48\xff\xc7' + b'\xff\xc9'
    b += b'\x75' + struct.pack('<b', loop - (len(b) + 2))
    # second pass: repeating 8-byte key, using rdx as the index
    b += b'\x48\xbe' + struct.pack('<Q', payload_va) + b'\x48\x89\xf7'
    b += b'\xb9' + struct.pack('<I', n)
    b += b'\x31\xd2'                                  # xor edx, edx
    loop2 = len(b)
    b += b'\x8a\x06'                                  # mov al, [rsi]
    b += b'\x8a\x1c\x15' + struct.pack('<I', 0x2000)  # placeholder, replaced below
    return None  # keep it simple: two-pass with a table is out of scope for a stub this size

def build_variant(path, blob, stub, rdata_extra=b''):
    pay_rva = 0x2000; pay_va = BASE + pay_rva
    code = stub(pay_va, len(blob))
    img = pe64([('.text', code, 0x60000020), ('.data', blob, 0xC0000040), ('.rdata', benign + rdata_extra, 0x40000040)])
    open(path, 'wb').write(img)
    print(path, 'size', len(img), 'stub', len(code), 'payload', len(blob))

packed = zlib.compress(payload, 9)
build_variant('/tmp/reddit/reddit-enc-key.exe', xor1(packed, KEY2), lambda va, n: stub_xor1(va, n, KEY2))
build_variant('/tmp/reddit/reddit-enc-len.exe', xor1(struct.pack('<I', len(packed)) + packed, KEY1), lambda va, n: stub_xor1(va, n, KEY1))
build_variant('/tmp/reddit/reddit-enc-two.exe', xorrep(xor1(packed, KEY1), KEY8), lambda va, n: stub_xor1(va, n, KEY1), rdata_extra=KEY8)
