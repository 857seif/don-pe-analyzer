# Build two look-alike fixtures for the "clean file, encrypted payload" case:
#   reddit-enc.exe    payload XOR-encrypted in .data, decrypted in place at runtime
#   reddit-plain.exe  identical wrapper, payload stored in the clear (no decryption)
# Nothing here is malware: the payload is a second tiny PE that only prints strings.
import struct, os, zlib

def pe64(sections, entry_rva=0x1000, image_base=0x140000000, dll=False):
    nsec=len(sections)
    hdr=bytearray(b'MZ'+b'\0'*0x3e); struct.pack_into('<I',hdr,0x3c,0x40)
    hdr+=b'PE\0\0'
    hdr+=struct.pack('<HHIIIHH',0x8664,nsec,0x5f000000,0,0,240,0x0022 if dll else 0x0023)
    opt=bytearray(240)
    struct.pack_into('<H',opt,0,0x20b)
    struct.pack_into('<I',opt,16,entry_rva)
    struct.pack_into('<Q',opt,24,image_base)
    struct.pack_into('<I',opt,32,0x1000); struct.pack_into('<I',opt,36,0x200)
    struct.pack_into('<H',opt,40,6); struct.pack_into('<H',opt,48,6)
    raw=0x400; body=bytearray(); sh=bytearray(); rva=0x1000; total=0
    for (name,data,ch) in sections:
        vs=len(data); fs=(len(data)+0x1ff)//0x200*0x200
        sh+=name.encode()[:8].ljust(8,b'\0')+struct.pack('<IIIIIIHHI',vs,rva,fs,raw,0,0,0,0,ch)
        body+=data+b'\0'*(fs-len(data)); raw+=fs
        rva+=(vs+0xfff)//0xfff*0x1000
        total=rva
    struct.pack_into('<I',opt,56,total)
    struct.pack_into('<I',opt,60,0x400)
    struct.pack_into('<H',opt,68,3)
    struct.pack_into('<I',opt,108,16)
    out=bytes(hdr)+bytes(opt)+bytes(sh)
    out+=b'\0'*(0x400-len(out))
    return out+bytes(body)

BASE=0x140000000
# The payload: a small PE carrying the "malware" strings an analyst would look for.
payload = pe64([
    ('.text', b'\xc3'+b'\x90'*15, 0x60000020),
    ('.rdata',
     b'http://update-checker.example-cdn.net/gate.php\0'
     b'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\0'
     b'Global\\MSCTF.Sync.0x2A1\0'
     b'Mozilla/5.0 (Windows NT 10.0; Win64; x64)\0'
     b'cmd.exe /c schtasks /create /tn Updater /tr %s\0',
     0x40000040),
])
# Real malware compresses before it encrypts, so the stored blob is dense. Do the
# same: the encrypted variant stores zlib(payload) XOR 0x5A, the plain one stores
# the payload as-is so its strings are readable.
KEY=0x5A
packed = zlib.compress(payload, 9)
enc = bytes(c ^ KEY for c in packed)

def stub_inplace(payload_va, n, key, decrypt=True):
    b=bytearray()
    b+=b'\x48\xbe'+struct.pack('<Q',payload_va)   # mov rsi, va
    b+=b'\x48\x89\xf7'                             # mov rdi, rsi
    if decrypt:
        b+=b'\xb9'+struct.pack('<I',n)             # mov ecx, n
        loop=len(b)
        b+=b'\x8a\x06'                             # mov al,[rsi]
        b+=b'\x34'+bytes([key])                    # xor al, key
        b+=b'\x88\x07'                             # mov [rdi],al
        b+=b'\x48\xff\xc6'                         # inc rsi
        b+=b'\x48\xff\xc7'                         # inc rdi
        b+=b'\xff\xc9'                             # dec ecx
        b+=b'\x75'+struct.pack('<b', loop-(len(b)+2))  # jnz loop
    b+=b'\x48\xb8'+struct.pack('<Q',payload_va)    # mov rax, payload
    b+=b'\xff\xe0'                                 # jmp rax
    return bytes(b)

benign = (b'ProductName: Windows Updater\0'
          b'CompanyName: Contoso Ltd\0'
          b'FileDescription: Keeps your system up to date\0'
          b'OriginalFilename: updater.exe\0')

def build(path, encrypted):
    pay_rva=0x2000; pay_va=BASE+pay_rva
    data = enc if encrypted else payload
    code = stub_inplace(pay_va, len(data), KEY, decrypt=encrypted)
    img = pe64([('.text', code, 0x60000020), ('.data', data, 0xC0000040), ('.rdata', benign, 0x40000040)])
    open(path,'wb').write(img)
    print(path, 'size', len(img), 'stub', len(code), 'payload', len(data), 'encrypted' if encrypted else 'plaintext')

build('/tmp/reddit/reddit-enc.exe', True)
build('/tmp/reddit/reddit-plain.exe', False)
