import struct, sys
sys.path.insert(0,'/tmp/crypt')
exec(open('/tmp/crypt/mkalloc.py').read().split("if __name__")[0])
src=open('/tmp/crypt/asm/mk_aes.py').read()
ns={}
exec(src[src.index('SBOX = ['):src.index("if __name__=='__main__':")], ns)
expand=ns['expand']; encrypt_block=ns['encrypt_block']
def cbc_enc(key, iv, data):
    rk=expand(key); out=bytearray(); prev=iv
    for off in range(0,len(data),16):
        blk=bytes(a^b for a,b in zip(data[off:off+16],prev))
        c=encrypt_block(rk,blk); out+=c; prev=c
    return bytes(out)
if __name__=='__main__':
    base=0x140000000
    key=bytes(range(16))
    import os
    iv=os.urandom(16)
    inner=open('/tmp/crypt/inner1.exe','rb').read()
    head=inner.rstrip(b'\0')[:256]; inner=head+os.urandom(2048-256)
    ct=cbc_enc(key, iv, inner)
    code=open('/tmp/crypt/asm/aes.bin','rb').read()
    pro=bytearray()
    pro+=b'\x31\xc9'
    pro+=b'\xba'+struct.pack('<I',0x10000)
    pro+=b'\x41\xb8'+struct.pack('<I',0x3000)
    pro+=b'\x41\xb9'+struct.pack('<I',0x40)
    call_off=len(pro); pro+=b'\xff\x15'+b'\0\0\0\0'
    pro+=b'\x48\x89\xc7'
    pro+=b'\x48\xbd'+struct.pack('<Q',len(ct))
    stub=bytes(pro)+code
    disp=(base+0x2000+56)-(base+0x1000+call_off+6)
    stub=stub[:call_off+2]+struct.pack('<i',disp)+stub[call_off+6:]
    # .data: 0x100 zeros, key padded to 0x100, dense filler 0x100, 0x200 zeros, IV, ciphertext
    data=bytes(0x100)+key.ljust(0x100,b'\0')+bytes(range(256))+bytes(0x200)+iv+ct
    pe=pe64_import([('.text',stub,0x60000020,0x1000),('.idata',b'\0'*0x100,0xC0000040,0x2000),('.data',data,0xC0000040,0x6000)],0x1000,('kernel32.dll',['VirtualAlloc'],0x2000))
    open('/tmp/crypt/aescbc.exe','wb').write(pe)
    open('/tmp/crypt/aescbc-iv.bin','wb').write(iv)
    print('wrote aescbc.exe',len(pe),'iv at .data +0x500, ct at +0x510, ct',len(ct))
