import struct, sys
sys.path.insert(0,'/tmp/crypt')
exec(open('/tmp/crypt/mkalloc.py').read().split("if __name__")[0])
DELTA=0x9E3779B9
def k4(key): return list(struct.unpack('<4I', key))
def tea_enc_block(pt, key, xtea=False):
    v0,v1=struct.unpack('<2I', pt); k=k4(key); s=0
    if xtea:
        for _ in range(32):
            v0=(v0+((((v1<<4)^(v1>>5))+v1)^(s+k[s&3])))&0xffffffff
            s=(s+DELTA)&0xffffffff
            v1=(v1+((((v0<<4)^(v0>>5))+v0)^(s+k[(s>>11)&3])))&0xffffffff
    else:
        for _ in range(32):
            s=(s+DELTA)&0xffffffff
            v0=(v0+((((v1<<4)+k[0])^(v1+s)^((v1>>5)+k[1]))))&0xffffffff
            v1=(v1+((((v0<<4)+k[2])^(v0+s)^((v0>>5)+k[3]))))&0xffffffff
    return struct.pack('<2I',v0,v1)
def tea_enc(data,key,xtea=False):
    n=len(data)//8*8
    return b''.join(tea_enc_block(data[i:i+8],key,xtea) for i in range(0,n,8))
def xxtea_enc(data,key):
    M=0xffffffff
    k=k4(key)
    n=(len(data)+3)//4+1
    v=list(struct.unpack('<%dI'%(len(data)//4), data[:len(data)//4*4]))
    if len(data)%4: v.append(int.from_bytes(data[len(data)//4*4:],'little'))
    v.append(len(data))
    def MX(z,y,s,e,p):
        return (((((z>>5)^((y<<2)&M))&M)+(((y>>3)^((z<<4)&M))&M))^(((s^y)+(k[(p&3)^e]^z))&M))&M
    rounds=6+52//n; s=0; z=v[n-1]
    for _ in range(rounds):
        s=(s+DELTA)&M; e=(s>>2)&3
        for p in range(n-1):
            y=v[p+1]
            v[p]=(v[p]+MX(z,y,s,e,p))&M; z=v[p]
        y=v[0]
        v[n-1]=(v[n-1]+MX(z,y,s,e,n-1))&M; z=v[n-1]
    return struct.pack('<%dI'%n,*v)

if __name__=='__main__':
    base=0x140000000
    key=bytes(range(16))
    inner=open('/tmp/crypt/inner1.exe','rb').read()
    # A real payload is dense; a PE padded with zeros encrypts to repeating
    # blocks under ECB and looks like low-entropy stub data. Trim, then pad with
    # incompressible filler so the fixture behaves like a packed payload.
    import os
    head=inner.rstrip(b'\0')
    inner=head[:256]+os.urandom(2048-256)
    code=open('/tmp/crypt/asm/aes.bin','rb').read()
    for name, ct in [('tea', tea_enc(inner,key,False)), ('xtea', tea_enc(inner,key,True)), ('xxtea', xxtea_enc(inner,key))]:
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
        # .data: 0x100 zeros, key padded to 0x100, 0x100 filler, 0x200 zeros, 16 zeros, ciphertext
        data=bytes(0x100)+key.ljust(0x100,b'\0')+bytes(range(256))+bytes(0x200)+bytes(16)+ct
        pe=pe64_import([('.text',stub,0x60000020,0x1000),('.idata',b'\0'*0x100,0xC0000040,0x2000),('.data',data,0xC0000040,0x6000)],0x1000,('kernel32.dll',['VirtualAlloc'],0x2000))
        out='/tmp/crypt/%s.exe'%name
        open(out,'wb').write(pe)
        print('wrote',out,len(pe),'ct',len(ct),'at .data +0x%x'%(len(data)-len(ct)))
