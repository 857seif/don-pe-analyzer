import struct, os, random, sys

def pe(sections, machine=0x14c, chars=0x0102, opt_magic=0x10b, entry=0x1000, nsect_override=None,
       imports=None, exports=None, extra_dirs=None, subsystem=3):
    """sections: list of (name, data, chars). Builds a PE32 image."""
    nsec = len(sections)
    opt_size = 224 if opt_magic == 0x10b else 240
    hdr = bytearray(b'MZ' + b'\0'*0x3e)
    struct.pack_into('<I', hdr, 0x3c, 0x40)
    hdr += b'PE\0\0'
    coff = struct.pack('<HHIIIHH', machine, (nsect_override if nsect_override is not None else nsec), 0x5f000000, 0, 0, opt_size, chars)
    hdr += coff
    # optional header
    opt = bytearray(opt_size)
    struct.pack_into('<H', opt, 0, opt_magic)
    struct.pack_into('<I', opt, 16, entry)      # AddressOfEntryPoint
    struct.pack_into('<I', opt, 20, 0x1000)     # BaseOfCode
    struct.pack_into('<I', opt, 28, 0x400000)   # ImageBase
    struct.pack_into('<I', opt, 32, 0x1000)     # SectionAlignment
    struct.pack_into('<I', opt, 36, 0x200)      # FileAlignment
    struct.pack_into('<H', opt, 40, 6)          # OS ver
    struct.pack_into('<H', opt, 48, 6)          # subsystem ver
    struct.pack_into('<I', opt, 56, 0x2000)     # SizeOfImage
    struct.pack_into('<I', opt, 60, 0x200)      # SizeOfHeaders
    struct.pack_into('<H', opt, 68, subsystem)
    struct.pack_into('<I', opt, 92, 16)         # NumberOfRvaAndSizes
    dirs = {}
    if imports: dirs[1] = imports
    if exports: dirs[0] = exports
    if extra_dirs:
        for k,v in extra_dirs.items(): dirs[k]=v
    for i,(rva,size) in dirs.items():
        struct.pack_into('<II', opt, 96 + i*8, rva, size)
    hdr += opt
    # lay out sections
    raw = 0x400
    body = bytearray()
    shdrs = bytearray()
    rva = 0x1000
    offs = []
    for (name, data, ch) in sections:
        nm = name.encode('ascii','replace')[:8].ljust(8, b'\0')
        vsize = len(data)
        fsize = (len(data)+0x1ff)//0x200*0x200
        shdrs += nm + struct.pack('<IIIIIIHHI', vsize, rva, fsize, raw, 0, 0, 0, 0, ch)
        offs.append((raw, rva))
        body += data + b'\0'*(fsize-len(data))
        raw += fsize
        rva += (vsize+0xfff)//0xfff*0x1000
    out = bytes(hdr) + bytes(shdrs) + b'\0'*(0x400 - len(hdr) - len(shdrs))
    return out + bytes(body), offs

def write(name, data):
    p = '/tmp/adv/' + name
    open(p,'wb').write(data)
    print(p, len(data))

# 1. thousands of sections
secs = [(f's{i}' if i else '.text', b'\x90'*16, 0x60000020) for i in range(3000)]
d,_ = pe(secs); write('sections-3000.exe', d)
secs = [(f'.s{i%9}' , b'\xc3', 0x40000040) for i in range(60000)]
d,_ = pe(secs, nsect_override=60000); write('sections-60000.exe', d)

# 2. unicode-heavy strings (UTF-16LE domain-like junk and real)
u = ''.join(['пример.рф/путь?q=значение ', 'еxample.com ', '例え.テスト ', 'ex\u0430mple.com ']*200)
d,_ = pe([('.text', b'\xc3'*64, 0x60000020), ('.data', u.encode('utf-16-le'), 0x40000040)])
write('unicode-strings.exe', d)

# 3. huge single string, 4 MB ascii of domain-like tokens
big = ('a.b ' * 1000 + 'http://%s/%s ' * 200 + '1.2.3.4 ' * 100 + 'x@y ' * 50) * 200
d,_ = pe([('.text', b'\xc3'*64, 0x60000020), ('.rdata', big.encode(), 0x40000040)])
write('big-strings.exe', d)

# 4. deeply nested resources: build a resource tree 40 levels deep
def res_tree(depth):
    # each dir node: header(16) + entries; leaf data entries
    blobs = []
    def node(d):
        hdr = struct.pack('<IIHHHH', 0,0,0,0,0, (2 if d else 1))
        if d == 0:
            ent = struct.pack('<II', 1, 0x80000000 | 0)  # data entry offset 0
            return hdr+ent
        ent = struct.pack('<II', 1, 0x80000000 | 0)
        return hdr+ent
    # simple: 40 nested dirs, each with one entry pointing to next
    size = 40*24 + 24
    buf = bytearray(size)
    off = 0
    for i in range(40):
        struct.pack_into('<IIHHHH', buf, off, 0,0,0,0,0,1)
        nxt = off + 24
        struct.pack_into('<II', buf, off+16, 1, 0x80000000 | nxt if i < 39 else 0x80000000 | (size-8))
        off = nxt
    struct.pack_into('<II', buf, size-8, 0, 0)  # data entry -> offset 0, size 0
    return bytes(buf)
d,_ = pe([('.text', b'\xc3'*64, 0x60000020), ('.rsrc', res_tree(40), 0x40000040)], extra_dirs={2:(0x2000, len(res_tree(40)))})
write('res-nested.exe', d)

# 5. cyclic resource dir (points to itself)
buf = bytearray(32)
struct.pack_into('<IIHHHH', buf, 0, 0,0,0,0,0,1)
struct.pack_into('<II', buf, 16, 1, 0x80000000 | 0)
d,_ = pe([('.text', b'\xc3'*64, 0x60000020), ('.rsrc', bytes(buf), 0x40000040)], extra_dirs={2:(0x2000, 32)})
write('res-cycle.exe', d)

# 6. import table with 5000 DLL names
def imp_block(n):
    b = bytearray()
    # descriptor array at start
    desc_size = (n+1)*20
    names = bytearray()
    off = desc_size
    descs = []
    for i in range(n):
        nm = f'mod{i}.dll'.encode()
        descs.append((off, len(nm)))
        names += nm + b'\0'
        off += len(nm)+1
    b = bytearray(desc_size) + names
    for i,(o,l) in enumerate(descs):
        struct.pack_into('<IIIII', b, i*20, 0x2000+i*40, 0, 0, 0x2000+o, 0)
    return bytes(b)
blk = imp_block(5000)
d,_ = pe([('.text', b'\xc3'*64, 0x60000020), ('.idata', blk, 0x40000040)], imports=(0x2000, len(blk)))
write('imports-5000.exe', d)

# 7. exports with 20000 names
def exp_block(n):
    names = bytearray(); funcs=bytearray()
    for i in range(n):
        names += f'Func{i}\0'.encode()
    dirsz = 40
    addrs = dirsz + len(names)
    b = bytearray(dirsz) + names + struct.pack('<I',0x2000)*n
    struct.pack_into('<IIHHIIIIIII', b, 0, 0,0,0,0,0x2000+n*4, 0x2000, 0x2000+dirsz, n, n, 0x2000+dirsz+len(names), 0x2000+dirsz)
    return bytes(b)
blk = exp_block(20000)
d,_ = pe([('.text', b'\xc3'*64, 0x60000020), ('.edata', blk, 0x40000040)], exports=(0x2000, len(blk)))
write('exports-20000.exe', d)

# 8. junk IOC soup: format strings, versions, macs, ipv6, ids, homoglyphs, templates
junk = ('http://%s/%s https://%s http://example.com:8080/a?b=c 1.2.3.4 10.0.19041.1 255.255.255.255 '
        '00:1A:2B:3C:4D:5E ::1 2001:db8::1 _dmarc.example.com example.com. user@[192.168.1.1] '
        'http://user:pass@example.com/x a@b a@b.zz test@example.com. https://xn--80ak6aa92e.com '
        'http://пример.рф/x http://localhost/x http://127.0.0.1:8080/ http://0.0.0.0/ '
        'file:///C:/x http://.. http://. http://% http://{0} HKEY_LOCAL_MACHINE\\SOFTWARE\\x '
        'C:\\Windows\\System32\\kernel32.dll v1.2.3 v10.0.19041 build.1.2.3.4.5 '
        'https://t.co/abc http://x.y/ http://-.com/ http://a..b/ a..b@c.d '
        '25.0.0.1:443 999.999.999.999 1.1.1.1.1 http://1.2.3.4.5/ ')
d,_ = pe([('.text', b'\xc3'*64, 0x60000020), ('.rdata', junk.encode(), 0x40000040)])
write('ioc-soup.exe', d)
d,_ = pe([('.text', b'\xc3'*64, 0x60000020), ('.rdata', junk.encode('utf-16-le'), 0x40000040)])
write('ioc-soup-u16.exe', d)

# 9. truncated variants of a real-ish PE
base,_ = pe([('.text', b'\x90'*4096, 0x60000020), ('.data', b'A'*8192, 0x40000040)])
for cut in (0x20, 0x3f, 0x41, 0x100, 0x200, 0x3ff, 0x500, 0x800):
    write(f'trunc-{cut:x}.exe', base[:cut])

# 10. huge file: 300 MB overlay
d,_ = pe([('.text', b'\x90'*4096, 0x60000020)])
p='/tmp/adv/huge-300mb.exe'
with open(p,'wb') as f:
    f.write(d)
    f.truncate(300*1024*1024)
print(p, 300*1024*1024)

# 11. overlapping sections, section table beyond EOF, absurd sizes
secs=[('.text', b'\x90'*16, 0x60000020)]
d,_ = pe(secs, nsect_override=50); write('nsect-claims-50.exe', d)
d,_ = pe(secs, nsect_override=0xffff); write('nsect-claims-65535.exe', d)
b = bytearray(pe(secs)[0])
# corrupt first section raw size/pointer to absurd values
struct.pack_into('<II', b, 0x40+24+224+20, 0x7fffffff, 0x7ffffff0)
write('section-absurd.exe', bytes(b))
