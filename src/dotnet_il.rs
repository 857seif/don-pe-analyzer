//! .NET metadata tables + CIL method bodies: instruction listing and approximate pseudo-C#. Static only.
use crate::pe_info::Parsed;

const OPS: &str = "00 nop 0|01 break 0|02 ldarg.0 0|03 ldarg.1 0|04 ldarg.2 0|05 ldarg.3 0|06 ldloc.0 0|07 ldloc.1 0|08 ldloc.2 0|09 ldloc.3 0|0A stloc.0 0|0B stloc.1 0|0C stloc.2 0|0D stloc.3 0|0E ldarg.s 1|0F ldarga.s 1|10 starg.s 1|11 ldloc.s 1|12 ldloca.s 1|13 stloc.s 1|14 ldnull 0|15 ldc.i4.m1 0|16 ldc.i4.0 0|17 ldc.i4.1 0|18 ldc.i4.2 0|19 ldc.i4.3 0|1A ldc.i4.4 0|1B ldc.i4.5 0|1C ldc.i4.6 0|1D ldc.i4.7 0|1E ldc.i4.8 0|1F ldc.i4.s 1|20 ldc.i4 2|21 ldc.i8 3|22 ldc.r4 4|23 ldc.r8 5|25 dup 0|26 pop 0|27 jmp 6|28 call 6|29 calli 6|2A ret 0|2B br.s 7|2C brfalse.s 7|2D brtrue.s 7|2E beq.s 7|2F bge.s 7|30 bgt.s 7|31 ble.s 7|32 blt.s 7|33 bne.un.s 7|34 bge.un.s 7|35 bgt.un.s 7|36 ble.un.s 7|37 blt.un.s 7|38 br 8|39 brfalse 8|3A brtrue 8|3B beq 8|3C bge 8|3D bgt 8|3E ble 8|3F blt 8|40 bne.un 8|41 bge.un 8|42 bgt.un 8|43 ble.un 8|44 blt.un 8|45 switch 9|46 ldind.i1 0|47 ldind.u1 0|48 ldind.i2 0|49 ldind.u2 0|4A ldind.i4 0|4B ldind.u4 0|4C ldind.i8 0|4D ldind.i 0|4E ldind.r4 0|4F ldind.r8 0|50 ldind.ref 0|51 stind.ref 0|52 stind.i1 0|53 stind.i2 0|54 stind.i4 0|55 stind.i8 0|56 stind.r4 0|57 stind.r8 0|58 add 0|59 sub 0|5A mul 0|5B div 0|5C div.un 0|5D rem 0|5E rem.un 0|5F and 0|60 or 0|61 xor 0|62 shl 0|63 shr 0|64 shr.un 0|65 neg 0|66 not 0|67 conv.i1 0|68 conv.i2 0|69 conv.i4 0|6A conv.i8 0|6B conv.r4 0|6C conv.r8 0|6D conv.u4 0|6E conv.u8 0|6F callvirt 6|70 cpobj 6|71 ldobj 6|72 ldstr 6|73 newobj 6|74 castclass 6|75 isinst 6|76 conv.r.un 0|79 unbox 6|7A throw 0|7B ldfld 6|7C ldflda 6|7D stfld 6|7E ldsfld 6|7F ldsflda 6|80 stsfld 6|81 stobj 6|8C box 6|8D newarr 6|8E ldlen 0|8F ldelema 6|90 ldelem.i1 0|91 ldelem.u1 0|92 ldelem.i2 0|93 ldelem.u2 0|94 ldelem.i4 0|95 ldelem.u4 0|96 ldelem.i8 0|97 ldelem.i 0|98 ldelem.r4 0|99 ldelem.r8 0|9A ldelem.ref 0|9B stelem.i 0|9C stelem.i1 0|9D stelem.i2 0|9E stelem.i4 0|9F stelem.i8 0|A0 stelem.r4 0|A1 stelem.r8 0|A2 stelem.ref 0|A3 ldelem 6|A4 stelem 6|A5 unbox.any 6|B3 conv.ovf.i1 0|B4 conv.ovf.u1 0|B5 conv.ovf.i2 0|B6 conv.ovf.u2 0|B7 conv.ovf.i4 0|B8 conv.ovf.u4 0|B9 conv.ovf.i8 0|BA conv.ovf.u8 0|C2 refanyval 6|C3 ckfinite 0|C6 mkrefany 6|D0 ldtoken 6|D1 conv.u2 0|D2 conv.u1 0|D3 conv.i 0|D4 conv.ovf.i 0|D5 conv.ovf.u 0|D6 add.ovf 0|D7 add.ovf.un 0|D8 mul.ovf 0|D9 mul.ovf.un 0|DA sub.ovf 0|DB sub.ovf.un 0|DC endfinally 0|DD leave 8|DE leave.s 7|DF stind.i 0|E0 conv.u 0";
const OPS2: &str = "00 arglist 0|01 ceq 0|02 cgt 0|03 cgt.un 0|04 clt 0|05 clt.un 0|06 ldftn 6|07 ldvirtftn 6|09 ldarg 11|0A ldarga 11|0B starg 11|0C ldloc 11|0D ldloca 11|0E stloc 11|0F localloc 0|11 endfilter 0|12 unaligned. 1|13 volatile. 0|14 tail. 0|15 initobj 6|16 constrained. 6|17 cpblk 0|18 initblk 0|1A rethrow 0|1C sizeof 6|1D refanytype 0|1E readonly. 0";

fn op_info(two: bool, b: u8) -> (&'static str, u8) {
    let t = if two { OPS2 } else { OPS };
    let key = format!("{:02X}", b);
    for e in t.split('|') { let mut p = e.split(' '); if p.next() == Some(key.as_str()) { let n = p.next().unwrap_or("?"); let k: u8 = p.next().and_then(|x| x.parse().ok()).unwrap_or(0); return (n, k); } }
    ("?", 0)
}

fn u16le(b: &[u8], o: usize) -> usize { b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]]) as usize).unwrap_or(0) }
fn u32le(b: &[u8], o: usize) -> usize { b.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as usize).unwrap_or(0) }

// column kinds: 'h' u16, 'w' u32, 's' string idx, 'g' guid idx, 'b' blob idx, 'T<n>' table n, 'C<n>' coded n
const SCHEMA: [&str; 45] = ["hsggg", "C3ss", "wssC0T4T6", "T4", "hsb", "T6", "whhsbT8", "T8", "hhs", "T2C0", "C5sb", "hC1b", "C2C9b", "C4b", "hC6b", "hwT2", "wT4", "b", "T2T20", "T20", "hsC0", "T2T23", "T23", "hsb", "hT6C7", "T2C8C8", "s", "b", "hC10sT26", "wT4", "ww", "w", "whhhhwbss", "w", "www", "hhhhwbssb", "wT35", "wwwT35", "wsb", "wwssC11", "wwsC11", "T2T2", "hhC12s", "C8b", "T42C0"];
// coded index: (tag bits, tables)
const CODED: [(u32, &[i32]); 13] = [
    (2, &[2, 1, 27]), (2, &[4, 8, 23]), (5, &[6, 4, 1, 2, 8, 9, 10, 0, -1, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43]), (1, &[4, 8]), (2, &[2, 6, 32]),
    (3, &[2, 1, 26, 6, 27]), (1, &[20, 23]), (1, &[6, 10]), (1, &[4, 6]), (2, &[38, 35, 39]), (3, &[-1, -1, 6, 10, -1]), (2, &[0, 26, 35, 1]), (1, &[2, 6]),
];

pub struct Meta<'a> { md: &'a [u8], strings: &'a [u8], us: &'a [u8], blob: &'a [u8], rows: [usize; 64], offs: [usize; 64], rsz: [usize; 64], big_s: bool, big_b: bool }

fn heap<'a>(md: &'a [u8], streams: &[(String, usize, usize)], n: &str) -> &'a [u8] {
    streams.iter().find(|s| s.0 == n).and_then(|s| md.get(s.1..s.1 + s.2)).unwrap_or(&[])
}

impl<'a> Meta<'a> {
    pub fn parse(md: &'a [u8]) -> Option<Meta<'a>> {
        if md.get(..4)? != b"BSJB" { return None; }
        let vlen = u32le(md, 12); let mut pos = 16 + vlen + 2; let n = u16le(md, pos); pos += 2;
        let mut streams = vec![];
        for _ in 0..n { let off = u32le(md, pos); let sz = u32le(md, pos + 4); let rest = md.get(pos + 8..)?; let e = rest.iter().position(|&c| c == 0)?; streams.push((String::from_utf8_lossy(&rest[..e]).into_owned(), off, sz)); pos += 8 + ((e + 4) & !3); }
        let tab = streams.iter().find(|s| s.0 == "#~" || s.0 == "#-")?; let t = md.get(tab.1..tab.1 + tab.2)?;
        let hs = t[6]; let valid = u64::from_le_bytes(t.get(8..16)?.try_into().ok()?);
        let (big_s, big_g, big_b) = (hs & 1 != 0, hs & 2 != 0, hs & 4 != 0);
        let mut rows = [0usize; 64]; let mut p = 24;
        for i in 0..64 { if valid >> i & 1 == 1 { rows[i] = u32le(t, p); p += 4; } }
        let tsz = |i: usize| if rows[i] < 65536 { 2 } else { 4 };
        let coded = |c: usize| { let (bits, tabs) = CODED[c]; let mx = tabs.iter().filter(|&&x| x >= 0).map(|&x| rows[x as usize]).max().unwrap_or(0); if mx < (1usize << (16 - bits)) { 2 } else { 4 } };
        let mut rsz = [0usize; 64]; let mut offs = [0usize; 64]; let mut cur = p;
        for i in 0..45 {
            let sch = SCHEMA[i].as_bytes(); let mut sz = 0; let mut k = 0;
            while k < sch.len() {
                match sch[k] {
                    b'h' => sz += 2, b'w' => sz += 4, b's' => sz += if big_s { 4 } else { 2 }, b'g' => sz += if big_g { 4 } else { 2 }, b'b' => sz += if big_b { 4 } else { 2 },
                    b'T' | b'C' => { let isc = sch[k] == b'C'; let mut j = k + 1; let mut num = 0usize; while j < sch.len() && sch[j].is_ascii_digit() { num = num * 10 + (sch[j] - b'0') as usize; j += 1; } k = j - 1; sz += if isc { coded(num) } else { tsz(num) }; }
                    _ => {}
                }
                k += 1;
            }
            rsz[i] = sz; offs[i] = cur; cur += sz * rows[i];
        }
        Some(Meta { md: t, strings: heap(md, &streams, "#Strings"), us: heap(md, &streams, "#US"), blob: heap(md, &streams, "#Blob"), rows, offs, rsz, big_s, big_b })
    }
    fn col(&self, table: usize, row: usize, col: usize) -> usize {
        // recompute column offset from schema
        let sch = SCHEMA[table].as_bytes(); let mut o = 0; let mut k = 0; let mut ci = 0;
        let tsz = |i: usize| if self.rows[i] < 65536 { 2 } else { 4 };
        loop {
            if k >= sch.len() { return 0; }
            let (sz, adv) = match sch[k] {
                b'h' => (2, 1), b'w' => (4, 1), b's' => (if self.big_s { 4 } else { 2 }, 1), b'g' => (if self.md[6] & 2 != 0 { 4 } else { 2 }, 1), b'b' => (if self.big_b { 4 } else { 2 }, 1),
                _ => { let isc = sch[k] == b'C'; let mut j = k + 1; let mut num = 0usize; while j < sch.len() && sch[j].is_ascii_digit() { num = num * 10 + (sch[j] - b'0') as usize; j += 1; }
                    let sz = if isc { let (bits, tabs) = CODED[num]; let mx = tabs.iter().filter(|&&x| x >= 0).map(|&x| self.rows[x as usize]).max().unwrap_or(0); if mx < (1usize << (16 - bits)) { 2 } else { 4 } } else { tsz(num) }; (sz, j - k) }
            };
            if ci == col { let at = self.offs[table] + row * self.rsz[table] + o; return if sz == 2 { u16le(self.md, at) } else { u32le(self.md, at) }; }
            o += sz; k += adv; ci += 1;
        }
    }
    pub fn s(&self, i: usize) -> String { let e = self.strings.get(i..).and_then(|x| x.iter().position(|&c| c == 0)).unwrap_or(0); String::from_utf8_lossy(self.strings.get(i..i + e).unwrap_or(&[])).into_owned() }
    fn us_at(&self, i: usize) -> String {
        let h = self.us; if i >= h.len() { return String::new(); }
        let b0 = h[i] as usize; let (len, hdr) = if b0 & 0x80 == 0 { (b0, 1) } else if b0 & 0xc0 == 0x80 { (((b0 & 0x3f) << 8) | *h.get(i + 1).unwrap_or(&0) as usize, 2) } else { return String::new() };
        let blob = h.get(i + hdr..i + hdr + len).unwrap_or(&[]);
        let u: Vec<u16> = blob[..blob.len().saturating_sub(1)].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect(); String::from_utf16_lossy(&u)
    }
    fn blob_at(&self, i: usize) -> &[u8] { let h = self.blob; if i >= h.len() { return &[]; } let b0 = h[i] as usize; let (len, hdr) = if b0 & 0x80 == 0 { (b0, 1) } else { (((b0 & 0x3f) << 8) | *h.get(i + 1).unwrap_or(&0) as usize, 2) }; h.get(i + hdr..i + hdr + len).unwrap_or(&[]) }
    fn type_name(&self, row: usize) -> String { if row == 0 || row > self.rows[2] { return "?".into(); } let r = row - 1; let (ns, n) = (self.s(self.col(2, r, 2)), self.s(self.col(2, r, 1))); if ns.is_empty() { n } else { format!("{}.{}", ns, n) } }
    fn typeref_name(&self, row: usize) -> String { if row == 0 || row > self.rows[1] { return "?".into(); } let r = row - 1; let (ns, n) = (self.s(self.col(1, r, 2)), self.s(self.col(1, r, 1))); if ns.is_empty() { n } else { format!("{}.{}", ns, n) } }
    fn owner_of_method(&self, row: usize) -> String { // typedef whose method list range includes row
        let mut best = 0; for t in 0..self.rows[2] { if self.col(2, t, 5) <= row { best = t + 1; } else { break; } } self.type_name(best)
    }
    fn parent_name(&self, coded: usize) -> String { let tag = coded & 7; let row = coded >> 3; match tag { 0 => self.type_name(row), 1 => self.typeref_name(row), 2 => "module".into(), 3 => self.owner_of_method(row), _ => "typespec".into() } }
    /// (display name, param count, has_this, returns_void)
    fn resolve(&self, tok: u32) -> (String, usize, bool, bool) {
        let (t, r) = ((tok >> 24) as usize, (tok & 0xFFFFFF) as usize);
        let sig = |b: &[u8]| -> (usize, bool, bool) { if b.is_empty() { return (0, false, false); } let this = b[0] & 0x20 != 0; let mut i = 1; if b[0] & 0x10 != 0 { i += 1; } let pc = *b.get(i).unwrap_or(&0) as usize; let ret = *b.get(i + 1).unwrap_or(&0); (pc, this, ret == 1) };
        match t {
            0x06 if r >= 1 && r <= self.rows[6] => { let n = self.s(self.col(6, r - 1, 3)); let (pc, th, v) = sig(self.blob_at(self.col(6, r - 1, 4))); (format!("{}::{}", self.owner_of_method(r), n), pc, th, v) }
            0x0A if r >= 1 && r <= self.rows[10] => { let n = self.s(self.col(10, r - 1, 1)); let (pc, th, v) = sig(self.blob_at(self.col(10, r - 1, 2))); (format!("{}::{}", self.parent_name(self.col(10, r - 1, 0)), n), pc, th, v) }
            0x2B if r >= 1 && r <= self.rows[43] => { let c = self.col(43, r - 1, 0); let row = c >> 1; if c & 1 == 0 { self.resolve(0x06000000 | row as u32) } else { self.resolve(0x0A000000 | row as u32) } }
            0x01 => (self.typeref_name(r), 0, false, false), 0x02 => (self.type_name(r), 0, false, false),
            0x04 if r >= 1 && r <= self.rows[4] => (self.s(self.col(4, r - 1, 1)), 0, false, false),
            0x70 => (format!("{:?}", self.us_at(r)), 0, false, false),
            _ => (format!("token_{:08x}", tok), 0, false, false),
        }
    }
}

fn code_of(p: &Parsed, rva: usize) -> Option<(usize, usize)> {
    let off = p.rva_to_offset(rva as u32)?; let b = *p.bytes.get(off)?;
    match b & 3 { 2 => Some((off + 1, (b >> 2) as usize)), 3 => { let hs = (u16le(&p.bytes, off) >> 12) * 4; let cs = u32le(&p.bytes, off + 4); Some((off + hs, cs)) } _ => None }
}

pub fn list_methods(p: &Parsed) -> Option<Vec<(String, usize)>> {
    let clr = p.clr.as_ref()?; let off = p.rva_to_offset(clr.metadata_rva)?; let md = p.bytes.get(off..off.checked_add(clr.metadata_size as usize)?.min(p.bytes.len()))?;
    let m = Meta::parse(md)?; let mut v = vec![];
    for r in 1..=m.rows[6] { let rva = m.col(6, r - 1, 0); if rva == 0 { continue; } v.push((m.resolve(0x06000000 | r as u32).0, rva)); }
    Some(v)
}

pub fn disasm_body(m: &Meta, code: &[u8], raw: bool) -> Vec<String> {
    let mut out = vec![]; let mut pc = 0; let mut st: Vec<String> = vec![];
    // labels
    let mut labels = std::collections::BTreeSet::new();
    { let mut q = 0; while q < code.len() { let two = code[q] == 0xFE; let (_, k) = if two { op_info(true, *code.get(q + 1).unwrap_or(&0)) } else { op_info(false, code[q]) }; let mut l = if two { 2 } else { 1 };
        match k { 1 | 7 => l += 1, 2 | 4 | 6 | 8 => l += 4, 3 | 5 => l += 8, 11 => l += 2, 9 => { let n = u32le(code, q + l); l += 4 + 4 * n; } _ => {} }
        if k == 7 { let t = q as i64 + l as i64 + *code.get(q + l - 1).unwrap_or(&0) as i8 as i64; labels.insert(t as usize); }
        if k == 8 { let t = q as i64 + l as i64 + u32le(code, q + l - 4) as i32 as i64; labels.insert(t as usize); }
        q += l; } }
    while pc < code.len() {
        let start = pc; let two = code[pc] == 0xFE; let opb = if two { *code.get(pc + 1).unwrap_or(&0) } else { code[pc] }; let (name, k) = op_info(two, opb); pc += if two { 2 } else { 1 };
        let mut operand = String::new(); let mut tok = 0u32; let mut imm: i64 = 0; let mut tgt = 0usize;
        match k {
            1 => { imm = code.get(pc).copied().unwrap_or(0) as i8 as i64; operand = imm.to_string(); pc += 1; }
            2 => { imm = u32le(code, pc) as i32 as i64; operand = imm.to_string(); pc += 4; }
            3 => { imm = u32le(code, pc) as i32 as i64; operand = imm.to_string(); pc += 8; }
            4 => { operand = format!("{}", f32::from_bits(u32le(code, pc) as u32)); pc += 4; }
            5 => { operand = "r8".into(); pc += 8; }
            6 => { tok = u32le(code, pc) as u32; operand = m.resolve(tok).0; pc += 4; }
            7 => { let d = code.get(pc).copied().unwrap_or(0) as i8 as i64; pc += 1; tgt = (pc as i64 + d) as usize; operand = format!("IL_{:04x}", tgt); }
            8 => { let d = u32le(code, pc) as i32 as i64; pc += 4; tgt = (pc as i64 + d) as usize; operand = format!("IL_{:04x}", tgt); }
            9 => { let n = u32le(code, pc); pc += 4 + 4 * n; operand = format!("{} cases", n); }
            11 => { imm = u16le(code, pc) as i64; operand = imm.to_string(); pc += 2; }
            _ => {}
        }
        if raw { out.push(format!("IL_{:04x}: {:<12} {}", start, name, operand).trim_end().to_string()); continue; }
        if labels.contains(&start) { out.push(format!("  IL_{:04x}:", start)); }
        macro_rules! pop { () => { st.pop().unwrap_or_else(|| "?".into()) } }
        match name {
            "ldnull" => st.push("null".into()), "ldstr" => st.push(operand.clone()),
            n if n.starts_with("ldc.i4.m1") => st.push("-1".into()),
            n if n.starts_with("ldc.i4.") && k == 0 => st.push(n[7..].to_string()),
            "ldc.i4.s" | "ldc.i4" | "ldc.i8" => st.push(imm.to_string()), "ldc.r4" | "ldc.r8" => st.push(operand.clone()),
            n if n.starts_with("ldloc.") && k == 0 => st.push(format!("loc{}", &n[6..])), "ldloc.s" | "ldloc" => st.push(format!("loc{}", imm)),
            n if n.starts_with("ldarg.") && k == 0 => st.push(format!("arg{}", &n[6..])), "ldarg.s" | "ldarg" => st.push(format!("arg{}", imm)),
            n if n.starts_with("stloc.") && k == 0 => { let v = pop!(); out.push(format!("    loc{} = {};", &n[6..], v)); }
            "stloc.s" | "stloc" => { let v = pop!(); out.push(format!("    loc{} = {};", imm, v)); }
            "dup" => { let v = st.last().cloned().unwrap_or("?".into()); st.push(v); } "pop" => { let v = pop!(); if v.contains('(') { out.push(format!("    {};", v)); } }
            "call" | "callvirt" | "newobj" => {
                let (nm, pc_, this, void) = m.resolve(tok); let mut a: Vec<String> = (0..pc_).map(|_| pop!()).collect(); a.reverse();
                if name == "newobj" { st.push(format!("new {}({})", nm.split("::").next().unwrap_or(""), a.join(", "))); }
                else { let call = if this { let r = pop!(); format!("{}.{}({})", r, nm.rsplit("::").next().unwrap_or(""), a.join(", ")) } else { format!("{}({})", nm.replace("::", "."), a.join(", ")) };
                    if void { out.push(format!("    {};", call)); } else { st.push(call); } }
            }
            "ldfld" => { let r = pop!(); st.push(format!("{}.{}", r, operand)); } "ldsfld" => st.push(operand.clone()),
            "stfld" => { let v = pop!(); let r = pop!(); out.push(format!("    {}.{} = {};", r, operand, v)); } "stsfld" => { let v = pop!(); out.push(format!("    {} = {};", operand, v)); }
            "add" | "sub" | "mul" | "div" | "rem" | "and" | "or" | "xor" | "shl" | "shr" | "ceq" | "cgt" | "clt" => { let b = pop!(); let a = pop!(); let o = match name { "add" => "+", "sub" => "-", "mul" => "*", "div" => "/", "rem" => "%", "and" => "&", "or" => "|", "xor" => "^", "shl" => "<<", "shr" => ">>", "ceq" => "==", "cgt" => ">", _ => "<" }; st.push(format!("({} {} {})", a, o, b)); }
            "newarr" => { let n = pop!(); st.push(format!("new {}[{}]", operand, n)); } "ldlen" => { let a = pop!(); st.push(format!("{}.Length", a)); }
            "castclass" | "isinst" | "box" | "unbox.any" => { let v = pop!(); st.push(format!("(({}){})", operand, v)); }
            n if n.starts_with("conv.") => { let v = pop!(); st.push(format!("({}){}", &n[5..], v)); }
            "ret" => { if let Some(v) = st.pop() { out.push(format!("    return {};", v)); } else { out.push("    return;".into()); } }
            "throw" => { let v = pop!(); out.push(format!("    throw {};", v)); }
            "br" | "br.s" | "leave" | "leave.s" => out.push(format!("    goto IL_{:04x};", tgt)),
            "brfalse" | "brfalse.s" => { let v = pop!(); out.push(format!("    if (!{}) goto IL_{:04x};", v, tgt)); }
            "brtrue" | "brtrue.s" => { let v = pop!(); out.push(format!("    if ({}) goto IL_{:04x};", v, tgt)); }
            n if k == 7 || k == 8 => { let b = pop!(); let a = pop!(); let o = match n.trim_end_matches(".s").trim_end_matches(".un") { "beq" => "==", "bge" => ">=", "bgt" => ">", "ble" => "<=", "blt" => "<", _ => "!=" }; out.push(format!("    if ({} {} {}) goto IL_{:04x};", a, o, b, tgt)); }
            "ldtoken" | "ldftn" => st.push(operand.clone()),
            "switch" => { let k_ = pop!(); out.push(format!("    switch ({}) {{ ... }}", k_)); }
            "nop" => {}
            _ => out.push(format!("    // {} {}", name, operand)),
        }
    }
    out
}

pub fn coverage(n: usize, rows: usize, no_rva: usize, unmapped: usize) -> String {
    format!("read: {n} method body(ies) of {rows} method row(s) ({no_rva} with no RVA, {unmapped} unmapped)")
}

pub fn empty_bodies_line(rows: usize, no_rva: usize, unmapped: usize) -> String {
    format!("no method bodies found: {rows} method row(s) in the MethodDef table, {no_rva} with no RVA (abstract, extern or runtime-provided), {unmapped} whose RVA maps into no section")
}

pub fn render(p: &Parsed, raw: bool) -> String {
    let Some(clr) = p.clr.as_ref() else { return format!("{}\n", crate::dotnet::miss_text(p)) };
    let Some(off) = p.rva_to_offset(clr.metadata_rva) else { return format!("bad metadata RVA {:#x}: it maps into no section of {} section(s), {} byte(s) read\n", clr.metadata_rva, p.sections.len(), p.bytes.len()) };
    let end = off.saturating_add(clr.metadata_size as usize).min(p.bytes.len());
    let Some(md) = p.bytes.get(off..end) else { return format!("bad metadata: RVA {:#x} at file offset {off:#x} with {} byte(s) declared runs past the end of a {} byte(s) file\n", clr.metadata_rva, clr.metadata_size, p.bytes.len()) };
    let Some(m) = Meta::parse(md) else { return format!("could not parse .NET metadata tables: {} byte(s) at file offset {off:#x}\n", end.saturating_sub(off)) };
    let mut s = String::new(); let mut n = 0;
    let rows = m.rows[6];
    let mut no_rva = 0usize; let mut unmapped = 0usize;
    for r in 1..=rows {
        let rva = m.col(6, r - 1, 0); if rva == 0 { no_rva += 1; continue; }
        let Some((co, cl)) = code_of(p, rva) else { unmapped += 1; continue };
        let Some(code) = p.bytes.get(co..co + cl) else { unmapped += 1; continue };
        s.push_str(&format!("\n{} {{  // RVA 0x{:x}, {} bytes IL\n", m.resolve(0x06000000 | r as u32).0, rva, cl));
        for l in disasm_body(&m, code, raw) { s.push_str(&l); s.push('\n'); }
        s.push_str("}\n"); n += 1; if n > 3000 { s.push_str("... output limit reached\n"); break; }
    }
    if s.is_empty() { s.push_str(&empty_bodies_line(rows, no_rva, unmapped)); s.push('\n'); }
    else { s.push_str(&format!("\n{}\n", coverage(n, rows, no_rva, unmapped))); }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn opcode_table() {
        assert_eq!(op_info(false, 0x28), ("call", 6));
        assert_eq!(op_info(false, 0x72), ("ldstr", 6));
        assert_eq!(op_info(true, 0x01), ("ceq", 0));
        assert_eq!(op_info(false, 0x2B).1, 7);
    }
    #[test]
    fn bad_metadata_is_none() {
        assert!(Meta::parse(b"nope").is_none());
        let mut v = b"BSJB\x01\x00\x01\x00\x00\x00\x00\x00\x04\x00\x00\x00v4.0\x00\x00\x00\x00\x00".to_vec(); v.extend_from_slice(&[0u8; 8]);
        assert!(Meta::parse(&v).is_none());
    }
}

#[cfg(test)]
mod empty_bodies_tests {
    use super::*;

    #[test]
    fn an_empty_il_render_names_the_rows_and_why_each_was_skipped() {
        let l = empty_bodies_line(12, 9, 3);
        assert_eq!(l, "no method bodies found: 12 method row(s) in the MethodDef table, 9 with no RVA (abstract, extern or runtime-provided), 3 whose RVA maps into no section");
    }
}
