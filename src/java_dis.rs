//! Static Java bytecode disassembler and pseudo-source renderer. Nothing is executed.
use crate::java_scan;

const OPS: &str = "nop aconst_null iconst_m1 iconst_0 iconst_1 iconst_2 iconst_3 iconst_4 iconst_5 lconst_0 lconst_1 fconst_0 fconst_1 fconst_2 dconst_0 dconst_1 bipush sipush ldc ldc_w ldc2_w iload lload fload dload aload iload_0 iload_1 iload_2 iload_3 lload_0 lload_1 lload_2 lload_3 fload_0 fload_1 fload_2 fload_3 dload_0 dload_1 dload_2 dload_3 aload_0 aload_1 aload_2 aload_3 iaload laload faload daload aaload baload caload saload istore lstore fstore dstore astore istore_0 istore_1 istore_2 istore_3 lstore_0 lstore_1 lstore_2 lstore_3 fstore_0 fstore_1 fstore_2 fstore_3 dstore_0 dstore_1 dstore_2 dstore_3 astore_0 astore_1 astore_2 astore_3 iastore lastore fastore dastore aastore bastore castore sastore pop pop2 dup dup_x1 dup_x2 dup2 dup2_x1 dup2_x2 swap iadd ladd fadd dadd isub lsub fsub dsub imul lmul fmul dmul idiv ldiv fdiv ddiv irem lrem frem drem ineg lneg fneg dneg ishl lshl ishr lshr iushr lushr iand land ior lor ixor lxor iinc i2l i2f i2d l2i l2f l2d f2i f2l f2d d2i d2l d2f i2b i2c i2s lcmp fcmpl fcmpg dcmpl dcmpg ifeq ifne iflt ifge ifgt ifle if_icmpeq if_icmpne if_icmplt if_icmpge if_icmpgt if_icmple if_acmpeq if_acmpne goto jsr ret tableswitch lookupswitch ireturn lreturn freturn dreturn areturn return getstatic putstatic getfield putfield invokevirtual invokespecial invokestatic invokeinterface invokedynamic new newarray anewarray arraylength athrow checkcast instanceof monitorenter monitorexit wide multianewarray ifnull ifnonnull goto_w jsr_w";

#[derive(Clone, Debug)]
pub enum Cp { None, Utf8(String), Int(i32), Long(i64), Float(f32), Double(f64), Class(usize), Str(usize), Ref(usize, usize), NameType(usize, usize), Other }

pub struct Method { pub name: String, pub desc: String, pub access: u16, pub code: Vec<u8>, pub max_locals: usize, pub exc: Vec<(usize, usize, usize, usize)> }
pub struct Class { pub name: String, pub super_name: String, pub cp: Vec<Cp>, pub methods: Vec<Method> }

fn r16(b: &[u8], o: usize) -> usize { b.get(o..o + 2).map(|x| u16::from_be_bytes([x[0], x[1]]) as usize).unwrap_or(0) }
fn r32(b: &[u8], o: usize) -> u32 { b.get(o..o + 4).map(|x| u32::from_be_bytes([x[0], x[1], x[2], x[3]])).unwrap_or(0) }

impl Class {
    pub fn utf(&self, i: usize) -> String { match self.cp.get(i) { Some(Cp::Utf8(s)) => s.clone(), _ => String::new() } }
    pub fn class_name(&self, i: usize) -> String { match self.cp.get(i) { Some(Cp::Class(n)) => self.utf(*n).replace('/', "."), _ => String::new() } }
    pub fn member(&self, i: usize) -> (String, String, String) {
        if let Some(Cp::Ref(c, nt)) = self.cp.get(i) {
            if let Some(Cp::NameType(n, d)) = self.cp.get(*nt) { return (self.class_name(*c), self.utf(*n), self.utf(*d)); }
        }
        (String::new(), format!("#{}", i), String::new())
    }
    pub fn constant(&self, i: usize) -> String {
        match self.cp.get(i) {
            Some(Cp::Int(v)) => v.to_string(), Some(Cp::Long(v)) => format!("{}L", v),
            Some(Cp::Float(v)) => format!("{}f", v), Some(Cp::Double(v)) => format!("{}d", v),
            Some(Cp::Str(s)) => format!("{:?}", self.utf(*s)),
            Some(Cp::Class(_)) => format!("{}.class", self.class_name(i)),
            _ => format!("#{}", i),
        }
    }
}

fn mutf8(b: &[u8]) -> String { String::from_utf8_lossy(b).into_owned() }

pub fn parse(b: &[u8]) -> Option<Class> {
    if b.len() < 10 || r32(b, 0) != 0xCAFEBABE { return None; }
    let n = r16(b, 8);
    let mut cp = vec![Cp::None; n.max(1)];
    let mut o = 10; let mut i = 1;
    while i < n {
        let tag = *b.get(o)?;
        o += 1;
        match tag {
            1 => { let l = r16(b, o); cp[i] = Cp::Utf8(mutf8(b.get(o + 2..o + 2 + l)?)); o += 2 + l; }
            3 => { cp[i] = Cp::Int(r32(b, o) as i32); o += 4; }
            4 => { cp[i] = Cp::Float(f32::from_bits(r32(b, o))); o += 4; }
            5 => { cp[i] = Cp::Long((((r32(b, o) as u64) << 32) | r32(b, o + 4) as u64) as i64); o += 8; i += 1; }
            6 => { cp[i] = Cp::Double(f64::from_bits(((r32(b, o) as u64) << 32) | r32(b, o + 4) as u64)); o += 8; i += 1; }
            7 => { cp[i] = Cp::Class(r16(b, o)); o += 2; }
            8 => { cp[i] = Cp::Str(r16(b, o)); o += 2; }
            9 | 10 | 11 => { cp[i] = Cp::Ref(r16(b, o), r16(b, o + 2)); o += 4; }
            12 => { cp[i] = Cp::NameType(r16(b, o), r16(b, o + 2)); o += 4; }
            15 => { cp[i] = Cp::Other; o += 3; }
            16 | 19 | 20 => { cp[i] = Cp::Other; o += 2; }
            17 | 18 => { cp[i] = Cp::Other; o += 4; }
            _ => return None,
        }
        i += 1;
    }
    let mut c = Class { name: String::new(), super_name: String::new(), cp, methods: vec![] };
    c.name = c.class_name(r16(b, o + 2));
    c.super_name = c.class_name(r16(b, o + 4));
    o += 6;
    let ni = r16(b, o); o += 2 + ni * 2;
    for pass in 0..2 {
        let cnt = r16(b, o); o += 2;
        for _ in 0..cnt {
            let acc = r16(b, o) as u16; let name = c.utf(r16(b, o + 2)); let desc = c.utf(r16(b, o + 4));
            let ac = r16(b, o + 6); o += 8;
            let mut m = Method { name, desc, access: acc, code: vec![], max_locals: 0, exc: vec![] };
            for _ in 0..ac {
                let an = c.utf(r16(b, o)); let al = r32(b, o + 2) as usize; let body = o + 6;
                if pass == 1 && an == "Code" {
                    m.max_locals = r16(b, body + 2);
                    let cl = r32(b, body + 4) as usize;
                    m.code = b.get(body + 8..body + 8 + cl)?.to_vec();
                    let eo = body + 8 + cl; let en = r16(b, eo);
                    for k in 0..en.min(2000) { let q = eo + 2 + k * 8; m.exc.push((r16(b, q), r16(b, q + 2), r16(b, q + 4), r16(b, q + 6))); }
                }
                o = body + al;
            }
            if pass == 1 { c.methods.push(m); }
        }
    }
    Some(c)
}

fn op_len(code: &[u8], pc: usize) -> usize {
    let op = code[pc];
    match op {
        0x10 | 0x12 | 0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => 2,
        0x11 | 0x13 | 0x14 | 0x84 | 0x99..=0xa8 | 0xb2..=0xb8 | 0xbb | 0xbd | 0xc0 | 0xc1 | 0xc6 | 0xc7 => 3,
        0xc5 => 4,
        0xb9 | 0xba | 0xc8 | 0xc9 => 5,
        0xc4 => if code.get(pc + 1) == Some(&0x84) { 6 } else { 4 },
        0xaa => { let p = (pc + 4) & !3; let lo = r32(code, p) as i32; let hi = r32(code, p + 4) as i32; (p + 12 + 4 * ((hi - lo + 1).max(0) as usize)) - pc }
        0xab => { let p = (pc + 4) & !3; let n = r32(code, p + 4) as usize; (p + 8 + 8 * n) - pc }
        _ => 1,
    }
}

fn switch_targets(code: &[u8], pc: usize) -> (usize, Vec<(i64, usize)>) {
    let p = (pc + 4) & !3; let def = (pc as i64 + r32(code, p) as i32 as i64) as usize; let mut v = vec![];
    if code[pc] == 0xaa {
        let lo = r32(code, p + 4) as i32; let hi = r32(code, p + 8) as i32;
        for i in 0..((hi as i64 - lo as i64 + 1).clamp(0, 5000) as usize) { v.push((lo as i64 + i as i64, (pc as i64 + r32(code, p + 12 + 4 * i) as i32 as i64) as usize)); }
    } else {
        let n = (r32(code, p + 4) as usize).min(5000);
        for i in 0..n { v.push((r32(code, p + 8 + 8 * i) as i32 as i64, (pc as i64 + r32(code, p + 12 + 8 * i) as i32 as i64) as usize)); }
    }
    (def, v)
}

fn mnem(op: u8) -> &'static str { OPS.split(' ').nth(op as usize).unwrap_or("?") }

fn simple_type(d: &str) -> String {
    let mut a = 0; let mut s = d;
    while let Some(r) = s.strip_prefix('[') { a += 1; s = r; }
    let t = match s.chars().next() { Some('B') => "byte".to_string(), Some('C') => "char".into(), Some('D') => "double".into(), Some('F') => "float".into(), Some('I') => "int".into(), Some('J') => "long".into(), Some('S') => "short".into(), Some('Z') => "boolean".into(), Some('V') => "void".into(),
        Some('L') => s[1..].trim_end_matches(';').rsplit('/').next().unwrap_or("").to_string(), _ => s.to_string() };
    format!("{}{}", t, "[]".repeat(a))
}

fn desc_params(d: &str) -> (usize, bool) {
    let b = d.as_bytes(); let mut i = 1; let mut n = 0;
    while i < b.len() && b[i] != b')' {
        while b[i] == b'[' { i += 1; }
        if b[i] == b'L' { while b[i] != b';' { i += 1; } }
        i += 1; n += 1;
    }
    (n, d.ends_with('V'))
}

/// Raw listing: one line per instruction with resolved operands.
pub fn disassemble(c: &Class, m: &Method) -> Vec<String> {
    let mut out = vec![]; let code = &m.code; let mut pc = 0;
    while pc < code.len() {
        let op = code[pc]; let l = op_len(code, pc).max(1);
        let ar = |i: usize| r16(code, pc + i);
        let operand = match op {
            0x10 => format!("{}", code[pc + 1] as i8),
            0x11 => format!("{}", ar(1) as u16 as i16),
            0x12 => c.constant(code[pc + 1] as usize),
            0x13 | 0x14 => c.constant(ar(1)),
            0x15..=0x19 | 0x36..=0x3a => format!("v{}", code[pc + 1]),
            0x84 => format!("v{} {}", code[pc + 1], code[pc + 2] as i8),
            0x99..=0xa8 | 0xc6 | 0xc7 => format!("L{}", (pc as i32 + ar(1) as u16 as i16 as i32)),
            0xb2..=0xb5 | 0xb6..=0xb9 => { let (cl, n, d) = c.member(ar(1)); format!("{}.{}{}", cl, n, d) }
            0xba => "dynamic".into(),
            0xaa | 0xab => { let (d, v) = switch_targets(code, pc); format!("{} cases, default L{}", v.len(), d) }
            0xbb | 0xbd | 0xc0 | 0xc1 => c.class_name(ar(1)),
            _ => String::new(),
        };
        out.push(format!("{:5}: {:<14} {}", pc, mnem(op), operand).trim_end().to_string());
        pc += l;
    }
    out
}

fn local_name(m: &Method, n: usize) -> String {
    if m.access & 8 == 0 && n == 0 { "this".into() } else { format!("v{}", n) }
}

/// Pseudo-Java: stack simulation. Approximate across branches.
pub fn pseudo(c: &Class, m: &Method) -> Vec<String> {
    let mut out = vec![]; let code = &m.code; let mut st: Vec<String> = vec![]; let mut pc = 0;
    // collect branch targets for labels
    let mut targets = std::collections::BTreeSet::new();
    { let mut p = 0; while p < code.len() { let op = code[p]; if matches!(op, 0x99..=0xa8 | 0xc6 | 0xc7) { targets.insert((p as i32 + r16(code, p + 1) as u16 as i16 as i32) as usize); } if op == 0xaa || op == 0xab { let (d, v) = switch_targets(code, p); targets.insert(d); for (_, t) in v { targets.insert(t); } } p += op_len(code, p).max(1); } }
    for e in &m.exc { targets.insert(e.2); }
    macro_rules! pop { () => { st.pop().unwrap_or_else(|| "?".into()) } }
    while pc < code.len() {
        for e in m.exc.iter().filter(|e| e.0 == pc) { out.push(format!("    try {{  // L{}..L{}, handler L{}", e.0, e.1, e.2)); }
        for e in m.exc.iter().filter(|e| e.1 == pc) { out.push(format!("    }} // end try L{}..L{}", e.0, e.1)); }
        if let Some(e) = m.exc.iter().find(|e| e.2 == pc) {
            let ty = if e.3 == 0 { "any (finally)".to_string() } else { c.class_name(e.3) };
            out.push(format!("L{}:  // catch ({} ex)", pc, ty)); st.clear(); st.push("ex".into());
        } else if targets.contains(&pc) { out.push(format!("L{}:", pc)); }
        let op = code[pc]; let l = op_len(code, pc).max(1); let a1 = r16(code, pc + 1);
        match op {
            0x01 => st.push("null".into()),
            0x02..=0x08 => st.push(((op as i32) - 3).to_string()),
            0x09 | 0x0a => st.push(format!("{}L", op - 9)),
            0x0b..=0x0d => st.push(format!("{}f", op - 0x0b)),
            0x0e | 0x0f => st.push(format!("{}d", op - 0x0e)),
            0x10 => st.push(format!("{}", code[pc + 1] as i8)),
            0x11 => st.push(format!("{}", a1 as u16 as i16)),
            0x12 => st.push(c.constant(code[pc + 1] as usize)),
            0x13 | 0x14 => st.push(c.constant(a1)),
            0x15..=0x19 => st.push(local_name(m, code[pc + 1] as usize)),
            0x1a..=0x2d => st.push(local_name(m, ((op - 0x1a) % 4) as usize)),
            0x2e..=0x35 => { let i = pop!(); let a = pop!(); st.push(format!("{}[{}]", a, i)); }
            0x36..=0x3a => { let v = pop!(); out.push(format!("    v{} = {};", code[pc + 1], v)); }
            0x3b..=0x4e => { let v = pop!(); out.push(format!("    v{} = {};", (op - 0x3b) % 4, v)); }
            0x4f..=0x56 => { let v = pop!(); let i = pop!(); let a = pop!(); out.push(format!("    {}[{}] = {};", a, i, v)); }
            0x57 => { let v = pop!(); if v.contains('(') { out.push(format!("    {};", v)); } }
            0x58 => { pop!(); }
            0x59 => {
                let v = st.last().cloned().unwrap_or("?".into());
                if v.contains('(') && !v.starts_with("new ") {
                    let t = format!("t{}", pc);
                    out.push(format!("    {} = {};", t, v)); st.pop(); st.push(t.clone()); st.push(t);
                } else { st.push(v); }
            }
            0x5f => { let a = pop!(); let b = pop!(); st.push(a); st.push(b); }
            0x60..=0x73 => { let s = ["+", "-", "*", "/", "%"][((op - 0x60) / 4) as usize]; let b = pop!(); let a = pop!(); st.push(format!("({} {} {})", a, s, b)); }
            0x74..=0x77 => { let a = pop!(); st.push(format!("-{}", a)); }
            0x78..=0x7d => { let s = if op & 1 == 0 { ["<<", ">>", ">>>"][((op - 0x78) / 2) as usize] } else { ["<<", ">>", ">>>"][((op - 0x79) / 2) as usize] }; let b = pop!(); let a = pop!(); st.push(format!("({} {} {})", a, s, b)); }
            0x7e..=0x83 => { let s = ["&", "|", "^"][((op - 0x7e) / 2) as usize]; let b = pop!(); let a = pop!(); st.push(format!("({} {} {})", a, s, b)); }
            0x84 => out.push(format!("    v{} += {};", code[pc + 1], code[pc + 2] as i8)),
            0x85..=0x93 => { let t = ["long", "float", "double", "int", "float", "double", "int", "long", "double", "int", "long", "float", "byte", "char", "short"][(op - 0x85) as usize]; let a = pop!(); st.push(format!("({}){}", t, a)); }
            0x94..=0x98 => { let b = pop!(); let a = pop!(); st.push(format!("cmp({}, {})", a, b)); }
            0x99..=0x9e => { let s = ["==", "!=", "<", ">=", ">", "<="][(op - 0x99) as usize]; let a = pop!(); out.push(format!("    if ({} {} 0) goto L{};", a, s, pc as i32 + a1 as u16 as i16 as i32)); }
            0x9f..=0xa6 => { let s = ["==", "!=", "<", ">=", ">", "<=", "==", "!="][(op - 0x9f) as usize]; let b = pop!(); let a = pop!(); out.push(format!("    if ({} {} {}) goto L{};", a, s, b, pc as i32 + a1 as u16 as i16 as i32)); }
            0xa7 => out.push(format!("    goto L{};", pc as i32 + a1 as u16 as i16 as i32)),
            0xaa | 0xab => {
                let k = pop!(); let (d, v) = switch_targets(code, pc);
                out.push(format!("    switch ({}) {{", k));
                for (kv, t) in v.iter().take(60) { out.push(format!("      case {}: goto L{};", kv, t)); }
                if v.len() > 60 { out.push(format!("      ... {} more cases", v.len() - 60)); }
                out.push(format!("      default: goto L{};\n    }}", d));
            }
            0xac..=0xb0 => { let v = pop!(); out.push(format!("    return {};", v)); }
            0xb1 => out.push("    return;".into()),
            0xb2 => { let (cl, n, _) = c.member(a1); st.push(format!("{}.{}", cl.rsplit('.').next().unwrap_or(""), n)); }
            0xb3 => { let (cl, n, _) = c.member(a1); let v = pop!(); out.push(format!("    {}.{} = {};", cl.rsplit('.').next().unwrap_or(""), n, v)); }
            0xb4 => { let (_, n, _) = c.member(a1); let o = pop!(); st.push(format!("{}.{}", o, n)); }
            0xb5 => { let (_, n, _) = c.member(a1); let v = pop!(); let o = pop!(); out.push(format!("    {}.{} = {};", o, n, v)); }
            0xb6..=0xb9 => {
                let (cl, n, d) = c.member(a1); let (np, void) = desc_params(&d);
                let mut args: Vec<String> = (0..np).map(|_| pop!()).collect(); args.reverse();
                let call = if op == 0xb8 { format!("{}.{}({})", cl.rsplit('.').next().unwrap_or(""), n, args.join(", ")) }
                    else {
                        let recv = pop!();
                        if n == "<init>" {
                            if recv.starts_with("new ") && recv.ends_with("()") && st.last() == Some(&recv) {
                                st.pop(); st.push(format!("new {}({})", recv[4..recv.len() - 2].to_string(), args.join(", ")));
                                pc += l; continue;
                            }
                            format!("{}.<init>({})", recv, args.join(", "))
                        } else { format!("{}.{}({})", recv, n, args.join(", ")) }
                    };
                if void { out.push(format!("    {};", call)); } else { st.push(call); }
            }
            0xba => { st.push("invokedynamic(...)".into()); }
            0xbb => st.push(format!("new {}()", c.class_name(a1).rsplit('.').next().unwrap_or(""))),
            0xbc => { let n = pop!(); let t = ["boolean", "char", "float", "double", "byte", "short", "int", "long"].get((code[pc + 1] as usize).wrapping_sub(4)).unwrap_or(&"?"); st.push(format!("new {}[{}]", t, n)); }
            0xbd => { let n = pop!(); st.push(format!("new {}[{}]", c.class_name(a1).rsplit('.').next().unwrap_or(""), n)); }
            0xbe => { let a = pop!(); st.push(format!("{}.length", a)); }
            0xbf => { let v = pop!(); out.push(format!("    throw {};", v)); }
            0xc0 => { let v = pop!(); st.push(format!("(({}){})", c.class_name(a1).rsplit('.').next().unwrap_or(""), v)); }
            0xc1 => { let v = pop!(); st.push(format!("({} instanceof {})", v, c.class_name(a1).rsplit('.').next().unwrap_or(""))); }
            0xc6 | 0xc7 => { let a = pop!(); out.push(format!("    if ({} {} null) goto L{};", a, if op == 0xc6 { "==" } else { "!=" }, pc as i32 + a1 as u16 as i16 as i32)); }
            _ => out.push(format!("    // {}", mnem(op))),
        }
        pc += l;
    }
    out
}

pub fn sig(m: &Method) -> String {
    let (n, _) = desc_params(&m.desc);
    let ret = simple_type(m.desc.rsplit(')').next().unwrap_or("V"));
    let b = m.desc.as_bytes(); let mut i = 1; let mut ps = vec![];
    while i < b.len() && b[i] != b')' {
        let st = i; while b[i] == b'[' { i += 1; } if b[i] == b'L' { while b[i] != b';' { i += 1; } } i += 1;
        ps.push(simple_type(&m.desc[st..i]));
    }
    let _ = n;
    let ps: Vec<String> = ps.iter().enumerate().map(|(k, t)| format!("{} v{}", t, k + if m.access & 8 == 0 { 1 } else { 0 })).collect();
    format!("{}{} {}({})", if m.access & 8 != 0 { "static " } else { "" }, ret, m.name, ps.join(", "))
}

/// Decompile every class found in a class/jar file to pseudo-source text.
pub fn render(bytes: &[u8], raw: bool) -> String {
    let mut classes: Vec<Vec<u8>> = vec![];
    if bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) { classes.push(bytes.to_vec()); }
    else if let Some(es) = java_scan::read_zip(bytes) {
        for e in es { if e.name.ends_with(".class") && !e.encrypted { classes.push(e.data); } }
    }
    let mut s = String::new();
    for cb in &classes {
        let Some(c) = parse(cb) else { continue };
        s.push_str(&format!("class {} extends {} {{\n", c.name, c.super_name));
        for m in &c.methods {
            s.push_str(&format!("  {} {{\n", sig(m)));
            if m.code.is_empty() { s.push_str("    // no code (abstract/native)\n"); }
            let lines = if raw { disassemble(&c, m) } else { pseudo(&c, m) };
            for l in lines { s.push_str("  "); s.push_str(&l); s.push('\n'); }
            s.push_str("  }\n");
        }
        s.push_str("}\n\n");
    }
    if s.is_empty() { s.push_str("no readable .class files\n"); }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_fixture() {
        let b = std::fs::read("tests/fixtures/java-simple.class").unwrap();
        let t = render(&b, false);
        assert!(t.contains("class "));
        let r = render(&b, true);
        assert!(r.contains("class "));
    }
}
