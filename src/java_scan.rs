//! Static scan of Java archives (JAR/ZIP) and single .class files.
//! Only READS bytes: the ZIP central directory is parsed, entries are inflated in memory
//! (size capped), class constant pools are parsed. No class is loaded or run.
//! Pattern based: API presence means the code CAN do something, not that it does.
use crate::pe_info::shannon_entropy;
use crate::script_scan::Finding;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize, Debug, Clone, Default)]
pub struct ClassInfo {
    pub name: String,
    pub methods: Vec<String>,
    pub fields: Vec<String>,
    pub native_methods: usize,
    pub utf8: Vec<String>,
    pub calls: Vec<(String, String)>, // (owner, method)
    pub decryptors: Vec<String>, // static String->String methods that XOR chars (string-decryption shape)
}

#[derive(Serialize, Debug, Clone)]
pub struct JavaReport {
    pub file_kind: String,
    pub score: u32,
    pub classes: usize,
    pub entries: usize,
    pub mangled_names: usize,
    pub total_names: usize,
    pub main_class: String,
    pub findings: Vec<Finding>,
    pub mitre: Vec<(String, String)>,
    pub iocs: Vec<(String, String)>,
}

const MAX_ENTRY: usize = 64 * 1024 * 1024;

pub fn is_java(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        // Mach-O fat binaries share this magic; a class has a small major version (45..80)
        return bytes.len() > 8 && u16::from_be_bytes([bytes[6], bytes[7]]) >= 45 && u16::from_be_bytes([bytes[6], bytes[7]]) < 100;
    }
    if !bytes.starts_with(b"PK\x03\x04") { return false; }
    match read_zip(bytes) {
        Some(es) => es.iter().any(|e| e.name.ends_with(".class") || e.name == "META-INF/MANIFEST.MF"),
        None => false,
    }
}

pub struct Entry { pub name: String, pub data: Vec<u8>, pub encrypted: bool }

fn u16le(b: &[u8], o: usize) -> usize { b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]]) as usize).unwrap_or(0) }
fn u32le(b: &[u8], o: usize) -> usize { b.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as usize).unwrap_or(0) }

pub fn read_zip(b: &[u8]) -> Option<Vec<Entry>> {
    let start = b.len().saturating_sub(65_557);
    let mut eocd = None;
    let mut i = b.len().checked_sub(22)?;
    loop {
        if i < start { break; }
        if &b[i..i + 4] == b"PK\x05\x06" { eocd = Some(i); break; }
        if i == 0 { break; }
        i -= 1;
    }
    let e = eocd?;
    let count = u16le(b, e + 10);
    let mut p = u32le(b, e + 16);
    let mut out = Vec::new();
    for _ in 0..count {
        if b.get(p..p + 4)? != b"PK\x01\x02" { break; }
        let flags = u16le(b, p + 8);
        let method = u16le(b, p + 10);
        let csize = u32le(b, p + 20);
        let usize_ = u32le(b, p + 24);
        let nlen = u16le(b, p + 28);
        let elen = u16le(b, p + 30);
        let clen = u16le(b, p + 32);
        let lho = u32le(b, p + 42);
        let name = String::from_utf8_lossy(b.get(p + 46..p + 46 + nlen)?).into_owned();
        p += 46 + nlen + elen + clen;
        if b.get(lho..lho + 4).map(|x| x != b"PK\x03\x04").unwrap_or(true) { continue; }
        let ds = lho + 30 + u16le(b, lho + 26) + u16le(b, lho + 28);
        let raw = match b.get(ds..ds + csize) { Some(r) => r, None => continue };
        let encrypted = flags & 1 != 0;
        let data = if encrypted { Vec::new() } else if method == 0 { raw.to_vec() } else if method == 8 {
            if usize_ > MAX_ENTRY { Vec::new() } else {
                miniz_oxide::inflate::decompress_to_vec_with_limit(raw, MAX_ENTRY).unwrap_or_default()
            }
        } else { Vec::new() };
        out.push(Entry { name, data, encrypted });
    }
    Some(out)
}

pub fn parse_class(b: &[u8]) -> Option<ClassInfo> {
    if b.len() < 10 || b[..4] != [0xCA, 0xFE, 0xBA, 0xBE] { return None; }
    let r16 = |o: usize| -> Option<usize> { b.get(o..o + 2).map(|x| u16::from_be_bytes([x[0], x[1]]) as usize) };
    let r32 = |o: usize| -> Option<usize> { b.get(o..o + 4).map(|x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]) as usize) };
    let n = r16(8)?;
    let mut utf: Vec<Option<String>> = vec![None; n.max(1)];
    let mut cls = vec![0usize; n.max(1)];
    let mut refs: Vec<(usize, usize, u8)> = Vec::new(); // class idx, nat idx
    let mut nat = vec![(0usize, 0usize); n.max(1)];
    let mut p = 10;
    let mut i = 1;
    while i < n {
        let tag = *b.get(p)?;
        match tag {
            1 => {
                let l = r16(p + 1)?;
                let s = b.get(p + 3..p + 3 + l)?;
                utf[i] = Some(String::from_utf8_lossy(s).into_owned());
                p += 3 + l;
            }
            3 | 4 => p += 5,
            5 | 6 => { p += 9; i += 1; }
            7 => { cls[i] = r16(p + 1)?; p += 3; }
            8 | 16 | 19 | 20 => p += 3,
            9 | 10 | 11 => { refs.push((r16(p + 1)?, r16(p + 3)?, tag)); p += 5; }
            12 => { nat[i] = (r16(p + 1)?, r16(p + 3)?); p += 5; }
            15 => p += 4,
            17 | 18 => p += 5,
            _ => return None,
        }
        i += 1;
    }
    let get = |ix: usize| utf.get(ix).and_then(|x| x.clone()).unwrap_or_default();
    let access = r16(p)?; let _ = access;
    let this = r16(p + 2)?;
    let name = get(*cls.get(this)?);
    let ic = r16(p + 6)?;
    p += 8 + ic * 2;
    let mut ci = ClassInfo { name, ..Default::default() };
    for pass in 0..2 {
        let cnt = r16(p)?; p += 2;
        for _ in 0..cnt {
            let acc = r16(p)?; let nm = get(r16(p + 2)?); let desc = get(r16(p + 4)?);
            let ac = r16(p + 6)?; p += 8;
            let mut xor = false;
            for _ in 0..ac {
                let an = get(r16(p)?); let l = r32(p + 2)?;
                if an == "Code" && pass == 1 {
                    let cl = r32(p + 10)?;
                    if let Some(code) = b.get(p + 14..p + 14 + cl) { xor = code.contains(&0x82); }
                }
                p += 6 + l;
            }
            if pass == 0 { ci.fields.push(nm); } else {
                if acc & 0x100 != 0 { ci.native_methods += 1; }
                if xor && desc.starts_with("(Ljava/lang/String;") && desc.ends_with(")Ljava/lang/String;") { ci.decryptors.push(nm.clone()); }
                ci.methods.push(nm);
            }
        }
    }
    for (c, nt, _t) in refs {
        let owner = get(*cls.get(c)?);
        let m = get(nat.get(nt).map(|x| x.0).unwrap_or(0));
        ci.calls.push((owner, m));
    }
    ci.utf8 = utf.into_iter().flatten().collect();
    Some(ci)
}

// (owner substring, method or "*", severity, kind, note, mitre id, mitre name)
const APIS: &[(&str, &str, &str, &str, &str, &str, &str)] = &[
    ("java/lang/Runtime", "exec", "warn", "process execution", "Runtime.exec starts an OS command", "T1059", "Command and Scripting Interpreter"),
    ("java/lang/ProcessBuilder", "start", "warn", "process execution", "ProcessBuilder.start starts an OS command", "T1059", "Command and Scripting Interpreter"),
    ("java/lang/ClassLoader", "defineClass", "high", "dynamic code loading", "defineClass builds a class from raw bytes at runtime", "T1620", "Reflective Code Loading"),
    ("java/net/URLClassLoader", "*", "warn", "dynamic code loading", "loads classes/jars from a URL or path at runtime", "T1105", "Ingress Tool Transfer"),
    ("java/lang/invoke/MethodHandles$Lookup", "defineClass", "high", "dynamic code loading", "Lookup.defineClass", "T1620", "Reflective Code Loading"),
    ("sun/misc/Unsafe", "*", "warn", "unsafe memory", "sun.misc.Unsafe access (defineClass, raw memory)", "T1620", "Reflective Code Loading"),
    ("java/lang/Class", "forName", "info", "reflection", "Class.forName: classes picked by name at runtime", "T1027", "Obfuscated Files or Information"),
    ("java/lang/reflect/Method", "invoke", "info", "reflection", "Method.invoke: calls chosen at runtime", "T1027", "Obfuscated Files or Information"),
    ("javax/crypto/Cipher", "getInstance", "info", "crypto", "Cipher: encryption/decryption (check for hardcoded keys)", "T1027", "Obfuscated Files or Information"),
    ("javax/crypto/spec/SecretKeySpec", "<init>", "warn", "crypto key", "SecretKeySpec: key built from bytes (hardcoded key if from a constant)", "T1027", "Obfuscated Files or Information"),
    ("java/util/Base64", "getDecoder", "info", "decoding", "Base64 decode", "T1140", "Deobfuscate/Decode Files or Information"),
    ("java/util/Base64$Decoder", "decode", "info", "decoding", "Base64 decode", "T1140", "Deobfuscate/Decode Files or Information"),
    ("java/net/Socket", "<init>", "info", "network", "raw TCP socket", "T1095", "Non-Application Layer Protocol"),
    ("java/net/ServerSocket", "<init>", "warn", "network", "listens on a port (bind shell / backdoor shape)", "T1095", "Non-Application Layer Protocol"),
    ("java/net/URL", "openConnection", "info", "network", "HTTP(S) connection", "T1071.001", "Application Layer Protocol: Web Protocols"),
    ("java/net/URL", "openStream", "info", "network", "downloads from a URL", "T1105", "Ingress Tool Transfer"),
    ("java/net/http/HttpClient", "*", "info", "network", "HTTP client", "T1071.001", "Application Layer Protocol: Web Protocols"),
    ("java/awt/Robot", "createScreenCapture", "warn", "spyware", "screenshot capture", "T1113", "Screen Capture"),
    ("java/awt/Robot", "*", "info", "spyware", "java.awt.Robot (fake input / screen capture)", "T1056", "Input Capture"),
    ("java/awt/datatransfer/Clipboard", "getContents", "warn", "spyware", "reads the clipboard", "T1115", "Clipboard Data"),
    ("java/lang/System", "load", "warn", "native code", "System.load loads a native library", "T1129", "Shared Modules"),
    ("java/lang/System", "loadLibrary", "info", "native code", "System.loadLibrary", "T1129", "Shared Modules"),
    ("javax/script/ScriptEngine", "eval", "warn", "script engine", "evaluates script text at runtime", "T1059", "Command and Scripting Interpreter"),
    ("java/io/ObjectInputStream", "readObject", "info", "deserialization", "Java deserialization (gadget-chain risk if input is untrusted)", "T1203", "Exploitation for Client Execution"),
    ("java/io/File", "delete", "info", "file deletion", "deletes files", "T1070.004", "Indicator Removal: File Deletion"),
    ("java/lang/Thread", "sleep", "info", "timing", "sleep (delays / sandbox timing)", "T1497.003", "Time Based Evasion"),
    ("java/lang/management/ManagementFactory", "getRuntimeMXBean", "info", "anti-analysis", "reads JVM arguments (debugger / agent check)", "T1497", "Virtualization/Sandbox Evasion"),
    ("java/lang/instrument/Instrumentation", "*", "warn", "java agent", "Instrumentation API (rewrites other classes)", "T1055", "Process Injection"),
    ("java/lang/Runtime", "addShutdownHook", "info", "persistence shape", "shutdown hook", "T1546", "Event Triggered Execution"),
];

// (lowercase substring in a string constant, severity, kind, note, mitre)
const STRS: &[(&str, &str, &str, &str, &str, &str)] = &[
    ("powershell", "warn", "shell string", "PowerShell command text", "T1059.001", "PowerShell"),
    ("cmd.exe", "warn", "shell string", "cmd.exe command text", "T1059.003", "Windows Command Shell"),
    ("/bin/sh", "info", "shell string", "unix shell path", "T1059.004", "Unix Shell"),
    ("/bin/bash", "info", "shell string", "unix shell path", "T1059.004", "Unix Shell"),
    ("wscript.shell", "warn", "shell string", "Windows Script Host shell object", "T1059.005", "Visual Basic"),
    ("discord.com/api/webhooks", "high", "exfiltration", "Discord webhook (common stealer exfil channel)", "T1567", "Exfiltration Over Web Service"),
    ("discordapp.com/api/webhooks", "high", "exfiltration", "Discord webhook (common stealer exfil channel)", "T1567", "Exfiltration Over Web Service"),
    ("api.telegram.org/bot", "high", "exfiltration", "Telegram bot API (exfil/C2 channel)", "T1567", "Exfiltration Over Web Service"),
    ("pastebin.com", "warn", "staging", "Pastebin (payload/config staging)", "T1102", "Web Service"),
    ("raw.githubusercontent.com", "info", "staging", "raw GitHub download", "T1105", "Ingress Tool Transfer"),
    ("login data", "high", "credential theft", "browser password database name", "T1555.003", "Credentials from Web Browsers"),
    ("leveldb", "warn", "credential theft", "Discord/Chrome token storage folder", "T1528", "Steal Application Access Token"),
    ("local storage", "info", "credential theft", "browser local storage path", "T1539", "Steal Web Session Cookie"),
    ("appdata", "info", "environment", "AppData path (drop or steal location)", "T1547", "Boot or Logon Autostart Execution"),
    ("currentversion\\run", "high", "persistence", "Run key path", "T1547.001", "Registry Run Keys / Startup Folder"),
    ("reg add", "warn", "persistence", "reg add command text", "T1112", "Modify Registry"),
    ("schtasks", "warn", "persistence", "scheduled task command", "T1053.005", "Scheduled Task"),
    ("wallet", "info", "credential theft", "crypto wallet word", "T1005", "Data from Local System"),
    ("minecraft", "info", "target", "Minecraft-related strings (many Java stealers target launchers/mods)", "T1005", "Data from Local System"),
    ("os.name", "info", "environment", "reads OS name (platform branching)", "T1082", "System Information Discovery"),
    ("user.home", "info", "environment", "reads home directory", "T1083", "File and Directory Discovery"),
    ("vboxservice", "warn", "anti-analysis", "VirtualBox artefact name", "T1497.001", "System Checks"),
    ("vmware", "info", "anti-analysis", "VMware artefact name", "T1497.001", "System Checks"),
    ("allatori", "warn", "obfuscator", "Allatori obfuscator marker (possibly)", "T1027", "Obfuscated Files or Information"),
    ("zkm", "info", "obfuscator", "Zelix KlassMaster-style marker (weak, possibly)", "T1027", "Obfuscated Files or Information"),
    ("stringer", "info", "obfuscator", "Stringer-style marker (weak, possibly)", "T1027", "Obfuscated Files or Information"),
    ("paramorphism", "warn", "obfuscator", "Paramorphism obfuscator marker (possibly)", "T1027", "Obfuscated Files or Information"),
    ("skidfuscator", "warn", "obfuscator", "Skidfuscator marker (possibly)", "T1027", "Obfuscated Files or Information"),
    ("radon", "info", "obfuscator", "Radon-style marker (weak, possibly)", "T1027", "Obfuscated Files or Information"),
];

/// Names that are built only from look-alike characters (I l 1 i O 0 o), such as "iiiii" or "IlIlI".
pub fn is_confusable(n: &str) -> bool {
    n.len() >= 3 && n.chars().all(|c| "Il1iO0oLj_".contains(c)) && n.chars().filter(|c| "Il1iO0oL".contains(*c)).count() >= 3
}
fn is_short(n: &str) -> bool { n.len() <= 2 && !n.starts_with('<') }
fn is_weird(n: &str) -> bool { n.chars().any(|c| (c as u32) > 0x7e || (c as u32) < 0x20) }

fn http_urls(s: &str) -> Vec<String> {
    let mut v = Vec::new();
    for pre in ["http://", "https://", "ftp://"] {
        let mut from = 0;
        while let Some(i) = s[from..].find(pre) {
            let st = from + i;
            let end = s[st..].find(|c: char| c.is_whitespace() || "\"'<>\\)(,;".contains(c) || (c as u32) > 126 || (c as u32) < 33).map(|e| st + e).unwrap_or(s.len());
            if end - st > pre.len() + 3 { v.push(s[st..end].to_string()); }
            from = end.max(st + pre.len());
        }
    }
    v
}

fn ipv4s(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in s.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u16>().map(|n| n <= 255).unwrap_or(false)) {
            if tok != "0.0.0.0" && tok != "127.0.0.1" && !tok.starts_with("255.") { out.push(tok.to_string()); }
        }
    }
    out
}

#[derive(Default)]
struct Acc {
    classes: Vec<ClassInfo>,
    findings: Vec<Finding>,
    entries: usize,
    manifest: String,
    iocs: BTreeMap<(String, String), ()>,
    api_hits: BTreeMap<usize, (usize, String)>,
    str_hits: BTreeMap<usize, (usize, String)>,
    high_entropy_strs: usize,
    ctrl_strs: usize,
    total_strs: usize,
    nested: usize,
    mitre: BTreeMap<String, String>,
}

fn push(acc: &mut Acc, sev: &str, kind: &str, value: String, note: &str) {
    acc.findings.push(Finding { kind: kind.into(), severity: sev.into(), layer: 0, value, note: note.into() });
}

fn process_zip(b: &[u8], prefix: &str, depth: usize, acc: &mut Acc) {
    let Some(entries) = read_zip(b) else { return };
    let mut seen = std::collections::HashSet::new();
    for e in &entries {
        acc.entries += 1;
        let full = format!("{prefix}{}", e.name);
        let lname = e.name.to_ascii_lowercase();
        if !seen.insert(e.name.clone()) { push(acc, "warn", "duplicate entry name", full.clone(), "same path twice in one archive: tools can show different copies (hides a payload from some unpackers)"); }
        if e.name.contains("../") || e.name.starts_with('/') || e.name.contains("..\\") {
            push(acc, "high", "path traversal entry", full.clone(), "entry name escapes the extraction folder (zip-slip shape)");
        }
        if e.encrypted { push(acc, "warn", "encrypted entry", full.clone(), "password-protected entry: contents cannot be scanned"); continue; }
        if e.name.ends_with('/') { continue; }
        if lname == "meta-inf/manifest.mf" { if depth == 0 { acc.manifest = String::from_utf8_lossy(&e.data).into_owned(); } continue; }
        if e.data.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
            if !lname.ends_with(".class") {
                push(acc, "high", "class file with wrong extension", full.clone(), "Java bytecode hidden under a non-.class name (loaded by a custom loader)");
            }
            match parse_class(&e.data) {
                Some(c) => acc.classes.push(c),
                None => push(acc, "warn", "unparseable class", full.clone(), "starts like a class but the constant pool is malformed: possible anti-decompiler trick or corruption"),
            }
            continue;
        }
        if e.data.starts_with(b"PK\x03\x04") {
            acc.nested += 1;
            push(acc, "warn", "nested archive", full.clone(), "archive inside the archive (dropped or loaded at runtime)");
            if depth < 2 { process_zip(&e.data, &format!("{full}!/"), depth + 1, acc); }
            continue;
        }
        if e.data.starts_with(b"MZ") { push(acc, "high", "embedded Windows executable", full.clone(), "a Windows PE file packed in the JAR (dropper shape)"); continue; }
        if e.data.starts_with(b"\x7fELF") { push(acc, "warn", "embedded ELF binary", full.clone(), "native Linux binary or library in the JAR"); continue; }
        for ext in [".exe", ".dll", ".bat", ".ps1", ".vbs", ".sh", ".so", ".dylib", ".scr"] {
            if lname.ends_with(ext) { push(acc, "warn", "executable-type resource", full.clone(), "script/binary-type file name inside the archive"); break; }
        }
        if e.data.len() > 2000 && !lname.ends_with(".png") && !lname.ends_with(".jpg") && !lname.ends_with(".gif") && !lname.ends_with(".ogg") && !lname.ends_with(".jar") {
            let en = shannon_entropy(&e.data);
            if en > 7.5 { push(acc, "warn", "high-entropy resource", format!("{full} ({} bytes, entropy {:.2})", e.data.len(), en), "encrypted or compressed blob: a likely hidden payload or encrypted config"); }
        }
        if lname.ends_with(".json") || lname.ends_with(".txt") || lname.ends_with(".properties") || lname.ends_with(".xml") || lname.ends_with(".yml") {
            let t = String::from_utf8_lossy(&e.data[..e.data.len().min(200_000)]).into_owned();
            for u in http_urls(&t) { acc.iocs.insert(("url".into(), u), ()); }
        }
    }
}

pub fn scan(bytes: &[u8]) -> JavaReport {
    let mut acc = Acc::default();
    let kind;
    if bytes.starts_with(b"PK") {
        process_zip(bytes, "", 0, &mut acc);
        kind = "Java archive (JAR/ZIP)";
    } else {
        if let Some(c) = parse_class(bytes) { acc.classes.push(c); } else {
            push(&mut acc, "warn", "unparseable class", String::new(), "malformed constant pool");
        }
        acc.entries = 1;
        kind = "Java class file";
    }
    // manifest
    let mut main_class = String::new();
    if !acc.manifest.is_empty() {
        let man = acc.manifest.clone();
        for line in man.lines() {
            let l = line.trim();
            if let Some(v) = l.strip_prefix("Main-Class:") { main_class = v.trim().to_string(); }
            for (k, sev, note) in [
                ("Premain-Class:", "warn", "Java agent: runs before the app's main and can rewrite classes"),
                ("Agent-Class:", "warn", "Java agent attached at runtime"),
                ("Launcher-Agent-Class:", "warn", "launcher agent runs inside the JVM before main"),
                ("Can-Redefine-Classes:", "info", "agent may redefine loaded classes"),
                ("Class-Path:", "info", "extra class path entries (can point at external jars)"),
            ] {
                if let Some(v) = l.strip_prefix(k) { push(&mut acc, sev, "manifest attribute", format!("{k} {}", v.trim()), note); }
            }
        }
        if main_class.is_empty() && bytes.starts_with(b"PK") { push(&mut acc, "info", "manifest without Main-Class", String::new(), "library jar or hand-made archive"); }
    } else if bytes.starts_with(b"PK") {
        push(&mut acc, "info", "no manifest", String::new(), "JARs normally carry META-INF/MANIFEST.MF; hand-built archives often do not");
    }
    if !main_class.is_empty() && !acc.classes.is_empty() {
        let want = main_class.replace('.', "/");
        if !acc.classes.iter().any(|c| c.name == want) {
            push(&mut acc, "warn", "Main-Class not in archive", main_class.clone(), "entry point class is missing from the archive (loaded from elsewhere or renamed by an obfuscator)");
        }
    }
    // names
    let (mut total, mut conf, mut short, mut weird) = (0usize, 0usize, 0usize, 0usize);
    let mut conf_ex = String::new();
    for c in &acc.classes {
        let simple = c.name.rsplit('/').next().unwrap_or(&c.name);
        let mut names: Vec<&str> = vec![simple];
        names.extend(c.methods.iter().map(|s| s.as_str()).filter(|s| !s.starts_with('<')));
        names.extend(c.fields.iter().map(|s| s.as_str()));
        for n in names {
            total += 1;
            if is_confusable(n) { conf += 1; if conf_ex.is_empty() { conf_ex = n.to_string(); } }
            else if is_short(n) { short += 1; }
            if is_weird(n) { weird += 1; }
        }
    }
    if total >= 8 {
        if conf >= 5 && conf * 100 / total >= 10 {
            push(&mut acc, "high", "name mangling (look-alike identifiers)", format!("{conf} of {total} names, e.g. \"{conf_ex}\""), "names built from I/l/1/i/O/0 only: typical of Allatori/ZKM/ProGuard-style renaming meant to defeat reading and decompilers");
        }
        if short * 100 / total >= 60 && total >= 20 {
            push(&mut acc, "warn", "short-name renaming", format!("{short} of {total} names have 1-2 characters"), "ProGuard/R8-style minified names. Common in legit apps too, so weigh with the other findings");
        }
        if weird >= 5 {
            push(&mut acc, "high", "non-ASCII / control-character identifiers", format!("{weird} of {total} names"), "unprintable or unusual identifiers: strong obfuscation sign (breaks many decompilers)");
        }
    }
    // api calls and strings
    let mut api_total = 0;
    for c in &acc.classes {
        for (o, m) in &c.calls {
            for (i, a) in APIS.iter().enumerate() {
                if o.starts_with(a.0) && (a.1 == "*" || a.1 == m) {
                    let e = acc.api_hits.entry(i).or_insert((0, c.name.clone()));
                    e.0 += 1; api_total += 1;
                }
            }
        }
        for s in &c.utf8 {
            acc.total_strs += 1;
            let low = s.to_ascii_lowercase();
            if s.len() >= 4 {
                let ctrl = s.chars().filter(|ch| (*ch as u32) < 9 || ((*ch as u32) > 13 && (*ch as u32) < 32) || ((*ch as u32) >= 127 && (*ch as u32) < 160)).count();
                if ctrl * 100 / s.chars().count().max(1) >= 30 { acc.ctrl_strs += 1; }
            }
            if s.len() >= 24 && !s.contains(' ') && !s.contains('/') && !s.contains('.') && shannon_entropy(s.as_bytes()) >= 4.6 { acc.high_entropy_strs += 1; }
            for (i, a) in STRS.iter().enumerate() {
                if low.contains(a.0) {
                    let e = acc.str_hits.entry(i).or_insert((0, s.chars().take(80).collect()));
                    e.0 += 1;
                }
            }
            for u in http_urls(s) { acc.iocs.insert(("url".into(), u), ()); }
            for ip in ipv4s(s) { acc.iocs.insert(("ip".into(), ip), ()); }
        }
    }
    let api_hits = std::mem::take(&mut acc.api_hits);
    for (i, (n, ex)) in api_hits {
        let a = APIS[i];
        push(&mut acc, a.2, a.3, format!("{}.{} x{} (e.g. in {})", a.0.rsplit('/').next().unwrap(), a.1, n, ex), a.4);
        acc.mitre.insert(a.5.into(), a.6.into());
    }
    let str_hits = std::mem::take(&mut acc.str_hits);
    for (i, (n, ex)) in str_hits {
        let a = STRS[i];
        push(&mut acc, a.1, a.2, format!("\"{}\" x{}", ex, n), a.3);
        acc.mitre.insert(a.4.into(), a.5.into());
    }
    let dec: usize = acc.classes.iter().filter(|c| !c.decryptors.is_empty() && c.calls.iter().any(|(o, m)| o == "java/lang/String" && m == "toCharArray")).count();
    if dec > 0 { push(&mut acc, if dec >= 3 { "warn" } else { "info" }, "string decryptor shape", format!("{dec} classes have a String->String method that XORs characters"), "typical of Allatori/ZKM-style constant decryption; the real text only exists at runtime"); acc.mitre.insert("T1140".into(), "Deobfuscate/Decode Files or Information".into()); }
    let natives: usize = acc.classes.iter().map(|c| c.native_methods).sum();
    if natives > 0 { push(&mut acc, "info", "native methods", format!("{natives} declared"), "JNI: part of the logic lives in a native library"); acc.mitre.insert("T1129".into(), "Shared Modules".into()); }
    let (cs, hs) = (acc.ctrl_strs, acc.high_entropy_strs);
    if acc.ctrl_strs >= 5 && acc.ctrl_strs * 100 / acc.total_strs.max(1) >= 5 {
        push(&mut acc, "high", "string encryption (garbled constants)", format!("{} string constants look like cipher text", cs), "many constants with control/non-ASCII characters: strings are encrypted and decrypted at runtime (Allatori/ZKM/Stringer style)");
        acc.mitre.insert("T1027".into(), "Obfuscated Files or Information".into());
    }
    if acc.high_entropy_strs >= 4 {
        push(&mut acc, "warn", "encoded string constants", format!("{} long high-entropy strings", hs), "base64/hex-like blobs in constants: encrypted strings or embedded payload/config");
    }
    // combos
    let kinds: Vec<String> = acc.findings.iter().map(|f| f.kind.clone()).collect();
    let has = |k: &str| kinds.iter().any(|f| f == k);
    let (c1, c2, c3) = (has("dynamic code loading") && has("network") && (has("name mangling (look-alike identifiers)") || has("string encryption (garbled constants)") || has("high-entropy resource") || has("embedded Windows executable") || has("short-name renaming")), has("process execution") && has("network") && has("crypto"), has("name mangling (look-alike identifiers)") && has("string encryption (garbled constants)"));
    if c1 { push(&mut acc, "high", "downloader shape", String::new(), "network access plus runtime class loading: can fetch and run code"); }
    if c2 { push(&mut acc, "warn", "RAT-like combination", String::new(), "process execution + network + crypto together (typical of Java RATs and stagers)"); }
    if c3 { push(&mut acc, "high", "obfuscated and string-encrypted", String::new(), "renamed identifiers plus encrypted strings: deliberate hiding of intent"); }
    let _ = api_total;
    let mut score = 0u32;
    const CAPABILITY: &[&str] = &["process execution", "dynamic code loading", "unsafe memory", "reflection", "crypto", "crypto key", "decoding", "network", "script engine", "deserialization", "file deletion", "timing", "anti-analysis", "native code", "shell string", "environment", "staging"];
    for f in &acc.findings {
        let cap = CAPABILITY.contains(&f.kind.as_str());
        score += match (f.severity.as_str(), cap) { ("high", false) => 22, ("warn", false) => 9, ("high", true) => 8, ("warn", true) => 3, (_, false) => 2, _ => 1 };
    }
    let score = score.min(100);
    let mut iocs: Vec<(String, String)> = acc.iocs.keys().cloned().collect();
    iocs.sort();
    JavaReport {
        file_kind: kind.into(), score, classes: acc.classes.len(), entries: acc.entries,
        mangled_names: conf, total_names: total, main_class,
        findings: { let mut f = acc.findings; f.sort_by_key(|x| match x.severity.as_str() { "high" => 0, "warn" => 1, _ => 2 }); f },
        mitre: acc.mitre.into_iter().collect(), iocs,
    }
}

pub fn coverage(r: &JavaReport) -> String {
    format!("{} API rule(s) and {} string rule(s) matched against {} class(es) in {} entry(ies)", APIS.len(), STRS.len(), r.classes, r.entries)
}

pub fn quiet_line(r: &JavaReport) -> String {
    format!("no findings: {}", coverage(r))
}

pub fn print_human(r: &JavaReport) {
    println!("{}: {} classes, {} entries, score {}/100 (static heuristics, nothing was run)", r.file_kind, r.classes, r.entries, r.score);
    if !r.main_class.is_empty() { println!("Main-Class: {}", r.main_class); }
    println!("names: {} of {} look-alike mangled", r.mangled_names, r.total_names);
    if r.findings.is_empty() { println!("{}", quiet_line(r)); }
    for f in &r.findings { println!("  [{}] {}  {}\n      {}", f.severity, f.kind, f.value, f.note); }
    if !r.mitre.is_empty() { println!("MITRE ATT&CK (capability, not proof):"); for (i, n) in &r.mitre { println!("  {i}  {n}"); } }
    if !r.iocs.is_empty() { println!("IOCs:"); for (k, v) in &r.iocs { println!("  [{k}] {v}"); } }
}

/// All inflated entries joined together (size capped), so byte rules can see inside compressed JARs.
pub fn unpacked(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(es) = read_zip(bytes) {
        for e in es { if out.len() > 48 * 1024 * 1024 { break; } out.extend_from_slice(&e.data); out.push(0); }
    } else { out.extend_from_slice(bytes); }
    out
}

#[cfg(test)]
mod quiet_line_tests {
    use super::*;

    #[test]
    fn a_quiet_jar_names_the_rules_and_the_classes_it_judged() {
        let r = JavaReport {
            file_kind: "JAR".into(), score: 0, classes: 3, entries: 7, mangled_names: 0, total_names: 12,
            main_class: String::new(), findings: vec![], mitre: vec![], iocs: vec![],
        };
        let l = quiet_line(&r);
        assert_eq!(l, format!("no findings: {} API rule(s) and {} string rule(s) matched against 3 class(es) in 7 entry(ies)", APIS.len(), STRS.len()));
    }
}
