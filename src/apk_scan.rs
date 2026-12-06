//! Static Android APK / DEX scan: binary manifest (permissions, components), DEX strings and method references,
//! embedded payloads, name mangling. The package is only read, never installed or run.
use crate::java_scan::read_zip;
use crate::script_scan::{Finding, ScriptReport};

fn u16le(b: &[u8], o: usize) -> usize { b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]]) as usize).unwrap_or(0) }
fn u32le(b: &[u8], o: usize) -> usize { b.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as usize).unwrap_or(0) }

pub fn is_apk(b: &[u8]) -> bool {
    if !b.starts_with(b"PK") { return false; }
    match read_zip(b) { Some(es) => es.iter().any(|e| e.name == "AndroidManifest.xml") || es.iter().any(|e| e.name.starts_with("classes") && e.name.ends_with(".dex")), None => false }
}
pub fn is_dex(b: &[u8]) -> bool { b.len() > 112 && b.starts_with(b"dex\n") }

// ---- binary XML ----
fn read_pool(b: &[u8], base: usize) -> Vec<String> {
    let n = u32le(b, base + 8); let flags = u32le(b, base + 16); let sstart = u32le(b, base + 20); let hs = u16le(b, base + 2);
    let utf8 = flags & 0x100 != 0; let mut v = vec![];
    for i in 0..n.min(200_000) {
        let off = base + sstart + u32le(b, base + hs + i * 4);
        if off >= b.len() { v.push(String::new()); continue; }
        if utf8 {
            let mut p = off; let mut l = b[p] as usize; p += 1; if l & 0x80 != 0 { l = ((l & 0x7f) << 8) | *b.get(p).unwrap_or(&0) as usize; p += 1; }
            let mut bl = *b.get(p).unwrap_or(&0) as usize; p += 1; if bl & 0x80 != 0 { bl = ((bl & 0x7f) << 8) | *b.get(p).unwrap_or(&0) as usize; p += 1; }
            let _ = l; v.push(String::from_utf8_lossy(b.get(p..p + bl).unwrap_or(&[])).into_owned());
        } else {
            let mut p = off; let mut l = u16le(b, p); p += 2; if l & 0x8000 != 0 { l = ((l & 0x7fff) << 16) | u16le(b, p); p += 2; }
            let u: Vec<u16> = (0..l.min(100_000)).map(|k| u16le(b, p + k * 2) as u16).collect();
            v.push(String::from_utf16_lossy(&u));
        }
    }
    v
}

#[derive(Debug, Default)]
pub struct Manifest { pub package: String, pub permissions: Vec<String>, pub components: Vec<(String, String)>, pub debuggable: bool, pub allow_backup: bool, pub cleartext: bool, pub target_sdk: String, pub min_sdk: String, pub exported: usize }

pub fn parse_manifest(b: &[u8]) -> Option<Manifest> {
    if u16le(b, 0) != 0x0003 { return None; }
    let mut m = Manifest::default(); let mut pool: Vec<String> = vec![]; let mut o = u16le(b, 2);
    while o + 8 <= b.len() {
        let ty = u16le(b, o); let sz = u32le(b, o + 4); if sz < 8 { break; }
        if ty == 0x0001 && pool.is_empty() { pool = read_pool(b, o); }
        if ty == 0x0102 {
            let name = pool.get(u32le(b, o + 20)).cloned().unwrap_or_default();
            let astart = u16le(b, o + 24); let acnt = u16le(b, o + 28);
            let mut attrs: Vec<(String, String)> = vec![];
            for k in 0..acnt.min(200) {
                let a = o + 16 + astart + k * 20;
                let an = pool.get(u32le(b, a + 4)).cloned().unwrap_or_default();
                let raw = u32le(b, a + 8); let dt = b.get(a + 15).copied().unwrap_or(0); let data = u32le(b, a + 16);
                let val = if raw != 0xFFFF_FFFF { pool.get(raw).cloned().unwrap_or_default() } else if dt == 3 { pool.get(data).cloned().unwrap_or_default() } else if dt == 0x12 { (data != 0).to_string() } else { data.to_string() };
                attrs.push((an, val));
            }
            let get = |k: &str| attrs.iter().find(|x| x.0 == k).map(|x| x.1.clone()).unwrap_or_default();
            match name.as_str() {
                "manifest" => m.package = get("package"),
                "uses-permission" | "uses-permission-sdk-23" => m.permissions.push(get("name")),
                "application" => {
                    m.debuggable = get("debuggable") == "true";
                    m.allow_backup = get("allowBackup") == "true";
                    m.cleartext = get("usesCleartextTraffic") == "true";
                }
                "uses-sdk" => { m.target_sdk = get("targetSdkVersion"); m.min_sdk = get("minSdkVersion"); }
                "activity" | "service" | "receiver" | "provider" | "activity-alias" => {
                    if get("exported") == "true" { m.exported += 1; }
                    m.components.push((name.clone(), get("name")));
                }
                _ => {}
            }
        }
        o += sz;
    }
    Some(m)
}

// ---- DEX ----
pub struct Dex { pub strings: Vec<String>, pub types: Vec<String>, pub methods: Vec<String> }

pub fn parse_dex(b: &[u8]) -> Option<Dex> {
    if !is_dex(b) { return None; }
    let (sn, so) = (u32le(b, 0x38), u32le(b, 0x3c)); let (tn, to) = (u32le(b, 0x40), u32le(b, 0x44)); let (mn, mo) = (u32le(b, 0x58), u32le(b, 0x5c));
    if sn > 2_000_000 || tn > 500_000 || mn > 500_000 { return None; }
    let mut strings = Vec::with_capacity(sn);
    for i in 0..sn {
        let mut p = u32le(b, so + i * 4); if p >= b.len() { strings.push(String::new()); continue; }
        while p < b.len() && b[p] & 0x80 != 0 { p += 1; } p += 1; // uleb128 length
        let e = b[p.min(b.len())..].iter().position(|&c| c == 0).map(|x| p + x).unwrap_or(b.len());
        strings.push(String::from_utf8_lossy(&b[p.min(e)..e]).into_owned());
    }
    let types: Vec<String> = (0..tn).map(|i| strings.get(u32le(b, to + i * 4)).cloned().unwrap_or_default()).collect();
    let methods: Vec<String> = (0..mn).map(|i| { let q = mo + i * 8; format!("{}->{}", types.get(u16le(b, q)).cloned().unwrap_or_default(), strings.get(u32le(b, q + 4)).cloned().unwrap_or_default()) }).collect();
    Some(Dex { strings, types, methods })
}

const PERMS: &[(&str, &str, &str, &str)] = &[
    ("SEND_SMS", "high", "T1582", "can send SMS (premium-rate fraud, spreading)"),
    ("READ_SMS", "high", "T1636.004", "reads SMS (OTP and banking code theft)"),
    ("RECEIVE_SMS", "warn", "T1636.004", "intercepts incoming SMS"),
    ("READ_CONTACTS", "warn", "T1636.003", "reads the contact list"),
    ("READ_CALL_LOG", "warn", "T1636.002", "reads the call log"),
    ("RECORD_AUDIO", "warn", "T1429", "records audio"),
    ("CAMERA", "info", "T1512", "uses the camera"),
    ("ACCESS_FINE_LOCATION", "info", "T1430", "precise location"),
    ("BIND_ACCESSIBILITY_SERVICE", "high", "T1453", "accessibility service: can read the screen and click for the user (common in banking trojans)"),
    ("BIND_DEVICE_ADMIN", "high", "T1626.001", "device administrator: hard to uninstall, can lock or wipe"),
    ("BIND_NOTIFICATION_LISTENER_SERVICE", "warn", "T1517", "reads notifications"),
    ("REQUEST_INSTALL_PACKAGES", "warn", "T1407", "can install other APKs"),
    ("SYSTEM_ALERT_WINDOW", "warn", "T1417.002", "draws over other apps (overlay phishing)"),
    ("RECEIVE_BOOT_COMPLETED", "info", "T1624.001", "starts at boot"),
    ("QUERY_ALL_PACKAGES", "info", "T1418", "lists installed apps"),
    ("READ_PHONE_STATE", "info", "T1426", "reads phone identifiers"),
    ("WRITE_SETTINGS", "info", "T1626", "changes system settings"),
];

const APIS: &[(&str, &str, &str, &str)] = &[
    ("Ldalvik/system/DexClassLoader;", "warn", "T1407", "loads extra code at run time (dynamic code loading)"),
    ("Ldalvik/system/InMemoryDexClassLoader;", "high", "T1407", "loads DEX straight from memory (payload never touches disk)"),
    ("Landroid/telephony/SmsManager;->sendTextMessage", "high", "T1582", "sends SMS from code"),
    ("Landroid/telephony/TelephonyManager;->getLine1Number", "info", "T1426", "reads the phone number"),
    ("Landroid/telephony/TelephonyManager;->getDeviceId", "info", "T1426", "reads the device id"),
    ("Ljava/lang/Runtime;->exec", "warn", "T1623.001", "runs shell commands"),
    ("Ljavax/crypto/Cipher;->getInstance", "info", "T1521", "uses symmetric/asymmetric crypto"),
    ("Landroid/media/MediaRecorder;->start", "warn", "T1429", "starts recording"),
    ("Landroid/app/admin/DevicePolicyManager;->wipeData", "high", "T1447", "can wipe the device"),
    ("Landroid/app/admin/DevicePolicyManager;->lockNow", "warn", "T1642", "can lock the screen (ransomware shape)"),
    ("Landroid/content/pm/PackageInstaller", "warn", "T1407", "installs packages"),
    ("Landroid/webkit/WebView;->addJavascriptInterface", "info", "T1659", "exposes Java to web content"),
    ("Landroid/location/LocationManager;->getLastKnownLocation", "info", "T1430", "reads location"),
    ("Landroid/util/Base64;->decode", "info", "T1140", "decodes base64 data"),
    ("Ljava/lang/reflect/Method;->invoke", "info", "T1406", "reflection (hides what is called)"),
    ("Landroid/content/pm/PackageManager;->setComponentEnabledSetting", "warn", "T1628.001", "can hide its launcher icon"),
    ("Landroid/accessibilityservice/AccessibilityService;->performGlobalAction", "high", "T1453", "acts on the screen for the user"),
    ("Landroid/accessibilityservice/AccessibilityService;->dispatchGesture", "high", "T1453", "performs taps for the user"),
];

fn push(out: &mut Vec<Finding>, sev: &str, kind: &str, value: String, note: String) { out.push(Finding { kind: kind.into(), severity: sev.into(), layer: 0, value, note }); }

/// APK packer/protector and app-framework markers, matched against zip entry names.
/// Clean-room table written for don from publicly documented marker names
/// (inspired by the APKiD approach, rednaga/APKiD has no licence file so nothing
/// was copied; marker names themselves are public facts).
const APK_MARKERS: &[(&str, &str, &str)] = &[
    ("libjiagu", "packer", "360 Jiagu (Qihoo)"),
    ("libqihoo", "packer", "360 Jiagu (Qihoo)"),
    ("libprotectClass", "packer", "360 Jiagu (Qihoo)"),
    ("libsecexe", "packer", "Bangcle"),
    ("libsecmain", "packer", "Bangcle"),
    ("libbangcle", "packer", "Bangcle"),
    ("libexecmain", "packer", "ijiami"),
    ("ijiami.dat", "packer", "ijiami"),
    ("ijiami.ajm", "packer", "ijiami"),
    ("libshella", "packer", "Tencent Legu"),
    ("libshell.so", "packer", "Tencent Legu / generic shell"),
    ("liblegudb", "packer", "Tencent Legu"),
    ("libtosprotection", "packer", "Tencent (T-Sec)"),
    ("libmobisec", "packer", "Alibaba Jiagu"),
    ("libsgmain", "packer", "Alibaba SecurityGuard"),
    ("libsgsecuritybody", "packer", "Alibaba SecurityGuard"),
    ("libbaiduprotect", "packer", "Baidu Protect"),
    ("baiduprotect", "packer", "Baidu Protect"),
    ("libdexhelper", "packer", "SecNeo DexHelper"),
    ("libnesec", "packer", "NetEase Protect"),
    ("libnaga", "packer", "NAGA protector"),
    ("libapkprotect", "packer", "APKProtect"),
    ("libddog", "packer", "Google Play App Signing protection / D-Dog"),
    ("libpairipcore", "packer", "Google Play Integrity (pairip)"),
    ("libflutter.so", "framework", "Flutter"),
    ("libreactnativejni", "framework", "React Native"),
    ("index.android.bundle", "framework", "React Native"),
    ("cordova.js", "framework", "Apache Cordova"),
    ("capacitor", "framework", "Capacitor"),
    ("libmonosgen", "framework", "Xamarin / Mono"),
    ("libunity.so", "framework", "Unity"),
    ("libil2cpp", "framework", "Unity IL2CPP"),
    ("libue4", "framework", "Unreal Engine"),
    ("libgodot_android", "framework", "Godot"),
    ("libkivy", "framework", "Kivy (Python)"),
    ("libpython", "framework", "embedded Python (Chaquopy/Kivy)"),
    ("libqt5", "framework", "Qt for Android"),
    ("libcore.so", "framework", "Adobe AIR (or generic core lib)"),
];

fn find_markers(names: &[String]) -> Vec<(&'static str, &'static str, String)> {
    let mut out: Vec<(&'static str, &'static str, String)> = vec![];
    for n in names {
        let low = n.to_lowercase();
        for (pat, kind, label) in APK_MARKERS {
            if low.contains(pat) && !out.iter().any(|x| x.1 == *kind && x.0 == *label) {
                out.push((label, kind, n.clone()));
            }
        }
    }
    out
}

pub fn coverage(b: &[u8]) -> String {
    format!("{} permission rule(s), {} API rule(s) and {} marker(s) matched against {} byte(s) of the archive", PERMS.len(), APIS.len(), APK_MARKERS.len(), b.len())
}

pub fn scan(bytes: &[u8]) -> ScriptReport {
    let mut f: Vec<Finding> = vec![];
    let mut mani: Option<Manifest> = None; let mut dexes: Vec<Dex> = vec![]; let mut kind = String::from("Android DEX");
    let mut so = 0; let mut payloads: Vec<String> = vec![]; let mut entry_names: Vec<String> = vec![]; let mut cert_findings: Vec<Finding> = vec![];
    if bytes.starts_with(b"PK") {
        if let Some(es) = read_zip(bytes) {
            kind = format!("Android APK ({} entries)", es.len());
            for e in &es { entry_names.push(e.name.clone()); }
            for e in &es {
                if e.name.starts_with("META-INF/") && (e.name.ends_with(".RSA") || e.name.ends_with(".DSA") || e.name.ends_with(".EC")) {
                    let cr = crate::certparse::parse_pkcs7(&e.data);
                    for (i, c) in cr.certs.iter().enumerate() {
                        push(&mut cert_findings, if c.self_signed { "warn" } else { "info" }, "v1 signing cert",
                            format!("#{} {}", i + 1, c.subject),
                            format!("issuer: {}; serial {}; valid {} -> {}{}{}",
                                c.issuer, c.serial_hex, c.not_before, c.not_after,
                                if c.expired == Some(true) { " (EXPIRED)" } else { "" },
                                if c.self_signed { "; self-signed (normal for sideloaded APKs, absent on Play builds with v2+ only)" } else { "" }));
                    }
                    if cr.certs.is_empty() { push(&mut cert_findings, "info", "v1 signing cert", e.name.clone(), "signature block present but no parseable X.509 certificate".into()); }
                }
                if e.name == "AndroidManifest.xml" { mani = parse_manifest(&e.data); }
                else if e.name.starts_with("classes") && e.name.ends_with(".dex") { if let Some(d) = parse_dex(&e.data) { dexes.push(d); } }
                else if e.name.starts_with("lib/") && e.name.ends_with(".so") { so += 1; }
                else if (e.name.starts_with("assets/") || e.name.starts_with("res/raw/")) && e.data.len() > 4 {
                    let d = &e.data;
                    if d.starts_with(b"dex\n") || d.starts_with(b"PK\x03\x04") || d.starts_with(b"\x7fELF") || d.starts_with(b"MZ") { payloads.push(format!("{} ({} bytes)", e.name, d.len())); }
                }
            }
        }
    } else if let Some(d) = parse_dex(bytes) { dexes.push(d); }
    if let Some(m) = &mani {
        push(&mut f, "info", "package", m.package.clone(), format!("{} permissions, {} components", m.permissions.len(), m.components.len()));
        for p in &m.permissions {
            let short = p.rsplit('.').next().unwrap_or(p);
            if let Some((_, sev, id, why)) = PERMS.iter().find(|x| x.0 == short) { push(&mut f, sev, "permission", short.to_string(), format!("{} ATT&CK Mobile {}", why, id)); }
        }
        let has = |n: &str| m.permissions.iter().any(|p| p.ends_with(n));
        if has("SEND_SMS") && has("INTERNET") && (has("READ_SMS") || has("RECEIVE_SMS")) { push(&mut f, "high", "SMS stealer shape", "SMS read + send + INTERNET".into(), "typical of SMS-stealing / OTP-forwarding malware".into()); }
        if has("BIND_ACCESSIBILITY_SERVICE") && has("SYSTEM_ALERT_WINDOW") { push(&mut f, "high", "overlay + accessibility", "accessibility + draw-over-apps".into(), "banking-trojan shape: fake overlays plus automated clicks".into()); }
        for (sev, kind, value, note) in manifest_notes(m) { push(&mut f, sev, kind, value, note); }
        let services = m.components.iter().filter(|c| c.0 == "service").count();
        if services > 0 { push(&mut f, "info", "services", services.to_string(), "background services declared".into()); }
    }
    let mut total_t = 0; let mut short_t = 0; let mut seen_api = std::collections::HashSet::new(); let mut urls = std::collections::BTreeSet::new();
    for d in &dexes {
        for m in &d.methods { for (pat, sev, id, why) in APIS { if m.starts_with(pat) && seen_api.insert(*pat) { push(&mut f, sev, "API", m.clone(), format!("{} ATT&CK Mobile {}", why, id)); } } }
        for t in &d.types {
            if t.starts_with("Landroid") || t.starts_with("Ljava") || t.starts_with("Lkotlin") || t.starts_with("Lx/") || t.starts_with("[") { continue; }
            total_t += 1;
            let simple: Vec<&str> = t.trim_start_matches('L').trim_end_matches(';').split('/').collect();
            if simple.iter().all(|s| s.len() <= 2) { short_t += 1; }
        }
        for s in &d.strings {
            for pre in ["http://", "https://"] {
                if let Some(p) = s.find(pre) { let u: String = s[p..].chars().take_while(|c| !c.is_whitespace() && !"\"'<>)(;,".contains(*c)).collect();
                    let benign = ["schemas.android.com", "w3.org", "google.com", "googleapis.com", "android.com", "apache.org", "xmlpull.org", "github.com"];
                    if u.len() > 11 && !benign.iter().any(|b| u.contains(b)) { urls.insert(u); } }
            }
        }
    }
    for u in urls.iter().take(25) { push(&mut f, "warn", "url", u.clone(), "hard-coded URL in DEX strings".into()); }
    let mut dex_strings: Vec<String> = vec![];
    for d in &dexes { dex_strings.extend(d.strings.iter().cloned()); }
    for (v, k) in dex_endpoints(&dex_strings) {
        push(&mut f, if k == "telegram bot API" || k == "discord webhook" { "warn" } else { "info" }, k, v, "endpoint carried in DEX strings".into());
    }
    if total_t >= 30 && short_t * 100 / total_t >= 50 { push(&mut f, "info", "name mangling", format!("{} of {} classes have 1-2 letter names", short_t, total_t), "ProGuard/R8-style renaming (common in normal apps too). ATT&CK Mobile T1406".into()); }
    for (label, kind, entry) in find_markers(&entry_names) {
        push(&mut f, if kind == "packer" { "warn" } else { "info" }, kind, label.to_string(),
            format!("marker entry [{entry}]{}", if kind == "packer" { ": code is wrapped - the real DEX is decrypted at runtime, so static DEX results cover the stub only" } else { "" }));
    }
    if bytes.starts_with(b"PK") {
        let schemes = signing_schemes(bytes);
        for sch in &schemes { push(&mut f, "info", "signature scheme", format!("APK signature scheme {sch}"), "modern signing block present".into()); }
        if schemes.is_empty() && !cert_findings.is_empty() { push(&mut f, "info", "signature scheme", "v1 only (JAR signing)".into(), "no v2/v3 block: the older, weaker scheme is the only one".into()); }
        if schemes.is_empty() && cert_findings.is_empty() { push(&mut f, "high", "unsigned APK", "no signing block and no v1 certificate".into(), "nothing ties this file to a publisher: typical of a repackaged build".into()); }
        for fp in signer_fingerprints(bytes) {
            push(&mut f, "info", "signer certificate", fp, "SHA-256 of the first certificate in the signing block: compare it with the publisher's known fingerprint".into());
        }
    }
    f.extend(cert_findings);
    for p in &payloads { push(&mut f, "warn", "embedded payload", p.clone(), "executable/archive hidden in assets: possible second stage. ATT&CK Mobile T1407".into()); }
    if so > 0 { push(&mut f, "info", "native libraries", so.to_string(), "lib/*.so files (native code is harder to read statically)".into()); }
    if dexes.len() > 1 { push(&mut f, "info", "multidex", dexes.len().to_string(), "several DEX files".into()); }
    let score = f.iter().map(|x| match x.severity.as_str() { "high" => 20, "warn" => 8, _ => 0 }).sum::<u32>().min(100);
    ScriptReport { file_kind: kind, layers: 0, score, findings: f }
}

pub fn manifest_notes(m: &Manifest) -> Vec<(&'static str, &'static str, String, String)> {
    let mut out: Vec<(&'static str, &'static str, String, String)> = vec![];
    if m.debuggable { out.push(("info", "debuggable", "android:debuggable=true".into(), "release builds are normally not debuggable".into())); }
    if m.allow_backup { out.push(("warn", "backup allowed", "android:allowBackup=true".into(), "adb backup can pull the app's private data off the device".into())); }
    if m.cleartext { out.push(("warn", "cleartext traffic", "android:usesCleartextTraffic=true".into(), "plain HTTP is allowed, so traffic can be read or rewritten on the network".into())); }
    if let Ok(t) = m.target_sdk.trim().parse::<u32>() {
        if t < 28 { out.push(("info", "old target SDK", format!("targetSdkVersion {t}"), "an app targeting API below 28 runs with weaker platform protections".into())); }
    }
    if m.exported > 0 { out.push(("info", "exported components", m.exported.to_string(), "components any other app on the device can reach".into())); }
    out
}

/// Signature schemes the APK Signing Block declares: v2, v3, v3.1, source stamp.
/// The block sits between the last local file entry and the central directory and
/// ends with the magic "APK Sig Block 42".
pub fn signing_schemes(b: &[u8]) -> Vec<&'static str> {
    const MAGIC: &[u8] = b"APK Sig Block 42";
    let mut out: Vec<&'static str> = vec![];
    let Some(idx) = b.windows(MAGIC.len()).rposition(|w| w == MAGIC) else { return out };
    if idx < 8 { return out; }
    let total = u64::from_le_bytes(match b.get(idx - 8..idx).and_then(|x| x.try_into().ok()) { Some(v) => v, None => return out });
    if total < 24 { return out; }
    let Some(start) = (idx + 8).checked_sub(total as usize) else { return out };
    if start > idx { return out; }
    let mut p = start + 8;
    let end = idx - 8;
    while p + 12 <= end {
        let len = u64::from_le_bytes(match b.get(p..p + 8).and_then(|x| x.try_into().ok()) { Some(v) => v, None => break });
        if len < 4 || (len as usize) > end - p { break; }
        let id = u32::from_le_bytes([b[p + 8], b[p + 9], b[p + 10], b[p + 11]]);
        let name = match id {
            0x7109_871a => Some("v2"),
            0xf053_68c0 => Some("v3"),
            0x1b93_ad61 => Some("v3.1"),
            0x4272_6577 => Some("source stamp"),
            _ => None,
        };
        if let Some(n) = name { if !out.contains(&n) { out.push(n); } }
        p += 8 + len as usize;
    }
    out
}

fn lp<'a>(b: &'a [u8], p: &mut usize) -> Option<&'a [u8]> {
    let len = u32::from_le_bytes(b.get(*p..*p + 4)?.try_into().ok()?) as usize;
    let start = *p + 4;
    let out = b.get(start..start + len)?;
    *p = start + len;
    Some(out)
}

fn scheme_value(b: &[u8], want: u32) -> Option<&[u8]> {
    const MAGIC: &[u8] = b"APK Sig Block 42";
    let idx = b.windows(MAGIC.len()).rposition(|w| w == MAGIC)?;
    if idx < 8 { return None; }
    let total = u64::from_le_bytes(b.get(idx - 8..idx)?.try_into().ok()?) as usize;
    if total < 24 { return None; }
    let start = (idx + 8).checked_sub(total)?;
    let mut p = start + 8;
    let end = idx - 8;
    while p + 12 <= end {
        let len = u64::from_le_bytes(b.get(p..p + 8)?.try_into().ok()?) as usize;
        if len < 4 || len > end - p { break; }
        let id = u32::from_le_bytes([b[p + 8], b[p + 9], b[p + 10], b[p + 11]]);
        if id == want { return b.get(p + 12..p + 8 + len); }
        p += 8 + len;
    }
    None
}

/// SHA-256 fingerprints of the certificates a v2 or v3 signing block carries, so
/// a reader has something to compare against a known publisher even when the APK
/// has no v1 certificate to parse.
pub fn signer_fingerprints(b: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for id in [0x7109_871au32, 0xf053_68c0] {
        let Some(v) = scheme_value(b, id) else { continue };
        let mut p = 0usize;
        let Some(signers) = lp(v, &mut p) else { continue };
        let mut q = 0usize;
        let mut guard = 0;
        while q + 4 <= signers.len() && guard < 8 {
            guard += 1;
            let Some(signer) = lp(signers, &mut q) else { break };
            let mut r = 0usize;
            let Some(signed) = lp(signer, &mut r) else { continue };
            let mut t = 0usize;
            let Some(_digests) = lp(signed, &mut t) else { continue };
            let Some(certs) = lp(signed, &mut t) else { continue };
            let mut c = 0usize;
            let Some(first) = lp(certs, &mut c) else { continue };
            if first.len() > 64 {
                let h = crate::hashes::hex(&crate::hashes::sha256(first));
                if !out.contains(&h) { out.push(h); }
            }
        }
    }
    out
}

/// Endpoints a DEX string pool reveals that the manifest cannot: hard-coded
/// host:port pairs and messaging-bot APIs.
pub fn dex_endpoints(strings: &[String]) -> Vec<(String, &'static str)> {
    let mut out: Vec<(String, &'static str)> = vec![];
    let mut push = |v: String, k: &'static str| {
        if v.len() >= 8 && !out.iter().any(|x| x.0 == v) && out.len() < 40 { out.push((v, k)); }
    };
    for s in strings {
        let low = s.to_ascii_lowercase();
        if let Some(p) = low.find("api.telegram.org/bot") {
            let v: String = s[p..].chars().take_while(|c| !c.is_whitespace() && !"\"'<>".contains(*c)).collect();
            push(v, "telegram bot API");
            continue;
        }
        if low.contains("discord.com/api/webhooks/") || low.contains("discordapp.com/api/webhooks/") {
            let p = low.find("discord").unwrap_or(0);
            let v: String = s[p..].chars().take_while(|c| !c.is_whitespace() && !"\"'<>".contains(*c)).collect();
            push(v, "discord webhook");
            continue;
        }
        if low.contains(".onion") {
            let v: String = s.trim().to_string();
            push(v, "tor hidden service");
            continue;
        }
        let bytes = s.as_bytes();
        let mut i = 0;
        while i + 7 < bytes.len() {
            if bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_digit() && bytes[i - 1] != b'.') {
                let mut j = i;
                let mut dots = 0;
                while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
                    if bytes[j] == b'.' { dots += 1; }
                    j += 1;
                }
                if dots == 3 && j + 1 < bytes.len() && bytes[j] == b':' {
                    let mut k = j + 1;
                    while k < bytes.len() && bytes[k].is_ascii_digit() { k += 1; }
                    if k > j + 1 && crate::strings::parse_ipv4(&s[i..j]).is_some() {
                        let v = s[i..k].to_string();
                        if !v.starts_with("0.") && !v.starts_with("127.") { push(v, "hard-coded host:port"); }
                    }
                }
                i = j.max(i + 1);
                continue;
            }
            i += 1;
        }
    }
    out
}

pub fn unpacked(bytes: &[u8]) -> Vec<u8> { crate::java_scan::unpacked(bytes) }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn apk_fixture() {
        let b = std::fs::read("tests/fixtures/android-sample.apk").unwrap();
        assert!(is_apk(&b));
        let r = scan(&b);
        assert!(r.findings.iter().any(|f| f.kind == "permission" && f.value == "SEND_SMS"), "{:?}", r.findings);
        assert!(r.findings.iter().any(|f| f.kind == "API" && f.value.contains("DexClassLoader")));
        assert!(r.findings.iter().any(|f| f.kind == "SMS stealer shape"));
        assert!(r.score >= 40);
    }
}
