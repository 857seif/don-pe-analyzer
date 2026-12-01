//! True file type from CONTENT, never from the name. Flags extension/content
//! mismatch: a payload renamed to .jar, an EXE renamed .dat, and so on.
//! Static only: magic bytes, headers and structure. Nothing is executed.

/// Canonical content type, in the same priority triage uses.
pub fn true_type(bytes: &[u8]) -> String {
    if bytes.starts_with(b"Cr24") { return "Chrome/Edge extension (.crx)".into(); }
    if crate::asar::is_asar(bytes) { return "Electron asar archive".into(); }
    if bytes.len() >= 2 && bytes.starts_with(b"MZ") {
        if let Ok(p) = crate::pe_info::parse(bytes.to_vec()) {
            let base = if p.clr.is_some() { ".NET assembly (PE)" } else { "Windows PE executable" };
            return format!("{base} ({})", p.headers.machine);
        }
        return "DOS MZ executable (unparseable PE)".into();
    }
    if crate::apk_scan::is_apk(bytes) { return "Android APK (ZIP)".into(); }
    if crate::apk_scan::is_dex(bytes) { return "Android DEX bytecode".into(); }
    if crate::office_scan::is_office(bytes) {
        return if bytes.starts_with(b"{\\rtf") { "RTF document".into() } else { "Office document (ZIP container)".into() };
    }
    if crate::java_scan::is_java(bytes) {
        return if bytes.starts_with(b"\xCA\xFE\xBA\xBE") { "Java class file".into() } else { "Java JAR (ZIP)".into() };
    }
    if crate::python_scan::is_python(bytes) { return "Python bytecode / PyInstaller data".into(); }
    if bytes.starts_with(b"PK\x03\x04") { return "ZIP archive".into(); }
    if bytes.starts_with(b"%PDF-") { return "PDF document".into(); }
    if bytes.starts_with(b"{\\rtf") { return "RTF document".into(); }
    if bytes.starts_with(b"\x7fELF") { return "ELF binary (Linux/Unix)".into(); }
    if matches!(bytes.get(..4), Some(b"\xFE\xED\xFA\xCE") | Some(b"\xFE\xED\xFA\xCF") | Some(b"\xCE\xFA\xED\xFE") | Some(b"\xCF\xFA\xED\xFE") | Some(b"\xCA\xFE\xBA\xBE")) { return "Mach-O binary (macOS)".into(); }
    if bytes.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") { return "OLE2 compound document (legacy Office)".into(); }
    if bytes.starts_with(b"Rar!\x1A\x07") { return "RAR archive".into(); }
    if bytes.starts_with(b"7z\xBC\xAF\x27\x1C") { return "7-Zip archive".into(); }
    if bytes.starts_with(b"\x1F\x8B") { return "gzip compressed data".into(); }
    if bytes.starts_with(b"BZh") { return "bzip2 compressed data".into(); }
    if bytes.starts_with(b"\xFD7zXZ\x00") { return "xz compressed data".into(); }
    if bytes.starts_with(b"\x89PNG\r\n\x1A\n") { return "PNG image".into(); }
    if bytes.starts_with(b"\xFF\xD8\xFF") { return "JPEG image".into(); }
    if bytes.starts_with(b"GIF8") { return "GIF image".into(); }
    if bytes.starts_with(b"BM") { return "BMP image".into(); }
    if bytes.starts_with(b"MSCF") { return "Microsoft CAB archive".into(); }
    if bytes.starts_with(b"\xED\xAB\xEE\xDB") { return "RPM package".into(); }
    if crate::script_scan::looks_like_script(bytes) {
        return format!("script / text ({})", script_language(bytes));
    }
    "unknown data".into()
}

/// Best-effort script language from content (same hints triage uses).
pub fn script_language(bytes: &[u8]) -> &'static str {
    let low = String::from_utf8_lossy(bytes).to_lowercase();
    let t = low.trim_start();
    if t.starts_with("windows registry editor") || t.starts_with("regedit4") { return "registry file"; }
    if t.starts_with("[internetshortcut]") { return "internet shortcut"; }
    if low.contains("<hta:application") { return "HTA application"; }
    if low.contains("<scriptlet") { return "Windows scriptlet"; }
    if t.starts_with("<job") || t.starts_with("<package") { return "Windows Script File"; }
    if t.starts_with("@echo off") || t.starts_with("@echo on") || t.starts_with("@rem") { return "batch / cmd"; }
    if t.starts_with("#!") { return "shell script"; }
    // host-object syntax wins over payload strings: a JScript that runs
    // "powershell -enc ..." is still JScript.
    // CreateObject( is VBScript; JScript says new ActiveXObject(
    let vb_marks = ["createobject(\"wscript", "createobject(\"shell.application", "createobject(\"msxml2", "= createobject", "execute global"];
    if vb_marks.iter().any(|v| low.contains(v)) || (low.contains(" dim ") && low.contains(" sub ")) || (low.contains("set ") && low.contains("= createobject")) { return "VBScript (probable)"; }
    let js_marks = ["activexobject", "cscript.", "this.wscript", "eval(", "new function"];
    if t.starts_with("function") || t.starts_with("var ") || js_marks.iter().any(|v| low.contains(v)) { return "JScript / JavaScript (probable)"; }
    let ps_verbs = ["invoke-webrequest", "invoke-expression", "set-itemproperty", "invoke-mimikatz", "out-file", "start-process", "add-content", "get-content", "set-executionpolicy", "hkcu:\\", "hklm:\\", "$env:", "[convert]::", "param(", "-encodedcommand", "$psversiontable"];
    if low.contains("powershell") || ps_verbs.iter().any(|v| low.contains(v)) { return "PowerShell (probable)"; }
    if t.starts_with("new-object") || t.starts_with("$") { return "PowerShell (probable)"; }
    if t.starts_with("function ") { return "JScript / JavaScript (probable)"; }
    if low.contains("<html") || low.contains("<script") { return "HTML"; }
    "plain text"
}

/// Extension -> expected content family.
fn ext_family(ext: &str) -> Option<&'static str> {
    Some(match ext {
        "exe" | "dll" | "sys" | "scr" | "ocx" | "cpl" | "drv" | "efi" | "mui" | "com" => "pe",
        "jar" => "jar",
        "zip" => "zip",
        "apk" | "xapk" => "apk",
        "dex" => "dex",
        "class" => "class",
        "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" | "odt" | "ods" | "odp" => "office-zip",
        "doc" | "xls" | "ppt" | "msi" | "one" => "ole2",
        "rtf" => "rtf",
        "pdf" => "pdf",
        "ps1" | "psm1" | "psd1" => "powershell",
        "vbs" | "vbe" => "vbscript",
        "js" | "jse" => "jscript",
        "bat" | "cmd" => "batch",
        "hta" => "hta",
        "wsf" | "wsh" => "wsf",
        "sct" => "sct",
        "reg" => "reg",
        "url" => "url",
        "lnk" => "lnk",
        "elf" | "so" | "o" => "elf",
        "dmg" | "macho" => "macho",
        "rar" => "rar",
        "7z" => "7z",
        "gz" | "gzip" => "gzip",
        "bz2" => "bzip2",
        "xz" => "xz",
        "cab" => "cab",
        "png" => "png",
        "jpg" | "jpeg" => "jpeg",
        "gif" => "gif",
        "bmp" => "bmp",
        "pyc" | "pyo" => "python",
        "py" | "sh" | "log" | "csv" | "md" | "json" | "xml" | "html" | "htm" => return None, // documentation-ish names: never flag
        "txt" | "dat" | "bin" => "generic", // generic names: flag only when the content is clearly something specific
        _ => return None,
    })
}

/// Content family of the true type, for comparison with the extension family.
fn content_family(tt: &str) -> &'static str {
    if tt.starts_with("Windows PE") || tt.starts_with(".NET assembly") || tt.starts_with("DOS MZ") { return "pe"; }
    if tt.starts_with("Android APK") { return "apk"; }
    if tt.starts_with("Android DEX") { return "dex"; }
    if tt.starts_with("Java JAR") { return "jar"; }
    if tt.starts_with("Java class") { return "class"; }
    if tt.starts_with("Office document") { return "office-zip"; }
    if tt.starts_with("OLE2") { return "ole2"; }
    if tt.starts_with("RTF") { return "rtf"; }
    if tt.starts_with("PDF") { return "pdf"; }
    if tt.starts_with("ZIP") { return "zip"; }
    if tt.starts_with("ELF") { return "elf"; }
    if tt.starts_with("Mach-O") { return "macho"; }
    if tt.starts_with("RAR") { return "rar"; }
    if tt.starts_with("7-Zip") { return "7z"; }
    if tt.starts_with("gzip") { return "gzip"; }
    if tt.starts_with("bzip2") { return "bzip2"; }
    if tt.starts_with("xz") { return "xz"; }
    if tt.starts_with("Microsoft CAB") { return "cab"; }
    if tt.starts_with("PNG") { return "png"; }
    if tt.starts_with("JPEG") { return "jpeg"; }
    if tt.starts_with("GIF") { return "gif"; }
    if tt.starts_with("BMP") { return "bmp"; }
    if tt.starts_with("Python") { return "python"; }
    if tt.starts_with("script / text") {
        if tt.contains("PowerShell") { return "powershell"; }
        if tt.contains("VBScript") { return "vbscript"; }
        if tt.contains("JScript") { return "jscript"; }
        if tt.contains("batch") { return "batch"; }
        if tt.contains("HTA") { return "hta"; }
        if tt.contains("Windows Script File") { return "wsf"; }
        if tt.contains("scriptlet") { return "sct"; }
        if tt.contains("registry") { return "reg"; }
        if tt.contains("internet shortcut") { return "url"; }
        if tt.contains("HTML") { return "html"; }
        return "text";
    }
    "unknown"
}

/// Some families contain others: a JAR/APK/Office file IS a ZIP; Mach-O FAT
/// binaries share the Java class magic is NOT true here (class files lose to
/// is_java first), PE is never a false positive for any container.
fn compatible(ext_fam: &str, content_fam: &str) -> bool {
    if ext_fam == content_fam { return true; }
    matches!((ext_fam, content_fam),
        ("jar", "zip") | ("apk", "zip") | ("office-zip", "zip")
        | ("ps1", "text") | ("vbs", "text") | ("js", "text") | ("bat", "text")
        | ("hta", "html") | ("wsf", "text") | ("sct", "text") | ("reg", "text") | ("url", "text")
        | ("generic", "text")
        | ("zip", "jar") | ("zip", "apk") | ("zip", "office-zip"))
}

/// The user-facing check: does the name lie about the content?
/// Returns None when they agree or the extension is not meaningfully checkable.
pub fn mismatch_note(file_name: &str, bytes: &[u8]) -> Option<String> {
    let ext = file_name.rsplit('.').next()?.to_ascii_lowercase();
    if ext.len() > 5 || ext == file_name.to_ascii_lowercase() { return None; }
    let ef = ext_family(&ext)?;
    let tt = true_type(bytes);
    let cf = content_family(&tt);
    if cf == "unknown" || compatible(ef, cf) { return None; }
    if ef == "generic" && (cf == "text" || cf == "unknown") { return None; }
    Some(format!("extension mismatch: the name says .{ext} but the CONTENT is {tt} - this file was renamed, most likely to hide what it really is"))
}
