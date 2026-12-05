//! Local secret storage for API keys, honest about what protects them.
//!
//! Windows: the key is encrypted with DPAPI (CryptProtectData) bound to the
//! user's Windows account - only the same account on the same machine can
//! decrypt it. Not a plaintext file.
//! Other systems: the key is a PLAIN TEXT file (0600 on unix) next to
//! don.conf - anyone who can read the user's files can read it. The UI says
//! so; no encryption is claimed.

/// Protect `plain` for storage. On Windows returns DPAPI-encrypted bytes;
/// elsewhere returns the input unchanged.
#[cfg(windows)]
pub fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CRYPT_INTEGER_BLOB};
    let mut input = CRYPT_INTEGER_BLOB { cbData: plain.len() as u32, pbData: plain.as_ptr() as *mut u8 };
    let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    // SAFETY: input points at `plain` for the call's duration; output is
    // allocated by CryptProtectData and freed with LocalFree below.
    let ok = unsafe { CryptProtectData(&mut input, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), 0, &mut output) };
    if ok == 0 {
        return Err("Windows DPAPI refused to protect the key".into());
    }
    let blob = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe { LocalFree(output.pbData as *mut _) };
    Ok(blob)
}

/// Reverse of `protect`.
#[cfg(windows)]
pub fn unprotect(blob: &[u8]) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};
    let mut input = CRYPT_INTEGER_BLOB { cbData: blob.len() as u32, pbData: blob.as_ptr() as *mut u8 };
    let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    // SAFETY: same contract as protect().
    let ok = unsafe { CryptUnprotectData(&mut input, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), 0, &mut output) };
    if ok == 0 {
        return Err("Windows DPAPI could not decrypt the key (same Windows account and machine required)".into());
    }
    let plain = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe { LocalFree(output.pbData as *mut _) };
    Ok(plain)
}

#[cfg(not(windows))]
pub fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
    Ok(plain.to_vec())
}

#[cfg(not(windows))]
pub fn unprotect(blob: &[u8]) -> Result<Vec<u8>, String> {
    Ok(blob.to_vec())
}

/// Whether stored keys are encrypted at rest on this platform.
pub fn storage_is_encrypted() -> bool {
    cfg!(windows)
}

/// One honest sentence for the UI about how keys are stored here.
pub fn storage_description() -> &'static str {
    if cfg!(windows) {
        "Keys are encrypted with your Windows account (DPAPI): only this account on this PC can read them."
    } else {
        "Keys are stored as plain text files next to don.conf (readable by anyone who can read your files). Never synced, never logged."
    }
}

/// True if a stored file's bytes look DPAPI-protected (not utf-8 key text).
pub fn looks_protected(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_err() || bytes.contains(&0)
}

fn store_dir() -> std::path::PathBuf {
    crate::config::config_path().parent().map(|p| p.to_path_buf()).unwrap_or_else(|| std::path::PathBuf::from("."))
}

fn name_ok(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Where a named secret lives: next to don.conf, as `<name>.key`.
pub fn secret_path(name: &str) -> Option<std::path::PathBuf> {
    if !name_ok(name) {
        return None;
    }
    Some(store_dir().join(format!("{name}.key")))
}

fn set_owner_only(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Write a secret to `path` through a temporary file, so a crash mid-write cannot
/// leave a half-written key behind, and restrict the file to the owner on unix.
pub fn store_at(path: &std::path::Path, secret: &str) -> Result<std::path::PathBuf, String> {
    let secret = secret.trim();
    if secret.is_empty() {
        return Err("the secret is empty".into());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let blob = protect(secret.as_bytes())?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, &blob).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    set_owner_only(&tmp);
    std::fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))?;
    Ok(path.to_path_buf())
}

/// Read a secret back. `None` means no file, or a file this account cannot decrypt.
pub fn load_at(path: &std::path::Path) -> Option<String> {
    let raw = std::fs::read(path).ok()?;
    let plain = if looks_protected(&raw) { unprotect(&raw).ok()? } else { raw };
    let text = String::from_utf8(plain).ok()?;
    let t = text.trim().to_string();
    if t.is_empty() { None } else { Some(t) }
}

pub fn store(name: &str, secret: &str) -> Result<std::path::PathBuf, String> {
    let path = secret_path(name).ok_or("a secret name may hold only letters, digits, '_', '-' and '.'")?;
    store_at(&path, secret)
}

pub fn load(name: &str) -> Option<String> {
    load_at(&secret_path(name)?)
}

pub fn exists(name: &str) -> bool {
    secret_path(name).map(|p| p.is_file()).unwrap_or(false)
}

pub fn remove(name: &str) -> bool {
    match secret_path(name) {
        Some(p) if p.is_file() => std::fs::remove_file(p).is_ok(),
        _ => false,
    }
}

/// Names of the stored secrets, sorted. Contents are never read here.
pub fn list() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(store_dir()) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(stem) = name.strip_suffix(".key") {
                if name_ok(stem) {
                    out.push(stem.to_string());
                }
            }
        }
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_survives_a_round_trip() {
        let dir = std::env::temp_dir().join(format!("don_keyfile_{}", std::process::id()));
        let path = dir.join("cape_token.key");
        store_at(&path, "  token-value-123  ").unwrap();
        assert_eq!(load_at(&path).as_deref(), Some("token-value-123"));
        store_at(&path, "second-value").unwrap();
        assert_eq!(load_at(&path).as_deref(), Some("second-value"));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(load_at(&path).is_none());
    }

    #[test]
    fn empty_secrets_and_odd_names_are_refused() {
        let dir = std::env::temp_dir().join(format!("don_keyfile_b_{}", std::process::id()));
        assert!(store_at(&dir.join("x.key"), "   ").is_err());
        assert!(secret_path("../escape").is_none());
        assert!(secret_path("a/b").is_none());
        assert!(secret_path("cape_token").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plain_text_is_recognised_as_not_protected() {
        assert!(!looks_protected(b"plain token"));
        assert!(looks_protected(&[0xff, 0x00, 0x12]));
        assert_eq!(storage_is_encrypted(), cfg!(windows));
    }
}
