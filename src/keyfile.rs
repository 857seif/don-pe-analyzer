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
