//! Crypto algorithm identification from byte constants, marker strings and imports.
//! Static pattern matching only: a constant hit means the binary embeds the
//! algorithm's tables, so it very likely implements that algorithm. It does
//! not prove what is encrypted, where, or with what key.
use crate::pe_info::Parsed;
use serde::Serialize;

#[derive(Serialize, Debug, Clone)]
pub struct CryptoHit {
    pub algo: &'static str,
    pub kind: &'static str,      // "constant" | "encoding" | "import"
    pub offset: Option<u64>,     // file offset for constant/encoding hits
    pub section: Option<String>, // section containing that offset
    pub detail: String,
}

struct Sig {
    algo: &'static str,
    kind: &'static str,
    bytes: &'static [u8],
    detail: &'static str,
}

const SIGS: &[Sig] = &[
    Sig { algo: "AES (Rijndael)", kind: "constant",
        bytes: &[0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76],
        detail: "AES S-box (encryption table)" },
    Sig { algo: "AES (Rijndael)", kind: "constant",
        bytes: &[0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb],
        detail: "AES inverse S-box (decryption table)" },
    Sig { algo: "SHA-256", kind: "constant",
        bytes: &[0x67, 0xe6, 0x09, 0x6a, 0x85, 0xae, 0x67, 0xbb],
        detail: "SHA-256 initial hash values h0,h1" },
    Sig { algo: "SHA-256", kind: "constant",
        bytes: &[0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71],
        detail: "SHA-256 round constants k0,k1" },
    Sig { algo: "SHA-1 / MD4 family", kind: "constant",
        bytes: &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98],
        detail: "MD4/MD5/SHA-1 initial chaining values (shared)" },
    Sig { algo: "MD5", kind: "constant",
        bytes: &[0x78, 0xa4, 0x6a, 0xd7, 0x56, 0xb7, 0xc7, 0xe8],
        detail: "MD5 round constants k0,k1" },
    Sig { algo: "CRC-32", kind: "constant",
        bytes: &[0x20, 0x83, 0xb8, 0xed],
        detail: "CRC-32 polynomial 0xEDB88320 - also used to hash API names in shellcode" },
    Sig { algo: "ChaCha20 / Salsa20", kind: "constant",
        bytes: b"expand 32-byte k",
        detail: "ChaCha/Salsa sigma constant" },
    Sig { algo: "ChaCha20 / Salsa20", kind: "constant",
        bytes: b"expand 16-byte k",
        detail: "ChaCha/Salsa tau constant (128-bit key)" },
    Sig { algo: "TEA / XTEA", kind: "constant",
        bytes: &[0xb9, 0x79, 0x37, 0x9e],
        detail: "delta 0x9E3779B9 (also a common PRNG constant - treat as a hint)" },
    Sig { algo: "Blowfish", kind: "constant",
        bytes: &[0x88, 0x6a, 0x3f, 0x24, 0x85, 0xa3, 0x08, 0xd3],
        detail: "Blowfish P-array init (digits of pi)" },
    Sig { algo: "base64", kind: "encoding",
        bytes: b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        detail: "standard base64 alphabet - the binary encodes or decodes base64" },
    Sig { algo: "AES (Rijndael)", kind: "constant", bytes: &[0xa5, 0x63, 0x63, 0xc6, 0x84, 0x7c, 0x7c, 0xf8], detail: "AES T-table Te0 (fast table-driven encryption)" },
    Sig { algo: "AES (Rijndael)", kind: "constant", bytes: &[0x50, 0xa7, 0xf4, 0x51, 0x53, 0x65, 0x41, 0x7e], detail: "AES T-table Td0 (fast table-driven decryption)" },
    Sig { algo: "AES (Rijndael)", kind: "instruction", bytes: &[0x66, 0x0f, 0x38, 0xdc], detail: "AESENC instruction (AES-NI hardware AES)" },
    Sig { algo: "AES (Rijndael)", kind: "instruction", bytes: &[0x66, 0x0f, 0x38, 0xde], detail: "AESDEC instruction (AES-NI hardware AES)" },
    Sig { algo: "SHA-1", kind: "constant", bytes: &[0x99, 0x79, 0x82, 0x5a, 0xa1, 0xeb, 0xd9, 0x6e], detail: "SHA-1 round constants K0,K1" },
    Sig { algo: "SHA-512 / SHA-384", kind: "constant", bytes: &[0x22, 0xae, 0x28, 0xd7, 0x98, 0x2f, 0x8a, 0x42], detail: "SHA-512 round constants k0" },
    Sig { algo: "SHA-512 / SHA-384", kind: "constant", bytes: &[0x08, 0xc9, 0xbc, 0xf3, 0x67, 0xe6, 0x09, 0x6a], detail: "SHA-512 initial hash value h0" },
    Sig { algo: "SHA-3 / Keccak", kind: "constant", bytes: &[0x82, 0x80, 0, 0, 0, 0, 0, 0, 0x8a, 0x80, 0, 0, 0, 0, 0, 0x80], detail: "Keccak round constants 2,3" },
    Sig { algo: "Blowfish", kind: "constant", bytes: &[0xa6, 0x0b, 0x31, 0xd1, 0xac, 0xb5, 0xdf, 0x98], detail: "Blowfish S-box 0 start" },
    Sig { algo: "DES / 3DES", kind: "constant", bytes: &[58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36], detail: "DES initial permutation table" },
    Sig { algo: "DES / 3DES", kind: "constant", bytes: &[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7], detail: "DES S-box 1 row 0" },
    Sig { algo: "RC5 / RC6", kind: "constant", bytes: &[0x63, 0x51, 0xe1, 0xb7, 0xb9, 0x79, 0x37, 0x9e], detail: "RC5/RC6 magic constants P32 and Q32" },
    Sig { algo: "Twofish", kind: "constant", bytes: &[0xa9, 0x67, 0xb3, 0xe8, 0x04, 0xfd, 0xa3, 0x76], detail: "Twofish q0 permutation start" },
    Sig { algo: "SM4", kind: "constant", bytes: &[0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2], detail: "SM4 S-box start" },
    Sig { algo: "Camellia", kind: "constant", bytes: &[0x70, 0x82, 0x2c, 0xec, 0xb3, 0x27, 0xc0, 0xe5], detail: "Camellia S-box start" },
    Sig { algo: "RIPEMD-160", kind: "constant", bytes: &[0xe6, 0x8b, 0xa2, 0x50, 0x6d, 0x7a, 0x87, 0x5c], detail: "RIPEMD-160 constants" },
    Sig { algo: "Poly1305 / ChaCha20-Poly1305", kind: "constant", bytes: &[0xff, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f], detail: "Poly1305 clamp mask" },
    Sig { algo: "RC4 (identity table)", kind: "constant", bytes: &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31], detail: "0..255 identity table: RC4 state initialisation (also used by other code, treat as a hint)" },
    Sig { algo: "base64", kind: "encoding", bytes: b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", detail: "URL-safe base64 alphabet" },
    Sig { algo: "base32", kind: "encoding", bytes: b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", detail: "base32 alphabet" },
    Sig { algo: "PEM key", kind: "encoding", bytes: b"-----BEGIN RSA PRIVATE KEY-----", detail: "embedded RSA private key (PEM)" },
    Sig { algo: "PEM key", kind: "encoding", bytes: b"-----BEGIN PUBLIC KEY-----", detail: "embedded public key (RSA/EC, PEM): often the key that protects ransomware session keys" },
    Sig { algo: "PEM key", kind: "encoding", bytes: b"-----BEGIN PRIVATE KEY-----", detail: "embedded private key (PKCS8, PEM)" },
    Sig { algo: "RSA blob", kind: "constant", bytes: &[0x06, 0x02, 0x00, 0x00, 0x00, 0x24, 0x00, 0x00, 0x52, 0x53, 0x41, 0x31], detail: "CryptoAPI RSA PUBLICKEYBLOB header (key embedded as a binary blob)" },
    Sig { algo: "RSA blob", kind: "constant", bytes: &[0x07, 0x02, 0x00, 0x00, 0x00, 0xa4, 0x00, 0x00, 0x52, 0x53, 0x41, 0x32], detail: "CryptoAPI RSA PRIVATEKEYBLOB header (private key embedded as a binary blob)" },
];

// (prefix or exact name, detail) - Windows crypto APIs
const IMPORT_RULES: &[(&str, &str)] = &[
    ("CryptAcquireContext", "Windows CryptoAPI key context"),
    ("CryptEncrypt", "Windows CryptoAPI encryption"),
    ("CryptDecrypt", "Windows CryptoAPI decryption"),
    ("CryptHashData", "Windows CryptoAPI hashing"),
    ("CryptDeriveKey", "Windows CryptoAPI key derivation"),
    ("CryptImportKey", "Windows CryptoAPI key import"),
    ("CryptGenKey", "Windows CryptoAPI key generation"),
    ("CryptGenRandom", "Windows CryptoAPI random generation"),
    ("BCryptOpenAlgorithmProvider", "CNG crypto (algorithm selectable at runtime)"),
    ("BCryptGenerateSymmetricKey", "CNG symmetric key"),
    ("BCryptEncrypt", "CNG encryption"),
    ("BCryptDecrypt", "CNG decryption"),
    ("BCryptGenRandom", "CNG random generation"),
    ("BCryptHash", "CNG hashing"),
    ("NCrypt", "CNG key storage"),
    ("SystemFunction032", "undocumented RC4 helper (advapi32)"),
    ("SystemFunction033", "undocumented RC4 helper (advapi32)"),
    ("SystemFunction040", "RtlEncryptMemory"),
    ("SystemFunction041", "RtlDecryptMemory"),
    ("SystemFunction036", "RtlGenRandom"),
    ("CryptProtectData", "DPAPI protect"),
    ("CryptUnprotectData", "DPAPI unprotect (credential theft shape when paired with browser paths)"),
    ("CryptBinaryToString", "base64 encode/decode via Crypt32"),
];

/// First-byte anchored search: comparing a 16-byte window at every offset of a
/// 70 MB image is what made this scan take seconds; matching the first byte first
/// and only then the rest is the same result for a fraction of the work.
fn find(bytes: &[u8], pat: &[u8]) -> Option<u64> {
    if pat.is_empty() || pat.len() > bytes.len() {
        return None;
    }
    let first = pat[0];
    let last = bytes.len() - pat.len();
    let mut i = 0usize;
    while i <= last {
        match bytes[i..=last].iter().position(|&b| b == first) {
            Some(p) => {
                let at = i + p;
                if at > last {
                    return None;
                }
                if &bytes[at..at + pat.len()] == pat {
                    return Some(at as u64);
                }
                i = at + 1;
            }
            None => return None,
        }
    }
    None
}

fn section_of(p: &Parsed, off: u64) -> Option<String> {
    p.sections
        .iter()
        .find(|s| (s.raw_offset as u64) <= off && off < (s.raw_offset as u64 + s.raw_size as u64))
        .map(|s| s.name.clone())
}

/// Constant/encoding scan over raw bytes (no section mapping). Testable core.
pub fn scan_bytes(bytes: &[u8]) -> Vec<CryptoHit> {
    let mut hits = Vec::new();
    for sig in SIGS {
        if let Some(off) = find(bytes, sig.bytes) {
            hits.push(CryptoHit {
                algo: sig.algo,
                kind: sig.kind,
                offset: Some(off),
                section: None,
                detail: sig.detail.to_string(),
            });
        }
    }
    hits
}


/// RC4 identity-table hits need a second RC4 signal before they are shown.
/// A 0..255 byte ramp is ordinary data (lookup tables, byte-order arrays), so on
/// its own it is not evidence of RC4: t64.exe, a plain hello-world, carried the
/// hint for exactly this reason. A hit survives when the file also names RC4
/// ("rc4", "arc4") or imports the undocumented RC4 helpers SystemFunction032/033.
fn gate_rc4(bytes: &[u8], mut hits: Vec<CryptoHit>) -> Vec<CryptoHit> {
    let has = |n: &[u8]| -> bool {
        if n.is_empty() || n.len() > bytes.len() { return false; }
        let lower = n.to_ascii_lowercase();
        let upper = n.to_ascii_uppercase();
        find(bytes, n).is_some() || find(bytes, &lower).is_some() || find(bytes, &upper).is_some()
    };
    let named = has(b"rc4") || has(b"arc4");
    let api = hits.iter().any(|h| h.detail.contains("SystemFunction032") || h.detail.contains("SystemFunction033"));
    if named || api {
        for h in hits.iter_mut() {
            if h.algo == "RC4 (identity table)" {
                let by = if api { "an RC4 helper import (SystemFunction032/033)" } else { "the string rc4/arc4 in the file" };
                h.detail = format!("{}; corroborated by {}", h.detail, by);
            }
        }
        hits
    } else {
        hits.retain(|h| h.algo != "RC4 (identity table)");
        hits
    }
}

/// Full scan: constants with section mapping + crypto API imports.
pub fn scan(p: &Parsed) -> Vec<CryptoHit> {
    let mut hits: Vec<CryptoHit> = scan_bytes(&p.bytes)
        .into_iter()
        .map(|mut h| {
            if let Some(off) = h.offset {
                h.section = section_of(p, off);
            }
            h
        })
        .collect();
    for imp in p.imports.iter().chain(p.delay_imports.iter()) {
        for (pat, detail) in IMPORT_RULES {
            if imp.name.starts_with(pat) {
                hits.push(CryptoHit {
                    algo: "Windows crypto API",
                    kind: "import",
                    offset: None,
                    section: None,
                    detail: format!("{}!{} - {}", imp.dll, imp.name, detail),
                });
                break;
            }
        }
    }
    gate_rc4(&p.bytes, hits)
}

#[cfg(test)]
mod gate_tests {
    use super::*;

    fn hit(algo: &'static str, detail: &str) -> CryptoHit {
        CryptoHit { algo, kind: "constant", offset: Some(0), section: None, detail: detail.into() }
    }

    #[test]
    fn identity_table_alone_is_dropped() {
        let bytes = vec![0u8, 1, 2, 3, 4, 5];
        let hits = vec![hit("RC4 (identity table)", "0..255 identity table: RC4 state initialisation (also used by other code, treat as a hint)")];
        assert!(gate_rc4(&bytes, hits).is_empty(), "a bare ramp is not RC4");
    }

    #[test]
    fn identity_table_survives_when_the_file_names_rc4() {
        let bytes = b"this build uses RC4 for the config blob".to_vec();
        let hits = vec![hit("RC4 (identity table)", "0..255 identity table: RC4 state initialisation (also used by other code, treat as a hint)")];
        let out = gate_rc4(&bytes, hits);
        assert_eq!(out.len(), 1);
        assert!(out[0].detail.contains("corroborated by the string rc4/arc4"));
    }

    #[test]
    fn identity_table_survives_with_the_rc4_helper_import() {
        let hits = vec![
            hit("RC4 (identity table)", "0..255 identity table: RC4 state initialisation (also used by other code, treat as a hint)"),
            hit("Windows crypto API", "advapi32!SystemFunction032 - undocumented RC4 helper (advapi32)"),
        ];
        let out = gate_rc4(b"", hits);
        assert_eq!(out.len(), 2);
        assert!(out[0].detail.contains("SystemFunction032/033"));
    }

    #[test]
    fn other_crypto_hits_are_untouched() {
        let hits = vec![hit("AES (Rijndael)", "AESENC instruction (AES-NI hardware AES)")];
        assert_eq!(gate_rc4(b"", hits).len(), 1);
    }
}

/// The lines the crypto command prints, including the empty case: it names how
/// many signatures and import rules were tried, over how many bytes and imports,
/// so an empty result is a result and not a gap.
pub fn report_text(bytes: usize, imports: usize, hits: &[CryptoHit]) -> String {
    let coverage = format!(
        "{} signature(s) matched against {} byte(s), and {} import rule(s) matched against {} import(s).",
        SIGS.len(),
        bytes,
        IMPORT_RULES.len(),
        imports
    );
    if hits.is_empty() {
        return format!(
            "no known crypto constants, encodings or crypto API imports found: {coverage} A hit would mean the tables are embedded in the file, not that anything is encrypted with them.\n"
        );
    }
    let mut o = format!("{} crypto hit(s):\n", hits.len());
    for h in hits {
        let loc = match (h.section.as_ref(), h.offset) {
            (Some(s), Some(off)) => format!(" ({s} @ {off:#x})"),
            _ => String::new(),
        };
        o.push_str(&format!("  [{}] {}{} - {}\n", h.kind, h.algo, loc, h.detail));
    }
    o.push_str(&format!("{coverage}\n"));
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_crypto_scan_says_what_it_covered() {
        let data = vec![0u8; 1024];
        let hits = scan_bytes(&data);
        assert!(hits.is_empty(), "{:?}", hits);
        let t = report_text(data.len(), 7, &hits);
        assert!(t.contains("no known crypto constants"), "{t}");
        assert!(t.contains(&format!("{} signature(s) matched against 1024 byte(s)", SIGS.len())), "{t}");
        assert!(t.contains(&format!("{} import rule(s) matched against 7 import(s)", IMPORT_RULES.len())), "{t}");
    }

    #[test]
    fn a_hit_is_listed_with_its_section_and_the_coverage_line_follows() {
        let mut data = vec![0u8; 64];
        data.extend_from_slice(&[0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76]);
        let hits = scan_bytes(&data);
        assert!(!hits.is_empty(), "the AES S-box was not matched");
        let t = report_text(data.len(), 0, &hits);
        assert!(t.contains("AES (Rijndael)"), "{t}");
        assert!(t.contains("byte(s), and"), "{t}");
    }
}
