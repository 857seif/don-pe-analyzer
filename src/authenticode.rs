//! Authenticode digest check (static, no certificate-chain trust).
//!
//! What this does: it computes the Authenticode hash of the PE (the file minus the
//! checksum field, the certificate-table directory entry and the certificate table
//! itself, sections in file order) and compares it with the digest stored inside the
//! PKCS#7 `SpcIndirectDataContent`. A mismatch means the file was changed after it was
//! signed (or the signature was copied from another file).
//!
//! What this does NOT do: verify the RSA/ECDSA signature, the certificate chain, expiry,
//! revocation or the timestamp. A matching digest proves "unchanged since signing", not
//! "trusted signer".
use crate::hashes::{hex, md5, sha256};
use crate::pe_info::Parsed;
use serde::Serialize;

#[derive(Serialize, Debug, Clone)]
pub struct SigCheck {
    pub signed: bool,
    pub algorithm: Option<String>,
    pub embedded_digest: Option<String>,
    pub computed_digest: Option<String>,
    /// Some(true): digest matches. Some(false): file changed after signing. None: could not check.
    pub digest_matches: Option<bool>,
    /// Certificates embedded in the signature (signer first, then chain order as stored).
    pub certs: Vec<crate::certparse::CertDetail>,
    /// A timestamp countersignature (RFC3161 or legacy) is present in the blob.
    pub timestamp_countersignature: bool,
    /// Human-readable flags: self-signed, expired, name mimicry, digest mismatch, offline limits.
    pub flags: Vec<String>,
    pub note: String,
}

/// Known public CA names for the issuer sanity check (offline heuristic, not a trust decision).
const KNOWN_CAS: &[&str] = &["DigiCert", "Sectigo", "GlobalSign", "Entrust", "VeriSign", "thawte",
    "Comodo", "Let's Encrypt", "Certum", "GoDaddy", "Symantec", "GeoTrust", "RapidSSL",
    "USERTrust", "Baltimore", "Microsoft", "Amazon", "Google", "SSL.com", "HARICA", "Actalis"];
/// Vendors whose names are worth checking for mimicry in self-signed/unrelated-issuer certs.
const WATCHED_VENDORS: &[&str] = &["Microsoft", "Adobe", "Google", "Apple", "Oracle", "Mozilla",
    "Amazon", "Intel", "NVIDIA", "Valve", "Cisco", "Zoom", "Slack", "Dropbox", "GitHub", "AnyDesk", "TeamViewer"];

fn build_flags(v: &SigCheck) -> Vec<String> {
    let mut f: Vec<String> = Vec::new();
    if let Some(false) = v.digest_matches {
        f.push("DIGEST MISMATCH: the file was modified after signing, or the signature was copied from another file".into());
    }
    if v.certs.is_empty() && v.signed {
        f.push("signature blob holds no parseable X.509 certificates".into());
    }
    if let Some(signer) = v.certs.first() {
        if signer.self_signed {
            f.push("SELF-SIGNED signer certificate (subject == issuer): not issued by any CA".into());
        } else if !KNOWN_CAS.iter().any(|ca| signer.issuer.contains(ca)) {
            f.push(format!("issuer '{}' is not a well-known public CA (offline heuristic only)", signer.issuer));
        }
        if signer.expired == Some(true) {
            f.push(format!("EXPIRED certificate (valid to {}){}", signer.not_after,
                if v.timestamp_countersignature { "; a countersigned timestamp may still place signing inside the validity window" } else { "" }));
        }
        if signer.not_yet_valid == Some(true) {
            f.push(format!("certificate not yet valid (valid from {})", signer.not_before));
        }
        for ven in WATCHED_VENDORS {
            let in_subj = signer.subject.to_lowercase().contains(&ven.to_lowercase());
            let in_iss = signer.issuer.to_lowercase().contains(&ven.to_lowercase());
            if in_subj && (signer.self_signed || !in_iss) {
                f.push(format!("NAME MIMICRY?: subject claims '{ven}' but the issuer is '{}'{} - a favourite fake-signature trick",
                    signer.issuer, if signer.self_signed { " (self-signed)" } else { "" }));
            }
        }
    }
    if v.signed && !v.timestamp_countersignature {
        f.push("no timestamp countersignature: the signature dies with the certificate".into());
    }
    if v.signed {
        f.push("offline limits: the RSA/ECDSA signature, chain trust against the Windows root store and revocation (CRL/OCSP) were NOT verified".into());
    }
    f
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

// ---- tiny BER/DER reader (definite and indefinite lengths) ----

#[derive(Clone, Copy)]
#[allow(dead_code)]
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    total: usize,
}

fn read_tlv(b: &[u8]) -> Option<Tlv<'_>> {
    let tag = *b.first()?;
    if tag & 0x1f == 0x1f {
        return None; // high-tag-number form: not used by Authenticode
    }
    let l0 = *b.get(1)?;
    if l0 == 0x80 {
        // indefinite: children until 00 00
        let mut pos = 2;
        loop {
            if b.get(pos..pos + 2)? == [0, 0] {
                return Some(Tlv { tag, content: &b[2..pos], total: pos + 2 });
            }
            pos += read_tlv(&b[pos..])?.total;
        }
    }
    let (len, hdr) = if l0 & 0x80 == 0 {
        (l0 as usize, 2)
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut v = 0usize;
        for i in 0..n {
            v = (v << 8) | *b.get(2 + i)? as usize;
        }
        (v, 2 + n)
    };
    let content = b.get(hdr..hdr.checked_add(len)?)?;
    Some(Tlv { tag, content, total: hdr + len })
}

fn children(c: &[u8]) -> Vec<Tlv<'_>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < c.len() {
        let Some(t) = read_tlv(&c[pos..]) else { break };
        pos += t.total;
        out.push(t);
        if out.len() > 64 {
            break;
        }
    }
    out
}

const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_SPC_INDIRECT: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];

fn alg_name(oid: &[u8]) -> Option<&'static str> {
    Some(match oid {
        [0x2b, 0x0e, 0x03, 0x02, 0x1a] => "SHA-1",
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01] => "SHA-256",
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02] => "SHA-384",
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03] => "SHA-512",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05] => "MD5",
        _ => return None,
    })
}

/// Pull (algorithm, digest) out of the SpcIndirectDataContent inside a PKCS#7 blob.
pub fn embedded_digest(pkcs7: &[u8]) -> Result<(String, Vec<u8>), String> {
    let ci = read_tlv(pkcs7).ok_or("not DER")?;
    let ci_c = children(ci.content);
    if ci_c.first().map(|t| t.content) != Some(OID_SIGNED_DATA) {
        return Err("not a PKCS#7 signedData".into());
    }
    let wrap = ci_c.get(1).ok_or("no content")?;
    let sd = read_tlv(wrap.content).ok_or("bad signedData")?;
    let sd_c = children(sd.content);
    // version, digestAlgorithms, contentInfo, ...
    let content_info = sd_c.get(2).ok_or("no contentInfo")?;
    let cic = children(content_info.content);
    if cic.first().map(|t| t.content) != Some(OID_SPC_INDIRECT) {
        return Err("contentInfo is not SpcIndirectDataContent".into());
    }
    let w = cic.get(1).ok_or("no SpcIndirectData")?;
    let spc = read_tlv(w.content).ok_or("bad SpcIndirectData")?;
    let spc_c = children(spc.content);
    let di = spc_c.get(1).ok_or("no DigestInfo")?;
    let dic = children(di.content);
    let alg = children(dic.first().ok_or("no algorithm")?.content);
    let oid = alg.first().ok_or("no algorithm OID")?.content;
    let name = alg_name(oid).ok_or("unsupported digest algorithm")?;
    let digest = dic.get(1).ok_or("no digest")?;
    Ok((name.to_string(), digest.content.to_vec()))
}

fn rd32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Authenticode hash input: header minus checksum and cert-dir entry, sections in file
/// order, then any trailing data except the certificate table.
fn hash_input(p: &Parsed, cert_off: usize, cert_size: usize) -> Option<Vec<u8>> {
    let b = &p.bytes;
    let pe = rd32(b, 0x3c)? as usize;
    let opt = pe + 24;
    let magic = u16::from_le_bytes(b.get(opt..opt + 2)?.try_into().ok()?);
    let dd = opt + if magic == 0x20b { 112 } else { 96 };
    let checksum = opt + 64;
    let cert_entry = dd + 4 * 8;
    let size_of_headers = rd32(b, opt + 60)? as usize;
    if cert_entry + 8 > size_of_headers || size_of_headers > b.len() {
        return None;
    }
    let mut out = Vec::with_capacity(b.len());
    out.extend_from_slice(&b[..checksum]);
    out.extend_from_slice(&b[checksum + 4..cert_entry]);
    out.extend_from_slice(&b[cert_entry + 8..size_of_headers]);
    let mut secs: Vec<(usize, usize)> = p
        .sections
        .iter()
        .filter(|s| s.raw_size > 0)
        .map(|s| (s.raw_offset as usize, s.raw_size as usize))
        .collect();
    secs.sort();
    let mut end = size_of_headers;
    for (o, l) in secs {
        let e = (o + l).min(b.len());
        if o < e {
            out.extend_from_slice(&b[o..e]);
            end = end.max(e);
        }
    }
    // trailing data (overlay) minus the certificate table
    if end < b.len() {
        let (cs, ce) = (cert_off.max(end), (cert_off + cert_size).min(b.len()));
        if cert_off >= end && cs < ce {
            out.extend_from_slice(&b[end..cs]);
            out.extend_from_slice(&b[ce..]);
        } else {
            out.extend_from_slice(&b[end..]);
        }
    }
    Some(out)
}

pub fn check(p: &Parsed) -> SigCheck {
    let none = |note: &str| SigCheck { signed: false, algorithm: None, embedded_digest: None, computed_digest: None, digest_matches: None, certs: Vec::new(), timestamp_countersignature: false, flags: Vec::new(), note: note.into() };
    let Some(c) = p.certs.iter().find(|c| c.cert_type.starts_with("PKCS#7")) else {
        return none("no Authenticode signature");
    };
    let start = c.file_offset as usize + 8;
    let end = (c.file_offset as usize + c.length as usize).min(p.bytes.len());
    let Some(blob) = p.bytes.get(start..end) else { return none("certificate table is truncated") };
    let mut r = SigCheck { signed: true, algorithm: None, embedded_digest: None, computed_digest: None, digest_matches: None, certs: Vec::new(), timestamp_countersignature: false, flags: Vec::new(), note: String::new() };
    let cr = crate::certparse::parse_pkcs7(blob);
    r.certs = cr.certs;
    r.timestamp_countersignature = cr.timestamp_countersignature;
    let (alg, digest) = match embedded_digest(blob) {
        Ok(v) => v,
        Err(e) => {
            r.note = format!("signature present but the signed digest could not be read: {e}");
            r.flags = build_flags(&r);
            return r;
        }
    };
    r.algorithm = Some(alg.clone());
    r.embedded_digest = Some(hex(&digest));
    let table: usize = p.certs.iter().map(|c| (c.length as usize + 7) & !7).sum();
    let Some(input) = hash_input(p, p.certs[0].file_offset as usize, table) else {
        r.note = "could not locate the PE header fields needed to hash the file".into();
        r.flags = build_flags(&r);
        return r;
    };
    let computed: Option<Vec<u8>> = match alg.as_str() {
        "SHA-1" => Some(sha1(&input).to_vec()),
        "SHA-256" => Some(sha256(&input).to_vec()),
        "MD5" => Some(md5(&input).to_vec()),
        _ => None,
    };
    match computed {
        Some(cd) => {
            r.computed_digest = Some(hex(&cd));
            let ok = cd == digest;
            r.digest_matches = Some(ok);
            r.note = if ok {
                "signed digest matches the file: unchanged since signing. The signature itself, the certificate chain, expiry and revocation were NOT verified, so this does not show the signer is trusted".into()
            } else {
                "signed digest does NOT match the file: the file was modified after signing, or the signature was copied from another file".into()
            };
        }
        None => r.note = format!("digest algorithm {alg} is not implemented here, so the file hash was not compared"),
    }
    r.flags = build_flags(&r);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_vectors() {
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(hex(&sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        let long = vec![b'a'; 1000];
        assert_eq!(hex(&sha1(&long)), "291e9a6c66994949b57ba5e650361e98fc36b1ba");
    }
}
