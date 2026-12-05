//! Minimal DER/X.509 parsing for Authenticode certificate details (static, offline).
//!
//! Parses the certificates embedded in the PKCS#7 SignedData blob: subject, issuer,
//! serial, thumbprints, validity window, self-signed check, plus presence of a
//! timestamp countersignature. What this CANNOT do offline: verify the RSA/ECDSA
//! signature on the file, validate the chain against a Windows trust store, or check
//! revocation (CRL/OCSP). Those limits are reported, not hidden.
use crate::hashes::{hex, sha256};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct CertDetail {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub sha1_thumbprint: String,
    pub sha256_thumbprint: String,
    pub not_before: String,
    pub not_after: String,
    pub expired: Option<bool>,
    pub not_yet_valid: Option<bool>,
    pub self_signed: bool,
    pub signature_algorithm: String,
    pub public_key_algorithm: String,
    pub key_bits: Option<usize>,
    pub is_ca: Option<bool>,
    pub extended_key_usage: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CertReport {
    pub certs: Vec<CertDetail>,
    /// RFC3161 / legacy Authenticode timestamp countersignature OID present in the blob
    pub timestamp_countersignature: bool,
    pub signing_time_attr: bool,
    pub flags: Vec<String>,
    pub signer_count: usize,
    pub signer_digest: String,
    pub signing_time: Option<String>,
    pub signing_time_ts: i64,
    pub chain: Vec<String>,
    pub chain_complete: bool,
    pub root_trust: String,
}

#[derive(Clone, Copy)]
struct Tlv {
    tag: u8,
    start: usize, // content start
    end: usize,   // content end
    next: usize,  // offset after this TLV
}

fn tlv(b: &[u8], off: usize) -> Option<Tlv> {
    if off + 2 > b.len() { return None; }
    let tag = b[off];
    let len0 = b[off + 1] as usize;
    let (len, hdr) = if len0 < 0x80 {
        (len0, 2)
    } else {
        let n = len0 & 0x7f;
        if n == 0 || n > 4 || off + 2 + n > b.len() { return None; }
        let mut l = 0usize;
        for i in 0..n { l = (l << 8) | b[off + 2 + i] as usize; }
        (l, 2 + n)
    };
    let start = off + hdr;
    let end = start.checked_add(len)?;
    if end > b.len() { return None; }
    Some(Tlv { tag, start, end, next: end })
}

fn children<'a>(b: &'a [u8], start: usize, end: usize) -> Vec<Tlv> {
    let mut out = Vec::new();
    let mut off = start;
    while off < end {
        match tlv(b, off) {
            Some(t) if t.next > off && t.next <= end => { out.push(t); off = t.next; }
            _ => break,
        }
    }
    out
}

fn oid_str(b: &[u8], t: &Tlv) -> String {
    let c = &b[t.start..t.end];
    if c.is_empty() { return String::new(); }
    let mut v = vec![format!("{}.{}", c[0] / 40, c[0] % 40)];
    let mut acc: u64 = 0;
    for &x in &c[1..] {
        acc = (acc << 7) | (x & 0x7f) as u64;
        if x & 0x80 == 0 { v.push(acc.to_string()); acc = 0; }
    }
    v.join(".")
}

fn name_str(b: &[u8], t: &Tlv) -> String {
    // Name ::= SEQUENCE OF RelativeDistinguishedName (SET OF AttributeTypeAndValue)
    let mut parts: Vec<String> = Vec::new();
    for set in children(b, t.start, t.end) {
        if set.tag != 0x31 { continue; }
        for atv in children(b, set.start, set.end) {
            if atv.tag != 0x30 { continue; }
            let kv = children(b, atv.start, atv.end);
            if kv.len() < 2 || kv[0].tag != 6 { continue; }
            let oid = oid_str(b, &kv[0]);
            let key = match oid.as_str() {
                "2.5.4.3" => "CN", "2.5.4.10" => "O", "2.5.4.11" => "OU",
                "2.5.4.6" => "C", "2.5.4.7" => "L", "2.5.4.8" => "ST",
                "2.5.4.9" => "street", "1.2.840.113549.1.9.1" => "E",
                "2.5.4.5" => "serialNumber", _ => continue,
            };
            let v = &kv[1];
            let raw = &b[v.start..v.end];
            let val = if v.tag == 0x1e {
                // BMPString: UTF-16BE
                raw.chunks(2).map(|c| if c.len() == 2 { ((c[0] as u16) << 8 | c[1] as u16) as u32 } else { 0 })
                    .filter_map(char::from_u32).collect::<String>()
            } else {
                raw.iter().map(|&c| if c.is_ascii_graphic() || c == b' ' { c as char } else { '.' }).collect::<String>()
            };
            parts.push(format!("{key}={val}"));
        }
    }
    parts.join(", ")
}

fn time_str(b: &[u8], t: &Tlv) -> Option<(String, i64)> {
    let s: String = b[t.start..t.end].iter().map(|&c| c as char).collect();
    // UTCTime YYMMDDHHMMSSZ ; GeneralizedTime YYYYMMDDHHMMSSZ
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    let (y, rest) = match t.tag {
        0x17 if digits.len() >= 12 => {
            let yy: i64 = digits[0..2].parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &digits[2..])
        }
        0x18 if digits.len() >= 14 => (digits[0..4].parse().ok()?, &digits[4..]),
        _ => return None,
    };
    let n = |r: &str, a: usize, b2: usize| r[a..b2].parse::<i64>().ok();
    let (mo, d, h, mi, se) = (n(rest, 0, 2)?, n(rest, 2, 4)?, n(rest, 4, 6)?, n(rest, 6, 8)?, n(rest, 8, 10)?);
    // days since epoch, civil calendar (Howard Hinnant's algorithm)
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = if yy >= 0 { yy } else { yy - 399 } / 400;
    let yoe = yy - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let ts = days * 86400 + h * 3600 + mi * 60 + se;
    Some((format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{se:02} UTC"), ts))
}

/// Parse one X.509 Certificate SEQUENCE. Returns (detail, der bytes used).
fn oid_of(b: &[u8], t: &Tlv) -> String {
    let kids = children(b, t.start, t.end);
    match kids.first() {
        Some(k) if k.tag == 6 => oid_str(b, k),
        _ => String::new(),
    }
}

fn alg_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.113549.1.1.5" => "sha1WithRSA",
        "1.2.840.113549.1.1.11" => "sha256WithRSA",
        "1.2.840.113549.1.1.12" => "sha384WithRSA",
        "1.2.840.113549.1.1.13" => "sha512WithRSA",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.10045.2.1" => "EC",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "Ed25519",
        "" => "",
        other => return other.to_string(),
    }
    .to_string()
}

fn signing_time(blob: &[u8]) -> Option<(String, i64)> {
    const OID_SIGNING_TIME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05];
    let at = blob.windows(OID_SIGNING_TIME.len()).position(|w| w == OID_SIGNING_TIME)?;
    let rest = &blob[at + OID_SIGNING_TIME.len()..];
    for off in 0..rest.len().min(48) {
        if rest[off] == 0x17 || rest[off] == 0x18 {
            if let Some(t) = tlv(rest, off) {
                if let Some((text, ts)) = time_str(rest, &t) {
                    return Some((text, ts));
                }
            }
        }
    }
    None
}

fn digest_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.2.5" => "MD5",
        "1.3.14.3.2.26" => "SHA-1",
        "2.16.840.1.101.3.4.2.1" => "SHA-256",
        "2.16.840.1.101.3.4.2.2" => "SHA-384",
        "2.16.840.1.101.3.4.2.3" => "SHA-512",
        "" => "",
        other => return other.to_string(),
    }
    .to_string()
}

fn curve_bits(oid: &str) -> Option<usize> {
    match oid {
        "1.2.840.10045.3.1.7" => Some(256),
        "1.3.132.0.34" => Some(384),
        "1.3.132.0.35" => Some(521),
        "1.3.132.0.10" => Some(256),
        _ => None,
    }
}

fn eku_name(oid: &str) -> String {
    match oid {
        "1.3.6.1.5.5.7.3.1" => "serverAuth",
        "1.3.6.1.5.5.7.3.2" => "clientAuth",
        "1.3.6.1.5.5.7.3.3" => "codeSigning",
        "1.3.6.1.5.5.7.3.4" => "emailProtection",
        "1.3.6.1.5.5.7.3.8" => "timeStamping",
        "1.3.6.1.5.5.7.3.9" => "OCSPSigning",
        "2.5.29.37.0" => "anyExtendedKeyUsage",
        other => return other.to_string(),
    }
    .to_string()
}

fn parse_cert(b: &[u8], off: usize) -> Option<(CertDetail, usize)> {
    let top = tlv(b, off)?;
    if top.tag != 0x30 { return None; }
    let inner = children(b, top.start, top.end);
    let tbs = *inner.first()?;
    if tbs.tag != 0x30 { return None; }
    let mut f = children(b, tbs.start, tbs.end);
    // optional [0] version
    if !f.is_empty() && f[0].tag == 0xa0 { f.remove(0); }
    if f.len() < 6 { return None; }
    let serial = &b[f[0].start..f[0].end];
    let mut serial_hex = hex(serial);
    if serial_hex.len() > 2 && serial_hex.starts_with("00") { serial_hex = serial_hex[2..].into(); }
    let issuer = name_str(b, &f[2]);
    let validity = children(b, f[3].start, f[3].end);
    let (nb, nb_ts) = validity.first().and_then(|t| time_str(b, t)).unwrap_or(("?".into(), 0));
    let (na, na_ts) = validity.get(1).and_then(|t| time_str(b, t)).unwrap_or(("?".into(), 0));
    let subject = name_str(b, &f[4]);
    let signature_algorithm = alg_name(&oid_of(b, &f[1]));
    let mut public_key_algorithm = String::new();
    let mut key_bits = None;
    if let Some(spki) = f.get(5) {
        let sk = children(b, spki.start, spki.end);
        if let Some(alg) = sk.first() {
            let alg_children = children(b, alg.start, alg.end);
            let key_oid = alg_children.first().map(|t| oid_str(b, t)).unwrap_or_default();
            public_key_algorithm = alg_name(&key_oid);
            if let Some(bits) = sk.get(1) {
                let raw = &b[bits.start..bits.end];
                let body = if raw.len() > 1 { &raw[1..] } else { &[][..] };
                if key_oid == "1.2.840.113549.1.1.1" {
                    if let Some(rsa) = tlv(body, 0) {
                        let parts = children(body, rsa.start, rsa.end);
                        if let Some(m) = parts.first() {
                            let modb = &body[m.start..m.end];
                            let skip = modb.iter().take_while(|&&x| x == 0).count();
                            let significant = &modb[skip.min(modb.len())..];
                            if let Some(&top_byte) = significant.first() {
                                let lead = top_byte.leading_zeros() as usize;
                                key_bits = Some(significant.len() * 8 - lead);
                            }
                        }
                    }
                } else if key_oid == "1.2.840.10045.2.1" {
                    key_bits = alg_children.get(1).map(|t| curve_bits(&oid_str(b, t))).unwrap_or(None);
                }
            }
        }
    }
    let mut is_ca = None;
    let mut extended_key_usage: Vec<String> = Vec::new();
    for fld in f.iter().skip(6) {
        if fld.tag != 0xa3 {
            continue;
        }
        for ext in children(b, fld.start, fld.end) {
            for one in children(b, ext.start, ext.end) {
                let parts = children(b, one.start, one.end);
                if parts.len() < 2 || parts[0].tag != 6 {
                    continue;
                }
                let oid = oid_str(b, &parts[0]);
                let val = parts.iter().rev().find(|t| t.tag == 4);
                let Some(val) = val else { continue };
                let inner = &b[val.start..val.end];
                match oid.as_str() {
                    "2.5.29.19" => {
                        if let Some(seq) = tlv(inner, 0) {
                            let kids = children(inner, seq.start, seq.end);
                            let ca = kids.first().map(|t| t.tag == 1 && inner.get(t.start) == Some(&0xff)).unwrap_or(false);
                            is_ca = Some(ca);
                        }
                    }
                    "2.5.29.37" => {
                        if let Some(seq) = tlv(inner, 0) {
                            for k in children(inner, seq.start, seq.end) {
                                if k.tag == 6 {
                                    extended_key_usage.push(eku_name(&oid_str(inner, &k)));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    let der = &b[off..top.next];
    let now = crate::wallclock::unix_now() as i64;
    Some((CertDetail {
        self_signed: subject == issuer && !subject.is_empty(),
        subject, issuer, serial_hex,
        sha1_thumbprint: hex(&crate::authenticode::sha1(der)),
        sha256_thumbprint: hex(&sha256(der)),
        not_before: nb, not_after: na,
        expired: Some(na_ts != 0 && now > na_ts),
        not_yet_valid: Some(nb_ts != 0 && now < nb_ts),
        signature_algorithm,
        public_key_algorithm,
        key_bits,
        is_ca,
        extended_key_usage,
    }, top.next))
}

/// Walk PKCS#7 SignedData and pull out the embedded certificates + timestamp presence.
pub fn parse_pkcs7(blob: &[u8]) -> CertReport {
    let mut r = CertReport { root_trust: "no certificate in the blob".to_string(), ..Default::default() };
    // timestamp OIDs as raw DER bytes
    const OID_COUNTERSIG: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x06]; // 1.2.840.113549.1.9.6
    const OID_RFC3161: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0e]; // 1.2.840.113549.1.9.16.2.14
    const OID_SIGNING_TIME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05]; // 1.2.840.113549.1.9.5
    let has = |n: &[u8]| blob.windows(n.len()).any(|w| w == n);
    r.timestamp_countersignature = has(OID_COUNTERSIG) || has(OID_RFC3161);
    r.signing_time_attr = has(OID_SIGNING_TIME);
    if r.signing_time_attr {
        if let Some((text, ts)) = signing_time(blob) {
            r.signing_time = Some(text);
            r.signing_time_ts = ts;
        }
    }
    // ContentInfo -> [0] -> SignedData SEQUENCE
    let Some(top) = tlv(blob, 0) else { return r; };
    if top.tag != 0x30 { return r; }
    let ci = children(blob, top.start, top.end);
    let Some(expl) = ci.iter().find(|t| t.tag == 0xa0) else { return r; };
    let Some(sd) = tlv(blob, expl.start) else { return r; };
    if sd.tag != 0x30 { return r; }
    for el in children(blob, sd.start, sd.end) {
        if el.tag != 0xa0 { continue; }
        let mut off = el.start;
        while off < el.end {
            match parse_cert(blob, off) {
                Some((c, next)) if next > off => { r.certs.push(c); off = next; }
                _ => break,
            }
        }
    }
    for i in 0..r.certs.len() {
        let c = &r.certs[i];
        let coverage = match (r.signing_time.as_deref(), c.not_before.as_str(), c.not_after.as_str()) {
            (Some(signed), before, after) if r.signing_time_ts != 0 && before != "?" && after != "?" => {
                if after < signed {
                    format!(", expired {after} before the file was signed on {signed}")
                } else if before > signed {
                    format!(", was not yet valid when the file was signed on {signed}")
                } else {
                    ", covers the signing time".to_string()
                }
            }
            _ => String::new(),
        };
        let link = match r.certs.get(i + 1) {
            Some(next) => {
                if !c.issuer.is_empty() && c.issuer == next.subject {
                    " -> issuer matches the next subject"
                } else {
                    " -> issuer does not match the next subject"
                }
            }
            None => " -> last certificate in the blob",
        };
        let eku = if c.extended_key_usage.is_empty() {
            String::new()
        } else {
            format!(" [EKU: {}]", c.extended_key_usage.join(", "))
        };
        r.chain.push(format!("{i}: {} valid {} .. {}{}{}{}", c.subject, c.not_before, c.not_after, eku, coverage, link));
    }
    let linked_pairs = (0..r.certs.len().saturating_sub(1))
        .all(|i| !r.certs[i].issuer.is_empty() && r.certs[i].issuer == r.certs[i + 1].subject);
    let root_closes = r.certs.last().map(|c| c.self_signed).unwrap_or(false);
    r.chain_complete = r.certs.len() > 1 && linked_pairs && root_closes;
    r.root_trust = match r.certs.last() {
        None => "no certificate in the blob".to_string(),
        Some(c) if c.self_signed => format!(
            "the chain ends at a self-signed certificate ({}); whether this machine trusts it is not checked offline",
            c.subject
        ),
        Some(c) => format!(
            "the chain does not end at a self-signed certificate here: the issuer of \"{}\" is outside the blob",
            c.subject
        ),
    };
    let kids = children(blob, sd.start, sd.end);
    if let Some(si_set) = kids.iter().rev().find(|t| t.tag == 0x31) {
        let signers = children(blob, si_set.start, si_set.end);
        r.signer_count = signers.len();
        if let Some(first) = signers.first() {
            let f = children(blob, first.start, first.end);
            if let Some(alg) = f.get(1) {
                r.signer_digest = digest_name(&oid_of(blob, alg));
            }
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_common_signature_and_key_algorithms_are_named() {
        assert_eq!(alg_name("1.2.840.113549.1.1.11"), "sha256WithRSA");
        assert_eq!(alg_name("1.2.840.10045.4.3.2"), "ecdsa-with-SHA256");
        assert_eq!(alg_name("1.2.840.10045.2.1"), "EC");
        assert_eq!(alg_name("1.3.101.112"), "Ed25519");
        assert_eq!(alg_name("1.2.3.4.5"), "1.2.3.4.5");
        assert_eq!(alg_name(""), "");
    }

    #[test]
    fn extended_key_usage_names_cover_the_code_signing_family() {
        assert_eq!(eku_name("1.3.6.1.5.5.7.3.3"), "codeSigning");
        assert_eq!(eku_name("1.3.6.1.5.5.7.3.8"), "timeStamping");
        assert_eq!(eku_name("1.2.3"), "1.2.3");
    }

    #[test]
    fn the_signing_time_is_read_from_its_attribute() {
        let mut blob = vec![0x30, 0x20];
        blob.extend_from_slice(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05]);
        blob.extend_from_slice(&[0x31, 0x11, 0x17, 0x0d]);
        blob.extend_from_slice(b"240101000000Z");
        let got = signing_time(&blob).expect("signing time");
        assert_eq!(got.0, "2024-01-01 00:00:00 UTC");
        assert_eq!(got.1, 1_704_067_200);
        assert!(signing_time(&[0x30, 0x00]).is_none());
    }

    fn der(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        let n = body.len();
        if n < 0x80 {
            v.push(n as u8);
        } else if n < 0x100 {
            v.push(0x81);
            v.push(n as u8);
        } else {
            v.push(0x82);
            v.push((n >> 8) as u8);
            v.push(n as u8);
        }
        v.extend_from_slice(body);
        v
    }
    fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut b = Vec::new();
        for p in parts {
            b.extend_from_slice(p);
        }
        b
    }
    fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        der(0x30, &cat(parts))
    }
    fn set(parts: &[Vec<u8>]) -> Vec<u8> {
        der(0x31, &cat(parts))
    }
    fn oid(bytes: &[u8]) -> Vec<u8> {
        der(0x06, bytes)
    }
    fn utc(s: &str) -> Vec<u8> {
        der(0x17, s.as_bytes())
    }
    fn name(cn: &str) -> Vec<u8> {
        seq(&[set(&[seq(&[oid(&[0x55, 0x04, 0x03]), der(0x0c, cn.as_bytes())])])])
    }
    fn sha256_alg() -> Vec<u8> {
        seq(&[oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]), der(0x05, &[])])
    }
    fn cert(subject: &str, issuer: &str, nb: &str, na: &str) -> Vec<u8> {
        let sig_alg = seq(&[oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]), der(0x05, &[])]);
        let spki = seq(&[
            seq(&[oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]), der(0x05, &[])]),
            der(0x03, &[0, 0x30, 0x00]),
        ]);
        let tbs = seq(&[
            der(0x02, &[1]),
            sig_alg.clone(),
            name(issuer),
            seq(&[utc(nb), utc(na)]),
            name(subject),
            spki,
        ]);
        seq(&[tbs, sig_alg, der(0x03, &[0, 0x01])])
    }
    fn signed_data(certs: &[Vec<u8>], signing: &str) -> Vec<u8> {
        let certs_body = cat(certs);
        let signed_attrs = set(&[seq(&[
            oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05]),
            set(&[utc(signing)]),
        ])]);
        let signer_info = seq(&[
            der(0x02, &[1]),
            sha256_alg(),
            signed_attrs,
            seq(&[oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]), der(0x05, &[])]),
            der(0x04, &[0]),
        ]);
        let sd = seq(&[
            der(0x02, &[1]),
            set(&[sha256_alg()]),
            seq(&[oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01])]),
            der(0xa0, &certs_body),
            set(&[signer_info]),
        ]);
        seq(&[oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]), der(0xa0, &sd)])
    }

    #[test]
    fn a_certificate_that_expired_before_the_signature_says_so_with_both_dates() {
        let blob = signed_data(&[cert("CN=Leaf", "CN=Root", "200101000000Z", "210101000000Z")], "240101000000Z");
        let r = parse_pkcs7(&blob);
        assert_eq!(r.certs.len(), 1, "{:?}", r.chain);
        assert_eq!(r.signing_time.as_deref(), Some("2024-01-01 00:00:00 UTC"));
        assert!(
            r.chain[0].contains("expired 2021-01-01 00:00:00 UTC before the file was signed on 2024-01-01 00:00:00 UTC"),
            "{:?}",
            r.chain
        );
        assert!(r.chain[0].contains("last certificate in the blob"), "{:?}", r.chain);
        assert!(r.root_trust.contains("does not end at a self-signed certificate"), "{}", r.root_trust);
    }

    #[test]
    fn a_certificate_not_yet_valid_at_the_signature_says_so() {
        let blob = signed_data(&[cert("CN=Leaf", "CN=Root", "250101000000Z", "260101000000Z")], "240101000000Z");
        let r = parse_pkcs7(&blob);
        assert_eq!(r.certs.len(), 1, "{:?}", r.chain);
        assert!(
            r.chain[0].contains("was not yet valid when the file was signed on 2024-01-01 00:00:00 UTC"),
            "{:?}",
            r.chain
        );
    }

    #[test]
    fn a_certificate_that_covers_the_signature_says_so() {
        let blob = signed_data(&[cert("CN=Leaf", "CN=Root", "230101000000Z", "250101000000Z")], "240101000000Z");
        let r = parse_pkcs7(&blob);
        assert!(r.chain[0].contains("covers the signing time"), "{:?}", r.chain);
        assert!(!r.chain[0].contains("expired"), "{:?}", r.chain);
    }

    #[test]
    fn digest_algorithms_are_named() {
        assert_eq!(digest_name("2.16.840.1.101.3.4.2.1"), "SHA-256");
        assert_eq!(digest_name("1.3.14.3.2.26"), "SHA-1");
        assert_eq!(digest_name("1.2.3.4"), "1.2.3.4");
        assert_eq!(digest_name(""), "");
    }

    #[test]
    fn curve_names_carry_their_size() {
        assert_eq!(curve_bits("1.2.840.10045.3.1.7"), Some(256));
        assert_eq!(curve_bits("1.3.132.0.34"), Some(384));
        assert_eq!(curve_bits("9.9"), None);
    }

    #[test]
    fn a_broken_blob_yields_an_empty_report_instead_of_a_panic() {
        for blob in [
            Vec::new(),
            vec![0x30],
            vec![0x30, 0x82, 0xff, 0xff],
            vec![0x30, 0x03, 0xa0, 0x01, 0x30],
            vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
        ] {
            let r = parse_pkcs7(&blob);
            assert!(r.certs.is_empty());
            assert_eq!(r.root_trust, "no certificate in the blob");
        }
    }
}
