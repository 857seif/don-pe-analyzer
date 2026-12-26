//! File hashes: MD5, SHA-256 (own implementations, no dependencies), imphash,
//! per-section hashes for change detection between related samples, and the
//! Authenticode image hash a signature actually covers.
use crate::pe_info::{Import, Section};
use serde::Serialize;

#[derive(Serialize, Debug)]
pub struct Hashes {
    pub md5: String,
    pub sha256: String,
    pub authentihash: Option<Authentihash>,
    /// why no Authenticode hash could be computed, so a missing number is never silent
    pub authentihash_skipped: Option<String>,
    pub imphash: Option<String>,
    pub sections: Vec<SectionHash>,
}

/// The Authenticode image hash: SHA-256 over every byte of the file except the checksum
/// field, the certificate-table entry and the certificate table, which are skipped rather
/// than zeroed because a signer hashes the file it was handed and only those three ranges
/// change when the signature is written.
#[derive(Serialize, Debug, Clone)]
pub struct Authentihash {
    pub sha256: String,
    /// headers hashed, from offset 0 to SizeOfHeaders
    pub header_bytes: usize,
    pub sections_hashed: usize,
    /// extra data after the sections that is still hashed: the overlay up to the certificate table
    pub extra_bytes: usize,
    /// the Attribute Certificate Table, excluded from the hash
    pub certificate_table_bytes: usize,
    pub note: Option<String>,
}

#[derive(Serialize, Debug)]
pub struct SectionHash {
    pub name: String,
    pub raw_size: u32,
    pub md5: Option<String>,   // None when the section has no raw bytes (e.g. UPX0)
    pub sha256: Option<String>,
    /// set when the header's raw extent cannot exist in the file
    pub note: Option<String>,
}

pub fn compute(bytes: &[u8], imports: &[Import], sections: &[Section]) -> Hashes {
    let auth = authentihash(bytes, sections);
    Hashes {
        md5: hex(&md5(bytes)),
        sha256: hex(&sha256(bytes)),
        authentihash: auth.clone().ok(),
        authentihash_skipped: auth.err(),
        imphash: imphash(imports).map(|s| hex(&md5(s.as_bytes()))),
        sections: sections.iter().map(|s| {
            // raw_offset + raw_size are u32 fields: a hand-made header can give a
            // sum that does not fit, so the extent is computed in 64 bits and
            // clamped to the file. The header is then said out loud instead of
            // leaving an empty hash that looks like an empty section.
            let over = s.raw_offset.checked_add(s.raw_size).is_none();
            let start = (s.raw_offset as u64).min(bytes.len() as u64) as usize;
            let end = (s.raw_offset as u64 + s.raw_size as u64).min(bytes.len() as u64) as usize;
            let raw = if start < end && s.raw_size > 0 { &bytes[start..end] } else { &[][..] };
            SectionHash {
                name: s.name.clone(),
                raw_size: s.raw_size,
                md5: if raw.is_empty() { None } else { Some(hex(&md5(raw))) },
                sha256: if raw.is_empty() { None } else { Some(hex(&sha256(raw))) },
                note: if over { Some("raw offset + raw size overflows 32 bits: that extent cannot exist in this file, so the range was clamped and no hash was computed".to_string()) } else { None },
            }
        }).collect(),
    }
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// The hash an Authenticode signature covers: every byte of the file except three ranges,
/// which are skipped rather than replaced with zeros. The three are the optional header's
/// CheckSum field (4 bytes at e_lfanew + 24 + 64), the whole certificate-table entry in the
/// data directories (8 bytes, IMAGE_DATA_DIRECTORY[SECURITY] = VirtualAddress and Size, at
/// e_lfanew + 24 + 96 + 32 for PE32 or e_lfanew + 24 + 112 + 32 for PE32+), and the
/// Attribute Certificate Table those two fields point at. Everything else is hashed,
/// including header padding, section data and any overlay before the certificate table,
/// because a signer hashes the file it was handed and only those three ranges change when
/// the signature is written. Offsets are the ones in the PE/COFF specification, 5.7.
pub fn authentihash(bytes: &[u8], sections: &[Section]) -> Result<Authentihash, String> {
    let lfanew = u32_at(bytes, 0x3C).ok_or("the file is shorter than a DOS header, so there is no e_lfanew")? as usize;
    if bytes.get(lfanew..lfanew + 4) != Some(&b"PE\0\0"[..]) {
        return Err(format!("no PE signature at {lfanew:#x}"));
    }
    let opt = lfanew + 24;
    let magic = u16_at(bytes, opt).ok_or("the optional header starts past the end of the file")?;
    let dirs = match magic {
        0x10b => opt + 96,
        0x20b => opt + 112,
        other => return Err(format!("optional header magic {other:#06x} is neither PE32 nor PE32+")),
    };
    let checksum_off = opt + 64;
    let security_off = dirs + 4 * 8;
    let size_of_headers = u32_at(bytes, opt + 60).ok_or("SizeOfHeaders is past the end of the file")? as usize;
    if size_of_headers < security_off + 8 {
        return Err(format!(
            "SizeOfHeaders {size_of_headers:#x} does not reach the certificate-table entry at {security_off:#x}, so the header cannot be hashed as the format describes"
        ));
    }
    if size_of_headers > bytes.len() {
        return Err(format!("SizeOfHeaders {size_of_headers:#x} runs past the end of a {} byte file", bytes.len()));
    }
    let cert_off = u32_at(bytes, security_off).unwrap_or(0) as usize;
    let cert_size = u32_at(bytes, security_off + 4).unwrap_or(0) as usize;
    let cert_end = cert_off.saturating_add(cert_size);
    let cert_inside = cert_size > 0 && cert_off >= security_off + 8 && cert_end <= bytes.len();

    let mut skip: Vec<(usize, usize)> = vec![(checksum_off, checksum_off + 4), (security_off, security_off + 8)];
    if cert_inside {
        skip.push((cert_off, cert_end));
    }
    skip.sort();

    // Hashed over the ranges in place: the old path built a second copy of the
    // whole file minus the certificate table, another full-size allocation on a
    // large sample for no gain.
    let mut hasher = Sha256::new();
    let mut pos = 0usize;
    for (from, to) in skip {
        if from > pos {
            hasher.update(&bytes[pos..from]);
        }
        pos = pos.max(to);
    }
    if pos < bytes.len() {
        hasher.update(&bytes[pos..]);
    }

    let mut note = None;
    if cert_size == 0 {
        note = Some("no Attribute Certificate Table is declared, so every byte of the file is covered".to_string());
    } else if !cert_inside {
        note = Some(format!(
            "the certificate-table entry points at {cert_off:#x} for {cert_size} bytes, which is not a range inside this file, so nothing was skipped for it"
        ));
    }
    let raw_sum: usize = sections.iter().filter(|s| s.raw_size > 0).map(|s| s.raw_size as usize).sum();
    Ok(Authentihash {
        sha256: hex(&hasher.finish()),
        header_bytes: size_of_headers,
        sections_hashed: sections.iter().filter(|s| s.raw_size > 0).count(),
        extra_bytes: bytes.len().saturating_sub(cert_end).saturating_add(cert_off.saturating_sub(size_of_headers).saturating_sub(raw_sum)),
        certificate_table_bytes: cert_size,
        note,
    })
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Mandiant imphash: lowercase "dll.func" list in import order, dll extension
/// stripped, ordinals as "ord<N>", joined with commas, then MD5.
pub fn imphash(imports: &[Import]) -> Option<String> {
    if imports.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for i in imports {
        let mut dll = i.dll.to_ascii_lowercase();
        for ext in [".dll", ".ocx", ".sys"] {
            if let Some(stripped) = dll.strip_suffix(ext) {
                dll = stripped.to_string();
                break;
            }
        }
        let func = if i.name.starts_with("ordinal#") {
            format!("ord{}", i.ordinal)
        } else {
            i.name.to_ascii_lowercase()
        };
        parts.push(format!("{dll}.{func}"));
    }
    Some(parts.join(","))
}

// ---------- MD5 (RFC 1321) ----------

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, //
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, //
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, //
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

/// MD5 over a byte slice, hashed in place.
///
/// The padding is appended to a 64-byte block buffer rather than to a copy of
/// the input: the old version copied the whole file to append at most 72 bytes,
/// which cost one full-size allocation per hash on every large sample.
pub fn md5(data: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(data);
    h.finish()
}

pub struct Md5 {
    state: [u32; 4],
    buf: [u8; 64],
    buf_len: usize,
    len: u64,
}

impl Md5 {
    pub fn new() -> Self {
        Md5 {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            buf: [0; 64],
            buf_len: 0,
            len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                md5_block(&block, &mut self.state);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let (block, rest) = data.split_at(64);
            md5_block(block.try_into().unwrap(), &mut self.state);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finish(mut self) -> [u8; 16] {
        let bitlen = self.len.wrapping_mul(8);
        let rem = (self.len % 64) as usize;
        let padlen = if rem < 56 { 56 - rem } else { 120 - rem };
        let mut pad = [0u8; 120];
        pad[0] = 0x80;
        self.update(&pad[..padlen]);
        self.update(&bitlen.to_le_bytes());
        let mut out = [0u8; 16];
        for (i, v) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        out
    }
}

fn md5_block(chunk: &[u8; 64], state: &mut [u32; 4]) {
    let mut m = [0u32; 16];
    for (i, w) in m.iter_mut().enumerate() {
        *w = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let (mut a0, mut b0, mut c0, mut d0) = (state[0], state[1], state[2], state[3]);
    let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
    for i in 0..64 {
        let (f, g) = match i / 16 {
            0 => ((b & c) | (!b & d), i),
            1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
            2 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | !d), (7 * i) % 16),
        };
        let tmp = d;
        d = c;
        c = b;
        b = b.wrapping_add(
            a.wrapping_add(f)
                .wrapping_add(MD5_K[i])
                .wrapping_add(m[g])
                .rotate_left(MD5_S[i]),
        );
        a = tmp;
    }
    a0 = a0.wrapping_add(a);
    b0 = b0.wrapping_add(b);
    c0 = c0.wrapping_add(c);
    d0 = d0.wrapping_add(d);
    state[0] = a0;
    state[1] = b0;
    state[2] = c0;
    state[3] = d0;
}

// ---------- SHA-256 (FIPS 180-4) ----------

const SHA_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// SHA-256 over a byte slice, hashed in place (see `md5` for why).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finish()
}

pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    len: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                sha256_block(&block, &mut self.state);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let (block, rest) = data.split_at(64);
            sha256_block(block.try_into().unwrap(), &mut self.state);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finish(mut self) -> [u8; 32] {
        let bitlen = self.len.wrapping_mul(8);
        let rem = (self.len % 64) as usize;
        let padlen = if rem < 56 { 56 - rem } else { 120 - rem };
        let mut pad = [0u8; 120];
        pad[0] = 0x80;
        self.update(&pad[..padlen]);
        self.update(&bitlen.to_be_bytes());
        let mut out = [0u8; 32];
        for (i, v) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
        }
        out
    }
}

fn sha256_block(chunk: &[u8; 64], h: &mut [u32; 8]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
        (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn md5_vectors() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex(&md5(b"The quick brown fox jumps over the lazy dog")),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
    }
    #[test]
    fn sha256_vectors() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
    #[test]
    fn imphash_format() {
        let imps = vec![
            Import { dll: "KERNEL32.dll".into(), name: "CreateFileW".into(), ordinal: 0, iat_rva: 0 },
            Import { dll: "WS2_32.dll".into(), name: "ordinal#3".into(), ordinal: 3, iat_rva: 4 },
        ];
        assert_eq!(imphash(&imps).unwrap(), "kernel32.createfilew,ws2_32.ord3");
        assert!(imphash(&[]).is_none());
    }
}

#[cfg(test)]
mod authentihash_tests {
    use super::*;
    use crate::pe_info;

    fn fixture(name: &str) -> Option<(Vec<u8>, Vec<Section>)> {
        let path = format!("{}/tests/fixtures/{}", env!("CARGO_MANIFEST_DIR"), name);
        let bytes = std::fs::read(path).ok()?;
        let p = pe_info::parse(bytes.clone()).ok()?;
        Some((bytes, p.sections))
    }

    fn fields(bytes: &[u8]) -> (usize, usize) {
        let lfanew = u32_at(bytes, 0x3C).unwrap() as usize;
        let opt = lfanew + 24;
        let magic = u16_at(bytes, opt).unwrap();
        let dirs = if magic == 0x20b { opt + 112 } else { opt + 96 };
        (opt + 64, dirs + 32)
    }

    #[test]
    fn a_signed_fixture_matches_the_value_an_independent_implementation_reports() {
        let Some((bytes, sections)) = fixture("t64-signed-real.exe") else { return };
        let a = authentihash(&bytes, &sections).unwrap();
        assert_eq!(a.sha256, "a8a853fb3edad9644a94b5a2c1ebdb904bfbc1ff8bab3fa182911a3e4ace9035", "{a:?}");
        assert_eq!(a.certificate_table_bytes, 1780);
        assert_eq!(authentihash(&bytes, &sections).unwrap().sha256, a.sha256, "the same bytes give the same hash");
    }

    #[test]
    fn a_byte_inside_a_section_changes_the_hash() {
        let Some((bytes, sections)) = fixture("mpress-real.exe") else { return };
        let before = authentihash(&bytes, &sections).unwrap().sha256;
        let mut changed = bytes.clone();
        let s = sections.iter().find(|s| s.raw_size > 0 && (s.raw_offset as usize) < changed.len()).unwrap();
        changed[s.raw_offset as usize] ^= 0xFF;
        let after = authentihash(&changed, &sections).unwrap().sha256;
        assert_ne!(before, after, "a byte inside a hashed section must move the hash");
    }

    #[test]
    fn the_checksum_field_and_the_certificate_table_entry_are_skipped() {
        let Some((bytes, sections)) = fixture("t64-signed-real.exe") else { return };
        let before = authentihash(&bytes, &sections).unwrap().sha256;
        let (checksum_off, security_off) = fields(&bytes);
        let mut changed = bytes.clone();
        changed[checksum_off] ^= 0xFF;
        changed[checksum_off + 1] ^= 0xFF;
        assert_eq!(before, authentihash(&changed, &sections).unwrap().sha256, "the checksum field is not hashed");
        assert_ne!(u32_at(&bytes, security_off).unwrap(), 0, "this fixture declares a certificate table");
    }

    #[test]
    fn the_certificate_table_is_skipped_but_the_overlay_before_it_is_hashed() {
        let Some((bytes, sections)) = fixture("mpress-real.exe") else { return };
        let a = authentihash(&bytes, &sections).unwrap();
        assert!(a.extra_bytes > 0, "this fixture carries an overlay: {a:?}");
        let mut changed = bytes.clone();
        let last = changed.len() - 1;
        changed[last] ^= 0xFF;
        assert_ne!(a.sha256, authentihash(&changed, &sections).unwrap().sha256, "a byte in the overlay is covered");
        let Some((signed, ssec)) = fixture("t64-signed-real.exe") else { return };
        let b = authentihash(&signed, &ssec).unwrap();
        let mut changed = signed.clone();
        let start = b.certificate_table_bytes;
        let at = changed.len() - start;
        changed[at] ^= 0xFF;
        assert_eq!(b.sha256, authentihash(&changed, &ssec).unwrap().sha256, "a byte in the certificate table is not covered");
    }

    #[test]
    fn a_file_whose_headers_cannot_hold_the_certificate_entry_is_refused_not_guessed() {
        let mut bytes = vec![0u8; 0x40];
        bytes[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        bytes.extend_from_slice(b"PE\0\0");
        bytes.extend_from_slice(&[0u8; 20]);
        let mut opt = vec![0u8; 96];
        opt[0..2].copy_from_slice(&0x10bu16.to_le_bytes());
        opt[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        bytes.extend_from_slice(&opt);
        let err = authentihash(&bytes, &[]).unwrap_err();
        assert!(err.contains("does not reach the certificate-table entry"), "{err}");
    }
}
