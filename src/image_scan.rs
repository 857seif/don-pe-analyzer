//! Image metadata: EXIF tags from JPEG (APP1) and PNG (eXIf chunk).
//! Camera, date/time, software and GPS presence are useful context when an
//! "image" arrives as an attachment. Static only; pixels are never decoded.

fn ascii(b: &[u8]) -> String {
    let s: String = b.iter().take_while(|&&c| c != 0).map(|&c| if c.is_ascii_graphic() || c == b' ' { c as char } else { '.' }).collect();
    s.trim().to_string()
}

fn rationals(b: &[u8], off: usize, count: usize, le: bool) -> Vec<f64> {
    (0..count).filter_map(|i| {
        let o = off + i * 8;
        let (n, d) = if le {
            (u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?), u32::from_le_bytes(b.get(o + 4..o + 8)?.try_into().ok()?))
        } else {
            (u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?), u32::from_be_bytes(b.get(o + 4..o + 8)?.try_into().ok()?))
        };
        if d == 0 { None } else { Some(n as f64 / d as f64) }
    }).collect()
}

/// Parse a TIFF/EXIF block (starting at the "II"/"MM" magic). Returns
/// (tag name, value) pairs for the tags analysts usually want.
pub fn exif_tags(tiff: &[u8]) -> Vec<(String, String)> {
    let mut out = vec![];
    if tiff.len() < 8 { return out; }
    let le = &tiff[..2] == b"II";
    let u16 = |o: usize| -> Option<u16> { Some(if le { u16::from_le_bytes(tiff.get(o..o + 2)?.try_into().ok()?) } else { u16::from_be_bytes(tiff.get(o..o + 2)?.try_into().ok()?) }) };
    let u32 = |o: usize| -> Option<u32> { Some(if le { u32::from_le_bytes(tiff.get(o..o + 4)?.try_into().ok()?) } else { u32::from_be_bytes(tiff.get(o..o + 4)?.try_into().ok()?) }) };
    let names = |tag: u16| match tag {
        0x010f => Some("Make"), 0x0110 => Some("Model"), 0x0112 => Some("Orientation"),
        0x0131 => Some("Software"), 0x0132 => Some("DateTime"), 0x8769 => Some("ExifIFD"),
        0x8825 => Some("GPSIFD"), 0x9003 => Some("DateTimeOriginal"), 0x9004 => Some("DateTimeDigitized"),
        0x9286 => Some("UserComment"), 0xa434 => Some("LensModel"), _ => None,
    };
    let mut gps: Vec<(String, String)> = vec![];
    let mut ifds = vec![u32(4).unwrap_or(0) as usize];
    let mut seen = 0;
    while let Some(ifd) = ifds.pop() {
        seen += 1;
        if seen > 4 || ifd + 2 > tiff.len() { continue; }
        let Some(n) = u16(ifd) else { continue };
        for i in 0..n as usize {
            let e = ifd + 2 + i * 12;
            if e + 12 > tiff.len() { break; }
            let (Some(tag), Some(typ), Some(count), Some(val)) = (u16(e), u16(e + 2), u32(e + 4), u32(e + 8)) else { continue };
            match tag {
                0x8769 | 0x8825 => { ifds.push(val as usize); } // sub-IFD pointers
                _ => {
                    let Some(name) = names(tag) else { continue };
                    // inline ASCII (type 2, <= 4 bytes) or indirect
                    let v = if typ == 2 {
                        if count <= 4 { ascii(&tiff[e + 8..e + 8 + count as usize]) } else { ascii(tiff.get(val as usize..val as usize + count as usize).unwrap_or(&[])) }
                    } else if typ == 3 && count == 1 {
                        format!("{}", val & 0xffff)
                    } else if typ == 5 {
                        let v6 = rationals(tiff, val as usize, count.min(6) as usize, le);
                        v6.iter().map(|v| format!("{v:.4}")).collect::<Vec<_>>().join(",")
                    } else if typ == 1 && name == "GPSIFD" {
                        String::new()
                    } else { continue };
                    if !v.is_empty() {
                        if name.starts_with("GPS") { gps.push((name.into(), v)); } else { out.push((name.into(), v)); }
                    }
                }
            }
        }
    }
    // GPS sub-IFD: decode lat/lon when present
    if !tiff.is_empty() {
        if let Some((lat, lon)) = gps_latlon(tiff) {
            out.push(("GPS".into(), format!("{lat}, {lon}")));
        }
    }
    out.extend(gps);
    out
}

fn gps_latlon(tiff: &[u8]) -> Option<(String, String)> {
    let le = &tiff[..2] == b"II";
    let u16 = |o: usize| -> Option<u16> { Some(if le { u16::from_le_bytes(tiff.get(o..o + 2)?.try_into().ok()?) } else { u16::from_be_bytes(tiff.get(o..o + 2)?.try_into().ok()?) }) };
    let u32 = |o: usize| -> Option<u32> { Some(if le { u32::from_le_bytes(tiff.get(o..o + 4)?.try_into().ok()?) } else { u32::from_be_bytes(tiff.get(o..o + 4)?.try_into().ok()?) }) };
    // find the GPS IFD from IFD0
    let ifd0 = u32(4)? as usize;
    let n = u16(ifd0)?;
    let mut gps_ifd = None;
    for i in 0..n as usize {
        let e = ifd0 + 2 + i * 12;
        if u16(e)? == 0x8825 { gps_ifd = Some(u32(e + 8)? as usize); }
    }
    let g = gps_ifd?;
    let gn = u16(g)?;
    let mut latref = 'N';
    let mut lonref = 'E';
    let mut lat = None;
    let mut lon = None;
    for i in 0..gn as usize {
        let e = g + 2 + i * 12;
        if e + 12 > tiff.len() { break; }
        let (tag, count, val) = (u16(e)?, u32(e + 4)?, u32(e + 8)?);
        match tag {
            1 => { if let Some(r) = tiff.get(e + 8) { latref = *r as char; } }
            3 => { if let Some(r) = tiff.get(e + 8) { lonref = *r as char; } }
            2 => { let dms = rationals(tiff, val as usize, count.min(3) as usize, le); if dms.len() == 3 { lat = Some(dms); } }
            4 => { let dms = rationals(tiff, val as usize, count.min(3) as usize, le); if dms.len() == 3 { lon = Some(dms); } }
            _ => {}
        }
    }
    let fmt = |dms: &[f64], r: char| format!("{:.5}{}", dms[0] + dms[1] / 60.0 + dms[2] / 3600.0, r);
    Some((fmt(&lat?, latref), fmt(&lon?, lonref)))
}

/// Find the EXIF/TIFF block in a JPEG or PNG file.
pub fn find_exif(b: &[u8]) -> Option<&[u8]> {
    if b.starts_with(&[0xff, 0xd8]) {
        // walk JPEG markers for APP1 Exif
        let mut p = 2;
        while p + 4 < b.len() && b[p] == 0xff {
            let marker = b[p + 1];
            let len = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
            if marker == 0xe1 && b.get(p + 4..p + 10) == Some(b"Exif\0\0") {
                return b.get(p + 10..p + 2 + len);
            }
            if len < 2 { break; }
            p += 2 + len;
            if marker == 0xda { break; } // start of scan
        }
    } else if b.starts_with(b"\x89PNG") {
        let mut p = 8;
        while p + 12 <= b.len() {
            let len = u32::from_be_bytes(b[p..p + 4].try_into().ok()?) as usize;
            if &b[p + 4..p + 8] == b"eXIf" {
                return b.get(p + 8..p + 8 + len);
            }
            p += 12 + len;
        }
    }
    None
}

pub fn exif_lines(b: &[u8]) -> Vec<String> {
    find_exif(b).map(|t| exif_tags(t).into_iter().map(|(k, v)| format!("{k}: {v}")).collect()).unwrap_or_default()
}
