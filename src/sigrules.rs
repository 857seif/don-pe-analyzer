use serde::Deserialize;

pub const MAX_RULES: usize = 512;
pub const MAX_SIGNATURES_PER_RULE: usize = 32;
pub const MAX_SIGNATURE_BYTES: usize = 64;

#[derive(Debug, Clone, Deserialize)]
pub struct SigRule {
    pub name: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub sections: Vec<String>,
    #[serde(default)]
    pub signatures: Vec<Sig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Sig {
    pub hex: String,
    #[serde(default)]
    pub offset: Option<usize>,
    #[serde(default)]
    pub kind: String,
}

#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub rules: Vec<SigRule>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub name: String,
    pub kind: String,
    pub reason: String,
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().trim_start_matches("0x");
    if s.is_empty() || s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Some(out)
}

impl RuleSet {
    pub fn load(json: &str) -> Result<Self, String> {
        let rules: Vec<SigRule> = serde_json::from_str(json).map_err(|e| format!("signature rules: {e}"))?;
        if rules.len() > MAX_RULES {
            return Err(format!("signature rules: {} rules exceeds the limit of {MAX_RULES}", rules.len()));
        }
        for r in &rules {
            if r.name.trim().is_empty() {
                return Err("signature rules: a rule has no name".into());
            }
            if r.signatures.len() > MAX_SIGNATURES_PER_RULE {
                return Err(format!("signature rules: {} has more than {MAX_SIGNATURES_PER_RULE} signatures", r.name));
            }
            for s in &r.signatures {
                let bytes = unhex(&s.hex).ok_or_else(|| format!("signature rules: {} has a malformed hex signature", r.name))?;
                if bytes.len() > MAX_SIGNATURE_BYTES {
                    return Err(format!("signature rules: {} has a signature longer than {MAX_SIGNATURE_BYTES} bytes", r.name));
                }
            }
        }
        Ok(Self { rules })
    }

    pub fn match_pe(&self, data: &[u8], sections: &[String]) -> Vec<Hit> {
        let mut hits: Vec<Hit> = Vec::new();
        for r in &self.rules {
            if let Some(sec) = r.sections.iter().find(|want| sections.iter().any(|s| s.eq_ignore_ascii_case(want))) {
                hits.push(Hit { name: r.name.clone(), kind: r.kind.clone(), reason: format!("section {sec}") });
                continue;
            }
            for s in &r.signatures {
                let Some(needle) = unhex(&s.hex) else { continue };
                let found = match s.offset {
                    Some(off) => data.len() >= off + needle.len() && data[off..off + needle.len()] == needle[..],
                    None => find(data, &needle).is_some(),
                };
                if found {
                    let where_ = match s.offset {
                        Some(off) => format!("signature at offset {off:#x}"),
                        None => format!("signature at {:#x}", find(data, &needle).unwrap_or(0)),
                    };
                    hits.push(Hit { name: r.name.clone(), kind: r.kind.clone(), reason: where_ });
                    break;
                }
            }
        }
        hits
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str = r#"[
      {"name":"Demo","kind":"packer","sections":["DEMO0","DEMO1"],"signatures":[]},
      {"name":"Zipped","kind":"compression","sections":[],"signatures":[{"hex":"5a4950","offset":null,"kind":"anywhere"}]},
      {"name":"Fixed","kind":"packer","sections":[],"signatures":[{"hex":"0x4d5a","offset":0}]}
    ]"#;

    #[test]
    fn the_shipped_rule_file_loads() {
        let text = include_str!("../data/sigrules.json");
        let rs = RuleSet::load(text).expect("shipped rules load");
        assert!(rs.rules.len() >= 15, "{} rules", rs.rules.len());
    }

    #[test]
    fn a_section_name_rule_matches_case_insensitively() {
        let rs = RuleSet::load(RULES).unwrap();
        let hits = rs.match_pe(b"MZ", &["demo0".to_string(), ".text".to_string()]);
        assert!(hits.iter().any(|h| h.name == "Demo" && h.reason.contains("DEMO0")), "{hits:?}");
    }

    #[test]
    fn a_signature_rule_matches_anywhere_and_at_a_fixed_offset() {
        let rs = RuleSet::load(RULES).unwrap();
        let data = b"MZ....ZIP....".to_vec();
        let hits = rs.match_pe(&data, &[]);
        assert!(hits.iter().any(|h| h.name == "Zipped"), "{hits:?}");
        assert!(hits.iter().any(|h| h.name == "Fixed"), "{hits:?}");
    }

    #[test]
    fn a_fixed_offset_signature_does_not_match_elsewhere_in_the_file() {
        let rs = RuleSet::load(RULES).unwrap();
        let mut data = b"XX".to_vec();
        data.extend_from_slice(b"MZ");
        let hits = rs.match_pe(&data, &[]);
        assert!(!hits.iter().any(|h| h.name == "Fixed"), "{hits:?}");
    }

    #[test]
    fn a_malformed_signature_is_rejected_at_load() {
        let bad = r#"[{"name":"Broken","signatures":[{"hex":"zz"}]}]"#;
        assert!(RuleSet::load(bad).is_err());
    }

    #[test]
    fn an_over_long_signature_is_rejected_at_load() {
        let hex = "41".repeat(MAX_SIGNATURE_BYTES + 1);
        let bad = format!(r#"[{{"name":"Long","signatures":[{{"hex":"{hex}"}}]}}]"#);
        assert!(RuleSet::load(&bad).is_err());
    }
}
