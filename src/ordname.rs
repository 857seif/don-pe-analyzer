pub fn is_api_set(dll: &str) -> bool {
    let d = dll.to_ascii_lowercase();
    d.starts_with("api-ms-win-") || d.starts_with("ext-ms-")
}

pub fn label(dll: &str, ordinal: u16) -> String {
    if is_api_set(dll) {
        return format!(
            "ordinal {ordinal} of {dll} (api-set name, not resolved to a host module)"
        );
    }
    if let Some(name) = crate::ordinals::resolve(dll, ordinal) {
        return format!("ordinal {ordinal} of {dll} ({name}, ordinal table)");
    }
    if let Some(c) = crate::exportcat::shared() {
        if let crate::exportcat::Lookup::Miss(m) = c.by_ordinal(dll, 0, ordinal as u32) {
            match m.why {
                crate::exportcat::Why::MetadataOnly => {
                    return format!(
                        "ordinal {ordinal} of {dll}, no name known: the catalogue carries {} names for that module and no ordinal table, so a name list cannot answer an ordinal",
                        m.carried
                    )
                }
                crate::exportcat::Why::NoSuchOrdinal => {
                    return format!(
                        "ordinal {ordinal} of {dll}, no name known: the ordinal table for {dll} lists {} ordinals and this is not one of them",
                        m.carried
                    )
                }
                _ => {}
            }
        }
    }
    format!("ordinal {ordinal} of {dll}, no name known: Don carries no ordinal table for {dll}")
}

pub fn summary(named: usize, ordinal_only: usize) -> String {
    let total = named + ordinal_only;
    if total == 0 {
        return "imports: nothing to name".to_string();
    }
    format!(
        "imports: {named} of {total} named from a table, {ordinal_only} left as ordinal-only"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_api_set_module_is_reported_as_api_set() {
        let l = label("api-ms-win-core-file-l1-2-0.dll", 12);
        assert!(l.contains("api-set name"), "{l}");
        assert!(!l.contains("kernelbase"), "the host module is not guessed: {l}");
        assert!(is_api_set("ext-ms-win-ntuser-window-l1-1-0.dll"));
        assert!(!is_api_set("kernel32.dll"));
    }

    #[test]
    fn a_known_ordinal_is_named_and_says_which_table() {
        let l = label("WS2_32.dll", 23);
        assert!(l.contains("socket"), "{l}");
        assert!(l.contains("ordinal table"), "{l}");
    }

    #[test]
    fn an_unknown_ordinal_names_the_module_that_has_no_table() {
        let l = label("user32.dll", 900);
        assert!(l.contains("no name known"), "{l}");
        assert!(l.contains("user32.dll"), "the module is named so someone can act on it: {l}");
    }

    #[test]
    fn the_summary_separates_named_from_ordinal_only() {
        assert!(summary(3, 37).contains("3 of 40"));
        assert!(summary(3, 37).contains("37 left as ordinal-only"));
        assert_eq!(summary(0, 0), "imports: nothing to name");
    }
}
