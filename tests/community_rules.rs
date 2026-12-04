//! The bundled community ruleset must parse cleanly with our engine.
use don::rules::{default_ruleset, parse_rules_pub, COMMUNITY};

#[test]
fn community_ruleset_parses_cleanly() {
    let rules = parse_rules_pub(COMMUNITY).expect("community ruleset must parse with no errors");
    assert!(rules.len() > 2000, "expected >2000 community rules, got {}", rules.len());
    // attribution retained: at least some rules carry an author
    assert!(rules.iter().any(|(_, _, a)| !a.is_empty()), "no author attribution survived");
}

#[test]
fn default_ruleset_includes_bundled_and_community() {
    let full = default_ruleset();
    let rules = parse_rules_pub(&full).expect("default ruleset must parse");
    assert!(rules.len() > 2000);
}
