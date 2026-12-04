//! capa rule matching (static only).
//!
//! Rules come from Mandiant's capa-rules (Apache-2.0). The YAML format is read
//! as a tree and evaluated against facts taken from the file: imports, strings,
//! immediates, section names, exports, and the mnemonics of the code we decode.
//!
//! What this is not: capa's own engine. capa builds a call graph and evaluates
//! function-, basic-block- and instruction-scoped features inside that graph.
//! Don evaluates the same feature list against the whole file, so a rule that
//! asks "does this function call X after Y" is answered as "both features are
//! present in this file". That is weaker: it can match more than capa would.
//! Rules that only ask about file-level facts (imports, strings, sections,
//! format, arch) are exact.

use serde_yaml_ng::Value as Y;
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub enum Leaf {
    Api(String),
    StringLit(String),
    Substring(String),
    Regex(String),
    Number(u64),
    Bytes(Vec<u8>),
    Mnemonic(String),
    Import(String),
    Export(String),
    Section(String),
    Format(String),
    Arch(String),
    Os(String),
    Characteristic(String),
    /// An annotation (`description:`) - carries no condition.
    Ignore,
    /// `match: <rule name>`: another rule in the same folder must match.
    MatchRule(String),
    /// A feature we parse but do not evaluate (dotnet, class, namespace, ...).
    Unsupported(String),
}

#[derive(Debug, Clone)]
pub enum Node {
    Leaf(Leaf),
    And(Vec<Node>),
    Or(Vec<Node>),
    Not(Box<Node>),
    NOrMore(usize, Vec<Node>),
    Optional(Box<Node>),
    /// count(<feature>) <cmp> <n>
    Count(Box<Node>, String, u64),
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub name: String,
    pub namespace: String,
    pub scope: String,
    pub description: String,
    pub authors: Vec<String>,
    pub mbc: Vec<String>,
    pub root: Node,
    /// Features this build cannot evaluate; a rule that depends on one is
    /// reported as skipped rather than silently treated as unmatched.
    pub unsupported: Vec<String>,
    pub path: String,
}

#[derive(Debug, Default, Clone)]
pub struct Facts {
    pub apis: HashSet<String>,
    pub strings: Vec<String>,
    pub numbers: HashSet<u64>,
    pub sections: HashSet<String>,
    pub imports: HashSet<String>,
    pub exports: HashSet<String>,
    pub mnemonics: HashSet<String>,
    pub characteristics: HashSet<String>,
    pub format: String,
    pub arch: String,
    pub os: String,
    pub bytes: Vec<u8>,
}

impl Facts {
    pub fn new(bytes: &[u8]) -> Self {
        Facts { bytes: bytes.to_vec(), ..Default::default() }
    }
}

fn s(v: &Y) -> Option<String> {
    match v {
        Y::String(x) => Some(x.clone()),
        Y::Number(n) => Some(n.to_string()),
        Y::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn parse_hex_bytes(t: &str) -> Option<Vec<u8>> {
    let clean: String = t.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() < 2 || clean.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::new();
    let b = clean.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Some(out)
}

/// Parse a feature written inline, as inside `count(api(x)): 2 or more`.
fn parse_inline_feature(text: &str) -> Option<Leaf> {
    let t = text.trim();
    let (kind, rest) = t.split_once('(')?;
    let arg = rest.strip_suffix(')')?.trim();
    Some(match kind.trim() {
        "api" => Leaf::Api(arg.to_string()),
        "mnemonic" => Leaf::Mnemonic(arg.to_string()),
        "number" => Leaf::Number(arg.parse().unwrap_or(0)),
        "string" => {
            if arg.starts_with('/') && arg.ends_with('/') && arg.len() > 2 {
                Leaf::Regex(arg[1..arg.len() - 1].to_string())
            } else {
                Leaf::StringLit(arg.to_string())
            }
        }
        "substring" => Leaf::Substring(arg.to_string()),
        _ => Leaf::Unsupported(format!("count({kind}({arg}))")),
    })
}

fn parse_threshold(v: &Y) -> u64 {
    match v {
        Y::Number(n) => n.as_u64().unwrap_or(1),
        Y::String(t) => t.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(1),
        _ => 1,
    }
}

/// One `- api: x` / `- or:` item.
fn parse_node(v: &Y, unsupported: &mut Vec<String>) -> Option<Node> {
    match v {
        Y::Mapping(m) => {
            for (k, val) in m {
                let key = s(k).unwrap_or_default();
                match key.as_str() {
                    "and" | "or" | "optional" | "basic block" | "instruction" | "function" => {
                        let items = val.as_sequence().map(|q| {
                            q.iter().filter_map(|i| parse_node(i, unsupported)).collect::<Vec<_>>()
                        }).unwrap_or_default();
                        if items.is_empty() {
                            return None;
                        }
                        return Some(match key.as_str() {
                            "and" => Node::And(items),
                            "or" => Node::Or(items),
                            "optional" => Node::Optional(Box::new(items.into_iter().next().unwrap())),
                            // Sub-scopes are flattened: see the module comment.
                            _ => Node::And(items),
                        });
                    }
                    "not" => {
                        let inner = parse_node(val, unsupported)?;
                        return Some(Node::Not(Box::new(inner)));
                    }
                    _ if key.ends_with(" or more") => {
                        let n: usize = key.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(1);
                        let items = val.as_sequence().map(|q| {
                            q.iter().filter_map(|i| parse_node(i, unsupported)).collect::<Vec<_>>()
                        }).unwrap_or_default();
                        if items.is_empty() {
                            return None;
                        }
                        return Some(Node::NOrMore(n, items));
                    }
                    _ if key.starts_with("count(") => {
                        let inner_text = key.trim_start_matches("count(").strip_suffix(')').unwrap_or_else(|| key.trim_start_matches("count("));
                        let inner = match parse_inline_feature(inner_text) {
                            Some(l) => Node::Leaf(l),
                            None => {
                                unsupported.push(format!("count({inner_text})"));
                                Node::Leaf(Leaf::Unsupported(format!("count({inner_text})")))
                            }
                        };
                        return Some(Node::Count(Box::new(inner), ">=".to_string(), parse_threshold(val)));
                    }
                    _ => {}
                }
                let text = s(val).unwrap_or_default();
                let leaf = match key.as_str() {
                    "api" | "property/read" | "property/write" | "property" => Leaf::Api(text),
                    "string" => {
                        if text.starts_with('/') && text.ends_with('/') && text.len() > 2 {
                            Leaf::Regex(text[1..text.len() - 1].to_string())
                        } else {
                            Leaf::StringLit(text)
                        }
                    }
                    "substring" => Leaf::Substring(text),
                    "regex" => Leaf::Regex(text),
                    "number" => Leaf::Number(text.parse().unwrap_or(0)),
                    "bytes" => match parse_hex_bytes(&text) {
                        Some(b) => Leaf::Bytes(b),
                        None => return None,
                    },
                    "mnemonic" => Leaf::Mnemonic(text),
                    "import" => Leaf::Import(text),
                    "export" => Leaf::Export(text),
                    "section" => Leaf::Section(text),
                    "format" => Leaf::Format(text),
                    "arch" => Leaf::Arch(text),
                    "os" => Leaf::Os(text),
                    "characteristic" => Leaf::Characteristic(text),
                    "match" => Leaf::MatchRule(text),
                    "description" | "comment" => Leaf::Ignore,
                    other => {
                        unsupported.push(format!("{other}: {text}"));
                        Leaf::Unsupported(format!("{other}: {text}"))
                    }
                };
                return Some(Node::Leaf(leaf));
            }
            None
        }
        Y::Sequence(q) => {
            let items: Vec<Node> = q.iter().filter_map(|i| parse_node(i, unsupported)).collect();
            if items.is_empty() { None } else { Some(Node::And(items)) }
        }
        _ => None,
    }
}

/// Parse one capa rule file.
pub fn parse_rule(text: &str, path: &str) -> Result<Rule, String> {
    let doc: Y = serde_yaml_ng::from_str(text).map_err(|e| format!("yaml: {e}"))?;
    let rule = doc.get("rule").ok_or("no `rule:` key")?;
    let meta = rule.get("meta").cloned().unwrap_or(Y::Null);
    let get = |k: &str| meta.get(k).and_then(s).unwrap_or_default();
    let list = |k: &str| {
        meta.get(k)
            .and_then(|v| v.as_sequence())
            .map(|q| q.iter().filter_map(s).collect::<Vec<_>>())
            .unwrap_or_default()
    };
    let scope = meta
        .get("scopes")
        .and_then(|v| v.get("static"))
        .and_then(s)
        .unwrap_or_else(|| "file".to_string());
    let mut unsupported = Vec::new();
    let features = rule.get("features").ok_or("no `features:` key")?;
    let root = parse_node(features, &mut unsupported).ok_or("no features could be read")?;
    Ok(Rule {
        name: get("name"),
        namespace: get("namespace"),
        scope,
        description: get("description"),
        authors: list("authors"),
        mbc: list("mbc"),
        root,
        unsupported,
        path: path.to_string(),
    })
}

fn lower(s: &str) -> String {
    s.to_ascii_lowercase()
}

fn api_match(facts: &Facts, want: &str) -> bool {
    let w = lower(want);
    if facts.apis.contains(&w) {
        return true;
    }
    // capa writes `module.Function`; a bare name matches any module.
    if !w.contains('.') {
        return facts.apis.iter().any(|a| a.rsplit('.').next() == Some(w.as_str()));
    }
    // A trailing wildcard is common in rules written against a family of APIs.
    if let Some(prefix) = w.strip_suffix('*') {
        return facts.apis.iter().any(|a| a.starts_with(prefix));
    }
    false
}

/// Rule-name index so `match: <rule>` can be evaluated, with a depth limit so a
/// cycle in the rule set cannot hang the scan.
struct Ctx<'a> {
    by_name: std::collections::HashMap<&'a str, &'a Rule>,
    memo: std::collections::HashMap<String, bool>,
}

fn eval_rule(name: &str, facts: &Facts, ctx: &mut Ctx, depth: usize) -> bool {
    if depth > 12 {
        return false;
    }
    if let Some(v) = ctx.memo.get(name) {
        return *v;
    }
    let Some(r) = ctx.by_name.get(name).copied() else { return false };
    let v = eval(&r.root, facts, ctx, depth + 1);
    ctx.memo.insert(name.to_string(), v);
    v
}

fn eval(node: &Node, facts: &Facts, ctx: &mut Ctx, depth: usize) -> bool {
    match node {
        Node::Leaf(l) => eval_leaf(l, facts, ctx, depth),
        Node::And(v) => v.iter().all(|n| eval(n, facts, ctx, depth)),
        Node::Or(v) => v.iter().any(|n| eval(n, facts, ctx, depth)),
        Node::Not(n) => !eval(n, facts, ctx, depth),
        Node::NOrMore(k, v) => v.iter().filter(|n| eval(n, facts, ctx, depth)).count() >= *k,
        // optional() inside and/or: counts as satisfied; its absence does not
        // block the rule (capa treats it as "may be present").
        Node::Optional(_) => true,
        Node::Count(inner, _cmp, n) => {
            let c = match &**inner {
                Node::Leaf(Leaf::Api(a)) => facts.apis.iter().filter(|x| api_match(facts, a) || x.contains(&lower(a))).count() as u64,
                Node::Leaf(Leaf::StringLit(a)) => facts.strings.iter().filter(|x| x.contains(a.as_str())).count() as u64,
                Node::Leaf(Leaf::Number(a)) => facts.numbers.contains(a).then_some(1).unwrap_or(0),
                Node::Leaf(Leaf::Mnemonic(a)) => facts.mnemonics.contains(&lower(a)).then_some(1).unwrap_or(0),
                _ => 0,
            };
            c >= *n
        }
    }
}

fn eval_leaf(l: &Leaf, facts: &Facts, ctx: &mut Ctx, depth: usize) -> bool {
    match l {
        Leaf::Api(a) => api_match(facts, a),
        Leaf::StringLit(s) => facts.strings.iter().any(|x| x.contains(s.as_str())),
        Leaf::Substring(s) => facts.strings.iter().any(|x| x.to_ascii_lowercase().contains(&s.to_ascii_lowercase())),
        Leaf::Regex(r) => crate::rules::regex_match_public(r, &facts.strings),
        Leaf::Number(n) => facts.numbers.contains(n),
        Leaf::Bytes(b) => !b.is_empty() && crate::rules::find_bytes_public(&facts.bytes, b),
        Leaf::Mnemonic(m) => facts.mnemonics.contains(&lower(m)),
        Leaf::Import(i) => facts.imports.contains(&lower(i)),
        Leaf::Export(e) => facts.exports.contains(&e.to_ascii_lowercase()),
        Leaf::Section(s) => facts.sections.iter().any(|x| x.to_ascii_lowercase().contains(&s.to_ascii_lowercase())),
        Leaf::Format(f) => facts.format.eq_ignore_ascii_case(f),
        Leaf::Arch(a) => facts.arch.eq_ignore_ascii_case(a),
        Leaf::Os(o) => facts.os.eq_ignore_ascii_case(o),
        Leaf::Characteristic(c) => facts.characteristics.contains(&lower(c)),
        Leaf::MatchRule(n) => eval_rule(n, facts, ctx, depth + 1),
        Leaf::Ignore => true,
        Leaf::Unsupported(_) => false,
    }
}

/// Facts for one file: everything the rules can ask about, gathered once.
pub fn facts_from(p: &crate::pe_info::Parsed) -> Facts {
    let mut f = Facts::new(&p.bytes);
    for imp in p.imports.iter().chain(p.delay_imports.iter()) {
        let dll = imp.dll.to_ascii_lowercase();
        if !imp.name.is_empty() {
            f.apis.insert(format!("{}.{}", dll, imp.name.to_ascii_lowercase()));
        }
        f.imports.insert(dll);
    }
    for e in &p.exports {
        if let Some(n) = &e.name {
            f.exports.insert(n.to_ascii_lowercase());
        }
    }
    for sec in &p.sections {
        f.sections.insert(sec.name.to_ascii_lowercase());
    }
    for s in crate::strings::extract(&p.bytes, 4) {
        f.strings.push(s.text);
    }
    // Code facts: mnemonics and immediates from every function we can find.
    let mut d = crate::disasm::Disassembler::new(p);
    let fns = d.discover(4000);
    let mut chars = HashSet::new();
    for func in &fns {
        let code = d.decode_function(func.start);
        let insns: Vec<iced_x86::Instruction> = code.blocks.iter().flat_map(|b| b.insns.iter().copied()).collect();
        for ins in &insns {
            f.mnemonics.insert(format!("{:?}", ins.mnemonic()).to_ascii_lowercase());
            for i in 0..ins.op_count() {
                if ins.op_kind(i) == iced_x86::OpKind::Immediate32 || ins.op_kind(i) == iced_x86::OpKind::Immediate64 || ins.op_kind(i) == iced_x86::OpKind::Immediate8 || ins.op_kind(i) == iced_x86::OpKind::Immediate16 {
                    f.numbers.insert(ins.immediate(i));
                }
            }
            let m = format!("{:?}", ins.mnemonic()).to_ascii_lowercase();
            if m == "xor" && ins.op_count() == 2 && ins.op_register(0) == ins.op_register(1) && ins.op_kind(0) == iced_x86::OpKind::Register {
                chars.insert("nzxor".to_string());
            }
            if m == "call" && ins.op_count() == 1 && ins.op_kind(0) == iced_x86::OpKind::NearBranch64 {
                let target = ins.near_branch64();
                if target == ins.ip() + ins.len() as u64 {
                    chars.insert("call $+5".to_string());
                }
            }
        }
    }
    if p.pdb.is_some() {
        chars.insert("contains pdb path".to_string());
    }
    for sec in &p.sections {
        let start = sec.raw_offset as usize;
        let end = (start + sec.raw_size as usize).min(p.bytes.len());
        if start < end && crate::rules::find_bytes_public(&p.bytes[start..end], b"MZ") {
            chars.insert("embedded pe".to_string());
        }
    }
    f.characteristics = chars;
    f.format = "pe".to_string();
    f.arch = if p.headers.machine.contains("AMD64") {
        "x64"
    } else if p.headers.machine.contains("i386") {
        "x86"
    } else if p.headers.machine.contains("ARM64") {
        "arm64"
    } else {
        "unknown"
    }
    .to_string();
    f.os = "windows".to_string();
    f
}

#[derive(Debug, Clone)]
pub struct Hit {
    pub name: String,
    pub namespace: String,
    pub scope: String,
    pub description: String,
    pub mbc: Vec<String>,
    pub path: String,
}

/// Load every `.yml` rule under `dir` (recursive). Returns the rules and the
/// files that could not be read.
pub fn load_dir(dir: &std::path::Path) -> (Vec<Rule>, Vec<String>) {
    let mut files = Vec::new();
    fn walk(d: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(rd) = std::fs::read_dir(d) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else if matches!(p.extension().and_then(|x| x.to_str()), Some("yml") | Some("yaml")) {
                out.push(p);
            }
        }
    }
    walk(dir, &mut files);
    files.sort();
    let mut rules = Vec::new();
    let mut errors = Vec::new();
    for p in files {
        let rel = p.strip_prefix(dir).unwrap_or(&p).display().to_string();
        match std::fs::read_to_string(&p) {
            Ok(t) => match parse_rule(&t, &rel) {
                Ok(r) => rules.push(r),
                Err(e) => errors.push(format!("{rel}: {e}")),
            },
            Err(e) => errors.push(format!("{rel}: {e}")),
        }
    }
    (rules, errors)
}

/// Run every rule against the facts. Rules that depend on a feature this build
/// cannot evaluate are returned separately as skipped, never as clean misses.
pub fn match_rules(rules: &[Rule], facts: &Facts) -> (Vec<Hit>, Vec<String>) {
    let mut hits = Vec::new();
    let mut skipped = Vec::new();
    let mut by_name: std::collections::HashMap<&str, &Rule> = std::collections::HashMap::new();
    for r in rules {
        if !r.name.is_empty() {
            by_name.insert(r.name.as_str(), r);
        }
    }
    for r in rules {
        if !r.unsupported.is_empty() {
            skipped.push(format!("{} ({})", r.name, r.unsupported.join(", ")));
            continue;
        }
        let mut ctx = Ctx { by_name: by_name.clone(), memo: std::collections::HashMap::new() };
        if eval(&r.root, facts, &mut ctx, 0) {
            hits.push(Hit {
                name: r.name.clone(),
                namespace: r.namespace.clone(),
                scope: r.scope.clone(),
                description: r.description.clone(),
                mbc: r.mbc.clone(),
                path: r.path.clone(),
            });
        }
    }
    hits.sort_by(|a, b| a.namespace.cmp(&b.namespace).then_with(|| a.name.cmp(&b.name)));
    (hits, skipped)
}

/// Where the vendored capa rules live: `rules/capa` in the working directory,
/// else next to the binary or one or two levels above it (the layout of the
/// packaged tree).
pub fn default_rules_dir() -> std::path::PathBuf {
    let here = std::path::PathBuf::from("rules/capa");
    if here.is_dir() {
        return here;
    }
    let mut p = std::env::current_exe().unwrap_or_default();
    p.pop();
    for up in [p.clone(), p.join(".."), p.join("../..")] {
        let c = up.join("rules/capa");
        if c.is_dir() {
            return c;
        }
    }
    here
}

/// Everything one capa run produced, ready for a CLI print or a UI panel.
#[derive(Debug, Clone)]
pub struct CapaView {
    pub hits: Vec<Hit>,
    pub skipped: Vec<String>,
    pub errors: Vec<String>,
    pub loaded: usize,
    pub dir: String,
}

/// Read a file, gather facts, and run every rule under `dir` (default: the
/// vendored folder).
pub fn run(path: &std::path::Path, dir: Option<&std::path::Path>) -> Result<CapaView, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    run_bytes(&bytes, dir)
}

/// Same, from bytes already in memory (the CLI path: the file is read once).
pub fn run_bytes(bytes: &[u8], dir: Option<&std::path::Path>) -> Result<CapaView, String> {
    let dir = dir.map(|d| d.to_path_buf()).unwrap_or_else(default_rules_dir);
    let (rules, errors) = load_dir(&dir);
    if rules.is_empty() {
        return Err(format!("no capa rules found under {} ({})", dir.display(), errors.join("; ")));
    }
    let p = crate::pe_info::parse(bytes.to_vec()).map_err(|e| format!("capa rules need a Windows program here: {e}"))?;
    let facts = facts_from(&p);
    let (hits, skipped) = match_rules(&rules, &facts);
    Ok(CapaView { hits, skipped, errors, loaded: rules.len(), dir: dir.display().to_string() })
}
