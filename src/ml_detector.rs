use std::collections::HashMap;
use std::fs::File;
use std::path::Path;
use std::sync::{Arc, RwLock, OnceLock};
use csv::ReaderBuilder;
use rand::{Rng, SeedableRng};
use rand::rngs::StdRng;

#[derive(Debug, Clone)]
pub struct MlPrediction {
    pub is_malicious: bool,
    pub confidence: f32,
    pub family: String,
    pub source: MlSource,
}

#[derive(Debug, Clone, PartialEq)]
pub enum MlSource {
    HashLookup,
    RandomForest,
}

const SKIP_COLS: &[&str] = &["md5", "sha1", "Class", "Category", "Family"];

pub const SAFE_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "bmp", "webp", "ico", "svg", "tiff", "tga", "raw",
    "psd", "xcf", "heic", "avif",
    "rs", "py", "pyw", "rb", "go", "java", "kt", "swift", "c", "h",
    "cpp", "cc", "cxx", "hpp", "hxx", "cs", "fs", "fsx",
    "html", "htm", "css", "js", "ts", "tsx", "jsx", "vue", "svelte",
    "php", "lua", "r", "m", "scala", "clj", "ex", "exs", "hs", "pak", "zip",
    "txt", "md", "rst", "log", "ini", "cfg", "conf", "toml", "yaml",
    "yml", "json", "xml", "csv", "tsv", "sql","pkg", "pyz", "whl", "egg", "pex",
    "mp3", "mp4", "wav", "flac", "ogg", "avi", "mkv", "mov", "wmv",
    "aac", "m4a", "opus", "webm",
    "pdf", "epub", "mobi",
];

pub fn is_safe_extension(ext: &str) -> bool {
    let e = ext.to_lowercase();
    SAFE_EXTENSIONS.iter().any(|&s| s == e)
}

#[derive(Clone)]
enum TreeNode {
    Leaf { label: u8 },
    Split {
        feature_idx: usize,
        threshold: f64,
        left: Box<TreeNode>,
        right: Box<TreeNode>,
    },
}

impl TreeNode {
    fn predict(&self, row: &[f64]) -> u8 {
        match self {
            TreeNode::Leaf { label } => *label,
            TreeNode::Split { feature_idx, threshold, left, right } => {
                let val = row.get(*feature_idx).copied().unwrap_or(0.0);
                if val <= *threshold { left.predict(row) }
                else { right.predict(row) }
            }
        }
    }
}

pub struct MlModel {
    trees: Vec<TreeNode>,
    pub feature_names: Vec<String>,
    hash_lookup: HashMap<String, (bool, String, f32)>,
}

impl MlModel {
    pub fn train_from_csv(csv_path: &Path) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let file = File::open(csv_path)?;
        let mut rdr = ReaderBuilder::new().has_headers(true).flexible(true).from_reader(file);
        let headers: Vec<String> = rdr.headers()?.iter().map(|h| h.to_string()).collect();

        let skip_set: std::collections::HashSet<&str> = SKIP_COLS.iter().copied().collect();
        let feature_indices: Vec<usize> = headers.iter().enumerate()
            .filter(|(_, h)| !skip_set.contains(h.as_str()))
            .map(|(i, _)| i).collect();
        let feature_names: Vec<String> = feature_indices.iter().map(|&i| headers[i].clone()).collect();

        let class_idx  = headers.iter().position(|h| h == "Class" ).ok_or("لا يوجد عمود Class")?;
        let family_idx = headers.iter().position(|h| h == "Family").ok_or("لا يوجد عمود Family")?;
        let md5_idx    = headers.iter().position(|h| h == "md5"   ).unwrap_or(usize::MAX);

        let mut string_encoders: HashMap<usize, HashMap<String, usize>> = HashMap::new();
        {
            let f2 = File::open(csv_path)?;
            let mut r2 = ReaderBuilder::new().has_headers(true).flexible(true).from_reader(f2);
            for rec in r2.records().flatten() {
                for &fi in &feature_indices {
                    let v = rec.get(fi).unwrap_or("").trim().to_string();
                    if v.parse::<f64>().is_err() && !v.is_empty() {
                        let enc = string_encoders.entry(fi).or_default();
                        let nxt = enc.len();
                        enc.entry(v).or_insert(nxt);
                    }
                }
            }
        }

        let mut X: Vec<Vec<f64>> = Vec::new();
        let mut y: Vec<u8>       = Vec::new();
        let mut hash_lookup: HashMap<String, (bool, String, f32)> = HashMap::new();

        let f3 = File::open(csv_path)?;
        let mut r3 = ReaderBuilder::new().has_headers(true).flexible(true).from_reader(f3);

        for rec in r3.records().flatten() {
            let class_str  = rec.get(class_idx ).unwrap_or("").trim();
            let family_str = rec.get(family_idx).unwrap_or("Unknown").trim().to_string();
            let label: u8  = if class_str.eq_ignore_ascii_case("benign") { 0 } else { 1 };

            if md5_idx != usize::MAX {
                let md5 = rec.get(md5_idx).unwrap_or("").trim().to_lowercase();
                if !md5.is_empty() {
                    let conf: f32 = if label == 1 { 0.97 } else { 0.03 };
                    hash_lookup.insert(md5, (label == 1, family_str.clone(), conf));
                }
            }

            let row: Vec<f64> = feature_indices.iter().map(|&fi| {
                let v = rec.get(fi).unwrap_or("0").trim();
                if let Ok(n) = v.parse::<f64>() {
                    if n.is_nan() || n.is_infinite() { 0.0 } else { n }
                } else if let Some(enc) = string_encoders.get(&fi) {
                    *enc.get(v).unwrap_or(&0) as f64
                } else { 0.0 }
            }).collect();

            X.push(row);
            y.push(label);
        }

        if X.is_empty() { return Err("CSV فارغ".into()); }

        let n_features    = feature_names.len();
        let sqrt_features = ((n_features as f64).sqrt().ceil() as usize).max(1);
        let n_rows        = X.len();
        let mut rng       = StdRng::seed_from_u64(42);
        let mut trees     = Vec::with_capacity(100);

        for _ in 0..100 {
            let indices: Vec<usize> = (0..n_rows).map(|_| rng.gen_range(0..n_rows)).collect();
            trees.push(build_tree(&X, &y, &indices, 12, 4, n_features, sqrt_features, &mut rng));
        }

        Ok(MlModel { trees, feature_names, hash_lookup })
    }

    pub fn predict(&self, md5_hex: &str, features: &[f64]) -> MlPrediction {
        let key = md5_hex.to_lowercase();
        if let Some(&(is_mal, ref fam, conf)) = self.hash_lookup.get(&key) {
            return MlPrediction {
                is_malicious: is_mal,
                confidence:   conf,
                family:       fam.clone(),
                source:       MlSource::HashLookup,
            };
        }

        let votes: f32 = self.trees.iter().map(|t| t.predict(features) as f32).sum();
        let conf = votes / self.trees.len() as f32;
        MlPrediction {
            is_malicious: conf >= 0.5,
            confidence:   conf,
            family:       "Unknown".to_string(),
            source:       MlSource::RandomForest,
        }
    }
}

fn build_tree(X: &[Vec<f64>], y: &[u8], indices: &[usize],
              depth: usize, min_samples: usize,
              n_features: usize, sqrt_features: usize,
              rng: &mut StdRng) -> TreeNode {
    let ones  = indices.iter().filter(|&&i| y[i] == 1).count();
    let zeros = indices.len() - ones;
    if depth == 0 || indices.len() < min_samples || ones == 0 || zeros == 0 {
        return TreeNode::Leaf { label: if ones >= zeros { 1 } else { 0 } };
    }

    let mut all: Vec<usize> = (0..n_features).collect();
    for i in 0..sqrt_features.min(n_features) {
        let j = rng.gen_range(i..n_features);
        all.swap(i, j);
    }
    let subset = &all[..sqrt_features.min(n_features)];

    let mut best_gini  = f64::MAX;
    let mut best_feat  = 0usize;
    let mut best_thresh = 0.0f64;

    for &fi in subset {
        let mut vals: Vec<f64> = indices.iter().map(|&i| X[i][fi]).collect();
        vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        vals.dedup();
        for w in vals.windows(2) {
            let thresh = (w[0] + w[1]) / 2.0;
            let (l, r): (Vec<_>, Vec<_>) = indices.iter().partition(|&&i| X[i][fi] <= thresh);
            if l.is_empty() || r.is_empty() { continue; }
            let g = weighted_gini(&l, &r, y);
            if g < best_gini { best_gini = g; best_feat = fi; best_thresh = thresh; }
        }
    }

    if best_gini == f64::MAX {
        return TreeNode::Leaf { label: if ones >= zeros { 1 } else { 0 } };
    }

    let (l_idx, r_idx): (Vec<_>, Vec<_>) = indices.iter().copied().partition(|&i| X[i][best_feat] <= best_thresh);
    TreeNode::Split {
        feature_idx: best_feat,
        threshold:   best_thresh,
        left:  Box::new(build_tree(X, y, &l_idx, depth-1, min_samples, n_features, sqrt_features, rng)),
        right: Box::new(build_tree(X, y, &r_idx, depth-1, min_samples, n_features, sqrt_features, rng)),
    }
}

fn gini_impurity(indices: &[usize], y: &[u8]) -> f64 {
    if indices.is_empty() { return 0.0; }
    let n = indices.len() as f64;
    let p = indices.iter().filter(|&&i| y[i] == 1).count() as f64 / n;
    1.0 - p*p - (1.0-p)*(1.0-p)
}

fn weighted_gini(l: &[usize], r: &[usize], y: &[u8]) -> f64 {
    let tot = (l.len() + r.len()) as f64;
    gini_impurity(l, y) * l.len() as f64 / tot +
    gini_impurity(r, y) * r.len() as f64 / tot
}

static MODEL: OnceLock<RwLock<Option<Arc<MlModel>>>> = OnceLock::new();

fn model_lock() -> &'static RwLock<Option<Arc<MlModel>>> {
    MODEL.get_or_init(|| RwLock::new(None))
}

pub fn is_model_loaded() -> bool {
    model_lock().read().unwrap().is_some()
}

pub fn load_model_async(csv_path: std::path::PathBuf) {
    std::thread::spawn(move || {
        match MlModel::train_from_csv(&csv_path) {
            Ok(model) => {
                let mut w = model_lock().write().unwrap();
                *w = Some(Arc::new(model));
            }
            Err(e) => eprintln!("[ML] خطأ في التدريب: {}", e),
        }
    });
}

pub fn try_auto_load() {
    if is_model_loaded() { return; }
    for p in &["data.csv", "./data.csv"] {
        if Path::new(p).exists() {
            load_model_async(Path::new(p).to_path_buf());
            return;
        }
    }
}

pub fn extract_features(data: &[u8], feature_names: &[String]) -> Vec<f64> {
    let sample = &data[..data.len().min(65536)];
    let text   = String::from_utf8_lossy(sample);
    let lower  = text.to_lowercase();
    let count  = |needle: &str| lower.matches(needle).count() as f64;

    let mut m: HashMap<&str, f64> = HashMap::new();
    let reg_r = count("regqueryvalue") + count("regopenkeyex");
    let reg_w = count("regsetvalue")   + count("regcreatekeyex");
    let reg_d = count("regdeletekey")  + count("regdeletevalue");
    m.insert("registry_read",   reg_r);
    m.insert("registry_write",  reg_w);
    m.insert("registry_delete", reg_d);
    m.insert("registry_total",  reg_r + reg_w + reg_d);

    let net_t = count("wsastartup") + count("socket") + count("connect");
    let net_d = count("gethostbyname") + count("dnsquery");
    let net_h = count("winhttp") + count("internetopen") + count("httpsendrequesta");
    let net_c = count("wsaconnect") + count("bind") + count("listen");
    m.insert("network_threats",     net_t);
    m.insert("network_dns",         net_d);
    m.insert("network_http",        net_h);
    m.insert("network_connections", net_c);

    let p_mal = count("createremotethread") + count("virtualallocex");
    let p_sus = count("createprocess")      + count("shellexecute");
    let p_mon = count("openprocess")        + count("ntqueryinformationprocess");
    m.insert("processes_malicious",  p_mal);
    m.insert("processes_suspicious", p_sus);
    m.insert("processes_monitored",  p_mon);
    m.insert("total_procsses",       p_mal + p_sus + p_mon);

    let f_mal = count("deletefile") + count("movefile");
    let f_sus = count("createfilea") + count("writefile");
    let f_txt = count("readfile")    + count("getfilesize");
    let f_unk = count("findfirstfile") + count("findnextfile");
    m.insert("files_malicious",  f_mal);
    m.insert("files_suspicious", f_sus);
    m.insert("files_text",       f_txt);
    m.insert("files_unknown",    f_unk);

    let dlls = ["kernel32","ntdll","user32","advapi32","ws2_32",
                "wininet","urlmon","ole32","shell32","psapi"]
        .iter().filter(|&&d| lower.contains(d)).count() as f64;
    m.insert("dlls_calls", dlls);

    let apis = ["virtualalloc","heapalloc","loadlibrary","getprocaddress",
                "createfile","writefile","readfile","createprocess",
                "openprocess","regopenkeyex","internetopen","wsastartup"]
        .iter().filter(|&&a| lower.contains(a)).count() as f64;
    m.insert("apis", apis * 10.0);

    feature_names.iter().map(|n| m.get(n.as_str()).copied().unwrap_or(0.0)).collect()
}

pub fn md5_hex(data: &[u8]) -> String {
    use std::num::Wrapping;
    use sha2::{Sha256, Digest};
    let mut hasher = Sha256::new();
    hasher.update(data);
    let res = hasher.finalize();
    format!("{:x}", res)[..32].to_string()
}

pub fn predict_file(path: &std::path::Path) -> Option<MlPrediction> {
    let guard = model_lock().read().unwrap();
    let model = guard.as_ref()?.clone();
    drop(guard);

    let mut buf = vec![0u8; 65536];
    let n = {
        use std::io::Read;
        let mut f = std::fs::File::open(path).ok()?;
        f.read(&mut buf).ok()?
    };
    let data = &buf[..n];

    let hash = md5_hex(data);
    let features = extract_features(data, &model.feature_names);
    Some(model.predict(&hash, &features))
}