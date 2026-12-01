//! AI summary of a static-analysis report via a user-configured LLM provider
//! (OpenRouter, any OpenAI-compatible endpoint, Anthropic, or Gemini).
//!
//! Privacy and cost rules:
//! - The API key lives only in a local file (ai_key_<provider>.txt next to
//!   don.conf) or an environment variable. It is never printed, never in the
//!   repo, never in any shipped archive or binary, never logged.
//! - Nothing is sent until the user runs `ai-summary` (CLI) or clicks the AI
//!   button (GUI): the file's analysis findings then leave the machine to the
//!   chosen provider. That disclosure is stated in every confirmation line.
//! - There is no model fallback: the configured model is used exactly as
//!   written. A ":free" OpenRouter model id never falls back to its paid twin.

use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    OpenRouter,
    OpenAiCompatible,
    Anthropic,
    Gemini,
}

impl Provider {
    pub fn slug(self) -> &'static str {
        match self {
            Provider::OpenRouter => "openrouter",
            Provider::OpenAiCompatible => "openai",
            Provider::Anthropic => "anthropic",
            Provider::Gemini => "gemini",
        }
    }
    pub fn from_slug(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "openrouter" => Some(Provider::OpenRouter),
            "openai" | "openai-compatible" | "compatible" => Some(Provider::OpenAiCompatible),
            "anthropic" | "claude" => Some(Provider::Anthropic),
            "gemini" | "google" => Some(Provider::Gemini),
            _ => None,
        }
    }
    pub fn default_base(self) -> &'static str {
        match self {
            Provider::OpenRouter => "https://openrouter.ai/api/v1",
            Provider::OpenAiCompatible => "",
            Provider::Anthropic => "https://api.anthropic.com",
            Provider::Gemini => "https://generativelanguage.googleapis.com",
        }
    }
    pub fn display(self) -> &'static str {
        match self {
            Provider::OpenRouter => "OpenRouter",
            Provider::OpenAiCompatible => "OpenAI-compatible endpoint",
            Provider::Anthropic => "Anthropic",
            Provider::Gemini => "Google Gemini",
        }
    }
}

fn key_path(p: Provider) -> std::path::PathBuf {
    crate::config::config_path().with_file_name(format!("ai_key_{}.txt", p.slug()))
}

/// Key lookup: env first (DON_AI_KEY_<SLUG>, then common provider vars),
/// then the local key file. Never logged anywhere.
pub fn load_key(p: Provider) -> Option<String> {
    let envs: [&str; 2] = match p {
        Provider::OpenRouter => ["DON_AI_KEY_OPENROUTER", "OPENROUTER_API_KEY"],
        Provider::OpenAiCompatible => ["DON_AI_KEY_OPENAI", "OPENAI_API_KEY"],
        Provider::Anthropic => ["DON_AI_KEY_ANTHROPIC", "ANTHROPIC_API_KEY"],
        Provider::Gemini => ["DON_AI_KEY_GEMINI", "GEMINI_API_KEY"],
    };
    for e in envs {
        if let Ok(k) = std::env::var(e) {
            let k = k.trim().to_string();
            if !k.is_empty() {
                return Some(k);
            }
        }
    }
    let raw = std::fs::read(key_path(p)).ok()?;
    let plain = if crate::keyfile::looks_protected(&raw) {
        crate::keyfile::unprotect(&raw).ok()?
    } else {
        raw
    };
    String::from_utf8(plain).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

pub fn save_key(p: Provider, key: &str) -> std::io::Result<()> {
    let path = key_path(p);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let blob = crate::keyfile::protect(key.trim().as_bytes()).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    std::fs::write(&path, blob)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn delete_key(p: Provider) -> std::io::Result<bool> {
    match std::fs::remove_file(key_path(p)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn mask(key: &str) -> String {
    let n = key.chars().count();
    if n <= 6 {
        return "*".repeat(n);
    }
    format!("{}{}{}", key.chars().take(4).collect::<String>(), "*".repeat(n - 6), key.chars().skip(n - 2).collect::<String>())
}

fn base(p: Provider) -> String {
    if let Ok(b) = std::env::var("DON_AI_BASE") {
        return b.trim_end_matches('/').to_string();
    }
    p.default_base().to_string()
}

struct Resp {
    status: u16,
    body: String,
}

fn curl_post(url: &str, headers: &[(&str, &str)], body: &str) -> Result<Resp, String> {
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let mut cfg = format!("url = \"{}\"\n", esc(url));
    for (k, v) in headers {
        cfg.push_str(&format!("header = \"{}: {}\"\n", esc(k), esc(v)));
    }
    cfg.push_str("header = \"content-type: application/json\"\nuser-agent = \"don-static-analyzer\"\nsilent\nmax-time = 180\n");
    // body via a temp file: the config string must not carry untrusted JSON
    let mut tmp = std::env::temp_dir();
    tmp.push(format!("don-ai-req-{}-{}.json", std::process::id(), body.len()));
    std::fs::write(&tmp, body).map_err(|e| format!("could not stage request: {e}"))?;
    cfg.push_str(&format!("request = \"POST\"\ndata-binary = \"@{}\"\n", esc(&tmp.to_string_lossy())));
    cfg.push_str("write-out = \"\\n%{http_code}\"\n");
    let mut cmd = Command::new("curl");
    cmd.args(["--config", "-"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: no console flash from the GUI
    }
    let mut child = cmd.spawn().map_err(|e| format!("could not start curl ({e}). curl is included with Windows 10/11"))?;
    child.stdin.take().unwrap().write_all(cfg.as_bytes()).map_err(|e| format!("curl: {e}"))?;
    let out = child.wait_with_output().map_err(|e| format!("curl: {e}"))?;
    let _ = std::fs::remove_file(&tmp);
    if !out.status.success() && out.stdout.is_empty() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("network error talking to the AI provider: {}", err.lines().next().unwrap_or("curl failed")));
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let (body, code) = text.rsplit_once('\n').ok_or("malformed reply from the AI provider")?;
    let status: u16 = code.trim().parse().map_err(|_| "bad HTTP status from curl")?;
    Ok(Resp { status, body: body.to_string() })
}

fn explain_status(p: Provider, r: &Resp) -> Option<String> {
    if (200..300).contains(&r.status) {
        return None;
    }
    let msg = serde_json::from_str::<Value>(&r.body)
        .ok()
        .and_then(|v| {
            v["error"]["message"].as_str().map(String::from).or_else(|| {
                v["error"].as_str().map(String::from)
            })
        })
        .unwrap_or_default();
    let base_msg = match r.status {
        401 | 403 => format!("{} refused the API key (HTTP {}). Check the key in Settings", p.display(), r.status),
        402 => format!("{} says this model needs payment or credits (HTTP 402). Don never falls back to a paid model - pick a free one or top up at the provider", p.display()),
        404 => format!("{} does not know this model id (HTTP 404). Check the exact model string in Settings", p.display()),
        429 => format!("{} rate limit reached (HTTP 429). Wait a bit and try again", p.display()),
        s => format!("{} returned HTTP {s}", p.display()),
    };
    Some(if msg.is_empty() { base_msg } else { format!("{base_msg}: {msg}") })
}

/// One chat completion against the configured provider. `model` is used
/// exactly as written - no fallback, ever. Returns the assistant text.
pub fn chat(p: Provider, base_override: Option<&str>, model: &str, system: &str, user: &str) -> Result<String, String> {
    let key = load_key(p).ok_or_else(|| format!("no API key for {} - add it in Settings (stored locally only)", p.display()))?;
    let b = base_override.map(|s| s.trim_end_matches('/').to_string()).unwrap_or_else(|| base(p));
    if b.is_empty() {
        return Err("an OpenAI-compatible provider needs its endpoint URL in Settings".into());
    }
    let (url, headers, body) = match p {
        Provider::OpenRouter | Provider::OpenAiCompatible => {
            let mut headers: Vec<(&str, String)> = vec![("authorization", format!("Bearer {key}"))];
            if p == Provider::OpenRouter {
                headers.push(("x-title", "don static analyzer".to_string()));
                if let Ok(site) = std::env::var("DON_AI_SITE_URL") {
                    headers.push(("http-referer", site));
                }
            }
            let body = json!({
                "model": model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user}
                ]
            });
            (format!("{b}/chat/completions"), headers, body.to_string())
        }
        Provider::Anthropic => {
            let headers = vec![
                ("x-api-key", key.clone()),
                ("anthropic-version", "2023-06-01".to_string()),
            ];
            let body = json!({
                "model": model,
                "max_tokens": 2048,
                "system": system,
                "messages": [{"role": "user", "content": user}]
            });
            (format!("{b}/v1/messages"), headers, body.to_string())
        }
        Provider::Gemini => {
            let headers = vec![("x-goog-api-key", key.clone())];
            let body = json!({
                "system_instruction": {"parts": [{"text": system}]},
                "contents": [{"role": "user", "parts": [{"text": user}]}]
            });
            (format!("{b}/v1beta/models/{model}:generateContent"), headers, body.to_string())
        }
    };
    let header_refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let r = curl_post(&url, &header_refs, &body)?;
    if let Some(e) = explain_status(p, &r) {
        return Err(e);
    }
    let v: Value = serde_json::from_str(&r.body).map_err(|_| format!("{} returned non-JSON", p.display()))?;
    let text = match p {
        Provider::Anthropic => v["content"][0]["text"].as_str().map(String::from),
        Provider::Gemini => v["candidates"][0]["content"]["parts"][0]["text"].as_str().map(String::from),
        _ => v["choices"][0]["message"]["content"].as_str().map(String::from),
    };
    text.filter(|t| !t.trim().is_empty()).ok_or_else(|| format!("{} returned an empty reply", p.display()))
}

pub const SUMMARY_SYSTEM: &str = "You are helping a malware analyst read a STATIC analysis report. \
The file was never executed. Summarize what the static evidence shows in plain language: \
file type, packers or protectors, imports of interest, anomalies, and the verdict. \
State uncertainty where the evidence is thin. Never claim the file was run, never claim \
behavior that only dynamic analysis could show, and keep it under 200 words.";

/// Summarize a finished triage report. Returns the provider's text.
pub fn summarize(p: Provider, base_override: Option<&str>, model: &str, report_text: &str) -> Result<String, String> {
    chat(p, base_override, model, SUMMARY_SYSTEM, report_text)
}
