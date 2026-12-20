//! Adapter plugins: small, read-only enrichers with a common shape.
//!
//! Every plugin is passive by construction (GET only, no login, no brute force)
//! and returns the same envelope: `{plugin, target, ok, result|error}`. Anything
//! needing a key says so instead of failing silently.

use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::ToSocketAddrs;
use std::path::Path;
use std::time::Duration;

const UA: &str = "Sablegrit/0.8 (local OSINT research; passive read-only; no-exec)";

pub trait Plugin {
    fn name(&self) -> &'static str;
    fn about(&self) -> &'static str;
    /// What the plugin expects: `domain`, `username`, `email`, `handle`, `query`.
    fn target(&self) -> &'static str;
    /// Env var required to actually do work, if any.
    fn key(&self) -> Option<&'static str> {
        None
    }
    fn run(&self, target: &str) -> Result<Value>;
}

pub fn registry() -> Vec<Box<dyn Plugin>> {
    vec![
        Box::new(CrtSh),
        Box::new(Dns),
        Box::new(GitHub),
        Box::new(Hibp),
        Box::new(Dorks),
        Box::new(Wmn),
    ]
}

/// Declarative read-only plugin loaded from JSON files (never from code):
/// `{ "name", "about", "target", "url": "https://host/path/{target}",
///    "headers": {"Accept": "application/json"}, "key_env": "ENV_VAR",
///    "key_header": "Authorization", "key_prefix": "Bearer ", "extract": "a.b" }`.
/// Only HTTPS GET is allowed; target is percent-encoded into `{target}`.
#[derive(Debug, Clone)]
pub struct FilePlugin {
    pub name: String,
    pub about: String,
    pub target: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub key_env: Option<String>,
    pub key_header: String,
    pub key_prefix: String,
    pub extract: Option<String>,
    pub source: String,
}

fn plugin_dirs() -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(d) = std::env::var("SABLEGRIT_PLUGINS_DIR") {
        if !d.trim().is_empty() {
            dirs.push(std::path::PathBuf::from(d));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("plugins"));
    }
    if let Ok(app) = std::env::var("APPDATA") {
        dirs.push(std::path::PathBuf::from(app).join("sablegrit").join("plugins"));
    } else if let Ok(home) = std::env::var("HOME") {
        dirs.push(std::path::PathBuf::from(home).join(".config").join("sablegrit").join("plugins"));
    }
    dirs
}

fn valid_plugin_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 40
        && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn parse_file_plugin(v: &Value, source: &str) -> Result<FilePlugin> {
    let name = v["name"].as_str().unwrap_or("").trim().to_ascii_lowercase();
    if !valid_plugin_name(&name) {
        return Err(anyhow!("invalid plugin name `{name}` (allowed: a-z 0-9 _ -, max 40)"));
    }
    let url = v["url"].as_str().unwrap_or("").trim().to_string();
    if !url.starts_with("https://") {
        return Err(anyhow!("plugin `{name}`: url must use https:// (GET only)"));
    }
    if !url.contains("{target}") {
        return Err(anyhow!("plugin `{name}`: url must contain {{target}} placeholder"));
    }
    let target = v["target"].as_str().unwrap_or("any").trim().to_string();
    let about = v["about"].as_str().unwrap_or("declarative read-only plugin").trim().to_string();
    let mut headers = Vec::new();
    if let Some(obj) = v["headers"].as_object() {
        for (k, val) in obj.iter().take(12) {
            let kl = k.to_ascii_lowercase();
            if matches!(kl.as_str(), "host" | "content-length" | "connection" | "transfer-encoding" | "cookie") {
                continue;
            }
            if let Some(s) = val.as_str() {
                if !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                    continue;
                }
                headers.push((k.clone(), s.to_string()));
            }
        }
    }
    let key_env = v["key_env"].as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let key_header = v["key_header"].as_str().unwrap_or("Authorization").trim().to_string();
    let key_prefix = v["key_prefix"].as_str().unwrap_or("Bearer ").to_string();
    let extract = v["extract"].as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    Ok(FilePlugin {
        name,
        about,
        target,
        url,
        headers,
        key_env,
        key_header,
        key_prefix,
        extract,
        source: source.to_string(),
    })
}

/// Discover and validate declarative JSON plugins from configured directories.
pub fn file_plugins() -> Vec<FilePlugin> {
    let mut out: Vec<FilePlugin> = Vec::new();
    let mut seen: BTreeSet<String> = registry().iter().map(|p| p.name().to_string()).collect();
    for dir in plugin_dirs() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        let mut paths: Vec<std::path::PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
        paths.sort();
        for path in paths {
            if path.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&text) else { continue };
            let Ok(p) = parse_file_plugin(&v, &path.display().to_string()) else { continue };
            if seen.insert(p.name.clone()) {
                out.push(p);
            }
        }
    }
    out
}

fn pct_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        let c = *b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') {
            out.push(c);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn json_pointer_path<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = v;
    for part in path.split('.') {
        if part.is_empty() {
            continue;
        }
        cur = match cur {
            Value::Object(m) => m.get(part)?,
            Value::Array(a) => a.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

fn run_file_plugin(p: &FilePlugin, target: &str) -> Result<Value> {
    if target.contains(['\r', '\n', '\0']) {
        return Err(anyhow!("target contains control characters"));
    }
    let mut headers: Vec<(&str, &str)> = Vec::new();
    for (k, v) in &p.headers {
        headers.push((k.as_str(), v.as_str()));
    }
    let key_val;
    if let Some(envk) = &p.key_env {
        let secret = std::env::var(envk).map_err(|_| anyhow!("plugin `{}` needs env {}", p.name, envk))?;
        key_val = format!("{}{}", p.key_prefix, secret);
        headers.push((p.key_header.as_str(), key_val.as_str()));
    }
    let url = p.url.replace("{target}", &pct_encode(target));
    let (status, body) = get_text(&url, &headers)?;
    let truncated: String = body.chars().take(200_000).collect();
    let parsed = serde_json::from_str::<Value>(&truncated).ok();
    let mut result = json!({ "status": status, "source": "file" });
    if let Some(v) = parsed {
        if let Some(path) = &p.extract {
            result["extract"] = json_pointer_path(&v, path).cloned().unwrap_or(Value::Null);
            result["extract_path"] = json!(path);
        }
        result["json"] = v;
    } else {
        result["text"] = json!(truncated.chars().take(4000).collect::<String>());
    }
    Ok(result)
}

/// Validate one declarative plugin file, or every plugin file in configured dirs.
pub fn check(file: Option<&Path>) -> Result<Value> {
    let mut items: Vec<Value> = Vec::new();
    let mut all_ok = true;
    if let Some(p) = file {
        match std::fs::read_to_string(p)
            .map_err(anyhow::Error::from)
            .and_then(|t| serde_json::from_str::<Value>(&t).map_err(anyhow::Error::from))
            .and_then(|v| parse_file_plugin(&v, &p.display().to_string()))
        {
            Ok(fp) => items.push(json!({"file": p.display().to_string(), "name": fp.name, "valid": true})),
            Err(e) => {
                all_ok = false;
                items.push(json!({"file": p.display().to_string(), "valid": false, "error": format!("{e:#}")}));
            }
        }
    } else {
        for b in registry() {
            items.push(json!({"name": b.name(), "source": "builtin", "valid": true, "key": b.key()}));
        }
        for dir in plugin_dirs() {
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            for e in rd.filter_map(|e| e.ok()) {
                let p = e.path();
                if p.extension().and_then(|x| x.to_str()) != Some("json") {
                    continue;
                }
                let res = std::fs::read_to_string(&p)
                    .map_err(anyhow::Error::from)
                    .and_then(|t| serde_json::from_str::<Value>(&t).map_err(anyhow::Error::from))
                    .and_then(|v| parse_file_plugin(&v, &p.display().to_string()));
                match res {
                    Ok(fp) => items.push(json!({"file": p.display().to_string(), "name": fp.name, "source": "file", "valid": true})),
                    Err(err) => {
                        all_ok = false;
                        items.push(json!({"file": p.display().to_string(), "source": "file", "valid": false, "error": format!("{err:#}")}));
                    }
                }
            }
        }
    }
    Ok(json!({"ok": all_ok, "count": items.len(), "invalid": items.iter().filter(|i| i["valid"] == false).count(), "plugins": items}))
}

pub fn list() -> Value {
    let mut items: Vec<Value> = registry()
        .iter()
        .map(|p| {
            json!({
                "name": p.name(),
                "about": p.about(),
                "target": p.target(),
                "key": p.key(),
                "ready": p.key().map(|k| std::env::var(k).is_ok()).unwrap_or(true),
                "source": "builtin",
            })
        })
        .collect();
    for p in file_plugins() {
        items.push(json!({
            "name": p.name,
            "about": p.about,
            "target": p.target,
            "key": p.key_env,
            "ready": p.key_env.as_ref().map(|k| std::env::var(k).is_ok()).unwrap_or(true),
            "source": "file",
            "file": p.source,
            "url": p.url,
        }));
    }
    json!({ "plugins": items, "curl_only": true, "mutating": false })
}

pub fn run(name: &str, target: &str) -> Result<Value> {
    let target = target.trim();
    if target.is_empty() {
        return Err(anyhow!("empty target"));
    }
    let plugins = registry();
    if let Some(p) = plugins.iter().find(|p| p.name() == name) {
        return match p.run(target) {
            Ok(v) => Ok(json!({
                "plugin": p.name(),
                "target": target,
                "ok": true,
                "result": v,
            })),
            Err(e) => Ok(json!({
                "plugin": p.name(),
                "target": target,
                "ok": false,
                "error": format!("{e:#}"),
            })),
        };
    }
    if let Some(fp) = file_plugins().into_iter().find(|p| p.name == name) {
        return match run_file_plugin(&fp, target) {
            Ok(v) => Ok(json!({
                "plugin": fp.name,
                "target": target,
                "ok": true,
                "source": "file",
                "result": v,
            })),
            Err(e) => Ok(json!({
                "plugin": fp.name,
                "target": target,
                "ok": false,
                "source": "file",
                "error": format!("{e:#}"),
            })),
        };
    }
    let mut known: Vec<String> = plugins.iter().map(|p| p.name().to_string()).collect();
    known.extend(file_plugins().into_iter().map(|p| p.name));
    Err(anyhow!(
        "unknown plugin `{name}` (have: {})",
        known.join(", ")
    ))
}

fn client() -> Result<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .user_agent(UA)
        .timeout(Duration::from_secs(25))
        .redirect(reqwest::redirect::Policy::limited(4))
        .build()?)
}

fn get_text(url: &str, headers: &[(&str, &str)]) -> Result<(u16, String)> {
    let mut req = client()?.get(url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = req.send()?;
    let status = resp.status().as_u16();
    let body = resp.text().unwrap_or_default();
    Ok((status, body))
}

// ---------------------------------------------------------------------------
// crt.sh — certificate transparency subdomains
// ---------------------------------------------------------------------------

struct CrtSh;

impl Plugin for CrtSh {
    fn name(&self) -> &'static str {
        "crtsh"
    }
    fn about(&self) -> &'static str {
        "Certificate Transparency: every hostname ever seen on a certificate for the domain."
    }
    fn target(&self) -> &'static str {
        "domain"
    }
    fn run(&self, target: &str) -> Result<Value> {
        let domain = normalize_domain(target)?;
        let url = format!(
            "https://crt.sh/?q=%25.{}&output=json",
            crate::crawl::urlencoding(&domain)
        );
        let primary = get_text(&url, &[]).map_err(|e| anyhow!("crt.sh: {e}"));
        let (status, body) = match &primary {
            Ok((s, b)) if (200..300).contains(s) => (*s, b.clone()),
            _ => {
                if let Ok(v) = via_certspotter(&domain) {
                    return Ok(v);
                }
                let (s, b) = primary?;
                (s, b)
            }
        };
        if !(200..300).contains(&status) {
            return Err(anyhow!("crt.sh returned http {status}"));
        }
        let rows: Value = serde_json::from_str(&body).unwrap_or_else(|_| json!([]));
        let mut hosts: BTreeSet<String> = BTreeSet::new();
        let mut issuers: BTreeSet<String> = BTreeSet::new();
        let mut first_seen: Option<String> = None;
        for row in rows.as_array().cloned().unwrap_or_default() {
            if let Some(names) = row["name_value"].as_str() {
                for line in names.lines() {
                    let h = line.trim().trim_start_matches("*.").to_ascii_lowercase();
                    if h.ends_with(&domain) && h.len() <= 253 && !h.contains(' ') {
                        hosts.insert(h);
                    }
                }
            }
            if let Some(issuer) = row["issuer_name"].as_str() {
                let short = issuer
                    .split("O=")
                    .nth(1)
                    .map(|s| s.split(',').next().unwrap_or(s).trim().to_string())
                    .unwrap_or_else(|| issuer.chars().take(60).collect());
                issuers.insert(short);
            }
            if let Some(entry) = row["not_before"].as_str() {
                if first_seen.as_deref().map(|f| entry < f).unwrap_or(true) {
                    first_seen = Some(entry.to_string());
                }
            }
        }
        let list: Vec<String> = hosts.into_iter().collect();
        Ok(json!({
            "domain": domain,
            "via": "crt.sh",
            "count": list.len(),
            "hostnames": list.iter().take(400).cloned().collect::<Vec<_>>(),
            "apex_hosts": list.iter().filter(|h| **h == domain).count(),
            "issuers": issuers.into_iter().collect::<Vec<_>>(),
            "earliest_cert": first_seen,
            "truncated": list.len() > 400,
        }))
    }
}

fn via_certspotter(domain: &str) -> Result<Value> {
    let url = format!(
        "https://api.certspotter.com/v1/issuances?domain={}&include_subdomains=true&expand=dns_names",
        crate::crawl::urlencoding(domain)
    );
    let (status, body) = get_text(&url, &[("accept", "application/json")])?;
    if !(200..300).contains(&status) {
        return Err(anyhow!("certspotter http {status}"));
    }
    let rows: Value = serde_json::from_str(&body)?;
    let mut hosts: BTreeSet<String> = BTreeSet::new();
    let mut issuers: BTreeSet<String> = BTreeSet::new();
    let mut first_seen: Option<String> = None;
    for row in rows.as_array().cloned().unwrap_or_default() {
        for name in row["dns_names"].as_array().cloned().unwrap_or_default() {
            if let Some(h) = name.as_str() {
                let h = h.trim().trim_start_matches("*.").to_ascii_lowercase();
                if h.ends_with(domain) && !h.contains(' ') {
                    hosts.insert(h);
                }
            }
        }
        if let Some(issuer) = row["issuer"]["name"].as_str() {
            issuers.insert(issuer.chars().take(60).collect());
        }
        if let Some(t) = row["not_before"].as_str() {
            if first_seen.as_deref().map(|f| t < f).unwrap_or(true) {
                first_seen = Some(t.to_string());
            }
        }
    }
    let list: Vec<String> = hosts.into_iter().collect();
    Ok(json!({
        "domain": domain,
        "via": "certspotter (crt.sh unavailable)",
        "count": list.len(),
        "hostnames": list.iter().take(400).cloned().collect::<Vec<_>>(),
        "apex_hosts": list.iter().filter(|h| **h == domain).count(),
        "issuers": issuers.into_iter().collect::<Vec<_>>(),
        "earliest_cert": first_seen,
        "truncated": list.len() > 400,
    }))
}

// ---------------------------------------------------------------------------
// dns — forward resolution
// ---------------------------------------------------------------------------

struct Dns;

impl Plugin for Dns {
    fn name(&self) -> &'static str {
        "dns"
    }
    fn about(&self) -> &'static str {
        "Resolve A/AAAA via the system resolver; confirms a domain is live."
    }
    fn target(&self) -> &'static str {
        "domain"
    }
    fn run(&self, target: &str) -> Result<Value> {
        let host = normalize_domain(target)?;
        let addrs = (host.as_str(), 443u16)
            .to_socket_addrs()
            .map_err(|e| anyhow!("resolve failed: {e}"))?;
        let mut ips: BTreeSet<String> = BTreeSet::new();
        for a in addrs {
            ips.insert(a.ip().to_string());
        }
        let resolves = !ips.is_empty();
        Ok(json!({
            "domain": host,
            "ips": ips.into_iter().collect::<Vec<_>>(),
            "resolves": resolves,
        }))
    }
}

// ---------------------------------------------------------------------------
// github — public profile
// ---------------------------------------------------------------------------

struct GitHub;

impl Plugin for GitHub {
    fn name(&self) -> &'static str {
        "github"
    }
    fn about(&self) -> &'static str {
        "Public GitHub profile: real name, bio, company, location, linked site, account age."
    }
    fn target(&self) -> &'static str {
        "username"
    }
    fn run(&self, target: &str) -> Result<Value> {
        let user = target
            .trim()
            .trim_start_matches('@')
            .trim_start_matches("https://github.com/")
            .trim_matches('/');
        if user.is_empty() || user.contains('/') {
            return Err(anyhow!("expected a single github username"));
        }
        let url = format!("https://api.github.com/users/{}", crate::crawl::urlencoding(user));
        let token = std::env::var("SABLEGRIT_GITHUB_TOKEN").ok();
        let mut headers = vec![("accept", "application/vnd.github+json")];
        let bearer;
        if let Some(t) = &token {
            bearer = format!("Bearer {t}");
            headers.push(("authorization", bearer.as_str()));
        }
        let (status, body) = get_text(&url, &headers)?;
        if status == 404 {
            return Err(anyhow!("github user `{user}` not found"));
        }
        if !(200..300).contains(&status) {
            return Err(anyhow!("github api http {status}; token may be required"));
        }
        let v: Value = serde_json::from_str(&body)?;
        Ok(json!({
            "login": v["login"],
            "id": v["id"],
            "name": v["name"],
            "company": v["company"],
            "blog": v["blog"],
            "location": v["location"],
            "bio": v["bio"],
            "twitter": v["twitter_username"],
            "public_repos": v["public_repos"],
            "followers": v["followers"],
            "following": v["following"],
            "created_at": v["created_at"],
            "updated_at": v["updated_at"],
            "avatar": v["avatar_url"],
            "html_url": v["html_url"],
        }))
    }
}

// ---------------------------------------------------------------------------
// hibp — breach exposure (needs key)
// ---------------------------------------------------------------------------

struct Hibp;

impl Plugin for Hibp {
    fn name(&self) -> &'static str {
        "hibp"
    }
    fn about(&self) -> &'static str {
        "Have I Been Pwned: which breaches an account appears in (API key required)."
    }
    fn target(&self) -> &'static str {
        "email"
    }
    fn key(&self) -> Option<&'static str> {
        Some("SABLEGRIT_HIBP_KEY")
    }
    fn run(&self, target: &str) -> Result<Value> {
        let key = std::env::var("SABLEGRIT_HIBP_KEY")
            .map_err(|_| anyhow!("set SABLEGRIT_HIBP_KEY to enable this plugin"))?;
        if !target.contains('@') {
            return Err(anyhow!("expected an email address"));
        }
        let url = format!(
            "https://haveibeenpwned.com/api/v3/breachedaccount/{}?truncateResponse=false",
            crate::crawl::urlencoding(target)
        );
        let (status, body) = get_text(&url, &[("hibp-api-key", key.as_str())])?;
        if status == 404 {
            return Ok(json!({ "email": target, "breaches": [], "pwned": false }));
        }
        if !(200..300).contains(&status) {
            return Err(anyhow!("hibp http {status}"));
        }
        let v: Value = serde_json::from_str(&body)?;
        let breaches: Vec<Value> = v
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|b| {
                json!({
                    "name": b["Name"],
                    "title": b["Title"],
                    "domain": b["Domain"],
                    "date": b["BreachDate"],
                    "pwn_count": b["PwnCount"],
                    "data_classes": b["DataClasses"],
                    "verified": b["IsVerified"],
                })
            })
            .collect();
        Ok(json!({
            "email": target,
            "pwned": !breaches.is_empty(),
            "count": breaches.len(),
            "breaches": breaches,
        }))
    }
}

// ---------------------------------------------------------------------------
// dorks — search entry points, no scraping
// ---------------------------------------------------------------------------

struct Dorks;

impl Plugin for Dorks {
    fn name(&self) -> &'static str {
        "dorks"
    }
    fn about(&self) -> &'static str {
        "Ready-made search URLs (Google, Bing, Yandex, DDG, GitHub, Telegram) for one handle or email."
    }
    fn target(&self) -> &'static str {
        "query"
    }
    fn run(&self, target: &str) -> Result<Value> {
        let q = target.trim();
        if q.is_empty() {
            return Err(anyhow!("empty query"));
        }
        let enc = crate::crawl::urlencoding;
        let quoted = format!("\"{}\"", q.replace('"', ""));
        let dorks = vec![
            ("google_all", format!("https://www.google.com/search?q={}", enc(&quoted))),
            (
                "google_social",
                format!(
                    "https://www.google.com/search?q={}",
                    enc(&format!(
                        "{quoted} (site:vk.com OR site:ok.ru OR site:instagram.com OR site:x.com OR site:github.com)"
                    ))
                ),
            ),
            (
                "google_files",
                format!(
                    "https://www.google.com/search?q={}",
                    enc(&format!("{quoted} (filetype:pdf OR filetype:doc OR filetype:xlsx)"))
                ),
            ),
            (
                "google_pastes",
                format!(
                    "https://www.google.com/search?q={}",
                    enc(&format!("{quoted} (site:pastebin.com OR site:ghostbin.com OR site:rentry.co)"))
                ),
            ),
            ("bing", format!("https://www.bing.com/search?q={}", enc(&quoted))),
            ("yandex", format!("https://yandex.com/search/?text={}", enc(&quoted))),
            ("ddg", format!("https://duckduckgo.com/?q={}", enc(&quoted))),
            ("github", format!("https://github.com/search?q={}&type=code", enc(q))),
            ("telegram", format!("https://t.me/{}", enc(q.trim_start_matches('@')))),
            (
                "tgstat",
                format!("https://tgstat.com/search?q={}", enc(q.trim_start_matches('@'))),
            ),
            (
                "gitlab",
                format!("https://gitlab.com/search?search={}", enc(q)),
            ),
        ];
        Ok(json!({
            "query": q,
            "links": dorks.iter().map(|(label, url)| json!({"label": label, "url": url})).collect::<Vec<_>>(),
            "note": "open these in a browser; sablegrit does not scrape search engines",
        }))
    }
}

// ---------------------------------------------------------------------------
// wmn — WhatsMyName public presence
// ---------------------------------------------------------------------------

struct Wmn;

impl Plugin for Wmn {
    fn name(&self) -> &'static str {
        "wmn"
    }
    fn about(&self) -> &'static str {
        "WhatsMyName: public profile presence across 600+ sites (read-only, no login, no CAPTCHA bypass)."
    }
    fn target(&self) -> &'static str {
        "username"
    }
    fn run(&self, target: &str) -> Result<Value> {
        let limit = std::env::var("SABLEGRIT_WMN_LIMIT")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(120);
        crate::wmn::scan(target, limit, 12, 10, false)
    }
}

fn normalize_domain(target: &str) -> Result<String> {
    let mut s = target.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")) {
        s = rest.to_string();
    }
    s = s
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_string();
    if let Some((host, _port)) = s.split_once(':') {
        s = host.to_string();
    }
    if s.is_empty()
        || !s.contains('.')
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
    {
        return Err(anyhow!("expected a domain like example.com"));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarative_plugin_validation_and_loading() {
        assert!(parse_file_plugin(&json!({"name":"x","url":"http://insecure/{target}"}), "t").is_err());
        assert!(parse_file_plugin(&json!({"name":"x","url":"https://a.test/fixed"}), "t").is_err());
        assert!(parse_file_plugin(&json!({"name":"bad name!","url":"https://a.test/{target}"}), "t").is_err());
        let p = parse_file_plugin(
            &json!({
                "name": "ipinfo",
                "about": "ip lookup",
                "target": "ip",
                "url": "https://ipinfo.io/{target}/json",
                "headers": {"Accept": "application/json", "Host": "evil"},
                "extract": "org"
            }),
            "mem",
        )
        .unwrap();
        assert_eq!(p.name, "ipinfo");
        assert_eq!(p.headers.len(), 1, "Host header must be dropped");
        let dir = std::env::temp_dir().join(format!("sablegrit-plugins-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("demo.json"),
            r#"{"name":"demo_file_plugin","about":"demo","target":"any","url":"https://example.org/{target}","extract":"a.b"}"#,
        )
        .unwrap();
        std::env::set_var("SABLEGRIT_PLUGINS_DIR", &dir);
        let found = file_plugins();
        assert!(found.iter().any(|x| x.name == "demo_file_plugin" && x.extract.as_deref() == Some("a.b")));
        let l = list();
        assert!(l["plugins"].as_array().unwrap().iter().any(|x| x["name"] == "demo_file_plugin" && x["source"] == "file"));
        std::env::remove_var("SABLEGRIT_PLUGINS_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
