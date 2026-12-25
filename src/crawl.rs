//! Safe "deep web" layer.
//!
//! Rule one: crawl != execute. This module only performs passive HTTP GETs of
//! text resources, under a hard deny-list, a byte cap, a content sniffer that
//! refuses binaries/archives, and an opt-in flag for anything non-public.

use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use url::Url;

const UA: &str = "Sablegrit/0.9 (local OSINT research; passive read-only; no-exec)";
const MAX_BODY: usize = 2 * 1024 * 1024;
const MAX_TEXT: usize = 20_000;

/// Hosts that are known-bad, malware distribution, scam or illegal-by-policy.
const DENY_HOSTS: &[&str] = &[
    "thepiratebay.org",
    "1337x.to",
    "rarbg.to",
    "fitgirl-repacks.site",
    "cracked-games.org",
    "keygen.ninja",
    "nulled.to",
    "cracked.to",
    "doxbin.org",
    "doxbin.com",
    "breachforums.st",
];

/// Path / query fragments that signal payloads or illegal content.
const DENY_FRAGMENTS: &[&str] = &[
    "csam",
    "childlover",
    "lolicon",
    "shotacon",
    "bestiality",
    "ransomware",
    "keylogger",
    "stealer.exe",
    "free-crack",
    "warez",
    "/.git/config",
    "/.env",
];

/// Extensions we never pull as a crawl target.
const DENY_EXT: &[&str] = &[
    "exe", "dll", "scr", "msi", "bat", "cmd", "ps1", "vbs", "js", "jar", "apk", "dmg", "pkg",
    "zip", "rar", "7z", "tar", "gz", "bz2", "xz", "iso", "img", "bin", "pdf", "doc", "docx",
    "xls", "xlsx", "ppt", "pptx",
];

#[derive(Debug, Clone)]
pub struct CrawlConfig {
    pub max_pages: usize,
    pub max_depth: usize,
    pub timeout_secs: u64,
    pub allow_private: bool,
    pub delay_ms: u64,
    pub proxy: Option<String>,
}

impl Default for CrawlConfig {
    fn default() -> Self {
        Self {
            max_pages: 8,
            max_depth: 1,
            timeout_secs: 15,
            allow_private: false,
            delay_ms: 300,
            proxy: None,
        }
    }
}

/// Validate and normalize a URL. Returns a hard error for anything that is not
/// a plain public http(s) resource.
pub fn check_url(raw: &str, allow_private: bool) -> Result<Url> {
    let trimmed = raw.trim();
    if trimmed.len() > 2048 {
        return Err(anyhow!("url too long"));
    }
    if trimmed.starts_with("//") {
        return Err(anyhow!("scheme-relative url rejected"));
    }
    let url = Url::parse(trimmed)?;
    match url.scheme() {
        "http" | "https" => {}
        other => return Err(anyhow!("scheme `{other}` rejected")),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(anyhow!("credentials in url rejected"));
    }
    if let Some(port) = url.port() {
        if !matches!(port, 80 | 443 | 8080 | 8443) {
            return Err(anyhow!("non-web port {port} rejected"));
        }
    }
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("url without host"))?
        .to_ascii_lowercase();

    if DENY_HOSTS.iter().any(|h| host == *h || host.ends_with(&format!(".{h}"))) {
        return Err(anyhow!("host on deny-list"));
    }
    let path = url.path().to_ascii_lowercase();
    let query = url.query().unwrap_or("").to_ascii_lowercase();
    for frag in DENY_FRAGMENTS {
        if path.contains(frag) || query.contains(frag) {
            return Err(anyhow!("path flagged by policy: {frag}"));
        }
    }
    if let Some(ext) = path.rsplit('.').next() {
        let ext = ext.trim_end_matches('/');
        if DENY_EXT.contains(&ext) {
            return Err(anyhow!("binary/archived extension `.{ext}` refused"));
        }
    }

    if !allow_private {
        if host == "localhost" || host.ends_with(".local") || host.ends_with(".internal") {
            return Err(anyhow!("private hostname refused"));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !is_public(ip) {
                return Err(anyhow!("private/link-local ip refused"));
            }
        }
    }
    Ok(url)
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                return false;
            }
            let seg = v6.segments()[0];
            if (seg & 0xfe00) == 0xfc00 || (seg & 0xffc0) == 0xfe80 {
                return false;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            true
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (64..128).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)))
}

/// Sniff a payload for executable/archival magic. Returns the offending kind.
pub fn sniff_binary(bytes: &[u8]) -> Option<&'static str> {
    let b = bytes;
    let starts = |sig: &[u8]| b.len() >= sig.len() && &b[..sig.len()] == sig;
    if starts(b"MZ") {
        return Some("PE/DOS executable");
    }
    if starts(b"\x7fELF") {
        return Some("ELF executable");
    }
    if starts(&[0xca, 0xfe, 0xba, 0xbe]) || starts(&[0xcf, 0xfa, 0xed, 0xfe]) {
        return Some("Mach-O executable");
    }
    if starts(b"PK\x03\x04") {
        return Some("ZIP archive");
    }
    if starts(b"Rar!") {
        return Some("RAR archive");
    }
    if starts(b"7z\xbc\xaf") {
        return Some("7z archive");
    }
    if starts(&[0x1f, 0x8b]) {
        return Some("gzip payload");
    }
    if starts(b"BZh") {
        return Some("bzip2 payload");
    }
    if starts(&[0xfd, b'7', b'z', b'X', b'Z']) {
        return Some("xz payload");
    }
    if starts(b"%PDF") {
        return Some("PDF document");
    }
    if starts(&[0xd0, 0xcf, 0x11, 0xe0]) {
        return Some("OLE document");
    }
    None
}

pub struct Fetcher {
    client: reqwest::blocking::Client,
}

impl Fetcher {
    pub fn new(cfg: &CrawlConfig) -> Result<Self> {
        let mut builder = reqwest::blocking::Client::builder()
            .user_agent(UA)
            .timeout(Duration::from_secs(cfg.timeout_secs))
            .redirect(reqwest::redirect::Policy::limited(4))
            .danger_accept_invalid_certs(false);
        if let Some(proxy) = &cfg.proxy {
            builder = builder.proxy(reqwest::Proxy::all(proxy)?);
        }
        Ok(Self {
            client: builder.build()?,
        })
    }

    pub fn get(&self, url: &Url) -> Result<Fetched> {
        let resp = self.client.get(url.clone()).send()?;
        let status = resp.status().as_u16();
        let final_url = resp.url().clone();
        let ctype = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        if status >= 300 && status < 400 {
            return Ok(Fetched {
                status,
                final_url,
                content_type: ctype,
                body: Vec::new(),
            });
        }
        if !is_textual(&ctype) {
            return Err(anyhow!("non-text content-type `{ctype}` refused"));
        }
        let mut body = Vec::new();
        resp.take(MAX_BODY as u64).read_to_end(&mut body)?;
        if let Some(kind) = sniff_binary(&body) {
            return Err(anyhow!("payload looks like {kind}; refused"));
        }
        Ok(Fetched {
            status,
            final_url,
            content_type: ctype,
            body,
        })
    }

    pub fn get_json(&self, url: &Url) -> Result<Value> {
        let f = self.get(url)?;
        Ok(serde_json::from_slice(&f.body)?)
    }
}

pub struct Fetched {
    pub status: u16,
    pub final_url: Url,
    pub content_type: String,
    pub body: Vec<u8>,
}

fn is_textual(ctype: &str) -> bool {
    ctype.starts_with("text/")
        || ctype.contains("application/xhtml")
        || ctype.contains("application/xml")
        || ctype.contains("application/json")
        || ctype.contains("application/ld+json")
}

pub struct Page {
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub content_type: String,
    pub title: String,
    pub text: String,
    pub links: Vec<String>,
}

/// Crawl a site breadth-first, same-origin only, respecting robots.txt.
pub fn crawl(seed: &str, cfg: &CrawlConfig) -> Result<Value> {
    let seed_url = check_url(seed, cfg.allow_private)?;
    let origin = origin_of(&seed_url);
    let fetcher = Fetcher::new(cfg)?;
    let robots = fetch_robots(&fetcher, &seed_url).unwrap_or_default();

    let mut seen: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(Url, usize)> = VecDeque::new();
    queue.push_back((seed_url.clone(), 0));
    seen.insert(normalize_key(&seed_url));

    let mut pages: Vec<Page> = Vec::new();
    let mut blocked: Vec<Value> = Vec::new();

    while let Some((url, depth)) = queue.pop_front() {
        if pages.len() >= cfg.max_pages {
            break;
        }
        if !robots.allows(&url) {
            blocked.push(json!({"url": url.as_str(), "reason": "robots.txt disallow"}));
            continue;
        }
        match fetcher.get(&url) {
            Ok(f) => {
                if f.status >= 400 {
                    blocked.push(json!({"url": url.as_str(), "reason": format!("http {}", f.status)}));
                    continue;
                }
                let ex = extract_html(&f.body, &f.final_url);
                if depth < cfg.max_depth {
                    for link in &ex.links {
                        let Ok(lu) = Url::parse(link) else { continue };
                        if origin_of(&lu) != origin {
                            continue;
                        }
                        let key = normalize_key(&lu);
                        if seen.insert(key) {
                            queue.push_back((lu, depth + 1));
                        }
                    }
                }
                pages.push(Page {
                    url: url.to_string(),
                    final_url: f.final_url.to_string(),
                    status: f.status,
                    content_type: f.content_type,
                    title: ex.title,
                    text: ex.text,
                    links: ex.links,
                });
                if cfg.delay_ms > 0 && pages.len() < cfg.max_pages {
                    std::thread::sleep(Duration::from_millis(cfg.delay_ms));
                }
            }
            Err(e) => blocked.push(json!({"url": url.as_str(), "reason": e.to_string()})),
        }
    }

    Ok(json!({
        "seed": seed_url.as_str(),
        "origin": origin,
        "policy": {
            "max_pages": cfg.max_pages,
            "max_depth": cfg.max_depth,
            "allow_private": cfg.allow_private,
            "execution": "none",
            "robots": !robots.rules.is_empty(),
        },
        "pages": pages.iter().map(|p| json!({
            "url": p.url,
            "final_url": p.final_url,
            "status": p.status,
            "content_type": p.content_type,
            "title": p.title,
            "text": p.text,
            "links": p.links,
        })).collect::<Vec<_>>(),
        "blocked": blocked,
    }))
}

fn origin_of(u: &Url) -> String {
    format!(
        "{}://{}{}",
        u.scheme(),
        u.host_str().unwrap_or_default(),
        u.port().map(|p| format!(":{p}")).unwrap_or_default()
    )
}

fn normalize_key(u: &Url) -> String {
    let mut s = u.clone();
    s.set_fragment(None);
    let mut out = s.to_string();
    while out.ends_with('/') && out.len() > 8 {
        out.pop();
    }
    out
}

#[derive(Default)]
pub(crate) struct Robots {
    rules: Vec<(String, bool)>,
}

impl Robots {
    pub(crate) fn allows(&self, url: &Url) -> bool {
        if self.rules.is_empty() {
            return true;
        }
        let path = url.path();
        let mut best: Option<(usize, bool)> = None;
        for (rule, allow) in &self.rules {
            if rule == "/" || path.starts_with(rule.as_str()) {
                let len = rule.len();
                if best.map(|(l, _)| len > l).unwrap_or(true) {
                    best = Some((len, *allow));
                }
            }
        }
        best.map(|(_, allow)| allow).unwrap_or(true)
    }
}

pub(crate) fn fetch_robots(fetcher: &Fetcher, seed: &Url) -> Result<Robots> {
    let mut u = seed.clone();
    u.set_path("/robots.txt");
    u.set_query(None);
    u.set_fragment(None);
    let fetched = fetcher.get(&u)?;
    let body = String::from_utf8_lossy(&fetched.body);
    let mut rules = Vec::new();
    let mut in_star = false;
    for line in body.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("user-agent:") {
            in_star = rest.trim() == "*" || rest.trim() == "sablegrit";
            continue;
        }
        if !in_star {
            continue;
        }
        if let Some(rest) = line.get(9..) {
            if lower.starts_with("disallow:") {
                let p = rest.trim();
                if !p.is_empty() {
                    rules.push((p.to_string(), false));
                }
            } else if lower.starts_with("allow:") {
                let p = rest.trim();
                if !p.is_empty() {
                    rules.push((p.to_string(), true));
                }
            }
        }
    }
    Ok(Robots { rules })
}

struct Extracted {
    title: String,
    text: String,
    links: Vec<String>,
}

/// Minimal, allocation-cheap HTML reader: no DOM, no JS, no execution.
fn extract_html(bytes: &[u8], base: &Url) -> Extracted {
    let raw = String::from_utf8_lossy(bytes);
    let title = extract_between(&raw, "<title", "</title>")
        .map(|s| clean(&s))
        .unwrap_or_default();

    let mut links = Vec::new();
    let mut seen = HashSet::new();
    let lower = raw.to_ascii_lowercase();
    let mut idx = 0usize;
    while let Some(pos) = lower[idx..].find("href=") {
        let at = idx + pos + 5;
        let rest = &raw[at..];
        let Some(end) = find_attr_end(rest) else { break };
        let mut href = rest[..end].trim().to_string();
        if (href.starts_with('"') && href.ends_with('"'))
            || (href.starts_with('\'') && href.ends_with('\''))
        {
            href = href[1..href.len() - 1].to_string();
        }
        idx = at + end + 1;
        if href.is_empty() || href.starts_with('#') || href.starts_with("javascript:") {
            continue;
        }
        let Ok(abs) = base.join(&href) else { continue };
        if !matches!(abs.scheme(), "http" | "https") {
            continue;
        }
        let s = abs.to_string();
        if seen.insert(s.clone()) {
            links.push(s);
        }
        if links.len() > 500 {
            break;
        }
    }

    let text = strip_tags(&raw);
    Extracted {
        title,
        text: text.chars().take(MAX_TEXT).collect(),
        links,
    }
}

fn find_attr_end(s: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (i, c) in s.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '>' || c.is_whitespace() => return Some(i),
            None => {}
        }
    }
    None
}

fn extract_between(s: &str, open: &str, close: &str) -> Option<String> {
    let lower = s.to_ascii_lowercase();
    let start = lower.find(open)?;
    let after_open = s[start..].find('>')? + start + 1;
    let end = lower[after_open..].find(close)? + after_open;
    Some(s[after_open..end].to_string())
}

pub fn strip_tags(s: &str) -> String {
    // Byte-level scan: HTML tags are ASCII, so dropping tag bytes can never
    // split a UTF-8 sequence in the visible text.
    let bytes = s.as_bytes();
    let lower = s.to_ascii_lowercase();
    let lb = lower.as_bytes();
    let at = |i: usize, needle: &[u8]| lb.get(i..).map(|r| r.starts_with(needle)).unwrap_or(false);
    let mut out: Vec<u8> = Vec::with_capacity(s.len() / 2);
    let mut in_tag = false;
    let mut skip = 0u8;
    let mut i = 0usize;
    while i < bytes.len() {
        if !in_tag && skip == 0 {
            if at(i, b"<script") {
                skip = 1;
            } else if at(i, b"<style") {
                skip = 2;
            } else if at(i, b"<!--") {
                skip = 3;
            }
        }
        if skip == 1 && at(i, b"</script") {
            skip = 0;
        } else if skip == 2 && at(i, b"</style") {
            skip = 0;
        } else if skip == 3 && at(i, b"-->") {
            skip = 0;
        }
        let c = bytes[i];
        if c == b'<' {
            in_tag = true;
        } else if c == b'>' {
            in_tag = false;
        } else if !in_tag && skip == 0 {
            out.push(c);
        }
        if in_tag && c == b'>' {
            out.push(b' ');
        }
        i += 1;
    }
    clean(&String::from_utf8_lossy(&out))
}

fn clean(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut space = false;
    for c in s.chars() {
        if c.is_whitespace() {
            if !space && !out.is_empty() {
                out.push(' ');
            }
            space = true;
        } else {
            if c != '<' && c != '>' {
                out.push(c);
            }
            space = false;
        }
    }
    out.trim().to_string()
}

/// Wayback availability for a URL: archived snapshots from the public CDX API.
pub fn wayback(url: &str, limit: usize) -> Result<Value> {
    let u = check_url(url, false)?;
    let fetcher = Fetcher::new(&CrawlConfig::default())?;
    let cdx = format!(
        "http://web.archive.org/cdx/search/cdx?url={}&output=json&limit={}&fl=timestamp,original,statuscode,mimetype&collapse=timestamp:8",
        urlencoding(u.as_str()),
        limit.max(1).min(200)
    );
    let cdx_url = Url::parse(&cdx)?;
    let raw = fetcher.get_json(&cdx_url).unwrap_or_else(|_| json!([]));
    let mut out = Vec::new();
    if let Some(rows) = raw.as_array() {
        for row in rows.iter().skip(1) {
            if let Some(cells) = row.as_array() {
                let ts = cells.first().and_then(|v| v.as_str()).unwrap_or("");
                let original = cells.get(1).and_then(|v| v.as_str()).unwrap_or("");
                let status = cells.get(2).and_then(|v| v.as_str()).unwrap_or("");
                let mime = cells.get(3).and_then(|v| v.as_str()).unwrap_or("");
                out.push(json!({
                    "timestamp": ts,
                    "original": original,
                    "status": status,
                    "mimetype": mime,
                    "snapshot": format!("https://web.archive.org/web/{ts}/{original}"),
                }));
            }
        }
    }
    Ok(json!({
        "url": u.as_str(),
        "snapshots": out,
        "source": "web.archive.org/cdx",
    }))
}

pub fn urlencoding(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
