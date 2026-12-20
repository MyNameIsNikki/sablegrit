//! Keyless and env-keyed search connectors.
//!
//! Everything here is passive, unauthenticated public GET (except optional
//! official API keys supplied through environment variables). No login, no
//! CAPTCHA solving, no retries against bot checks.

use std::io::Read;
use std::time::Duration;

use anyhow::{anyhow, Result};
use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use serde_json::Value;

use crate::crawl::urlencoding;

/// Honest user agent for public APIs.
pub const API_UA: &str = "Sablegrit/0.8 (local OSINT research; passive read-only; +https://github.com/MyNameIsNikki/sablegrit)";
/// Browser-like UA for HTML search endpoints that reject unknown clients.
pub const BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36";

const MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ConnQuery<'a> {
    pub query: &'a str,
    pub kind: &'a str,
    pub selector_value: &'a str,
    pub domain: Option<&'a str>,
    pub since: Option<&'a str>,
    pub lang: Option<&'a str>,
    pub region: Option<&'a str>,
    pub limit: usize,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone)]
pub struct Hit {
    pub engine: String,
    pub query: String,
    /// 1-based rank inside this connector's response for this query.
    pub rank: usize,
    /// Resolvable URL (Wayback hits use the snapshot URL).
    pub url: String,
    /// Original URL when it differs from `url` (e.g. archived page).
    pub display_url: Option<String>,
    pub title: String,
    pub snippet: String,
    pub published: Option<String>,
    pub image: Option<String>,
    pub extra: Option<String>,
    pub engine_score: Option<f32>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ConnectorInfo {
    pub id: &'static str,
    pub label: String,
    /// web | meta | keyed | encyclopedia | community | code | social | archive | certs
    pub kind: &'static str,
    pub available: bool,
    pub note: String,
}

/// All connector ids, in display order.
pub const ALL_IDS: &[&str] = &[
    "duckduckgo",
    "searxng",
    "brave",
    "google_cse",
    "wikipedia",
    "hackernews",
    "github",
    "gitlab",
    "reddit",
    "bluesky",
    "mastodon",
    "keybase",
    "steam",
    "gravatar",
    "wayback",
    "crt",
    "rdap",
    "dns",
];

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn is_known(id: &str) -> bool {
    ALL_IDS.contains(&id)
}

pub fn known_ids() -> Vec<&'static str> {
    ALL_IDS.to_vec()
}

pub fn label(id: &str) -> String {
    match id {
        "duckduckgo" => "DuckDuckGo".into(),
        "searxng" => "SearXNG".into(),
        "brave" => "Brave Search".into(),
        "google_cse" => "Google CSE".into(),
        "wikipedia" => "Wikipedia".into(),
        "hackernews" => "Hacker News".into(),
        "github" => "GitHub".into(),
        "gitlab" => "GitLab".into(),
        "reddit" => "Reddit".into(),
        "bluesky" => "Bluesky".into(),
        "mastodon" => "Mastodon".into(),
        "keybase" => "Keybase".into(),
        "steam" => "Steam".into(),
        "gravatar" => "Gravatar".into(),
        "wayback" => "Wayback Machine".into(),
        "crt" => "crt.sh".into(),
        "rdap" => "RDAP".into(),
        "dns" => "DNS (DoH)".into(),
        other => other.to_string(),
    }
}
pub fn kind(id: &str) -> &'static str {
    match id {
        "duckduckgo" => "web",
        "searxng" => "meta",
        "brave" | "google_cse" => "keyed",
        "wikipedia" => "encyclopedia",
        "hackernews" | "reddit" => "community",
        "github" | "gitlab" => "code",
        "bluesky" | "mastodon" => "social",
        "keybase" => "identity",
        "steam" => "gaming",
        "gravatar" => "avatar",
        "wayback" => "archive",
        "crt" | "rdap" | "dns" => "infra",
        _ => "web",
    }
}

/// Whether a connector is usable right now (always-on, or its env key is set).
pub fn available(id: &str) -> bool {
    match id {
        "searxng" => env_nonempty("SEARXNG_URL").is_some(),
        "brave" => env_nonempty("BRAVE_API_KEY").is_some(),
        "google_cse" => env_nonempty("GOOGLE_CSE_KEY").is_some() && env_nonempty("GOOGLE_CSE_CX").is_some(),
        _ => is_known(id),
    }
}

pub fn availability_note(id: &str) -> String {
    match id {
        "searxng" if !available(id) => "skipped: SEARXNG_URL is not set".into(),
        "brave" if !available(id) => "skipped: BRAVE_API_KEY is not set".into(),
        "google_cse" if !available(id) => "skipped: GOOGLE_CSE_KEY / GOOGLE_CSE_CX not set".into(),
        _ => String::new(),
    }
}

pub fn available_ids() -> Vec<String> {
    ALL_IDS
        .iter()
        .filter(|id| available(id))
        .map(|id| id.to_string())
        .collect()
}

pub fn catalog() -> Vec<ConnectorInfo> {
    ALL_IDS
        .iter()
        .map(|id| {
            let note = match *id {
                "duckduckgo" => "keyless HTML endpoint; general web".into(),
                "searxng" => {
                    if available(id) {
                        format!("configured: {}", env_nonempty("SEARXNG_URL").unwrap_or_default())
                    } else {
                        "set SEARXNG_URL to your SearXNG base URL to enable".into()
                    }
                }
                "brave" => "set BRAVE_API_KEY to enable".into(),
                "google_cse" => "set GOOGLE_CSE_KEY and GOOGLE_CSE_CX to enable".into(),
                "wikipedia" => "keyless MediaWiki search API".into(),
                "hackernews" => "keyless Algolia HN search API".into(),
                "github" => "keyless GitHub user search (optional GITHUB_TOKEN for higher quota)".into(),
                "gitlab" => "keyless GitLab public user search API".into(),
                "reddit" => "keyless Reddit public search JSON (may rate-limit)".into(),
                "bluesky" => "keyless public AT Protocol actor search".into(),
                "mastodon" => "keyless mastodon.social account search".into(),
                "keybase" => "keyless Keybase public user lookup and proofs".into(),
                "steam" => "keyless Steam vanity URL public profile XML".into(),
                "gravatar" => "keyless Gravatar profile lookup by email SHA-256".into(),
                "wayback" => "keyless Wayback CDX index for domains/URLs".into(),
                "crt" => "keyless certificate transparency lookup for domains".into(),
                "rdap" => "keyless RDAP domain registration lookup".into(),
                "dns" => "keyless DNS-over-HTTPS MX/TXT records (Google resolver)".into(),
                _ => String::new(),
            };
            ConnectorInfo {
                id,
                label: label(id),
                kind: kind(id),
                available: available(id),
                note,
            }
        })
        .collect()
}

/// Whether a connector should be invoked for this planned query.
pub fn wants(id: &str, kind: &str, purpose: &str, dork: bool) -> bool {
    match id {
        "duckduckgo" | "searxng" | "brave" | "google_cse" => true,
        "wikipedia" => {
            !dork && kind == "text" && purpose == "free_text"
                || !dork && kind == "name" && matches!(purpose, "full_name" | "full_name_translit")
        }
        "hackernews" => {
            !dork
                && matches!(kind, "name" | "username" | "text")
                && matches!(
                    purpose,
                    "full_name" | "full_name_translit" | "exact_username" | "free_text" | "free_text_exact"
                )
        }
        "github" => {
            !dork
                && ((kind == "username" && purpose == "exact_username")
                    || (kind == "name" && matches!(purpose, "full_name" | "full_name_translit")))
        }
        "gitlab" => {
            !dork
                && ((kind == "username" && purpose == "exact_username")
                    || (kind == "name" && matches!(purpose, "full_name" | "full_name_translit")))
        }
        "keybase" => !dork && kind == "username" && purpose == "exact_username",
        "steam" => !dork && kind == "username" && purpose == "exact_username",
        "reddit" => {
            !dork
                && ((kind == "username" && purpose == "exact_username")
                    || (kind == "name" && matches!(purpose, "full_name" | "full_name_translit"))
                    || (kind == "text" && purpose == "free_text"))
        }
        "bluesky" | "mastodon" => {
            !dork
                && ((kind == "username" && purpose == "exact_username")
                    || (kind == "name" && matches!(purpose, "full_name" | "full_name_translit"))
                    || (kind == "text" && purpose == "free_text"))
        }
        "gravatar" => !dork && kind == "email" && purpose == "exact_email",
        "wayback" => {
            !dork && ((kind == "domain" && purpose == "domain") || (kind == "url" && purpose == "exact_url"))
        }
        "crt" | "rdap" | "dns" => !dork && kind == "domain" && purpose == "domain",
        _ => false,
    }
}

/// Build the blocking HTTP client used for one search run.
pub fn client(timeout_secs: u64, proxy: Option<&str>) -> Result<Client> {
    let mut b = Client::builder()
        .user_agent(API_UA)
        .connect_timeout(Duration::from_secs(timeout_secs.clamp(3, 10)))
        .timeout(Duration::from_secs(timeout_secs.clamp(3, 30)))
        .redirect(Policy::limited(6));
    if let Some(p) = proxy.map(str::trim).filter(|p| !p.is_empty()) {
        b = b.proxy(reqwest::Proxy::all(p).map_err(|e| anyhow!("invalid proxy `{p}`: {e}"))?);
    }
    b.build().map_err(|e| anyhow!("http client: {e}"))
}

fn raw_request(
    client: &Client,
    url: &str,
    timeout_secs: u64,
    headers: &[(&str, &str)],
    max_bytes: u64,
) -> Result<(u16, String)> {
    let mut rb = client
        .get(url)
        .timeout(Duration::from_secs(timeout_secs.clamp(3, 30)));
    for (k, v) in headers {
        rb = rb.header(*k, *v);
    }
    let resp = rb
        .send()
        .map_err(|e| anyhow!("request failed: {}", brief_err(&e.to_string())))?;
    let status = resp.status().as_u16();
    let mut buf = Vec::new();
    let mut limited = resp.take(max_bytes);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| anyhow!("read body: {}", brief_err(&e.to_string())))?;
    Ok((status, String::from_utf8_lossy(&buf).into_owned()))
}

fn brief_err(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    cap(cleaned.trim(), 200)
}

fn ok_body(status: u16, body: &str) -> Result<String> {
    if (200..300).contains(&status) {
        return Ok(body.to_string());
    }
    let snippet = cap(&strip_fragment(body), 180);
    if snippet.is_empty() {
        Err(anyhow!("http {status}"))
    } else {
        Err(anyhow!("http {status}: {snippet}"))
    }
}

fn fetch_text(
    client: &Client,
    url: &str,
    timeout_secs: u64,
    headers: &[(&str, &str)],
    max_bytes: u64,
) -> Result<String> {
    let (status, body) = raw_request(client, url, timeout_secs, headers, max_bytes)?;
    ok_body(status, &body)
}

fn fetch_json(
    client: &Client,
    url: &str,
    timeout_secs: u64,
    headers: &[(&str, &str)],
    max_bytes: u64,
) -> Result<Value> {
    let body = fetch_text(client, url, timeout_secs, headers, max_bytes)?;
    serde_json::from_str(&body).map_err(|e| anyhow!("invalid JSON: {e} ({})", cap(&body, 120)))
}

fn cap(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Decode common HTML entities (named + numeric).
pub fn html_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = s[i..].chars().next().unwrap();
        if ch != '&' {
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let rest = &s[i + 1..];
        let mut decoded: Option<(String, usize)> = None;
        if let Some(semi) = rest.find(';').filter(|p| *p > 0 && *p <= 12) {
            let entity = &rest[..semi];
            let consumed = semi + 2; // '&' + entity + ';'
            if let Some(hex) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X")) {
                if let Ok(v) = u32::from_str_radix(hex, 16) {
                    if let Some(c) = char::from_u32(v) {
                        decoded = Some((c.to_string(), consumed));
                    }
                }
            } else if let Some(dec) = entity.strip_prefix('#') {
                if let Ok(v) = dec.parse::<u32>() {
                    if let Some(c) = char::from_u32(v) {
                        decoded = Some((c.to_string(), consumed));
                    }
                }
            } else {
                let rep = match entity {
                    "amp" => Some("&"),
                    "lt" => Some("<"),
                    "gt" => Some(">"),
                    "quot" => Some("\""),
                    "apos" => Some("'"),
                    "nbsp" => Some(" "),
                    "ndash" => Some("–"),
                    "mdash" => Some("—"),
                    "laquo" => Some("«"),
                    "raquo" => Some("»"),
                    "hellip" => Some("…"),
                    "rsquo" => Some("’"),
                    "lsquo" => Some("‘"),
                    "ldquo" => Some("“"),
                    "rdquo" => Some("”"),
                    "copy" => Some("©"),
                    "reg" => Some("®"),
                    "trade" => Some("™"),
                    _ => None,
                };
                if let Some(r) = rep {
                    decoded = Some((r.to_string(), consumed));
                }
            }
        }
        if let Some((text, consumed)) = decoded {
            out.push_str(&text);
            i += consumed;
        } else {
            out.push('&');
            i += 1;
        }
    }
    out
}

/// Tags removed, entities decoded, whitespace collapsed.
pub fn strip_fragment(html: &str) -> String {
    let no_tags = crate::crawl::strip_tags(html);
    collapse_ws(&html_unescape(&no_tags))
}

fn attr_in_tag(tag: &str, name: &str) -> Option<String> {
    let key = format!("{name}=");
    let mut from = 0usize;
    while let Some(rel) = tag[from..].find(&key) {
        let at = from + rel;
        let boundary_ok = at == 0
            || tag[..at]
                .chars()
                .next_back()
                .map(|c| c.is_whitespace())
                .unwrap_or(true);
        from = at + key.len();
        if !boundary_ok {
            continue;
        }
        let rest = &tag[from..];
        let q = rest.chars().next()?;
        if q != '"' && q != '\'' {
            continue;
        }
        let tail = &rest[1..];
        let end = tail.find(q)?;
        return Some(tail[..end].to_string());
    }
    None
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let h = (b[i + 1] as char).to_digit(16);
            let l = (b[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (h, l) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_ddg_link(href: &str) -> Option<String> {
    let h = html_unescape(href);
    let absolute = if h.starts_with("//") {
        format!("https:{h}")
    } else {
        h
    };
    let u = url::Url::parse(&absolute).ok()?;
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    if host.ends_with("duckduckgo.com") {
        let query = u.query()?;
        for part in query.split('&') {
            if let Some(v) = part.strip_prefix("uddg=") {
                let target = percent_decode(v);
                if target.starts_with("http://") || target.starts_with("https://") {
                    return Some(target);
                }
            }
        }
        return None;
    }
    if absolute.starts_with("http://") || absolute.starts_with("https://") {
        Some(absolute)
    } else {
        None
    }
}

/// Parse DuckDuckGo HTML results (`html.duckduckgo.com/html/`).
pub fn parse_ddg(html: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let needle = "class=\"result__a\"";
    let mut pos = 0usize;
    let mut guard = 0usize;
    while pos < html.len() && guard < 200 {
        guard += 1;
        let Some(rel) = html[pos..].find(needle) else {
            break;
        };
        let idx = pos + rel;
        let tag_start = html[..idx].rfind("<a").unwrap_or(idx);
        let Some(tag_end_rel) = html[idx..].find('>') else {
            break;
        };
        let tag_end = idx + tag_end_rel;
        let tag = &html[tag_start..=tag_end];
        let href = attr_in_tag(tag, "href");
        let after_open = tag_end + 1;
        let close_rel = html[after_open..].find("</a>");
        let title_end = close_rel.map(|x| after_open + x).unwrap_or(html.len());
        let title_html = &html[after_open..title_end];
        let title = cap(&strip_fragment(title_html), 240);
        let after_anchor = close_rel
            .map(|_| title_end + 4)
            .unwrap_or(title_end)
            .min(html.len());
        let next_rel = html[after_anchor..].find(needle);
        let seg_end = next_rel
            .map(|x| after_anchor + x)
            .unwrap_or(html.len());
        let seg_end = seg_end.min(after_anchor + 4000);
        let segment = &html[after_anchor..seg_end];
        let mut snippet = String::new();
        if let Some(si) = segment.find("result__snippet") {
            let after_class = &segment[si..];
            if let Some(gt) = after_class.find('>') {
                let tail = &after_class[gt + 1..];
                let stop = tail
                    .find("</a>")
                    .or_else(|| tail.find("</div>"))
                    .or_else(|| tail.find("</td>"))
                    .unwrap_or(tail.len());
                snippet = cap(&strip_fragment(&tail[..stop]), 500);
            }
        }
        if let Some(href) = href {
            if let Some(url) = decode_ddg_link(&href) {
                let host = url::Url::parse(&url)
                    .ok()
                    .and_then(|u| u.host_str().map(|h| h.to_string()))
                    .unwrap_or_default();
                let before = &html[tag_start.saturating_sub(400)..tag_start];
                let block_head = before
                    .rfind("class=\"result")
                    .map(|bi| &before[bi..])
                    .unwrap_or("");
                let is_ad = block_head.contains("result--ad")
                    || tag.contains("result--ad")
                    || host.is_empty()
                    || host.ends_with("duckduckgo.com");
                if !is_ad && !title.is_empty() {
                    out.push((url, title, snippet));
                }
            }
        }
        let next_pos = after_anchor + next_rel.unwrap_or(html.len().saturating_sub(after_anchor));
        if next_pos <= idx {
            pos = idx + needle.len();
        } else {
            pos = next_pos;
        }
    }
    out
}

fn base_hit(id: &str, rq: &ConnQuery, rank: usize, url: &str, title: &str, snippet: &str) -> Hit {
    Hit {
        engine: id.to_string(),
        query: rq.query.to_string(),
        rank,
        url: url.to_string(),
        display_url: None,
        title: cap(&collapse_ws(&html_unescape(title)), 240),
        snippet: cap(&collapse_ws(&html_unescape(snippet)), 500),
        published: None,
        image: None,
        extra: None,
        engine_score: None,
    }
}

/// Run one connector for one planned query.
pub fn search(id: &str, client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    match id {
        "duckduckgo" => search_ddg(client, rq),
        "searxng" => search_searxng(client, rq),
        "brave" => search_brave(client, rq),
        "google_cse" => search_google_cse(client, rq),
        "wikipedia" => search_wikipedia(client, rq),
        "hackernews" => search_hackernews(client, rq),
        "github" => search_github(client, rq),
        "gitlab" => search_gitlab(client, rq),
        "reddit" => search_reddit(client, rq),
        "bluesky" => search_bluesky(client, rq),
        "mastodon" => search_mastodon(client, rq),
        "keybase" => search_keybase(client, rq),
        "steam" => search_steam(client, rq),
        "gravatar" => search_gravatar(client, rq),
        "wayback" => search_wayback(client, rq),
        "crt" => search_crt(client, rq),
        "rdap" => search_rdap(client, rq),
        "dns" => search_dns(client, rq),
        other => Err(anyhow!("unknown connector `{other}`")),
    }
}

fn search_ddg(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let mut url = format!(
        "https://html.duckduckgo.com/html/?q={}",
        urlencoding(rq.query)
    );
    if let Some(k) = rq.region.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
        url.push_str(&format!("&kl={}", urlencoding(k)));
    }
    let accept_lang = match rq.lang.as_deref().unwrap_or("").to_ascii_lowercase().as_str() {
        "ru" => "ru-RU,ru;q=0.9,en;q=0.6",
        _ => "en-US,en;q=0.9,ru;q=0.6",
    };
    let html = fetch_text(
        client,
        &url,
        rq.timeout_secs,
        &[
            ("User-Agent", BROWSER_UA),
            ("Accept-Language", accept_lang),
            ("Accept", "text/html,application/xhtml+xml"),
        ],
        MAX_RESPONSE_BYTES,
    )?;
    let parsed = parse_ddg(&html);
    if parsed.is_empty() {
        let lower = html.to_ascii_lowercase();
        if lower.contains("anomaly")
            || lower.contains("captcha")
            || lower.contains("bots use duckduckgo too")
            || lower.contains("challenge")
        {
            return Err(anyhow!("bot check shown (not bypassed)"));
        }
        return Ok(Vec::new());
    }
    Ok(parsed
        .into_iter()
        .take(rq.limit.max(1).min(30))
        .enumerate()
        .map(|(i, (url, title, snippet))| base_hit("duckduckgo", rq, i + 1, &url, &title, &snippet))
        .collect())
}

fn search_searxng(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let base = env_nonempty("SEARXNG_URL").ok_or_else(|| anyhow!("SEARXNG_URL is not set"))?;
    let base = base.trim_end_matches('/');
    let mut url = format!(
        "{base}/search?q={}&format=json",
        urlencoding(rq.query)
    );
    if let Some(l) = rq.lang.as_deref().map(str::trim).filter(|l| !l.is_empty()) {
        url.push_str(&format!("&language={}", urlencoding(l)));
    }
    let v = fetch_json(
        client,
        &url,
        rq.timeout_secs,
        &[("User-Agent", BROWSER_UA), ("Accept", "application/json")],
        MAX_RESPONSE_BYTES,
    )
    .map_err(|e| anyhow!("{e} (instance may disable the JSON API)"))?;
    let mut hits = Vec::new();
    if let Some(arr) = v["results"].as_array() {
        for item in arr.iter().take(rq.limit.max(1).min(30)) {
            let Some(link) = item["url"].as_str().filter(|u| u.starts_with("http")) else {
                continue;
            };
            let title = item["title"].as_str().unwrap_or("");
            let snippet = item["content"].as_str().unwrap_or("");
            let mut h = base_hit("searxng", rq, hits.len() + 1, link, title, snippet);
            h.published = item["publishedDate"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(|s| cap(s, 40));
            if let Some(e) = item["engine"].as_str().filter(|e| !e.is_empty()) {
                h.extra = Some(format!("via {}", e));
            }
            h.engine_score = item["score"].as_f64().map(|s| s as f32);
            hits.push(h);
        }
    }
    Ok(hits)
}

fn search_brave(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let key = env_nonempty("BRAVE_API_KEY").ok_or_else(|| anyhow!("BRAVE_API_KEY is not set"))?;
    let mut url = format!(
        "https://api.search.brave.com/res/v1/web/search?q={}&count={}",
        urlencoding(rq.query),
        rq.limit.clamp(1, 20)
    );
    if let Some(l) = rq.lang.as_deref().map(str::trim).filter(|l| l.len() == 2) {
        url.push_str(&format!("&search_lang={}", urlencoding(&l.to_ascii_lowercase())));
    }
    let v = fetch_json(
        client,
        &url,
        rq.timeout_secs + 5,
        &[
            ("Accept", "application/json"),
            ("X-Subscription-Token", &key),
        ],
        MAX_RESPONSE_BYTES,
    )?;
    let mut hits = Vec::new();
    if let Some(arr) = v["web"]["results"].as_array() {
        for item in arr {
            let Some(link) = item["url"].as_str().filter(|u| u.starts_with("http")) else {
                continue;
            };
            let title = item["title"].as_str().unwrap_or("");
            let snippet = item["description"].as_str().unwrap_or("");
            let mut h = base_hit("brave", rq, hits.len() + 1, link, title, snippet);
            h.published = item["page_age"]
                .as_str()
                .or_else(|| item["age"].as_str())
                .filter(|s| !s.is_empty() && s.chars().any(|c| c.is_ascii_digit()))
                .map(|s| cap(s, 40));
            h.image = item["thumbnail"]["src"].as_str().map(|s| s.to_string());
            hits.push(h);
        }
    }
    Ok(hits)
}

fn search_google_cse(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let key = env_nonempty("GOOGLE_CSE_KEY").ok_or_else(|| anyhow!("GOOGLE_CSE_KEY is not set"))?;
    let cx = env_nonempty("GOOGLE_CSE_CX").ok_or_else(|| anyhow!("GOOGLE_CSE_CX is not set"))?;
    let mut url = format!(
        "https://www.googleapis.com/customsearch/v1?key={}&cx={}&q={}&num={}",
        urlencoding(&key),
        urlencoding(&cx),
        urlencoding(rq.query),
        rq.limit.clamp(1, 10)
    );
    if let Some(l) = rq.lang.as_deref().map(str::trim).filter(|l| l.len() == 2) {
        url.push_str(&format!("&hl={}", urlencoding(&l.to_ascii_lowercase())));
    }
    let v = fetch_json(
        client,
        &url,
        rq.timeout_secs + 5,
        &[("Accept", "application/json")],
        MAX_RESPONSE_BYTES,
    )?;
    let mut hits = Vec::new();
    if let Some(arr) = v["items"].as_array() {
        for item in arr {
            let Some(link) = item["link"].as_str().filter(|u| u.starts_with("http")) else {
                continue;
            };
            let title = item["title"].as_str().unwrap_or("");
            let snippet = item["snippet"].as_str().unwrap_or("");
            let mut h = base_hit("google_cse", rq, hits.len() + 1, link, title, snippet);
            h.image = item["pagemap"]["cse_thumbnail"][0]["src"].as_str().map(|s| s.to_string());
            hits.push(h);
        }
    }
    Ok(hits)
}

fn has_cyrillic(s: &str) -> bool {
    s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
}

fn search_wikipedia(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let lang = match rq.lang.as_deref().unwrap_or("").to_ascii_lowercase().as_str() {
        "ru" => "ru".to_string(),
        "en" => "en".to_string(),
        _ => {
            if has_cyrillic(rq.query) {
                "ru".to_string()
            } else {
                "en".to_string()
            }
        }
    };
    let url = format!(
        "https://{lang}.wikipedia.org/w/api.php?action=query&list=search&srsearch={}&srlimit={}&format=json&utf8=1",
        urlencoding(rq.query),
        rq.limit.clamp(1, 10)
    );
    let v = fetch_json(
        client,
        &url,
        rq.timeout_secs,
        &[("Accept", "application/json")],
        MAX_RESPONSE_BYTES,
    )?;
    let mut hits = Vec::new();
    if let Some(arr) = v["query"]["search"].as_array() {
        for item in arr {
            let title = item["title"].as_str().unwrap_or("");
            if title.is_empty() {
                continue;
            }
            let snippet = strip_fragment(item["snippet"].as_str().unwrap_or(""));
            let page_url = format!(
                "https://{lang}.wikipedia.org/wiki/{}",
                urlencoding(&title.replace(' ', "_"))
            );
            let mut h = base_hit("wikipedia", rq, hits.len() + 1, &page_url, title, &snippet);
            h.extra = Some(format!("Wikipedia ({lang})"));
            if let Some(i) = item["index"].as_u64() {
                h.engine_score = Some(i as f32);
            }
            hits.push(h);
        }
    }
    Ok(hits)
}

fn year_start_unix(since: &str) -> Option<i64> {
    let year: i32 = since.trim().get(0..4)?.parse().ok()?;
    if !(1990..=2100).contains(&year) {
        return None;
    }
    // Civil date to days since 1970-01-01 (Howard Hinnant's algorithm).
    let y = if year >= 1000 { year } else { year };
    let m = 1i64;
    let d = 1i64;
    let y = y as i64 - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400)
}

fn search_hackernews(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let mut url = format!(
        "https://hn.algolia.com/api/v1/search?query={}&tags={}&hitsPerPage={}",
        urlencoding(rq.query),
        urlencoding("(story,comment)"),
        rq.limit.clamp(1, 20)
    );
    if let Some(ts) = rq.since.and_then(year_start_unix) {
        url.push_str(&format!("&numericFilters={}", urlencoding(&format!("created_at_i>{ts}"))));
    }
    let v = fetch_json(
        client,
        &url,
        rq.timeout_secs,
        &[("Accept", "application/json")],
        MAX_RESPONSE_BYTES,
    )?;
    let mut hits = Vec::new();
    if let Some(arr) = v["hits"].as_array() {
        for item in arr {
            let object_id = item["objectID"].as_str().unwrap_or("");
            let link = item["url"]
                .as_str()
                .filter(|u| u.starts_with("http"))
                .map(|u| u.to_string())
                .or_else(|| {
                    if object_id.is_empty() {
                        None
                    } else {
                        Some(format!("https://news.ycombinator.com/item?id={object_id}"))
                    }
                });
            let Some(link) = link else {
                continue;
            };
            let author = item["author"].as_str().unwrap_or("unknown");
            let title = item["title"]
                .as_str()
                .or_else(|| item["story_title"].as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("HN comment by {author}"));
            let body_html = item["comment_text"]
                .as_str()
                .or_else(|| item["story_text"].as_str())
                .unwrap_or("");
            let mut snippet = strip_fragment(body_html);
            if snippet.is_empty() {
                let pts = item["points"].as_u64().unwrap_or(0);
                snippet = format!("Hacker News · {pts} points · by {author}");
            }
            let mut h = base_hit("hackernews", rq, hits.len() + 1, &link, &title, &snippet);
            h.published = item["created_at"].as_str().map(|s| cap(s, 30));
            if let Some(pts) = item["points"].as_u64() {
                h.extra = Some(format!("HN {pts} points"));
            }
            hits.push(h);
        }
    }
    Ok(hits)
}

fn search_github(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let q = if rq.kind == "username" {
        rq.selector_value
    } else {
        rq.query
    };
    let url = format!(
        "https://api.github.com/search/users?q={}&per_page={}",
        urlencoding(q),
        rq.limit.clamp(1, 20)
    );
    let token = env_nonempty("GITHUB_TOKEN");
    let mut headers: Vec<(&str, &str)> = vec![
        ("Accept", "application/vnd.github+json"),
        ("X-GitHub-Api-Version", "2022-11-28"),
    ];
    let auth = token.as_ref().map(|t| format!("Bearer {t}"));
    if let Some(a) = auth.as_deref() {
        headers.push(("Authorization", a));
    }
    let v = fetch_json(client, &url, rq.timeout_secs, &headers, MAX_RESPONSE_BYTES)
        .map_err(|e| anyhow!("{e} (set GITHUB_TOKEN for a higher search quota)"))?;
    let mut hits = Vec::new();
    if let Some(arr) = v["items"].as_array() {
        for item in arr {
            let login = item["login"].as_str().unwrap_or("");
            let link = item["html_url"].as_str().unwrap_or("");
            if login.is_empty() || !link.starts_with("http") {
                continue;
            }
            let typ = item["type"].as_str().unwrap_or("User");
            let snippet = format!("GitHub {typ} · @{login}");
            let mut h = base_hit("github", rq, hits.len() + 1, link, login, &snippet);
            h.image = item["avatar_url"].as_str().map(|s| s.to_string());
            h.extra = Some(format!("GitHub {typ}"));
            h.engine_score = item["score"].as_f64().map(|s| s as f32);
            hits.push(h);
        }
    }
    Ok(hits)
}

fn search_bluesky(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let q = if rq.kind == "text" { rq.query } else { rq.query };
    let url = format!(
        "https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors?q={}&limit={}",
        urlencoding(q),
        rq.limit.clamp(1, 25)
    );
    let v = fetch_json(
        client,
        &url,
        rq.timeout_secs,
        &[("Accept", "application/json")],
        MAX_RESPONSE_BYTES,
    )?;
    let mut hits = Vec::new();
    if let Some(arr) = v["actors"].as_array() {
        for item in arr {
            let handle = item["handle"].as_str().unwrap_or("");
            if handle.is_empty() {
                continue;
            }
            let display = item["displayName"].as_str().unwrap_or("").trim();
            let title = if display.is_empty() { handle } else { display };
            let desc = item["description"].as_str().unwrap_or("").trim();
            let snippet = if desc.is_empty() {
                format!("Bluesky · @{handle}")
            } else {
                format!("@{handle} · {desc}")
            };
            let link = format!("https://bsky.app/profile/{handle}");
            let mut h = base_hit("bluesky", rq, hits.len() + 1, &link, title, &snippet);
            h.image = item["avatar"].as_str().map(|s| s.to_string());
            h.extra = Some(format!("Bluesky @{handle}"));
            hits.push(h);
        }
    }
    Ok(hits)
}

fn search_mastodon(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let url = format!(
        "https://mastodon.social/api/v2/search?q={}&type=accounts&limit={}&resolve=false",
        urlencoding(rq.query),
        rq.limit.clamp(1, 20)
    );
    let v = fetch_json(
        client,
        &url,
        rq.timeout_secs,
        &[("Accept", "application/json")],
        MAX_RESPONSE_BYTES,
    )?;
    let mut hits = Vec::new();
    if let Some(arr) = v["accounts"].as_array() {
        for item in arr {
            let acct = item["acct"].as_str().or_else(|| item["username"].as_str()).unwrap_or("");
            let link = item["url"]
                .as_str()
                .filter(|u| u.starts_with("http"))
                .map(|u| u.to_string())
                .unwrap_or_else(|| format!("https://mastodon.social/@{acct}"));
            if acct.is_empty() && link.is_empty() {
                continue;
            }
            let display = item["display_name"].as_str().unwrap_or("").trim();
            let title = if display.is_empty() { acct } else { display };
            let note = strip_fragment(item["note"].as_str().unwrap_or(""));
            let snippet = if note.is_empty() {
                format!("Mastodon · @{acct}")
            } else {
                format!("@{acct} · {note}")
            };
            let mut h = base_hit("mastodon", rq, hits.len() + 1, &link, title, &snippet);
            h.image = item["avatar"].as_str().map(|s| s.to_string());
            h.extra = Some(format!("Mastodon @{acct}"));
            hits.push(h);
        }
    }
    Ok(hits)
}

fn search_wayback(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let is_domain = rq.kind == "domain";
    let target = if is_domain {
        rq.domain.unwrap_or(rq.query)
    } else {
        rq.query
    };
    let mut url = format!(
        "https://web.archive.org/cdx/search/cdx?url={}&output=json&limit={}&fl=timestamp,original,statuscode,mimetype&filter=statuscode:200&collapse=urlkey",
        urlencoding(target),
        rq.limit.clamp(1, 20)
    );
    if is_domain {
        url.push_str("&matchType=domain");
    }
    if let Some(y) = rq.since.and_then(|s| s.trim().get(0..4)) {
        if y.chars().all(|c| c.is_ascii_digit()) {
            url.push_str(&format!("&from={}0101", y));
        }
    }
    let v = fetch_json(
        client,
        &url,
        rq.timeout_secs + 5,
        &[("Accept", "application/json")],
        MAX_RESPONSE_BYTES,
    )
    .map_err(|e| anyhow!("{e} (CDX may time out for very large domains)"))?;
    let mut hits = Vec::new();
    if let Some(rows) = v.as_array() {
        for row in rows.iter().skip(1) {
            let Some(cells) = row.as_array() else {
                continue;
            };
            let ts = cells.first().and_then(|v| v.as_str()).unwrap_or("");
            let original = cells.get(1).and_then(|v| v.as_str()).unwrap_or("");
            let mime = cells.get(3).and_then(|v| v.as_str()).unwrap_or("");
            if ts.len() < 8 || original.is_empty() {
                continue;
            }
            let snapshot = format!("https://web.archive.org/web/{ts}/{original}");
            let path = url::Url::parse(original)
                .ok()
                .map(|u| {
                    let p = u.path();
                    if p.is_empty() || p == "/" {
                        u.host_str().unwrap_or(original).to_string()
                    } else {
                        format!("{}{}", u.host_str().unwrap_or(""), p)
                    }
                })
                .unwrap_or_else(|| original.to_string());
            let published = format!("{}-{}-{}", &ts[0..4], &ts[4..6], &ts[6..8]);
            let snippet = format!("Wayback snapshot {published} · {mime}");
            let mut h = base_hit("wayback", rq, hits.len() + 1, &snapshot, &path, &snippet);
            h.display_url = Some(original.to_string());
            h.published = Some(published);
            h.extra = Some("Wayback snapshot".into());
            hits.push(h);
            if hits.len() >= rq.limit.max(1).min(20) {
                break;
            }
        }
    }
    Ok(hits)
}

fn search_crt(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let domain = rq.domain.unwrap_or(rq.query);
    let url = format!(
        "https://crt.sh/?q={}&output=json",
        urlencoding(&format!("%.{domain}"))
    );
    let v = fetch_json(
        client,
        &url,
        rq.timeout_secs + 8,
        &[("Accept", "application/json")],
        MAX_RESPONSE_BYTES,
    )
    .map_err(|e| anyhow!("{e} (crt.sh can be slow; try again later)"))?;
    let mut seen = std::collections::BTreeSet::new();
    let mut hits = Vec::new();
    if let Some(rows) = v.as_array() {
        for row in rows {
            let names = row["name_value"].as_str().unwrap_or("");
            let first_seen = row["not_before"].as_str().unwrap_or("");
            for raw in names.lines() {
                let host = raw.trim().trim_start_matches("*.").to_ascii_lowercase();
                if host.is_empty()
                    || !host.contains('.')
                    || host.contains(char::is_whitespace)
                    || !seen.insert(host.clone())
                {
                    continue;
                }
                let link = format!("https://{host}/");
                let pub_date = first_seen
                    .split('T')
                    .next()
                    .or_else(|| first_seen.split_whitespace().next())
                    .filter(|s| s.len() >= 8)
                    .map(|s| cap(s, 10));
                let snippet = match &pub_date {
                    Some(d) => format!("Certificate transparency · first seen {d}"),
                    None => "Certificate transparency host".to_string(),
                };
                let mut h = base_hit("crt", rq, hits.len() + 1, &link, &host, &snippet);
                h.published = pub_date;
                h.extra = Some("crt.sh hostname".into());
                hits.push(h);
                if hits.len() >= rq.limit.max(1).min(20) {
                    break;
                }
            }
            if hits.len() >= rq.limit.max(1).min(20) {
                break;
            }
        }
    }
    Ok(hits)
}

fn xml_tag(body: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = body.find(&open)? + open.len();
    let rest = &body[start..];
    let end = rest.find(&close)?;
    let raw = rest[..end].trim();
    let raw = raw
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
        .unwrap_or(raw);
    let v = collapse_ws(&html_unescape(raw));
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

/// Convert a unix timestamp (seconds) to `YYYY-MM-DD` (UTC), minimal math.
fn epoch_date(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    if mo <= 2 {
        y += 1;
    }
    format!("{y:04}-{mo:02}-{d:02}")
}

fn search_gitlab(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let url = if rq.kind == "username" {
        format!(
            "https://gitlab.com/api/v4/users?username={}&per_page={}",
            urlencoding(rq.selector_value),
            rq.limit.clamp(1, 20)
        )
    } else {
        format!(
            "https://gitlab.com/api/v4/users?search={}&per_page={}",
            urlencoding(rq.query),
            rq.limit.clamp(1, 20)
        )
    };
    let v = fetch_json(
        client,
        &url,
        rq.timeout_secs,
        &[("Accept", "application/json")],
        MAX_RESPONSE_BYTES,
    )?;
    let mut hits = Vec::new();
    if let Some(arr) = v.as_array() {
        for item in arr {
            let username = item["username"].as_str().unwrap_or("");
            let link = item["web_url"].as_str().unwrap_or("");
            if username.is_empty() || !link.starts_with("http") {
                continue;
            }
            let name = item["name"].as_str().unwrap_or("").trim();
            let title = if name.is_empty() { username } else { name };
            let mut bits = vec![format!("GitLab @{username}")];
            if let Some(bio) = item["bio"].as_str().filter(|s| !s.trim().is_empty()) {
                bits.push(cap(bio, 220));
            }
            if let Some(loc) = item["location"].as_str().filter(|s| !s.trim().is_empty()) {
                bits.push(format!("location: {loc}"));
            }
            let mut h = base_hit("gitlab", rq, hits.len() + 1, link, title, &bits.join(" · "));
            h.image = item["avatar_url"].as_str().map(|s| s.to_string());
            h.extra = Some(format!("GitLab @{username}"));
            hits.push(h);
        }
    }
    Ok(hits)
}

fn search_reddit(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let mut hits = Vec::new();
    if rq.kind == "username" {
        let u = rq.selector_value.trim_start_matches("u/");
        let url = format!(
            "https://www.reddit.com/user/{}/about.json?raw_json=1",
            urlencoding(u)
        );
        let v = fetch_json(
            client,
            &url,
            rq.timeout_secs,
            &[("Accept", "application/json")],
            MAX_RESPONSE_BYTES,
        )?;
        let d = &v["data"];
        let name = d["name"].as_str().unwrap_or(u);
        if !d.is_object() || name.is_empty() {
            return Ok(hits);
        }
        let link = format!("https://www.reddit.com/user/{name}/");
        let sub = &d["subreddit"];
        let title = sub["title"].as_str().filter(|s| !s.is_empty()).unwrap_or(name);
        let mut bits = vec![format!("Reddit u/{name}")];
        let desc = sub["public_description"].as_str().unwrap_or("").trim();
        if !desc.is_empty() {
            bits.push(cap(desc, 260));
        }
        if let Some(k) = d["total_karma"].as_i64() {
            bits.push(format!("karma {k}"));
        }
        if let Some(c) = sub["created_utc"].as_f64().or_else(|| d["created_utc"].as_f64()) {
            bits.push(format!("created {}", epoch_date(c as i64)));
        }
        let mut h = base_hit("reddit", rq, 1, &link, title, &bits.join(" · "));
        h.image = d["icon_img"]
            .as_str()
            .or_else(|| sub["icon_img"].as_str())
            .map(|s| s.to_string());
        h.extra = Some(format!("Reddit u/{name}"));
        if let Some(c) = d["created_utc"].as_f64() {
            h.published = Some(epoch_date(c as i64));
        }
        hits.push(h);
        return Ok(hits);
    }
    let url = format!(
        "https://www.reddit.com/search.json?q={}&limit={}&sort=relevance&t=all&raw_json=1",
        urlencoding(rq.query),
        rq.limit.clamp(1, 20)
    );
    let v = fetch_json(
        client,
        &url,
        rq.timeout_secs,
        &[("Accept", "application/json")],
        MAX_RESPONSE_BYTES,
    )
    .map_err(|e| anyhow!("{e} (Reddit may rate-limit anonymous JSON)"))?;
    if let Some(children) = v["data"]["children"].as_array() {
        for ch in children {
            let d = &ch["data"];
            let permalink = d["permalink"].as_str().unwrap_or("");
            if permalink.is_empty() {
                continue;
            }
            let link = format!("https://www.reddit.com{permalink}");
            let title = d["title"].as_str().unwrap_or("Reddit post");
            let author = d["author"].as_str().unwrap_or("");
            let sub = d["subreddit_name_prefixed"].as_str().unwrap_or("");
            let body = d["selftext"].as_str().unwrap_or("");
            let snippet = if body.trim().is_empty() {
                format!("{sub} · u/{author}")
            } else {
                format!("{sub} · u/{author} · {}", cap(body, 320))
            };
            let mut h = base_hit("reddit", rq, hits.len() + 1, &link, title, &snippet);
            h.published = d["created_utc"]
                .as_f64()
                .map(|c| epoch_date(c as i64));
            h.extra = Some(if sub.is_empty() { "Reddit post".into() } else { format!("Reddit {sub}") });
            h.image = d["thumbnail"].as_str().filter(|s| s.starts_with("http")).map(|s| s.to_string());
            hits.push(h);
        }
    }
    Ok(hits)
}

fn keybase_proofs(item: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(all) = item["proofs_summary"]["all"].as_array() {
        for p in all {
            let typ = p["proof_type"].as_str().unwrap_or("");
            if typ.is_empty() {
                continue;
            }
            let tag = p["nametag"].as_str().or_else(|| p["username"].as_str()).unwrap_or("");
            if tag.is_empty() {
                out.push(typ.to_string());
            } else {
                out.push(format!("{typ}:{tag}"));
            }
        }
    }
    out
}

fn search_keybase(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let u = rq.selector_value;
    let url = format!(
        "https://keybase.io/_/api/1.0/user/lookup.json?username={}&fields=pictures,profile,proofs_summary",
        urlencoding(u)
    );
    let v = fetch_json(
        client,
        &url,
        rq.timeout_secs,
        &[("Accept", "application/json")],
        MAX_RESPONSE_BYTES,
    )?;
    let mut hits = Vec::new();
    let them = if v["them"].is_array() {
        v["them"].as_array().and_then(|a| a.first()).cloned().unwrap_or(Value::Null)
    } else {
        v["them"].clone()
    };
    if !them.is_object() || them.is_null() {
        return Ok(hits);
    }
    let username = them["basics"]["username"]
        .as_str()
        .or_else(|| them["profile"]["full_name"].as_str().map(|_| u))
        .unwrap_or(u);
    let full = them["profile"]["full_name"].as_str().unwrap_or("").trim();
    let title = if full.is_empty() { username } else { full };
    let link = format!("https://keybase.io/{username}");
    let mut bits = vec![format!("Keybase @{username}")];
    if let Some(loc) = them["profile"]["location"].as_str().filter(|s| !s.trim().is_empty()) {
        bits.push(loc.trim().to_string());
    }
    if let Some(bio) = them["profile"]["bio"].as_str().filter(|s| !s.trim().is_empty()) {
        bits.push(cap(bio, 240));
    }
    let proofs = keybase_proofs(&them);
    if !proofs.is_empty() {
        bits.push(format!("proofs: {}", proofs.join(", ")));
    }
    let mut h = base_hit("keybase", rq, 1, &link, title, &bits.join(" · "));
    h.image = them["pictures"]["primary"]["url"].as_str().map(|s| s.to_string());
    if h.image.is_none() {
        h.image = them["pictures"]["primary"]["urls"]["full"].as_str().map(|s| s.to_string());
    }
    h.extra = Some("Keybase identity + proofs".into());
    hits.push(h);
    Ok(hits)
}

fn search_steam(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let u = rq.selector_value;
    let url = format!("https://steamcommunity.com/id/{}/?xml=1", urlencoding(u));
    let (status, body) = raw_request(
        client,
        &url,
        rq.timeout_secs,
        &[("Accept", "application/xml,text/xml")],
        MAX_RESPONSE_BYTES,
    )?;
    if status == 404 {
        return Ok(Vec::new());
    }
    let body = ok_body(status, &body)?;
    if !body.contains("<profile") {
        return Ok(Vec::new());
    }
    let persona = xml_tag(&body, "steamID").unwrap_or_else(|| u.to_string());
    let real = xml_tag(&body, "realname").unwrap_or_default();
    let title = if real.is_empty() { persona.clone() } else { real };
    let link = xml_tag(&body, "profileurl")
        .unwrap_or_else(|| format!("https://steamcommunity.com/id/{u}/"));
    let mut bits = vec![format!("Steam · {persona}")];
    if let Some(id64) = xml_tag(&body, "steamID64") {
        bits.push(format!("SteamID64 {id64}"));
    }
    if let Some(loc) = xml_tag(&body, "location") {
        bits.push(loc);
    }
    if let Some(state) = xml_tag(&body, "privacyState") {
        bits.push(format!("privacy {state}"));
    }
    if let Some(sum) = xml_tag(&body, "summary") {
        bits.push(cap(&sum, 240));
    }
    let mut h = base_hit("steam", rq, 1, &link, &title, &bits.join(" · "));
    h.image = xml_tag(&body, "avatarFull");
    h.extra = Some("Steam profile".into());
    Ok(vec![h])
}

fn search_gravatar(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    use sha2::{Digest, Sha256};
    let email = rq.selector_value.trim().to_ascii_lowercase();
    let hash = hex::encode(Sha256::digest(email.as_bytes()));
    let url = format!("https://gravatar.com/{hash}.json");
    let (status, body) = raw_request(
        client,
        &url,
        rq.timeout_secs,
        &[("Accept", "application/json")],
        MAX_RESPONSE_BYTES,
    )?;
    if status == 404 || status == 204 {
        return Ok(Vec::new());
    }
    let body = ok_body(status, &body)?;
    let v: Value = serde_json::from_str(&body)
        .map_err(|e| anyhow!("Gravatar returned non-JSON: {e}"))?;
    let entry = if v["entry"].is_array() {
        v["entry"].as_array().and_then(|a| a.first()).cloned().unwrap_or(Value::Null)
    } else {
        v.clone()
    };
    if !entry.is_object() || entry.is_null() {
        return Ok(Vec::new());
    }
    let display = entry["displayName"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| entry["preferredUsername"].as_str())
        .or_else(|| entry["name"]["formatted"].as_str())
        .unwrap_or("Gravatar profile");
    let link = entry["profileUrl"]
        .as_str()
        .filter(|s| s.starts_with("http"))
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("https://gravatar.com/{hash}"));
    let mut bits = vec![format!("Gravatar · {email}")];
    if let Some(u) = entry["preferredUsername"].as_str().filter(|s| !s.is_empty()) {
        bits.push(format!("username {u}"));
    }
    if let Some(loc) = entry["currentLocation"].as_str().filter(|s| !s.is_empty()) {
        bits.push(loc.to_string());
    }
    if let Some(about) = entry["aboutMe"].as_str().filter(|s| !s.is_empty()) {
        bits.push(cap(about, 240));
    }
    if let Some(accts) = entry["accounts"].as_array() {
        let names: Vec<String> = accts
            .iter()
            .filter_map(|a| a["shortname"].as_str())
            .take(8)
            .map(|s| s.to_string())
            .collect();
        if !names.is_empty() {
            bits.push(format!("accounts: {}", names.join(", ")));
        }
    }
    let mut h = base_hit("gravatar", rq, 1, &link, display, &bits.join(" · "));
    h.image = entry["thumbnailUrl"]
        .as_str()
        .or_else(|| entry["photos"][0]["value"].as_str())
        .map(|s| s.to_string());
    h.extra = Some("Gravatar public profile".into());
    Ok(vec![h])
}

fn search_rdap(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let domain = rq.domain.unwrap_or(rq.query);
    let url = format!("https://rdap.org/domain/{}", urlencoding(domain));
    let (status, body) = raw_request(
        client,
        &url,
        rq.timeout_secs,
        &[("Accept", "application/rdap+json,application/json")],
        MAX_RESPONSE_BYTES,
    )?;
    if status == 404 {
        return Ok(Vec::new());
    }
    let body = ok_body(status, &body)?;
    let v: Value = serde_json::from_str(&body)
        .map_err(|e| anyhow!("RDAP returned non-JSON: {e}"))?;
    let ldh = v["ldhName"].as_str().unwrap_or(domain).to_ascii_lowercase();
    let link = format!("https://rdap.org/domain/{ldh}");
    let mut bits = vec![format!("RDAP {ldh}")];
    if let Some(statuses) = v["status"].as_array() {
        let ss: Vec<&str> = statuses.iter().filter_map(|s| s.as_str()).take(6).collect();
        if !ss.is_empty() {
            bits.push(ss.join(", "));
        }
    }
    let mut registrar = String::new();
    if let Some(ents) = v["entities"].as_array() {
        for ent in ents {
            let roles: Vec<&str> = ent["roles"]
                .as_array()
                .map(|a| a.iter().filter_map(|r| r.as_str()).collect())
                .unwrap_or_default();
            let vcard = ent["vcardArray"][1].as_array();
            let mut fn_name = String::new();
            if let Some(props) = vcard {
                for p in props {
                    if p[0].as_str() == Some("fn") {
                        if let Some(s) = p[3].as_str() {
                            fn_name = s.to_string();
                        }
                    }
                }
            }
            if roles.contains(&"registrar") && !fn_name.is_empty() {
                registrar = fn_name.clone();
                bits.push(format!("registrar: {fn_name}"));
            } else if !fn_name.is_empty() && roles.iter().any(|r| *r == "administrative" || *r == "technical") {
                bits.push(format!("{}: {fn_name}", roles.join("/")));
            }
        }
    }
    let mut published: Option<String> = None;
    if let Some(events) = v["events"].as_array() {
        for ev in events {
            let action = ev["eventAction"].as_str().unwrap_or("");
            let date = ev["eventDate"].as_str().unwrap_or("");
            if date.is_empty() {
                continue;
            }
            let d = date.split('T').next().unwrap_or(date).to_string();
            if action == "registration" {
                published = Some(d.clone());
            }
            if matches!(action, "registration" | "expiration" | "last changed") {
                bits.push(format!("{action} {d}"));
            }
        }
    }
    if let Some(ns) = v["nameservers"].as_array() {
        let names: Vec<&str> = ns.iter().filter_map(|n| n["ldhName"].as_str()).take(4).collect();
        if !names.is_empty() {
            bits.push(format!("NS: {}", names.join(", ")));
        }
    }
    let mut h = base_hit("rdap", rq, 1, &link, &format!("RDAP · {ldh}"), &bits.join(" · "));
    h.published = published;
    h.extra = Some(if registrar.is_empty() { "RDAP domain record".into() } else { format!("registrar: {registrar}") });
    Ok(vec![h])
}

fn search_dns(client: &Client, rq: &ConnQuery) -> Result<Vec<Hit>> {
    let domain = rq.domain.unwrap_or(rq.query);
    let mut hits = Vec::new();
    for (rtype, title, keep) in [
        ("MX", format!("DNS MX · {domain}"), ""),
        ("TXT", format!("DNS TXT/SPF · {domain}"), "spf"),
    ] {
        let url = format!(
            "https://dns.google/resolve?name={}&type={rtype}",
            urlencoding(domain)
        );
        let v = match fetch_json(
            client,
            &url,
            rq.timeout_secs,
            &[("Accept", "application/json")],
            MAX_RESPONSE_BYTES,
        ) {
            Ok(v) => v,
            Err(e) if rtype == "TXT" && !hits.is_empty() => {
                let _ = e;
                continue;
            }
            Err(e) => return Err(e),
        };
        let answers = v["Answer"].as_array().cloned().unwrap_or_default();
        let mut vals: Vec<String> = Vec::new();
        for a in &answers {
            if a["type"].as_i64().unwrap_or(-1) != if rtype == "MX" { 15 } else { 16 } {
                continue;
            }
            let Some(data) = a["data"].as_str() else { continue };
            let cleaned = data.trim().trim_matches('"').to_string();
            if !keep.is_empty() && !cleaned.to_ascii_lowercase().contains(keep) {
                continue;
            }
            if !cleaned.is_empty() && !vals.contains(&cleaned) {
                vals.push(cleaned);
            }
        }
        if vals.is_empty() {
            continue;
        }
        let snippet = format!("{rtype}: {}", cap(&vals.join(" | "), 460));
        let link = format!("https://dns.google/query?name={}&type={rtype}", urlencoding(domain));
        let mut h = base_hit("dns", rq, hits.len() + 1, &link, &title, &snippet);
        h.extra = Some(format!("DNS {rtype}"));
        // For mail-routing MX hits the abuse contact is commonly postmaster@domain.
        if rtype == "MX" {
            h.snippet = format!("{snippet} · postmaster@{domain}");
        }
        hits.push(h);
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers_xml_tag_and_epoch_date() {
        let xml = "<profile><steamID><![CDATA[Bob & Co]]></steamID><steamID64>76561198000000000</steamID64></profile>";
        assert_eq!(xml_tag(xml, "steamID").as_deref(), Some("Bob & Co"));
        assert_eq!(xml_tag(xml, "steamID64").as_deref(), Some("76561198000000000"));
        assert_eq!(xml_tag(xml, "missing"), None);
        assert_eq!(epoch_date(0), "1970-01-01");
        assert_eq!(epoch_date(1_700_000_000), "2023-11-14");
    }
}
#[cfg(test)]
mod tests_more {
    use super::*;

    #[test]
    fn unescape_handles_named_and_numeric_entities() {
        assert_eq!(html_unescape("a &amp; b &lt;c&gt; &quot;d&quot; &#39;e&#39;"), "a & b <c> \"d\" 'e'");
        assert_eq!(html_unescape("&#x41;&#66;&nbsp;&mdash;"), "AB —");
        assert_eq!(html_unescape("unknown &bogus; stays"), "unknown &bogus; stays");
    }

    #[test]
    fn ddg_parser_extracts_title_url_and_snippet() {
        let html = r##"
        <div class="result results_links">
          <h2 class="result__title">
            <a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fa%3Fb%3D1&amp;rut=abc">Example &amp; title</a>
          </h2>
          <div class="result__extras">
            <a class="result__url" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fa%3Fb%3D1&amp;rut=abc">example.com/a?b=1</a>
          </div>
          <a class="result__snippet" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fa%3Fb%3D1&amp;rut=abc">Hello <b>snippet</b> text</a>
        </div>
        <div class="result results_links result--ad">
          <h2 class="result__title">
            <a rel="nofollow" class="result__a" href="https://duckduckgo.com/y.js?ad_provider=x&amp;u3=https%3A%2F%2Fads.example">Sponsored</a>
          </h2>
        </div>
        <div class="result results_links">
          <h2 class="result__title">
            <a rel="nofollow" class="result__a" href="https://direct.example.org/page">Second result</a>
          </h2>
          <a class="result__snippet" href="#">Second snippet</a>
        </div>
        "##;
        let parsed = parse_ddg(html);
        assert_eq!(parsed.len(), 2, "{parsed:?}");
        assert_eq!(parsed[0].0, "https://example.com/a?b=1");
        assert_eq!(parsed[0].1, "Example & title");
        assert_eq!(parsed[0].2, "Hello snippet text");
        assert_eq!(parsed[1].0, "https://direct.example.org/page");
        assert_eq!(parsed[1].1, "Second result");
        assert_eq!(parsed[1].2, "Second snippet");
    }

    #[test]
    fn percent_decode_preserves_plus() {
        assert_eq!(percent_decode("https%3A%2F%2Fa.example%2Fx%2By"), "https://a.example/x+y");
    }

    #[test]
    fn wants_matrix_is_sensible() {
        assert!(wants("duckduckgo", "email", "exact_email", false));
        assert!(wants("wikipedia", "name", "full_name", false));
        assert!(!wants("wikipedia", "name", "name_initials", false));
        assert!(wants("github", "username", "exact_username", false));
        assert!(!wants("github", "email", "exact_email", false));
        assert!(wants("wayback", "domain", "domain", false));
        assert!(!wants("wayback", "domain", "domain", true));
        assert!(wants("brave", "text", "free_text", true));
    }

    #[test]
    fn year_start_is_jan_first() {
        assert_eq!(year_start_unix("2020"), Some(1577836800));
    }
}
