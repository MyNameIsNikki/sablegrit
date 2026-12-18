//! Find photos and social profiles by full name (ФИО).
//!
//! Local-first: the name is matched against `records.name` / raw rows in the
//! local index (Cyrillic and transliterated variants), linked identifiers are
//! resolved into clusters, and — unless `--offline` — the usernames found are
//! checked for public presence (WhatsMyName), public Telegram previews (photo,
//! name, bio) and GitHub people search. Nothing is guessed silently: every
//! candidate carries the source it came from and must be confirmed by eye.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{anyhow, Result};
use serde_json::{json, Value};

use crate::crawl::{self, CrawlConfig, Fetcher};
use crate::models::{summarize, Record};
use crate::resolve;
use crate::store::Store;
use crate::telegram;
use crate::wmn::{self, ScanOpts};

const UA: &str = "Sablegrit/0.3 (local OSINT research; passive read-only; name lookup)";

pub struct NameOpts {
    /// Extra token for search links, e.g. city.
    pub city: Option<String>,
    /// Probe external sites (WMN, t.me, GitHub people search, og:image).
    pub online: bool,
    /// Weak-signal second pass in WMN.
    pub deep: bool,
    /// Cap sites checked per username (0 = all).
    pub limit_sites: usize,
    /// How many candidate usernames to probe online.
    pub max_usernames: usize,
    /// Per-request timeout in seconds for WMN / t.me / page fetches.
    pub timeout: u64,
    pub proxy: Option<String>,
    /// UI language for ready-made link labels ("en" or "ru", default ru).
    pub lang: Option<String>,
}

impl Default for NameOpts {
    fn default() -> Self {
        Self {
            city: None,
            online: true,
            deep: false,
            limit_sites: 150,
            max_usernames: 5,
            timeout: 8,
            proxy: None,
            lang: None,
        }
    }
}

const CYR: &[(char, &str)] = &[
    ('а', "a"),
    ('б', "b"),
    ('в', "v"),
    ('г', "g"),
    ('д', "d"),
    ('е', "e"),
    ('ё', "e"),
    ('ж', "zh"),
    ('з', "z"),
    ('и', "i"),
    ('й', "y"),
    ('к', "k"),
    ('л', "l"),
    ('м', "m"),
    ('н', "n"),
    ('о', "o"),
    ('п', "p"),
    ('р', "r"),
    ('с', "s"),
    ('т', "t"),
    ('у', "u"),
    ('ф', "f"),
    ('х', "kh"),
    ('ц', "ts"),
    ('ч', "ch"),
    ('ш', "sh"),
    ('щ', "shch"),
    ('ъ', ""),
    ('ы', "y"),
    ('ь', ""),
    ('э', "e"),
    ('ю', "yu"),
    ('я', "ya"),
];

/// Cyrillic → Latin (GOST-ish, readable).
pub fn to_latin(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for ch in s.to_lowercase().chars() {
        let lower = ch;
        if let Some((_, lat)) = CYR.iter().find(|(c, _)| *c == lower) {
            out.push_str(lat);
        } else if ch == ' ' {
            out.push(' ');
        } else if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | '_') {
            out.push(ch);
        }
    }
    out
}

/// Rough Latin → Cyrillic (for queries typed in Latin against Cyrillic data).
pub fn from_latin(s: &str) -> String {
    let t: Vec<char> = s.to_lowercase().chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < t.len() {
        let rest = &t[i..];
        let starts = |pat: &str| rest.len() >= pat.len() && pat.chars().zip(rest).all(|(a, b)| a == *b);
        let (push, adv): (&str, usize) = if starts("shch") {
            ("щ", 4)
        } else if starts("zh") {
            ("ж", 2)
        } else if starts("kh") {
            ("х", 2)
        } else if starts("ts") {
            ("ц", 2)
        } else if starts("ch") {
            ("ч", 2)
        } else if starts("sh") {
            ("ш", 2)
        } else if starts("yu") {
            ("ю", 2)
        } else if starts("ya") {
            ("я", 2)
        } else if starts("yo") {
            ("ё", 2)
        } else if starts("je") {
            ("е", 2)
        } else {
            match rest[0] {
                'a' => ("а", 1),
                'b' => ("б", 1),
                'v' | 'w' => ("в", 1),
                'g' => ("г", 1),
                'd' => ("д", 1),
                'e' => ("е", 1),
                'z' => ("з", 1),
                'i' => ("и", 1),
                'y' | 'j' => ("й", 1),
                'k' | 'c' => ("к", 1),
                'l' => ("л", 1),
                'm' => ("м", 1),
                'n' => ("н", 1),
                'o' => ("о", 1),
                'p' => ("п", 1),
                'r' => ("р", 1),
                's' => ("с", 1),
                't' => ("т", 1),
                'u' => ("у", 1),
                'f' => ("ф", 1),
                'h' | 'x' => ("х", 1),
                'q' => ("к", 1),
                c if c.is_ascii_digit() => {
                    out.push(c);
                    i += 1;
                    continue;
                }
                c if c.is_ascii_alphanumeric() => {
                    out.push(c);
                    i += 1;
                    continue;
                }
                c if c.is_whitespace() => {
                    out.push(' ');
                    i += 1;
                    continue;
                }
                _ => {
                    i += 1;
                    continue;
                }
            }
        };
        out.push_str(push);
        i += adv;
    }
    out
}

/// Query tokens: every token must match the record (in any script variant).
/// (kept for name-like heuristics and tests; the heavy lifting is in `search`)
fn tokens(query: &str) -> Vec<String> {
    query
        .split(|c: char| c.is_whitespace() || c == ',')
        .map(|t| t.trim().trim_matches('"').to_lowercase())
        .filter(|t| t.chars().count() >= 2)
        .collect()
}

fn variants(token: &str) -> Vec<String> {
    let mut v = vec![token.to_string()];
    let lat = to_latin(token);
    if !lat.is_empty() && lat != token {
        for part in lat.split_whitespace() {
            v.push(part.to_string());
        }
    }
    if token.is_ascii() {
        let cyr = from_latin(token);
        if !cyr.is_empty() && cyr != token {
            v.push(cyr);
        }
    }
    v.sort();
    v.dedup();
    v
}

fn local_matches(store: &Store, query: &str, _toks: &[String]) -> Result<Vec<Record>> {
    // Strong local search: multi-token, translit, prefix/substring, phone digits.
    let res = store.smart_search(query, 200, None)?;
    Ok(res.hits.into_iter().map(|h| h.record).collect())
}

fn name_matches(candidate: &str, toks: &[String]) -> bool {
    let c = candidate.to_lowercase();
    if toks.is_empty() {
        return false;
    }
    toks.iter().all(|t| variants(t).iter().any(|v| c.contains(v.as_str())))
}

fn github_profile_name(login: &str, tokens: Option<&str>, timeout: u64) -> Result<(Option<String>, Option<String>)> {
    let url = format!("https://api.github.com/users/{}", crawl::urlencoding(login));
    let mut req = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(timeout.max(3)))
        .user_agent(UA)
        .build()?
        .get(&url);
    if let Some(t) = tokens {
        req = req.header("Authorization", format!("Bearer {t}"));
    }
    let resp = req.send()?;
    if !resp.status().is_success() {
        return Err(anyhow!("github user HTTP {}", resp.status()));
    }
    let v: Value = serde_json::from_str(&resp.text()?)?;
    Ok((
        v["name"].as_str().map(|s| s.to_string()),
        v["blog"].as_str().map(|s| s.to_string()),
    ))
}

/// GitHub people search restricted to profiles whose public display name
/// actually contains every query token (so "Pavel Durov" yields durov, not noise).
fn github_people(name: &str, toks: &[String], timeout: u64) -> Result<(Vec<String>, Vec<String>)> {
    let url = format!(
        "https://api.github.com/search/users?q={}+in:name&per_page=8",
        crawl::urlencoding(name)
    );
    let env_tok = std::env::var("SABLEGRIT_GITHUB_TOKEN").ok().filter(|t| !t.trim().is_empty());
    let mut req = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(timeout.max(3)))
        .user_agent(UA)
        .build()?
        .get(&url);
    if let Some(t) = env_tok.as_deref() {
        req = req.header("Authorization", format!("Bearer {}", t.trim()));
    }
    let resp = req.send()?;
    if !resp.status().is_success() {
        return Err(anyhow!("github people search HTTP {}", resp.status()));
    }
    let v: Value = serde_json::from_str(&resp.text()?)?;
    let mut logins = Vec::new();
    for item in v["items"].as_array().cloned().unwrap_or_default() {
        if let Some(login) = item["login"].as_str() {
            logins.push(login.to_lowercase());
        }
    }
    let mut kept = Vec::new();
    let mut notes = Vec::new();
    for login in logins {
        match github_profile_name(&login, env_tok.as_deref(), timeout) {
            Ok((Some(real), _)) if name_matches(&real, toks) => kept.push(login),
            Ok(_) => {}
            Err(e) => notes.push(format!("github profile {login}: {e}")),
        }
    }
    Ok((kept, notes))
}

fn html_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

fn attr_val(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut search = 0usize;
    while let Some(pos) = lower[search..].find(name) {
        let idx = search + pos;
        let before_ok = idx == 0 || lower[..idx].chars().last().is_some_and(|c| c.is_whitespace());
        if before_ok {
            let after = &tag[idx + name.len()..];
            if let Some(rest) = after.trim_start().strip_prefix('=') {
                let rest = rest.trim_start();
                let quote = rest.chars().next()?;
                if quote == '"' || quote == '\'' {
                    let val = &rest[1..];
                    if let Some(end) = val.find(quote) {
                        return Some(html_unescape(&val[..end]));
                    }
                }
            }
        }
        search = idx + name.len();
    }
    None
}

fn og(html: &str, prop: &str) -> Option<String> {
    let needle = format!("=\"{prop}\"");
    let mut rest = html;
    while let Some(at) = rest.find(&needle) {
        // the enclosing <meta ...> tag may list content before or after property
        let tag_start = rest[..at].rfind("<meta").unwrap_or(0);
        if tag_start < at {
            let tag_end = rest[at..].find('>').map(|e| at + e).unwrap_or(rest.len());
            let tag = &rest[tag_start..tag_end];
            if let Some(val) = attr_val(tag, "content") {
                if !val.trim().is_empty() {
                    return Some(val);
                }
            }
        }
        rest = &rest[at + needle.len()..];
    }
    None
}

fn search_links(name: &str, city: Option<&str>, lang: Option<&str>) -> Vec<Value> {
    let en = lang.is_some_and(|l| l.to_lowercase().starts_with("en"));
    let q = crawl::urlencoding(name);
    let base_q = match city {
        Some(c) if !c.trim().is_empty() => format!("{} {}", name, c.trim()),
        _ => name.to_string(),
    };
    let qc = crawl::urlencoding(&base_q);
    let mut links = vec![
        (
            if en { "Yandex — images by name" } else { "Yandex — картинки по ФИО" },
            format!("https://yandex.ru/images/search?text={q}"),
        ),
        (
            if en { "Yandex — people" } else { "Yandex — люди" },
            format!("https://yandex.ru/people/search?text={q}"),
        ),
        (
            if en { "Google — images" } else { "Google — картинки" },
            format!("https://www.google.com/search?tbm=isch&q={q}"),
        ),
        (
            if en { "Google — search" } else { "Google — поиск" },
            format!("https://www.google.com/search?q={q}"),
        ),
        (
            if en { "Bing — images" } else { "Bing — картинки" },
            format!("https://www.bing.com/images/search?q={q}"),
        ),
        (
            if en { "VK — people" } else { "VK — люди" },
            format!("https://vk.com/search?c[section]=people&c[q]={q}"),
        ),
        (
            if en { "OK.ru — people" } else { "OK.ru — люди" },
            format!("https://ok.ru/search?st.query={q}&st.mode=Users"),
        ),
        (
            if en { "GitHub — users" } else { "GitHub — пользователи" },
            format!("https://github.com/search?q={qc}&type=users"),
        ),
        (
            if en { "Telegram — mentions (tgstat)" } else { "Telegram — упоминания (tgstat)" },
            format!("https://tgstat.ru/search?q={q}"),
        ),
        (
            if en { "LinkedIn — people" } else { "LinkedIn — люди" },
            format!("https://www.linkedin.com/search/results/people/?keywords={qc}"),
        ),
        (
            if en { "X / Twitter — people" } else { "X / Twitter — люди" },
            format!("https://x.com/search?q={qc}&f=user"),
        ),
        (
            if en { "Instagram — search (via Bing)" } else { "Instagram — поиск (через Bing)" },
            format!("https://www.bing.com/search?q=site%3Ainstagram.com+{q}"),
        ),
        (
            if en { "TikTok — search (via Bing)" } else { "TikTok — поиск (через Bing)" },
            format!("https://www.bing.com/search?q=site%3Atiktok.com+{q}"),
        ),
        (
            if en { "VK — photos (via Yandex)" } else { "VK — фото (через Yandex)" },
            format!("https://yandex.ru/images/search?text={q}+vk"),
        ),
    ];
    if let Some(c) = city.filter(|c| !c.trim().is_empty()) {
        links.push((
            if en { "Name + city — Google" } else { "ФИО + город — Google" },
            format!("https://www.google.com/search?q={q}+{c}", q = qc, c = crawl::urlencoding(c.trim())),
        ));
    }
    links
        .into_iter()
        .map(|(label, url)| json!({ "label": label, "url": url }))
        .collect()
}

/// Full name → local matches, clusters, public profiles, photo candidates, links.
pub fn find(store: &Store, query: &str, opts: &NameOpts) -> Result<Value> {
    let query = query.trim();
    let query = query.strip_prefix("name:").or_else(|| query.strip_prefix("фио:")).unwrap_or(query).trim();
    if query.chars().count() < 2 {
        return Err(anyhow!("name query is too short"));
    }
    let toks = tokens(query);
    let records = local_matches(store, query, &toks)?;

    // identifiers from local records
    let mut emails = BTreeSet::new();
    let mut phones = BTreeSet::new();
    let mut usernames = BTreeSet::new();
    let mut hashes = BTreeSet::new();
    let mut sources: BTreeMap<String, usize> = BTreeMap::new();
    for r in &records {
        if let Some(e) = &r.email {
            emails.insert(e.clone());
        }
        if let Some(p) = &r.phone {
            phones.insert(p.clone());
        }
        if let Some(u) = &r.username {
            usernames.insert(u.clone());
        }
        if let Some(h) = &r.password_hash {
            hashes.insert(h.clone());
        }
        if let Some(s) = &r.source {
            *sources.entry(s.clone()).or_default() += 1;
        }
    }

    // local clusters built from the discovered identifiers
    let mut clusters: Vec<Value> = Vec::new();
    let mut seen_clusters: BTreeSet<String> = BTreeSet::new();
    let mut selectors: Vec<String> = Vec::new();
    for u in usernames.iter().take(8) {
        selectors.push(format!("username:{u}"));
    }
    for e in emails.iter().take(3) {
        selectors.push(format!("email:{e}"));
    }
    for p in phones.iter().take(3) {
        selectors.push(format!("phone:{p}"));
    }
    for sel in &selectors {
        if let Ok(res) = resolve::resolve(store, sel, 2) {
            let j = resolve::as_json(&res);
            if let Some(arr) = j["clusters"].as_array() {
                for c in arr {
                    let key = format!(
                        "{}|{}",
                        c["key"].as_str().unwrap_or(""),
                        c["score"].as_f64().unwrap_or(0.0)
                    );
                    if seen_clusters.insert(key) {
                        clusters.push(c.clone());
                    }
                }
            }
        }
    }

    let local = json!({
        "records_count": records.len(),
        "records": records.iter().take(60).map(|r| json!({
            "source": r.source,
            "line_no": r.line_no,
            "summary": summarize(r),
            "raw": r.raw.chars().take(200).collect::<String>(),
        })).collect::<Vec<_>>(),
        "emails": emails,
        "phones": phones,
        "usernames": usernames,
        "hashes": hashes,
        "sources": sources,
    });

    let links = search_links(query, opts.city.as_deref(), opts.lang.as_deref());

    if !opts.online {
        return Ok(json!({
            "query": query,
            "tokens": toks,
            "translit": to_latin(query),
            "online": false,
            "local": local,
            "clusters": clusters,
            "discovered": [],
            "profiles": [],
            "photos": [],
            "links": links,
            "notes": ["offline mode: external sites were not contacted"],
        }));
    }

    // Discover usernames: local index first, then GitHub people search by name.
    let mut candidates: Vec<(String, String)> = usernames
        .iter()
        .map(|u| (u.clone(), "local index".to_string()))
        .collect();
    let mut notes: Vec<String> = Vec::new();
    match github_people(query, &toks, opts.timeout) {
        Ok((logins, gh_notes)) => {
            notes.extend(gh_notes);
            for l in logins {
                if l.len() < 2 || l.len() > 39 {
                    continue;
                }
                if let Some(existing) = candidates.iter_mut().find(|(u, _)| *u == l) {
                    if !existing.1.contains("github") {
                        existing.1.push_str(" + github name search");
                    }
                } else {
                    candidates.push((l, "github name search".to_string()));
                }
            }
        }
        Err(e) => notes.push(format!("github people search: {e}")),
    }
    let candidates_capped: Vec<(String, String)> = candidates
        .into_iter()
        .take(opts.max_usernames.max(1))
        .collect();

    let mut profiles: Vec<Value> = Vec::new();
    let mut photos: Vec<Value> = Vec::new();
    let mut seen_photos: BTreeSet<String> = BTreeSet::new();
    let mut page_budget: usize = 6;

    for (user, via) in &candidates_capped {
        // Telegram public preview: title, bio, avatar photo.
        let tg = match telegram::probe(user, 1) {
            Ok(v) => {
                if let Some(photo) = v["photo"].as_str().filter(|p| !p.is_empty()) {
                    if seen_photos.insert(photo.to_string()) {
                        photos.push(json!({
                            "url": photo,
                            "source": "telegram",
                            "page": v["url"],
                            "title": v["title"],
                            "via": format!("username {user} ({via})"),
                            "signal": "avatar of the public t.me preview — verify by eye",
                        }));
                    }
                }
                json!({
                    "title": v["title"],
                    "description": v["description"],
                    "photo": v["photo"],
                    "kind": v["kind"],
                    "extra": v["extra"],
                    "url": v["url"],
                })
            }
            Err(_) => Value::Null,
        };

        // WhatsMyName presence check.
        let scan_opts = ScanOpts {
            limit: opts.limit_sites,
            concurrency: 24,
            timeout: opts.timeout,
            refresh: false,
            cats: Vec::new(),
            deep: opts.deep,
            sites: Vec::new(),
            proxy: opts.proxy.clone(),
        };
        let wmn_json = match wmn::scan_with(user, &scan_opts) {
            Ok(v) => {
                // og:image from a handful of found pages → photo candidates
                if let Some(found) = v["found"].as_array() {
                    for f in found {
                        if page_budget == 0 {
                            break;
                        }
                        let Some(url) = f["url"].as_str() else { continue };
                        let Ok(parsed) = crawl::check_url(url, false) else { continue };
                        page_budget -= 1;
                        let cfg = CrawlConfig {
                            timeout_secs: opts.timeout.clamp(3, 15),
                            allow_private: false,
                            proxy: opts.proxy.clone(),
                            ..CrawlConfig::default()
                        };
                        let Ok(fetcher) = Fetcher::new(&cfg) else { continue };
                        let Ok(page) = fetcher.get(&parsed) else { continue };
                        if page.status >= 400 {
                            continue;
                        }
                        let html = String::from_utf8_lossy(&page.body);
                        let img = og(&html, "og:image").or_else(|| og(&html, "twitter:image"));
                        if let Some(img) = img {
                            let abs = page.final_url.join(&img).map(|u| u.to_string()).unwrap_or(img);
                            if seen_photos.insert(abs.clone()) {
                                photos.push(json!({
                                    "url": abs,
                                    "source": f["name"],
                                    "page": f["url"],
                                    "title": og(&html, "og:title"),
                                    "via": format!("username {user} ({via})"),
                                    "signal": "og:image of the found profile page — verify by eye",
                                }));
                            }
                        }
                    }
                }
                json!({
                    "found": v["found"],
                    "found_count": v["found_count"],
                    "checked": v["checked"],
                    "inconclusive": v["inconclusive"],
                    "errors": v["errors"],
                })
            }
            Err(e) => json!({ "error": e.to_string() }),
        };

        profiles.push(json!({
            "username": user,
            "via": via,
            "telegram": tg,
            "wmn": wmn_json,
        }));
    }

    let mut notes_owned = notes;
    if records.is_empty() && candidates_capped.iter().all(|(_, via)| via == "github name search") {
        notes_owned.push("no name matches in the local index; candidates come from GitHub name search only".to_string());
    }
    notes_owned.push("every candidate is a lead, not a conclusion: confirm by eye and record the basis".to_string());

    Ok(json!({
        "query": query,
        "tokens": toks,
        "translit": to_latin(query),
        "online": true,
        "local": local,
        "clusters": clusters,
        "discovered": candidates_capped.iter().map(|(u, via)| json!({ "username": u, "via": via })).collect::<Vec<_>>(),
        "profiles": profiles,
        "photos": photos,
        "links": links,
        "notes": notes_owned,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translit_cyr_to_lat() {
        assert_eq!(to_latin("Иван Петров"), "ivan petrov");
        assert_eq!(to_latin("Щербаков"), "shcherbakov");
        assert_eq!(to_latin("Юлия"), "yuliya");
    }

    #[test]
    fn translit_lat_to_cyr() {
        assert_eq!(from_latin("ivan petrov"), "иван петров");
        assert_eq!(from_latin("shcherbakov"), "щербаков");
        assert_eq!(from_latin("yuliya"), "юлия");
    }

    #[test]
    fn variants_cover_both_scripts() {
        let v = variants("петров");
        assert!(v.contains(&"петров".to_string()));
        assert!(v.contains(&"petrov".to_string()));
        let v = variants("petrov");
        assert!(v.contains(&"петров".to_string()));
    }

    #[test]
    fn tokens_split_and_drop_short() {
        let t = tokens("  Иван, Петров a ");
        assert_eq!(t, vec!["иван".to_string(), "петров".to_string()]);
    }

    #[test]
    fn name_matches_requires_all_tokens() {
        let toks = tokens("Pavel Durov");
        assert!(name_matches("Pavel Durov", &toks));
        assert!(name_matches("Павел Дуров", &toks));
        assert!(!name_matches("Pavel Petrov", &toks));
    }

    #[test]
    fn og_extracts_content_after_property() {
        let html = r#"<meta content="https://cdn.example/a.jpg" property="og:image">"#;
        assert_eq!(og(html, "og:image").as_deref(), Some("https://cdn.example/a.jpg"));
        let html2 = r#"<meta name="twitter:image" content="https://cdn.example/b.jpg?x=1&amp;y=2">"#;
        assert_eq!(og(html2, "twitter:image").as_deref(), Some("https://cdn.example/b.jpg?x=1&y=2"));
    }
}
