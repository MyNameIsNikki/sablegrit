//! WhatsMyName integration: mass public-profile presence checks.
//!
//! Data comes from the community-driven WhatsMyName project (600+ sites). We do
//! not bypass protections, log in, or guess credentials: every check is one
//! read-only request against the site's own public probe URL. A site that
//! answers with an unexpected status is reported as inconclusive, never as a
//! hit.

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::models::Record;
use crate::store::Store;

const DATA_URL: &str =
    "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json";
const UA: &str = "Sablegrit/0.7 (local OSINT research; passive read-only; no-exec)";
const CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Clone, Debug)]
pub struct Site {
    pub name: String,
    pub category: String,
    pub uri_check: String,
    pub uri_pretty: String,
    pub e_code: u16,
    pub e_string: String,
    pub m_code: u16,
    pub m_string: String,
    pub post_body: Option<String>,
    pub headers: Vec<(String, String)>,
}

fn cache_path() -> PathBuf {
    std::env::temp_dir().join("sablegrit-wmn.json")
}

fn parse_sites(raw: &Value) -> Vec<Site> {
    let mut out = Vec::new();
    let Some(arr) = raw["sites"].as_array() else {
        return out;
    };
    for s in arr {
        if s["valid"].as_bool() == Some(false) {
            continue;
        }
        let Some(uri_check) = s["uri_check"].as_str() else {
            continue;
        };
        let headers = s["headers"]
            .as_object()
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        out.push(Site {
            name: s["name"].as_str().unwrap_or("?").to_string(),
            category: s["cat"].as_str().unwrap_or("").to_string(),
            uri_check: uri_check.to_string(),
            uri_pretty: s["uri_pretty"].as_str().unwrap_or(uri_check).to_string(),
            e_code: s["e_code"].as_u64().unwrap_or(200) as u16,
            e_string: s["e_string"].as_str().unwrap_or("").to_string(),
            m_code: s["m_code"].as_u64().unwrap_or(404) as u16,
            m_string: s["m_string"].as_str().unwrap_or("").to_string(),
            post_body: s["post_body"].as_str().map(|v| v.to_string()),
            headers,
        });
    }
    out
}

/// Load the WhatsMyName dataset, using a 24h cache in the temp dir.
pub fn load(refresh: bool) -> Result<(Vec<Site>, String)> {
    let path = cache_path();
    let fresh = !refresh
        && path
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| SystemTime::now().duration_since(t).ok())
            .map(|age| age < CACHE_TTL)
            .unwrap_or(false);

    if fresh {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                let sites = parse_sites(&v);
                if !sites.is_empty() {
                    return Ok((sites, "cache".to_string()));
                }
            }
        }
    }

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(UA)
        .build()
        .context("building wmn client")?;
    let text = client
        .get(DATA_URL)
        .send()
        .context("fetching wmn-data.json")?
        .error_for_status()?
        .text()
        .context("reading wmn-data.json")?;
    let v: Value = serde_json::from_str(&text).context("parsing wmn-data.json")?;
    let sites = parse_sites(&v);
    if sites.is_empty() {
        return Err(anyhow!("wmn dataset has no usable sites"));
    }
    let _ = std::fs::write(&path, &text);
    Ok((sites, "whatsmyname".to_string()))
}

enum Outcome {
    Found,
    NotFound,
    Inconclusive(String),
    Error(String),
}

fn check(site: &Site, username: &str, client: &reqwest::blocking::Client) -> Outcome {
    let account = crate::crawl::urlencoding(username);
    let url = site.uri_check.replace("{account}", &account);

    let mut req = if let Some(body) = &site.post_body {
        client
            .post(&url)
            .header("Content-Type", "application/json")
            .body(body.replace("{account}", username))
    } else {
        client.get(&url)
    };
    for (k, v) in &site.headers {
        req = req.header(k, v);
    }

    let resp = match req.send() {
        Ok(r) => r,
        Err(e) => return Outcome::Error(e.to_string()),
    };
    let status = resp.status().as_u16();
    let body = match resp.bytes() {
        Ok(b) => String::from_utf8_lossy(&b[..b.len().min(1_000_000)]).to_string(),
        Err(e) => return Outcome::Error(e.to_string()),
    };

    if status == site.e_code
        && (site.e_string.is_empty() || body.contains(&site.e_string))
    {
        return Outcome::Found;
    }
    if status == site.m_code
        && (site.m_string.is_empty() || body.contains(&site.m_string))
    {
        return Outcome::NotFound;
    }
    if status == 451 || status == 403 || status == 429 {
        return Outcome::Inconclusive(format!("HTTP {status} (protection/rate limit)"));
    }
    Outcome::Inconclusive(format!("HTTP {status}, markers did not match"))
}

fn push_sample(samples: &Mutex<Vec<Value>>, site: &Site, why: String) {
    if let Ok(mut s) = samples.lock() {
        if s.len() < 20 {
            s.push(json!({ "name": site.name, "reason": why }));
        }
    }
}

/// Scan public profile presence for `username`.
///
/// `limit` caps the number of sites checked (0 = all), `concurrency` caps
/// in-flight requests, `timeout` is per-request seconds.
/// Scan options. `limit` 0 = all sites, `cats` filters by WhatsMyName
/// category (case-insensitive), `deep` retries inconclusive sites on the
/// human-facing `uri_pretty` page and reports weak matches separately.
#[derive(Clone, Debug)]
pub struct ScanOpts {
    pub limit: usize,
    pub concurrency: usize,
    pub timeout: u64,
    pub refresh: bool,
    pub cats: Vec<String>,
    pub deep: bool,
    /// Only sites whose name contains one of these tokens (case-insensitive).
    pub sites: Vec<String>,
    /// Optional outbound proxy for probes (http://, https://, socks5h:// for Tor).
    pub proxy: Option<String>,
}

impl Default for ScanOpts {
    fn default() -> Self {
        Self {
            limit: 0,
            concurrency: 16,
            timeout: 12,
            refresh: false,
            cats: Vec::new(),
            deep: false,
            sites: Vec::new(),
            proxy: None,
        }
    }
}

pub fn scan(
    username: &str,
    limit: usize,
    concurrency: usize,
    timeout: u64,
    refresh: bool,
) -> Result<Value> {
    scan_with(
        username,
        &ScanOpts {
            limit,
            concurrency,
            timeout,
            refresh,
            ..Default::default()
        },
    )
}

pub fn scan_with(username: &str, opts: &ScanOpts) -> Result<Value> {
    let username = username.trim().trim_start_matches('@');
    if username.len() < 2 {
        return Err(anyhow!("username too short"));
    }
    let started = Instant::now();
    let (mut sites, data_source) = load(opts.refresh)?;
    if !opts.cats.is_empty() {
        sites.retain(|s| {
            opts.cats
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&s.category))
        });
    }
    if !opts.sites.is_empty() {
        let want: Vec<String> = opts
            .sites
            .iter()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        sites.retain(|s| {
            let name = s.name.to_lowercase();
            want.iter().any(|w| name.contains(w))
        });
    }
    if opts.limit > 0 && sites.len() > opts.limit {
        sites.truncate(opts.limit);
    }
    let total = sites.len();
    if total == 0 {
        return Err(anyhow!(
            "no sites matched the filter (cats: {} · sites: {})",
            if opts.cats.is_empty() {
                "any".to_string()
            } else {
                opts.cats.join(",")
            },
            if opts.sites.is_empty() {
                "any".to_string()
            } else {
                opts.sites.join(",")
            }
        ));
    }

    let mut builder = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(opts.timeout.max(3)))
        .user_agent(UA)
        .redirect(reqwest::redirect::Policy::limited(5));
    if let Some(proxy) = opts.proxy.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        builder = builder
            .proxy(reqwest::Proxy::all(proxy).with_context(|| format!("proxy {proxy}"))?);
    }
    let client = builder.build().context("building probe client")?;
    let client = Arc::new(client);
    let sites = Arc::new(sites);
    let next = AtomicUsize::new(0);
    let found = Mutex::new(Vec::<Value>::new());
    let samples = Mutex::new(Vec::<Value>::new());
    let inconclusive_sites = Mutex::new(Vec::<usize>::new());
    let counters = Mutex::new((0usize, 0usize, 0usize)); // not_found, inconclusive, errors
    let threads = opts.concurrency.clamp(1, 64).min(total.max(1));

    std::thread::scope(|scope| {
        for _ in 0..threads {
            let client = Arc::clone(&client);
            let sites = Arc::clone(&sites);
            let next = &next;
            let found = &found;
            let samples = &samples;
            let counters = &counters;
            let inconclusive_sites = &inconclusive_sites;
            let username = username.to_string();
            scope.spawn(move || loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= sites.len() {
                    break;
                }
                let site = &sites[i];
                match check(site, &username, &client) {
                    Outcome::Found => {
                        let url = site.uri_pretty.replace("{account}", &username);
                        found.lock().expect("found mutex").push(json!({
                            "name": site.name,
                            "category": site.category,
                            "url": url,
                            "probe": site.uri_check,
                        }));
                    }
                    Outcome::NotFound => counters.lock().expect("counters").0 += 1,
                    Outcome::Inconclusive(why) => {
                        counters.lock().expect("counters").1 += 1;
                        inconclusive_sites.lock().expect("inconclusive").push(i);
                        push_sample(samples, site, why);
                    }
                    Outcome::Error(why) => {
                        counters.lock().expect("counters").2 += 1;
                        push_sample(samples, site, why);
                    }
                }
            });
        }
    });

    let mut found = found.into_inner().unwrap_or_default();
    found.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let (not_found, inconclusive, errors) = counters.into_inner().unwrap_or((0, 0, 0));
    let samples = samples.into_inner().unwrap_or_default();

    let mut weak = Vec::<Value>::new();
    let mut deep_checked = 0usize;
    if opts.deep {
        let pending = inconclusive_sites.into_inner().unwrap_or_default();
        let next = AtomicUsize::new(0);
        let weak_lock = Mutex::new(Vec::<Value>::new());
        let deep_count = AtomicUsize::new(0);
        let threads = opts.concurrency.clamp(1, 64).min(pending.len().max(1));
        std::thread::scope(|scope| {
            for _ in 0..threads {
                let client = Arc::clone(&client);
                let sites = Arc::clone(&sites);
                let pending = &pending;
                let next = &next;
                let weak_lock = &weak_lock;
                let deep_count = &deep_count;
                let username = username.to_string();
                scope.spawn(move || loop {
                    let j = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&i) = pending.get(j) else {
                        break;
                    };
                    deep_count.fetch_add(1, Ordering::Relaxed);
                    if let Some(hit) = deep_check(&sites[i], &username, &client) {
                        weak_lock.lock().expect("weak").push(hit);
                    }
                });
            }
        });
        weak = weak_lock.into_inner().unwrap_or_default();
        weak.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        deep_checked = deep_count.load(Ordering::Relaxed);
    }

    Ok(json!({
        "username": username,
        "data_source": data_source,
        "cats": &opts.cats,
        "site_filter": &opts.sites,
        "proxied": opts.proxy.as_deref().map(str::trim).is_some_and(|p| !p.is_empty()),
        "sites_total": total,
        "checked": total,
        "found": found,
        "found_count": found.len(),
        "not_found": not_found,
        "inconclusive": inconclusive,
        "errors": errors,
        "samples": samples,
        "deep": opts.deep,
        "deep_checked": deep_checked,
        "weak": weak,
        "weak_count": weak.len(),
        "elapsed_ms": started.elapsed().as_millis() as u64,
        "note": "public presence only: no login, no brute force, no CAPTCHA bypass; ambiguous answers and weak matches are never counted as hits",
    }))
}

/// Second pass for inconclusive sites: fetch the human-facing page and look for
/// the username in the body. A hit here is a *weak* signal, not a confirmed
/// account — the page may be a 200-status "not found" shell.
fn deep_check(site: &Site, username: &str, client: &reqwest::blocking::Client) -> Option<Value> {
    let account = crate::crawl::urlencoding(username);
    let url = site.uri_pretty.replace("{account}", &account);
    let resp = client.get(&url).send().ok()?;
    let status = resp.status().as_u16();
    if status == 404 || status == 410 || status != 200 {
        return None;
    }
    let body = resp.text().ok()?;
    let needle = username.to_lowercase();
    if !body.to_lowercase().contains(&needle) {
        return None;
    }
    Some(json!({
        "name": site.name,
        "category": site.category,
        "url": url,
        "status": status,
        "signal": "username appears on the public page; verify by eye",
    }))
}

/// Persist found profiles as records so resolve/dossier/search see them.
pub fn save(store: &mut Store, result: &Value, username: &str, source: &str) -> Result<usize> {
    let Some(found) = result["found"].as_array() else {
        return Ok(0);
    };
    let records: Vec<Record> = found
        .iter()
        .enumerate()
        .map(|(i, f)| Record {
            email: None,
            phone: None,
            username: Some(username.to_lowercase()),
            password_hash: None,
            name: None,
            address: None,
            ip: None,
            source: Some(source.to_string()),
            line_no: (i + 1) as i64,
            raw: format!(
                "wmn | {} | {} | {}",
                f["name"].as_str().unwrap_or("?"),
                f["url"].as_str().unwrap_or(""),
                f["category"].as_str().unwrap_or("")
            ),
        })
        .collect();
    let n = records.len();
    store.insert_many(records.into_iter())?;
    Ok(n)
}

/// Write found profiles to a CSV file (site, category, url). Returns row count.
pub fn write_csv(result: &Value, path: &Path) -> Result<usize> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
    }
    let mut w = csv::Writer::from_path(path).with_context(|| format!("opening {}", path.display()))?;
    w.write_record(["site", "category", "url"])?;
    let mut n = 0usize;
    if let Some(found) = result["found"].as_array() {
        for f in found {
            w.write_record([
                f["name"].as_str().unwrap_or(""),
                f["category"].as_str().unwrap_or(""),
                f["url"].as_str().unwrap_or(""),
            ])?;
            n += 1;
        }
    }
    w.flush()?;
    Ok(n)
}
