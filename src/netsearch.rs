//! Open-web search orchestration: plan -> connectors -> fusion -> page
//! verification -> facets/pivots -> optional persistence in `web.db`.
//!
//! Passive read-only network access only: public HTTP GETs, robots.txt honoured
//! for page verification, hard request/page/byte/time budgets, honest UA.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::connectors::{self, ConnQuery};
use crate::crawl::{self, CrawlConfig, Fetcher};
use crate::neteval;
use crate::netmatch;
use crate::netplan::{self, Plan, SearchOpts};
use crate::netrank::{self, RankedHit};
use crate::webindex::{self, FetchedPage};

#[derive(Debug, Clone)]
struct EngineStat {
    requests: usize,
    hits: usize,
    errors: usize,
    ms: u128,
    last_error: Option<String>,
    wanted: bool,
    unavailable: bool,
    selected: bool,
}

impl EngineStat {
    fn new(selected: bool, unavailable: bool) -> Self {
        Self {
            requests: 0,
            hits: 0,
            errors: 0,
            ms: 0,
            last_error: None,
            wanted: false,
            unavailable,
            selected,
        }
    }
}

fn origin_key(u: &url::Url) -> String {
    let scheme = u.scheme();
    let host = u.host_str().unwrap_or("");
    match u.port() {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    }
}

fn short_err(e: &anyhow::Error) -> String {
    let s = format!("{e:#}");
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() > 200 {
        s.chars().take(197).collect::<String>() + "..."
    } else {
        s
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

const RESERVED_HANDLES: &[&str] = &[
    "search", "explore", "home", "about", "login", "signup", "signin", "settings", "topics",
    "features", "marketplace", "sponsors", "orgs", "users", "user", "profile", "profiles",
    "status", "statuses", "hashtag", "intent", "share", "i", "index", "help", "docs", "blog",
    "news", "watch", "feed", "notifications", "messages", "jobs", "pricing", "about-us", "ru",
    "en", "s", "joinchat", "c", "channel", "groups", "public", "people", "pages", "company",
    "developer", "developers", "api", "pulls", "issues", "trending", "collections", "events",
    "site", "policy", "terms", "privacy", "contact", "support", "download", "apps",
    "handle.invalid",
];

/// Extract a social/code-host profile handle from a result URL, if any.
pub fn handle_from_url(raw: &str) -> Option<String> {
    let u = url::Url::parse(raw).ok()?;
    let host = u.host_str()?.trim_start_matches("www.").to_ascii_lowercase();
    let segs: Vec<&str> = u
        .path_segments()
        .map(|s| s.filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    let clean = |s: &str| -> Option<String> {
        let v = s.trim_start_matches('@').trim().to_ascii_lowercase();
        if v.len() < 2 || v.len() > 64 || !v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
            return None;
        }
        if RESERVED_HANDLES.contains(&v.as_str()) {
            return None;
        }
        Some(v)
    };
    let cand: Option<&str> = match host.as_str() {
        "github.com" | "gitlab.com" | "bitbucket.org" | "codeberg.org" => segs.first().copied(),
        "bsky.app" => {
            if segs.first() == Some(&"profile") {
                segs.get(1).copied()
            } else {
                None
            }
        }
        "t.me" | "telegram.me" | "telegram.dog" => {
            if segs.first() == Some(&"s") {
                segs.get(1).copied()
            } else {
                segs.first().copied()
            }
        }
        "x.com" | "twitter.com" => {
            let first = segs.first().copied()?;
            if first == "i" {
                None
            } else {
                Some(first)
            }
        }
        "instagram.com" | "threads.net" | "twitch.tv" | "vk.com" | "ok.ru" | "medium.com"
        | "pypi.org" | "habr.com" => {
            if segs.first() == Some(&"ru") && host == "habr.com" {
                if segs.get(1) == Some(&"users") {
                    segs.get(2).copied()
                } else {
                    None
                }
            } else if segs.first() == Some(&"user") || segs.first() == Some(&"users") {
                segs.get(1).copied()
            } else if segs.first() == Some(&"u") && host == "medium.com" {
                segs.get(1).copied()
            } else {
                segs.first().copied()
            }
        }
        "reddit.com" | "old.reddit.com" => {
            if matches!(segs.first().copied(), Some("user") | Some("u")) {
                segs.get(1).copied()
            } else {
                None
            }
        }
        "mastodon.social" | "mastodon.online" | "fosstodon.org" | "hachyderm.io" => {
            if segs.first() == Some(&"@") {
                segs.get(1).copied()
            } else {
                segs.first().copied()
            }
        }
        "youtube.com" => {
            if segs.first().map(|s| s.starts_with('@')).unwrap_or(false) {
                segs.first().copied()
            } else if matches!(segs.first().copied(), Some("c") | Some("user")) {
                segs.get(1).copied()
            } else {
                None
            }
        }
        "steamcommunity.com" => {
            if matches!(segs.first().copied(), Some("id") | Some("profiles")) {
                segs.get(1).copied()
            } else {
                None
            }
        }
        "keybase.io" | "pikabu.ru" | "last.fm" | "soundcloud.com" | "behance.net" | "dribbble.com"
        | "docker.com" | "hub.docker.com" => {
            if segs.first() == Some(&"u") || segs.first() == Some(&"user") {
                segs.get(1).copied()
            } else if host == "hub.docker.com" {
                if segs.first() == Some(&"u") {
                    segs.get(1).copied()
                } else {
                    None
                }
            } else {
                segs.first().copied()
            }
        }
        _ => None,
    };
    cand.and_then(clean)
}

#[cfg(test)]
fn looks_like_handle(s: &str) -> bool {
    let v = s.trim_matches('@');
    v.len() >= 3
        && v.len() <= 48
        && !RESERVED_HANDLES.contains(&v.to_ascii_lowercase().as_str())
        && v.chars().next().map(|c| c.is_ascii_alphanumeric() || c == '_').unwrap_or(false)
}

struct PivotAcc {
    value: String,
    hint: String,
    sources: Vec<String>,
    count: usize,
    weight: u32,
}

fn add_pivot(
    map: &mut HashMap<(String, String), PivotAcc>,
    kind: &str,
    value: &str,
    hint: &str,
    weight: u32,
    sources: &[String],
) {
    let value = value.trim().trim_matches(|c: char| c == '.' || c == ',' || c == ')' || c == '(');
    if value.is_empty() || value.len() > 253 {
        return;
    }
    let key = (kind.to_string(), value.to_ascii_lowercase());
    let entry = map.entry(key).or_insert_with(|| PivotAcc {
        value: value.to_string(),
        hint: hint.to_string(),
        sources: Vec::new(),
        count: 0,
        weight,
    });
    entry.count += 1;
    entry.weight = entry.weight.max(weight);
    for s in sources {
        if !entry.sources.iter().any(|x| x == s) && entry.sources.len() < 4 {
            entry.sources.push(s.clone());
        }
    }
}

fn build_pivots(plan: &Plan, hits: &[RankedHit], pages: &[FetchedPage]) -> Vec<Value> {
    let mut map: HashMap<(String, String), PivotAcc> = HashMap::new();
    let sel_kind = plan.selector.kind.as_str();
    let sel_value = plan.selector.value.to_ascii_lowercase();
    let sel_local = plan.selector.local_part.clone().unwrap_or_default().to_ascii_lowercase();
    let sel_handle = sel_value.trim_start_matches('@').to_string();
    let skip_val = |kind: &str, v: &str| -> bool {
        let v = v.to_ascii_lowercase();
        if v == sel_value || v == sel_handle || v == sel_local {
            return true;
        }
        if sel_kind == "name" {
            if plan.selector.tokens.iter().all(|t| v.contains(t.as_str())) && plan.selector.tokens.len() >= 2 {
                return true;
            }
        }
        if kind == "phone" {
            let d: String = v.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Some(sd) = &plan.selector.digits {
                let last10 = netmatch::last_n_digits(sd, 10);
                if d.ends_with(&last10) {
                    return true;
                }
            }
        }
        false
    };

    for h in hits.iter().take(40) {
        let srcs = h.engines.clone();
        // Profile handles from URLs.
        if let Some(handle) = handle_from_url(&h.url) {
            if !skip_val("username", &handle) {
                add_pivot(&mut map, "username", &handle, "profile handle from result URL", 30, &srcs);
            }
        }
        if let Some(handle) = handle_from_url(&h.display_url) {
            if !skip_val("username", &handle) {
                add_pivot(&mut map, "username", &handle, "profile handle from result URL", 30, &srcs);
            }
        }
        // Domains (archive hits point at the original host too).
        let mut doms = vec![h.domain.clone()];
        if let Ok(u) = url::Url::parse(&h.display_url) {
            if let Some(d) = u.host_str() {
                doms.push(d.trim_start_matches("www.").to_ascii_lowercase());
            }
        }
        for d in doms {
            let dl = d.to_ascii_lowercase();
            if dl.is_empty()
                || matches!(
                    dl.as_str(),
                    "web.archive.org" | "archive.org" | "duckduckgo.com" | "www.google.com" | "google.com"
                )
                || skip_val("domain", &dl)
            {
                continue;
            }
            add_pivot(&mut map, "domain", &dl, "result domain", 5, &srcs);
        }
        // Emails / phones in snippets and fetched page text.
        for (kind, value) in webindex::extract_entities(&format!("{} {}", h.title, h.snippet)) {
            if !skip_val(&kind, &value) {
                let hint = "found in search metadata";
                let w = if kind == "email" { 22 } else { 14 };
                add_pivot(&mut map, &kind, &value, hint, w, &srcs);
            }
        }
        if let Some(p) = pages.iter().find(|p| p.canonical_url == h.canonical_url) {
            for (kind, value) in &p.entities {
                if !skip_val(kind, value) {
                    let hint = "found in fetched page text";
                    let w = if kind == "email" { 24 } else { 16 };
                    add_pivot(&mut map, kind, value, hint, w, &srcs);
                }
            }
        }
    }

    let mut list: Vec<PivotAcc> = map.into_values().collect();
    list.sort_by(|a, b| {
        b.weight
            .cmp(&a.weight)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.value.cmp(&b.value))
    });
    list.truncate(15);
    list.into_iter()
        .map(|p| {
            json!({
                "kind": pivot_kind(&p),
                "value": p.value,
                "hint": p.hint,
                "weight": p.weight,
                "count": p.count,
                "sources": p.sources,
            })
        })
        .collect()
}

fn pivot_kind(p: &PivotAcc) -> &'static str {
    if p.hint.contains("result domain") || p.weight == 5 {
        "domain"
    } else if p.hint.contains("email") || (p.value.contains('@') && p.value.contains('.') && !p.value.starts_with('@')) {
        "email"
    } else if p.hint.contains("phone") || p.value.starts_with('+') {
        "phone"
    } else {
        "username"
    }
}

fn top_counts(map: BTreeMap<String, usize>, n: usize) -> Vec<Value> {
    let mut v: Vec<(String, usize)> = map.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(n);
    v.into_iter().map(|(value, count)| json!({"value": value, "count": count})).collect()
}

fn build_facets(hits: &[RankedHit]) -> Value {
    let mut domains: BTreeMap<String, usize> = BTreeMap::new();
    let mut engines: BTreeMap<String, usize> = BTreeMap::new();
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    let mut years: BTreeMap<String, usize> = BTreeMap::new();
    let mut tiers: BTreeMap<String, usize> = BTreeMap::new();
    for h in hits {
        *domains.entry(h.domain.clone()).or_default() += 1;
        for e in &h.engines {
            *engines.entry(e.clone()).or_default() += 1;
        }
        *kinds.entry(h.source_kind.clone()).or_default() += 1;
        *tiers.entry(h.match_info.tier.clone()).or_default() += 1;
        if let Some(p) = &h.published {
            if let Some(y) = netmatch::extract_year(p) {
                *years.entry(y.to_string()).or_default() += 1;
            }
        }
    }
    let tier_rows: Vec<Value> = ["T0", "T1", "T2", "T3"]
        .iter()
        .filter_map(|t| {
            let count = tiers.get(*t).copied().unwrap_or(0);
            if count == 0 {
                None
            } else {
                Some(json!({"tier": t, "label": neteval::tier_label(t), "count": count}))
            }
        })
        .collect();
    json!({
        "domains": top_counts(domains, 12),
        "engines": top_counts(engines, 12),
        "kinds": top_counts(kinds, 8),
        "years": top_counts(years, 8),
        "tiers": tier_rows,
    })
}

fn connectors_json(_plan: &Plan, stats: &HashMap<String, EngineStat>) -> Vec<Value> {
    connectors::ALL_IDS
        .iter()
        .map(|id| {
            let available = connectors::available(id);
            let st = stats.get(*id);
            let selected = st.map(|s| s.selected).unwrap_or(false);
            let status = match st {
                None => {
                    if available {
                        "not_selected"
                    } else {
                        "unavailable"
                    }
                }
                Some(s) => {
                    if s.unavailable {
                        "unavailable"
                    } else if s.requests == 0 {
                        if s.wanted {
                            "budget_exhausted"
                        } else {
                            "not_applicable"
                        }
                    } else if s.hits > 0 {
                        "ok"
                    } else if s.errors > 0 && s.errors >= s.requests {
                        "error"
                    } else if s.errors > 0 {
                        "partial"
                    } else {
                        "no_results"
                    }
                }
            };
            let note = if selected && st.map(|s| s.wanted).unwrap_or(false) {
                String::new()
            } else {
                connectors::availability_note(id)
            };
            json!({
                "id": id,
                "label": connectors::label(id),
                "kind": connectors::kind(id),
                "available": available,
                "selected": selected,
                "status": status,
                "requests": st.map(|s| s.requests).unwrap_or(0),
                "hits": st.map(|s| s.hits).unwrap_or(0),
                "errors": st.map(|s| s.errors).unwrap_or(0),
                "ms": st.map(|s| s.ms as i64).unwrap_or(0),
                "last_error": st.and_then(|s| s.last_error.clone()),
                "note": note,
            })
        })
        .collect()
}

struct VerifyStats {
    attempted: usize,
    succeeded: usize,
    failed: usize,
    bytes: u64,
    skipped_budget: bool,
}

fn verify_pages(
    plan: &Plan,
    opts: &SearchOpts,
    hits: &mut [RankedHit],
    started: Instant,
    pages: &mut Vec<FetchedPage>,
) -> VerifyStats {
    let mut vs = VerifyStats {
        attempted: 0,
        succeeded: 0,
        failed: 0,
        bytes: 0,
        skipped_budget: false,
    };
    let max_pages = plan.budget.max_pages.min(hits.len());
    if max_pages == 0 {
        return vs;
    }
    // One short-lived client per request so the timeout can be clamped to the
    // remaining run budget: robots.txt + page fetch together never run far past
    // `max_seconds`.
    let build = |secs: u64| -> Result<Fetcher> {
        let cfg = CrawlConfig {
            max_pages: 1,
            max_depth: 0,
            timeout_secs: secs.max(1),
            allow_private: false,
            delay_ms: 0,
            proxy: opts.proxy.clone(),
        };
        Fetcher::new(&cfg)
    };
    let mut robots_cache: HashMap<String, Option<crawl::Robots>> = HashMap::new();
    let mut last_host: HashMap<String, Instant> = HashMap::new();
    let deadline = started + Duration::from_secs(plan.budget.max_seconds);

    for (i, h) in hits.iter_mut().take(max_pages).enumerate() {
        if vs.bytes >= plan.budget.max_bytes || deadline.saturating_duration_since(Instant::now()) < Duration::from_secs(1) {
            vs.skipped_budget = true;
            break;
        }
        let checked = match crawl::check_url(&h.url, false) {
            Ok(u) => u,
            Err(e) => {
                vs.failed += 1;
                h.match_info.fetch_error = Some(short_err(&e));
                continue;
            }
        };
        let origin = origin_key(&checked);
        if !robots_cache.contains_key(&origin) {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem < Duration::from_secs(1) {
                vs.skipped_budget = true;
                break;
            }
            let rsecs = plan.budget.per_request_timeout.min(4).min(rem.as_secs().max(1)).max(1);
            let robots = match build(rsecs) {
                Ok(rf) => crawl::fetch_robots(&rf, &checked).ok(),
                Err(_) => None,
            };
            robots_cache.insert(origin.clone(), robots);
        }
        let disallowed = robots_cache
            .get(&origin)
            .and_then(|r| r.as_ref())
            .map(|r| !r.allows(&checked))
            .unwrap_or(false);
        if disallowed {
            vs.failed += 1;
            h.match_info.fetch_error = Some("robots.txt disallow".into());
            continue;
        }
        if let Some(t) = last_host.get(&origin) {
            let elapsed = t.elapsed();
            let gap = Duration::from_millis(200);
            if elapsed < gap {
                std::thread::sleep(gap - elapsed);
            }
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem < Duration::from_secs(1) {
            vs.skipped_budget = true;
            break;
        }
        let psecs = plan.budget.per_request_timeout.min(rem.as_secs().max(1)).max(1);
        let fetcher = match build(psecs) {
            Ok(f) => f,
            Err(e) => {
                for hh in hits.iter_mut().skip(i).take(max_pages - i) {
                    hh.match_info.fetch_error = Some(short_err(&e));
                }
                return vs;
            }
        };
        last_host.insert(origin.clone(), Instant::now());
        vs.attempted += 1;
        let f = match fetcher.get(&checked) {
            Ok(f) => f,
            Err(e) => {
                vs.failed += 1;
                h.match_info.fetch_error = Some(short_err(&e));
                continue;
            }
        };
        if !(200..300).contains(&f.status) {
            vs.failed += 1;
            h.match_info.fetch_error = Some(format!("http {}", f.status));
            continue;
        }
        let body = &f.body;
        if body.is_empty() {
            vs.failed += 1;
            h.match_info.fetch_error = Some("empty response body".into());
            continue;
        }
        vs.bytes += body.len() as u64;
        let raw_text = String::from_utf8_lossy(body);
        let mut text = netmatch::collapse_ws(&connectors::html_unescape(&crawl::strip_tags(&raw_text)));
        if text.chars().count() > 400_000 {
            text = text.chars().take(400_000).collect();
        }
        let sha = sha256_hex(body);
        let entities = webindex::extract_entities(&text);
        let orig_canon = h.canonical_url.clone();
        let final_url = f.final_url.clone();
        h.url = final_url.to_string();
        if let Some((newc, newd)) = netrank::canonicalize_url(final_url.as_str()) {
            if newc != h.canonical_url {
                h.canonical_url = newc.clone();
                h.display_url = netrank::display_url(&newc);
                h.domain = newd;
            }
        }
        let mut mi = neteval::evaluate(
            &plan.selector,
            &plan.variant_values,
            &h.title,
            &h.snippet,
            &h.canonical_url,
            &h.engines,
            Some(&text),
        );
        mi.contexts = netmatch::find_context(&text, &plan.selector, &plan.variant_values, 3);
        mi.fetch_error = None;
        h.match_info = mi;
        h.score = netrank::recompute_score(h, &plan.selector.kind);
        pages.push(FetchedPage {
            canonical_url: h.canonical_url.clone(),
            final_url: final_url.to_string(),
            http_status: f.status,
            sha256: sha,
            text,
            entities,
        });
        let _ = orig_canon;
        vs.succeeded += 1;
    }
    vs
}

/// Run a complete open-web search. `web_db` optionally persists the run.
pub fn search(input: &str, opts: &SearchOpts, web_db: Option<&Path>) -> Result<Value> {
    let started = Instant::now();
    let plan = netplan::plan(input, opts)?;
    let deadline = started + Duration::from_secs(plan.budget.max_seconds);
    let proxy = opts.proxy.as_deref();
    let client = connectors::client(plan.budget.per_request_timeout, proxy)?;

    let mut stats: HashMap<String, EngineStat> = HashMap::new();
    for id in connectors::ALL_IDS {
        if plan.engines_requested.iter().any(|e| e == id) {
            let avail = connectors::available(id);
            stats.insert((*id).to_string(), EngineStat::new(true, !avail));
        }
    }
    let active: Vec<String> = plan
        .engines_requested
        .iter()
        .filter(|id| connectors::available(id))
        .cloned()
        .collect();

    // Schedule: strongest query first, every interested connector once, then
    // the next query. This spreads the budget across connectors fairly.
    let mut tasks: Vec<(usize, &netplan::PlannedQuery, bool, String)> = Vec::new();
    let all_queries: Vec<(&netplan::PlannedQuery, bool)> = plan
        .queries
        .iter()
        .map(|q| (q, false))
        .chain(plan.dorks.iter().map(|q| (q, true)))
        .collect();
    for (qi, (pq, is_dork)) in all_queries.iter().enumerate() {
        for eng in &active {
            if connectors::wants(eng, &plan.selector.kind, &pq.purpose, *is_dork) {
                tasks.push((qi, *pq, *is_dork, eng.clone()));
                if let Some(st) = stats.get_mut(eng) {
                    st.wanted = true;
                }
            }
        }
    }

    let mut raw: Vec<connectors::Hit> = Vec::new();
    let mut requests_made = 0usize;
    let mut queries_executed = 0usize;
    let mut last_query_idx: Option<usize> = None;
    let mut budget_hit = false;
    let mut deadline_hit = false;
    let mut disabled: HashMap<String, bool> = HashMap::new();

    'outer: for (qi, pq, _is_dork, eng) in &tasks {
        if *qi != last_query_idx.unwrap_or(usize::MAX) {
            last_query_idx = Some(*qi);
            queries_executed += 1;
        }
        if requests_made >= plan.budget.max_requests {
            budget_hit = true;
            break;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem < Duration::from_secs(2) {
            deadline_hit = true;
            break;
        }
        let eff_timeout = plan.budget.per_request_timeout.min(rem.as_secs().max(1));
        if *disabled.get(eng).unwrap_or(&false) {
            continue;
        }
        let limit = if *qi == 0 {
            opts.limit.clamp(10, 25)
        } else {
            8
        };
        let rq = ConnQuery {
            query: pq.q.as_str(),
            kind: plan.selector.kind.as_str(),
            selector_value: plan.selector.value.as_str(),
            domain: plan.selector.domain.as_deref(),
            since: opts.since.as_deref(),
            lang: opts.lang.as_deref(),
            region: opts.region.as_deref(),
            limit,
            timeout_secs: eff_timeout,
        };
        let t0 = Instant::now();
        let res = connectors::search(eng, &client, &rq);
        let ms = t0.elapsed().as_millis();
        requests_made += 1;
        let st = stats.entry(eng.clone()).or_insert_with(|| EngineStat::new(true, false));
        st.requests += 1;
        st.ms += ms;
        match res {
            Ok(hits) => {
                st.hits += hits.len();
                raw.extend(hits);
            }
            Err(e) => {
                st.errors += 1;
                let msg = short_err(&e);
                let bot = msg.to_ascii_lowercase().contains("bot check")
                    || msg.to_ascii_lowercase().contains("captcha");
                st.last_error = Some(msg);
                if bot || st.errors >= 2 {
                    disabled.insert(eng.clone(), true);
                }
            }
        }
        if Instant::now() >= deadline {
            deadline_hit = true;
            break 'outer;
        }
    }

    // Fusion, dedupe, initial match evaluation.
    let raw_count = raw.len();
    let mut hits = netrank::rank(raw, &plan, opts.since.as_deref());
    let deduped = hits.len();

    // Optional page verification of top hits.
    let mut pages: Vec<FetchedPage> = Vec::new();
    let vs = verify_pages(&plan, opts, &mut hits, started, &mut pages);

    // Fill contexts for unverified hits from their metadata.
    for h in hits.iter_mut() {
        if h.match_info.contexts.is_empty() {
            let meta = format!("{} {}", h.title, h.snippet);
            h.match_info.contexts =
                netmatch::find_context(&meta, &plan.selector, &plan.variant_values, 2);
        }
    }
    netrank::resort(&mut hits);
    hits.truncate(opts.limit.clamp(1, 100));

    let facets = build_facets(&hits);
    let pivots = build_pivots(&plan, &hits, &pages);
    let connectors_out = connectors_json(&plan, &stats);
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let verified = hits
        .iter()
        .filter(|h| matches!(h.match_info.tier.as_str(), "T0" | "T1"))
        .count();
    let fetched = hits.iter().filter(|h| h.match_info.in_text.is_some()).count();

    let mut plan_json = serde_json::to_value(&plan)?;
    if plan_json.get("engines").is_none() {
        plan_json["deep"] = json!(plan.mode == "deep");
    }
    let mut value = json!({
        "query": plan.input,
        "plan": plan_json,
        "hits": hits,
        "facets": facets,
        "pivots": pivots,
        "connectors": connectors_out,
        "stats": {
            "raw_hits": raw_count,
            "deduped": deduped,
            "returned": hits.len(),
            "fetched": fetched,
            "verify_attempted": vs.attempted,
            "verify_succeeded": vs.succeeded,
            "verify_failed": vs.failed,
            "fetched_bytes": vs.bytes,
            "verified_strong": verified,
            "queries_executed": queries_executed,
            "requests_made": requests_made,
            "elapsed_ms": elapsed_ms,
            "budget_hit": budget_hit,
            "deadline_hit": deadline_hit,
            "verify_skipped_budget": vs.skipped_budget,
            "budget": plan.budget,
        },
        "notice": "Open-web discovery, not a full-web index. T0/T1 = verified in fetched page or strong profile match; T2/T3 = probable/possible. Public GET only; CAPTCHAs are never bypassed."
    });

    if let Some(db) = web_db {
        match webindex::save_run(db, &value, &pages, elapsed_ms) {
            Ok(st) => {
                value["saved"] = json!({
                    "db": db.display().to_string(),
                    "query_id": st.query_id,
                    "documents": st.documents,
                    "fetched": st.fetched,
                    "hits": st.hits,
                    "entities": st.entities,
                });
            }
            Err(e) => {
                value["saved"] = json!({"db": db.display().to_string(), "error": format!("{e:#}")});
            }
        }
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_profile_handles() {
        assert_eq!(handle_from_url("https://github.com/BobbyIvanov/repo").as_deref(), Some("bobbyivanov"));
        assert_eq!(handle_from_url("https://bsky.app/profile/bobby.bsky.social").as_deref(), Some("bobby.bsky.social"));
        assert_eq!(handle_from_url("https://t.me/bobby_ivanov").as_deref(), Some("bobby_ivanov"));
        assert_eq!(handle_from_url("https://x.com/bnivanovX/status/1").as_deref(), Some("bnivanovx"));
        assert_eq!(handle_from_url("https://reddit.com/user/some_one/").as_deref(), Some("some_one"));
        assert_eq!(handle_from_url("https://github.com/search?q=bobby"), None);
        assert_eq!(handle_from_url("https://example.com/user/bobby"), None);
        assert_eq!(handle_from_url("https://bsky.app/profile/handle.invalid"), None);
    }

    #[test]
    fn handle_sanity() {
        assert!(looks_like_handle("bobby"));
        assert!(!looks_like_handle("ab"));
        assert!(!looks_like_handle("search"));
        let _ = short_err(&anyhow::anyhow!("a  b\nc"));
    }
}
