//! Fusion, dedupe, ranking and result types for open-web search.
//!
//! Discovery score combines weighted reciprocal rank fusion (RRF) across
//! connectors/queries with the local↔web match confidence (T0..T3), source
//! trust, cross-engine corroboration and freshness, minus a small spam
//! penalty. Dedupe is by canonical URL, exact normalized title+snippet hash,
//! and 64-bit SimHash + Jaccard near-duplicate check.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::connectors::{self, Hit as RawHit};
use crate::neteval::{self, MatchInfo};
use crate::netmatch;
use crate::netplan::{tokens_of, Plan};

pub const RRF_K: f32 = 60.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankedHit {
    pub rank: usize,
    /// Final discovery score 0..1.
    pub score: f32,
    /// Weighted reciprocal rank fusion value.
    pub rrf: f32,
    /// Resolvable URL (Wayback snapshot URL for archive hits).
    pub url: String,
    pub canonical_url: String,
    /// Short human-readable URL (original URL for archive hits).
    pub display_url: String,
    pub domain: String,
    pub title: String,
    pub snippet: String,
    pub engines: Vec<String>,
    pub queries: Vec<String>,
    /// Number of distinct connectors that returned this result.
    pub corroboration: usize,
    /// Connector kind of the most trusted engine (web/social/archive/...).
    pub source_kind: String,
    pub published: Option<String>,
    pub image: Option<String>,
    #[serde(default)]
    pub extra: Vec<String>,
    /// Alternate URLs merged as duplicates.
    #[serde(default)]
    pub also_at: Vec<String>,
    pub match_info: MatchInfo,
}

pub fn source_trust(engine: &str) -> f32 {
    match engine {
        "wikipedia" => 0.86,
        "github" => 0.86,
        "brave" | "google_cse" => 0.78,
        "duckduckgo" | "searxng" => 0.68,
        "wayback" => 0.66,
        "crt" => 0.62,
        "hackernews" => 0.60,
        "bluesky" => 0.58,
        "mastodon" => 0.54,
        _ => 0.50,
    }
}

fn is_tracking_param(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    k.starts_with("utm_")
        || matches!(
            k.as_str(),
            "fbclid"
                | "gclid"
                | "dclid"
                | "msclkid"
                | "yclid"
                | "igshid"
                | "mc_cid"
                | "mc_eid"
                | "_openstat"
                | "spm"
                | "ref_src"
                | "ref_url"
        )
}

/// Canonical URL + domain for dedupe. Drops fragments, `www.`, default
/// ports, tracking parameters and trailing slashes; sorts query pairs.
pub fn canonicalize_url(raw: &str) -> Option<(String, String)> {
    let u = url::Url::parse(raw.trim()).ok()?;
    let scheme = u.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    if !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    let host_raw = u.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    let host = host_raw.strip_prefix("www.").unwrap_or(&host_raw).to_string();
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    let port = match u.port() {
        Some(p) if !((scheme == "http" && p == 80) || (scheme == "https" && p == 443)) => Some(p),
        _ => None,
    };
    let mut path = u.path().to_string();
    while path.contains("//") {
        path = path.replace("//", "/");
    }
    if path.len() > 1 {
        path = path.trim_end_matches('/').to_string();
    }
    if path.is_empty() {
        path = "/".into();
    }
    let mut pairs: Vec<(String, String)> = u
        .query_pairs()
        .filter(|(k, _)| !is_tracking_param(k))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    pairs.sort();
    let mut out = format!("{scheme}://{host}");
    if let Some(p) = port {
        out.push_str(&format!(":{p}"));
    }
    out.push_str(&path);
    if !pairs.is_empty() {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in &pairs {
            ser.append_pair(k, v);
        }
        let qs = ser.finish();
        if !qs.is_empty() {
            out.push('?');
            out.push_str(&qs);
        }
    }
    Some((out, host))
}

/// Short human-readable form of a canonical URL.
pub fn display_url(canonical: &str) -> String {
    let s = canonical
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(canonical);
    let s = s.strip_prefix("www.").unwrap_or(s);
    let trimmed = s.trim_end_matches('/');
    let shown = if trimmed.is_empty() { s } else { trimmed };
    cap(shown, 90)
}

fn short_original(raw: &str) -> String {
    let s = raw
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(raw);
    cap(s.trim_end_matches('/'), 90)
}

fn cap(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(n.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn fnv1a64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn hamming(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

fn jaccard(a: &HashSet<String>, b: &HashSet<String>) -> f32 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = a.iter().filter(|w| b.contains(*w)).count() as f32;
    let union = (a.len() + b.len()) as f32 - inter;
    if union <= 0.0 {
        0.0
    } else {
        inter / union
    }
}

const STOPWORDS: &[&str] = &[
    "the", "and", "for", "with", "from", "this", "that", "site", "http", "https", "www",
    "com", "org", "net", "html", "php", "index", "page", "profile", "user", "users", "home",
    "about", "more", "все", "для", "что", "как", "это", "страница", "профиль", "сайт",
];

fn meaningful_tokens(s: &str, limit: usize) -> Vec<String> {
    tokens_of(&netmatch::collapse_ws(&netmatch::fold(s)))
        .into_iter()
        .filter(|w| w.chars().count() >= 2 && !STOPWORDS.contains(&w.as_str()))
        .take(limit)
        .collect()
}

fn content_signature(title: &str, snippet: &str) -> (HashSet<String>, u64) {
    let t_tokens = meaningful_tokens(title, 30);
    let s_tokens = meaningful_tokens(snippet, 80);
    let mut set: HashSet<String> = HashSet::new();
    for w in &t_tokens {
        set.insert(w.clone());
    }
    for w in &s_tokens {
        set.insert(w.clone());
    }
    let mut votes = [0i32; 64];
    let weighted = t_tokens
        .iter()
        .chain(t_tokens.iter())
        .chain(s_tokens.iter());
    for w in weighted {
        let h = fnv1a64(w);
        for (bit, vote) in votes.iter_mut().enumerate() {
            if (h >> bit) & 1 == 1 {
                *vote += 1;
            } else {
                *vote -= 1;
            }
        }
    }
    let mut sim = 0u64;
    for (bit, v) in votes.iter().enumerate() {
        if *v > 0 {
            sim |= 1u64 << bit;
        }
    }
    (set, sim)
}

fn content_hash(title: &str, snippet: &str) -> (u64, usize) {
    let t = netmatch::collapse_ws(&netmatch::fold(title));
    let s = netmatch::collapse_ws(&netmatch::fold(snippet));
    let len = t.chars().count() + s.chars().count();
    (fnv1a64(&format!("{t}|{s}")), len)
}

fn spam_penalty(canonical: &str, title: &str, kind: &str) -> f32 {
    let host = canonical
        .split_once("://")
        .map(|(_, r)| r.split('/').next().unwrap_or(""))
        .unwrap_or("");
    let tld = host.rsplit('.').next().unwrap_or("");
    let mut pen = 0.0f32;
    if matches!(
        tld,
        "xyz" | "top" | "click" | "loan" | "work" | "gq" | "tk" | "ml" | "cf" | "buzz" | "icu"
            | "rest" | "monster"
    ) {
        pen += 0.04;
    }
    if kind != "text" {
        let t = title.to_lowercase();
        const SPAM: &[&str] = &[
            "casino", "viagra", "porn", "xxx", "betting", "crypto giveaway", "free download crack",
            "escort", "escort service",
        ];
        if SPAM.iter().any(|w| t.contains(w)) {
            pen += 0.12;
        }
    }
    let letters = title.chars().filter(|c| c.is_alphabetic()).count();
    let upper = title.chars().filter(|c| c.is_uppercase()).count();
    if letters >= 12 && upper * 10 >= letters * 7 {
        pen += 0.03;
    }
    pen.min(0.2)
}

struct Agg {
    canonical: String,
    url: String,
    display_url: String,
    has_explicit_display: bool,
    domain: String,
    title: String,
    snippet: String,
    engines: Vec<String>,
    queries: Vec<String>,
    extras: Vec<String>,
    also_at: Vec<String>,
    best_by_engine: HashMap<String, f32>,
    extra_contrib: f32,
    raw_count: usize,
    best_rank: usize,
    image: Option<String>,
    published: Option<String>,
    content_hash: u64,
    content_len: usize,
    simhash: u64,
    tokens: HashSet<String>,
}

impl Agg {
    fn new(hit: RawHit, contrib: f32, canonical: String, domain: String) -> Agg {
        let title = if hit.title.trim().is_empty() {
            domain.clone()
        } else {
            hit.title.trim().to_string()
        };
        let snippet = hit.snippet.trim().to_string();
        let (tokens, simhash) = content_signature(&title, &snippet);
        let (content_hash, content_len) = content_hash(&title, &snippet);
        let explicit = hit.display_url.as_deref().map(short_original);
        let display = explicit
            .clone()
            .unwrap_or_else(|| display_url(&canonical));
        let mut best_by_engine = HashMap::new();
        best_by_engine.insert(hit.engine.clone(), contrib);
        let mut extras = Vec::new();
        if let Some(e) = hit.extra.clone() {
            if !e.is_empty() {
                extras.push(e);
            }
        }
        Agg {
            canonical,
            url: hit.url.trim().to_string(),
            display_url: display,
            has_explicit_display: explicit.is_some(),
            domain,
            title,
            snippet,
            engines: vec![hit.engine.clone()],
            queries: vec![hit.query.clone()],
            extras,
            also_at: Vec::new(),
            best_by_engine,
            extra_contrib: 0.0,
            raw_count: 1,
            best_rank: hit.rank.max(1),
            image: hit.image.clone(),
            published: hit.published.clone(),
            content_hash,
            content_len,
            simhash,
            tokens,
        }
    }

    fn absorb(&mut self, hit: RawHit, contrib: f32, canonical: &str) {
        let mut bonus = 0.0f32;
        match self.best_by_engine.get(&hit.engine).copied() {
            Some(old) if old >= contrib => bonus = contrib * 0.2,
            Some(old) => {
                bonus = old * 0.2;
                self.best_by_engine.insert(hit.engine.clone(), contrib);
            }
            None => {
                self.best_by_engine.insert(hit.engine.clone(), contrib);
            }
        }
        self.extra_contrib += bonus;
        if !self.engines.iter().any(|e| e == &hit.engine) {
            self.engines.push(hit.engine.clone());
        }
        if !self.queries.iter().any(|q| q.eq_ignore_ascii_case(&hit.query)) && self.queries.len() < 8
        {
            self.queries.push(hit.query.clone());
        }
        if let Some(e) = hit.extra.clone() {
            if !e.is_empty() && !self.extras.iter().any(|x| x == &e) && self.extras.len() < 5 {
                self.extras.push(e);
            }
        }
        if let Some(img) = hit.image.clone() {
            if self.image.is_none() {
                self.image = Some(img);
            }
        }
        if self.published.is_none() {
            self.published = hit.published.clone();
        }
        if !self.has_explicit_display {
            if let Some(d) = hit.display_url.as_deref().map(short_original) {
                self.display_url = d;
                self.has_explicit_display = true;
            }
        }
        self.best_rank = self.best_rank.min(hit.rank.max(1));
        if canonical != self.canonical && !self.also_at.iter().any(|u| u == canonical) && self.also_at.len() < 5 {
            self.also_at.push(canonical.to_string());
        }
        let new_title = if hit.title.trim().is_empty() { None } else { Some(hit.title.trim().to_string()) };
        if let Some(t) = new_title {
            if t.chars().count() > self.title.chars().count() + 6 && self.title != self.domain {
                self.title = t;
            }
        }
        let sn = hit.snippet.trim();
        if sn.chars().count() > self.snippet.chars().count() + 12 {
            self.snippet = sn.to_string();
        }
        self.raw_count += 1;
    }

    fn finish(self, plan: &Plan) -> RankedHit {
        let mut engines = self.engines.clone();
        engines.sort_by(|a, b| {
            source_trust(b)
                .total_cmp(&source_trust(a))
                .then_with(|| a.cmp(b))
        });
        let source_kind = engines
            .first()
            .map(|e| connectors::kind(e))
            .unwrap_or("web")
            .to_string();
        let match_info = neteval::evaluate(
            &plan.selector,
            &plan.variant_values,
            &self.title,
            &self.snippet,
            &self.canonical,
            &engines,
            None,
        );
        let rrf = self.best_by_engine.values().sum::<f32>() + self.extra_contrib;
        let rrf_norm = (rrf * 30.0).min(1.0);
        let corroboration = engines.len();
        let corr_norm = ((corroboration as f32 - 1.0) / 2.0).clamp(0.0, 1.0);
        let trust = engines
            .iter()
            .map(|e| source_trust(e))
            .fold(0.0f32, f32::max);
        let freshness = netmatch::freshness_score(self.published.as_deref());
        let spam = spam_penalty(&self.canonical, &self.title, &plan.selector.kind);
        let score = (0.30 * rrf_norm
            + 0.52 * match_info.score
            + 0.09 * corr_norm
            + 0.05 * trust
            + 0.04 * freshness
            - spam)
            .clamp(0.0, 1.0);
        RankedHit {
            rank: 0,
            score: neteval::round4(score),
            rrf: neteval::round4(rrf),
            url: self.url,
            canonical_url: self.canonical,
            display_url: self.display_url,
            domain: self.domain,
            title: self.title,
            snippet: self.snippet,
            engines,
            queries: self.queries,
            corroboration,
            source_kind,
            published: self.published,
            image: self.image,
            extra: self.extras,
            also_at: self.also_at,
            match_info,
        }
    }
}

/// Recompute discovery score after page verification upgrades `match_info`.
pub fn recompute_score(hit: &RankedHit, kind: &str) -> f32 {
    let rrf_norm = (hit.rrf * 30.0).min(1.0);
    let corr_norm = ((hit.corroboration as f32 - 1.0) / 2.0).clamp(0.0, 1.0);
    let trust = hit
        .engines
        .iter()
        .map(|e| source_trust(e))
        .fold(0.0f32, f32::max);
    let freshness = netmatch::freshness_score(hit.published.as_deref());
    let spam = spam_penalty(&hit.canonical_url, &hit.title, kind);
    let score = (0.30 * rrf_norm
        + 0.52 * hit.match_info.score
        + 0.09 * corr_norm
        + 0.05 * trust
        + 0.04 * freshness
        - spam)
        .clamp(0.0, 1.0);
    neteval::round4(score)
}

/// Sort by discovery score and assign 1-based ranks.
pub fn resort(hits: &mut [RankedHit]) {
    hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.rrf.total_cmp(&a.rrf))
            .then_with(|| a.canonical_url.cmp(&b.canonical_url))
            .then(Ordering::Equal)
    });
    for (i, h) in hits.iter_mut().enumerate() {
        h.rank = i + 1;
    }
}

/// Fuse raw connector hits into deduplicated, ranked results (not yet
/// page-verified; netsearch upgrades match tiers after fetching).
pub fn rank(raw: Vec<RawHit>, plan: &Plan, since: Option<&str>) -> Vec<RankedHit> {
    let mut weights: HashMap<String, f32> = HashMap::new();
    for q in plan.queries.iter().chain(plan.dorks.iter()) {
        weights.insert(q.q.to_lowercase(), q.weight);
    }
    let mut aggs: Vec<Agg> = Vec::new();
    for hit in raw {
        if !netmatch::since_ok(hit.published.as_deref(), since) {
            continue;
        }
        let Some((canon, domain)) = canonicalize_url(&hit.url) else {
            continue;
        };
        let weight = weights
            .get(&hit.query.to_lowercase())
            .copied()
            .unwrap_or(0.85);
        let contrib = weight / (RRF_K + hit.rank.max(1) as f32);
        let (tokens, sim) = content_signature(&hit.title, &hit.snippet);
        let (chash, clen) = content_hash(&hit.title, &hit.snippet);
        let usable_content = tokens.len() >= 4 && clen >= 24;

        let mut found: Option<usize> = aggs.iter().position(|a| a.canonical == canon);
        if found.is_none() && usable_content {
            found = aggs
                .iter()
                .position(|a| a.tokens.len() >= 4 && a.content_len >= 24 && a.content_hash == chash);
        }
        if found.is_none() && usable_content {
            found = aggs.iter().position(|a| {
                a.tokens.len() >= 4
                    && hamming(a.simhash, sim) <= 3
                    && jaccard(&a.tokens, &tokens) >= 0.5
            });
        }
        match found {
            Some(i) => aggs[i].absorb(hit, contrib, &canon),
            None => aggs.push(Agg::new(hit, contrib, canon, domain)),
        }
    }
    let mut hits: Vec<RankedHit> = aggs.into_iter().map(|a| a.finish(plan)).collect();
    hits.truncate(300);
    resort(&mut hits);
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connectors::Hit as RawHit;
    use crate::netplan::{plan, SearchOpts};

    fn raw(engine: &str, query: &str, rank: usize, url: &str, title: &str, snippet: &str) -> RawHit {
        RawHit {
            engine: engine.into(),
            query: query.into(),
            rank,
            url: url.into(),
            display_url: None,
            title: title.into(),
            snippet: snippet.into(),
            published: None,
            image: None,
            extra: None,
            engine_score: None,
        }
    }

    #[test]
    fn canonicalization_strips_noise() {
        let (c, d) = canonicalize_url("https://www.Example.com:443/a/b/?utm_source=x&b=2&a=1#frag").unwrap();
        assert_eq!(c, "https://example.com/a/b?a=1&b=2");
        assert_eq!(d, "example.com");
        let (c, _) = canonicalize_url("http://example.com/").unwrap();
        assert_eq!(c, "http://example.com/");
        assert!(canonicalize_url("ftp://example.com/file").is_none());
        assert!(canonicalize_url("javascript:alert(1)").is_none());
    }

    #[test]
    fn same_url_across_engines_is_fused() {
        let p = plan("bobby ivanov", &SearchOpts::default()).unwrap();
        let hits = vec![
            raw("duckduckgo", "bobby ivanov", 1, "https://vk.com/bobby.ivanov?utm_source=x", "Bobby Ivanov | VK", "Bobby Ivanov profile on VK"),
            raw("wikipedia", "bobby ivanov", 3, "https://vk.com/bobby.ivanov", "Bobby Ivanov | VK", "Bobby Ivanov profile on VK"),
        ];
        let ranked = rank(hits, &p, None);
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].corroboration, 2);
        assert_eq!(ranked[0].engines.len(), 2);
        assert!(ranked[0].rrf > 0.02);
        assert!(ranked[0].also_at.is_empty());
    }

    #[test]
    fn identical_content_different_urls_is_merged() {
        let p = plan("bobby ivanov", &SearchOpts::default()).unwrap();
        let title = "Bobby Ivanov profile page on VK";
        let snippet = "Bobby Ivanov profile page on VK social network with photos and friends";
        let hits = vec![
            raw("duckduckgo", "bobby ivanov", 1, "https://vk.com/bobby.ivanov", title, snippet),
            raw("searxng", "bobby ivanov", 1, "https://vk.com/id123456", title, snippet),
        ];
        let ranked = rank(hits, &p, None);
        assert_eq!(ranked.len(), 1, "{ranked:?}");
        assert_eq!(ranked[0].also_at.len(), 1);
        assert_eq!(ranked[0].corroboration, 2);
    }

    #[test]
    fn since_filters_dated_hits() {
        let p = plan("bobby", &SearchOpts::default()).unwrap();
        let mut a = raw("hackernews", "bobby", 1, "https://news.ycombinator.com/item?id=1", "Bobby thread on Hacker News", "Discussion about bobby");
        a.published = Some("2015-01-01T00:00:00Z".into());
        let mut b = raw("hackernews", "bobby", 2, "https://news.ycombinator.com/item?id=2", "Bobby thread recent on Hacker News", "Discussion about bobby again");
        b.published = Some("2025-01-01T00:00:00Z".into());
        let ranked = rank(vec![a, b], &p, Some("2020"));
        assert_eq!(ranked.len(), 1);
        assert!(ranked[0].url.ends_with("id=2"));
    }
}
