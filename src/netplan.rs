//! Query planner for open-web search.
//!
//! Turns one user string into a typed selector (email, phone, username, name,
//! hash, domain, url or free text), a small set of high-value query variants,
//! dorks for deep mode, and hard request/page/time budgets. The planner is
//! pure: no network calls, deterministic, easy to unit-test.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};

use crate::{connectors, namefind};

/// Options shared by the CLI, HTTP API and MCP tool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchOpts {
    /// `fast`, `balanced` or `deep`.
    pub mode: String,
    /// Shorthand for `mode = "deep"`.
    pub deep: bool,
    /// Restrict to these connector ids (empty = every available connector).
    pub engines: Vec<String>,
    /// Lower bound for publication dates, e.g. `2020` or `2020-06-01`.
    pub since: Option<String>,
    /// UI/search language hint (`ru`, `en`, ...).
    pub lang: Option<String>,
    /// Region hint (`ru`, `us`, ...).
    pub region: Option<String>,
    /// Maximum hits returned (1..=100).
    pub limit: usize,
    /// Optional city for name queries.
    pub city: Option<String>,
    /// Override how many top pages are fetched for verification (0..=20).
    pub fetch: Option<usize>,
    /// Per-request timeout in seconds.
    pub timeout: Option<u64>,
    /// Whole-search time budget in seconds.
    pub max_seconds: Option<u64>,
    /// Optional HTTP/SOCKS proxy URL.
    pub proxy: Option<String>,
}

impl Default for SearchOpts {
    fn default() -> Self {
        Self {
            mode: "balanced".into(),
            deep: false,
            engines: Vec::new(),
            since: None,
            lang: None,
            region: None,
            limit: 20,
            city: None,
            fetch: None,
            timeout: None,
            max_seconds: None,
            proxy: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Selector {
    /// email | phone | username | name | hash | domain | url | text
    pub kind: String,
    /// Trimmed value after any typed prefix (`email:` etc.).
    pub raw: String,
    /// Normalized primary value (lower-case email/hash/domain/username, E.164-ish phone, spaced name).
    pub value: String,
    /// Name tokens or free-text tokens, lower-case.
    pub tokens: Vec<String>,
    /// Extra context tokens (currently the optional city).
    pub context_tokens: Vec<String>,
    pub local_part: Option<String>,
    pub domain: Option<String>,
    /// Digits-only phone / numeric selector.
    pub digits: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlannedQuery {
    pub q: String,
    pub purpose: String,
    pub weight: f32,
    pub dork: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Budget {
    /// Distinct primary query strings (dorks have a separate cap).
    pub max_queries: usize,
    /// Connector-query requests across all engines.
    pub max_requests: usize,
    pub max_dorks: usize,
    /// Top pages fetched for selector verification.
    pub max_pages: usize,
    /// Soft cap on downloaded verification bytes.
    pub max_bytes: u64,
    pub max_seconds: u64,
    pub per_request_timeout: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Plan {
    pub input: String,
    /// Mode after validation: fast | balanced | deep.
    pub mode: String,
    pub kind: String,
    pub selector: Selector,
    /// Primary queries for general web engines, strongest first.
    pub queries: Vec<PlannedQuery>,
    /// Operator-heavy queries, executed in deep mode only.
    pub dorks: Vec<PlannedQuery>,
    /// Normalized variants useful for matching (not all sent as queries).
    pub variant_values: Vec<String>,
    pub budget: Budget,
    /// Connector ids selected for this run (auto = available connectors).
    pub engines_requested: Vec<String>,
    pub notes: Vec<String>,
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn normalize_mode(opts: &SearchOpts) -> Result<String> {
    if opts.deep {
        return Ok("deep".into());
    }
    match opts.mode.trim().to_ascii_lowercase().as_str() {
        "" | "balanced" | "normal" | "default" => Ok("balanced".into()),
        "fast" | "quick" => Ok("fast".into()),
        "deep" => Ok("deep".into()),
        other => Err(anyhow!(
            "unknown mode `{other}` (use fast, balanced or deep)"
        )),
    }
}

fn title_words(s: &str) -> String {
    s.split_whitespace()
        .map(|w| {
            let mut ch = w.chars();
            match ch.next() {
                Some(first) => first.to_uppercase().collect::<String>() + ch.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn budget_for(mode: &str, opts: &SearchOpts) -> Budget {
    let (max_queries, max_requests, max_dorks, max_pages, max_bytes, max_seconds, timeout) =
        match mode {
            "fast" => (2usize, 6usize, 0usize, 2usize, 2 * 1024 * 1024u64, 15u64, 8u64),
            "deep" => (
                8usize,
                40usize,
                4usize,
                12usize,
                14 * 1024 * 1024u64,
                65u64,
                12u64,
            ),
            _ => (
                6usize,
                18usize,
                0usize,
                5usize,
                6 * 1024 * 1024u64,
                30u64,
                10u64,
            ),
        };
    Budget {
        max_queries,
        max_requests,
        max_dorks,
        max_pages: opts.fetch.unwrap_or(max_pages).min(20),
        max_bytes,
        max_seconds: opts.max_seconds.unwrap_or(max_seconds).clamp(5, 180),
        per_request_timeout: opts.timeout.unwrap_or(timeout).clamp(3, 30),
    }
}

fn is_email(s: &str) -> bool {
    if s.chars().any(char::is_whitespace) || s.matches('@').count() != 1 {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.starts_with('.') || domain.ends_with('.') {
        return false;
    }
    let local_ok = local
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-' | '\''));
    let domain_ok = domain.contains('.')
        && domain
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'));
    local_ok && domain_ok
}

fn is_hash(s: &str) -> bool {
    let t = s.trim();
    if t.starts_with("$2") && t.len() >= 20 {
        return true;
    }
    let hex_len = matches!(t.len(), 32 | 40 | 64 | 128);
    hex_len && t.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_url(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.starts_with("http://") || l.starts_with("https://")
}

fn phone_digits(s: &str) -> Option<String> {
    let allowed = s
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '+' | ' ' | '(' | ')' | '-' | '.'));
    if !allowed {
        return None;
    }
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    if (10..=15).contains(&digits.len()) {
        Some(digits)
    } else {
        None
    }
}

fn is_domain(s: &str) -> bool {
    if s.is_empty() || s.chars().any(char::is_whitespace) || s.contains('@') {
        return false;
    }
    let t = s.trim_matches('.');
    if t.is_empty() || t.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let Some((_, tld)) = t.rsplit_once('.') else {
        return false;
    };
    if tld.len() < 2 || !tld.chars().all(|c| c.is_alphabetic()) {
        return false;
    }
    t.chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-'))
        && !t.contains("..")
}

fn has_cyrillic(s: &str) -> bool {
    s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
}

fn looks_like_name(s: &str) -> bool {
    if s.contains('"')
        || s.contains(':')
        || s.chars().any(|c| c.is_ascii_digit())
    {
        return false;
    }
    let toks: Vec<&str> = s.split_whitespace().collect();
    if !(2..=5).contains(&toks.len()) {
        return false;
    }
    if !toks.iter().all(|t| {
        let core = t.trim_matches(|c: char| matches!(c, '.' | ',' | ')'));
        !core.is_empty()
            && core
                .chars()
                .all(|c| c.is_alphabetic() || c == '-' || c == '\'')
    }) {
        return false;
    }
    let all_cyr = toks.iter().all(|t| has_cyrillic(t));
    if all_cyr {
        return true;
    }
    // Latin multi-word input is only treated as a name when it does not look
    // like a normal free-text query ("rust programming", "best vpn 2025").
    const TEXT_HINTS: &[&str] = &[
        "the", "and", "or", "of", "for", "in", "on", "with", "how", "what", "why", "best",
        "guide", "tutorial", "search", "download", "free", "pdf", "github", "site", "news",
        "rust", "python", "programming", "osint", "leak", "database", "tools", "tool", "vpn",
        "review", "vs", "api", "docs", "email", "phone", "username", "name",
    ];
    !toks
        .iter()
        .any(|t| TEXT_HINTS.contains(&t.to_lowercase().as_str()))
}

fn detect_kind(body: &str, forced: Option<&str>) -> String {
    if let Some(f) = forced {
        if f != "auto" {
            return f.to_string();
        }
    }
    let s = body.trim();
    if is_email(s) {
        return "email".into();
    }
    if is_hash(s) {
        return "hash".into();
    }
    if is_url(s) {
        return "url".into();
    }
    if phone_digits(s).is_some() {
        return "phone".into();
    }
    if is_domain(s) {
        return "domain".into();
    }
    if let Some(rest) = s.strip_prefix('@') {
        if !rest.is_empty() && !rest.chars().any(char::is_whitespace) {
            return "username".into();
        }
    }
    if !s.chars().any(char::is_whitespace) {
        if has_cyrillic(s) && s.chars().all(|c| c.is_alphabetic() || c == '-' || c == '_') {
            return "name".into();
        }
        if s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            && s.chars().any(|c| c.is_ascii_alphabetic())
            && (2..=40).contains(&s.chars().count())
        {
            return "username".into();
        }
    }
    if looks_like_name(s) {
        return "name".into();
    }
    "text".into()
}

fn split_prefix(input: &str) -> (Option<&'static str>, &str) {
    let lower = input.to_lowercase();
    // Longer prefixes first so `e-mail:` wins over `email:` edge cases.
    const PREFIXES: &[(&str, &str)] = &[
        ("e-mail", "email"),
        ("email", "email"),
        ("phone", "phone"),
        ("tel", "phone"),
        ("username", "username"),
        ("user", "username"),
        ("nick", "username"),
        ("login", "username"),
        ("name", "name"),
        ("фио", "name"),
        ("ф.и.о.", "name"),
        ("hash", "hash"),
        ("domain", "domain"),
        ("site", "domain"),
        ("url", "url"),
        ("text", "text"),
        ("query", "text"),
        ("web", "auto"),
        ("search", "auto"),
    ];
    for (prefix, kind) in PREFIXES {
        let pat = format!("{prefix}:");
        if lower.starts_with(&pat) {
            let body = input[prefix.len() + 1..].trim();
            // `site:example.com query` is a dork, not a forced domain.
            let dorkish = body.chars().any(char::is_whitespace);
            let allows_spaces = matches!(*kind, "name" | "text" | "auto");
            if body.is_empty() || (dorkish && !allows_spaces) {
                continue;
            }
            return (Some(*kind), body);
        }
    }
    (None, input.trim())
}

fn push_query(list: &mut Vec<PlannedQuery>, seen: &mut Vec<String>, q: &str, purpose: &str, weight: f32) {
    let q = collapse_ws(q);
    if q.is_empty() {
        return;
    }
    let key = q.to_lowercase();
    if seen.iter().any(|s| *s == key) {
        return;
    }
    seen.push(key);
    list.push(PlannedQuery {
        q,
        purpose: purpose.into(),
        weight,
        dork: false,
    });
}

fn push_dork(list: &mut Vec<PlannedQuery>, seen: &mut Vec<String>, q: &str, purpose: &str) {
    let q = collapse_ws(q);
    if q.is_empty() {
        return;
    }
    let key = q.to_lowercase();
    if seen.iter().any(|s| *s == key) {
        return;
    }
    seen.push(key);
    list.push(PlannedQuery {
        q,
        purpose: purpose.into(),
        weight: 0.6,
        dork: true,
    });
}

fn push_variant(v: &mut Vec<String>, s: &str) {
    let s = collapse_ws(s);
    if s.is_empty() {
        return;
    }
    if !v.iter().any(|x| x.eq_ignore_ascii_case(&s) || x == &s) {
        v.push(s);
    }
}

/// Build a search plan from a raw input string.
pub fn plan(input: &str, opts: &SearchOpts) -> Result<Plan> {
    let raw_input = collapse_ws(input);
    if raw_input.is_empty() {
        return Err(anyhow!("query is empty"));
    }
    if raw_input.chars().count() > 500 {
        return Err(anyhow!("query is too long (max 500 chars)"));
    }
    let mode = normalize_mode(opts)?;
    let budget = budget_for(&mode, opts);
    let deep = mode == "deep";

    // Requested engines: validate names, keep user order, drop duplicates.
    let mut engines_requested: Vec<String> = Vec::new();
    for e in &opts.engines {
        let id = e.trim().to_ascii_lowercase();
        if id.is_empty() {
            continue;
        }
        if !connectors::is_known(&id) {
            return Err(anyhow!(
                "unknown engine `{id}` (known: {})",
                connectors::known_ids().join(", ")
            ));
        }
        if !engines_requested.contains(&id) {
            engines_requested.push(id);
        }
    }
    if engines_requested.is_empty() {
        engines_requested = connectors::available_ids();
    }

    let (forced, body) = split_prefix(&raw_input);
    let body = collapse_ws(body);
    let kind = detect_kind(&body, forced);

    let mut notes: Vec<String> = Vec::new();
    let city = opts.city.as_deref().map(collapse_ws).filter(|c| !c.is_empty());
    let ctx_tokens: Vec<String> = city
        .as_deref()
        .map(tokens_of)
        .unwrap_or_default();

    let mut queries: Vec<PlannedQuery> = Vec::new();
    let mut qseen: Vec<String> = Vec::new();
    let mut dorks: Vec<PlannedQuery> = Vec::new();
    let mut dseen: Vec<String> = Vec::new();
    let mut variants: Vec<String> = Vec::new();

    let (selector, primary_for_connectors): (Selector, String) = match kind.as_str() {
        "email" => {
            let value = body.trim_start_matches("mailto:").trim().to_lowercase();
            let (local, domain) = value
                .split_once('@')
                .map(|(l, d)| (Some(l.to_string()), Some(d.to_string())))
                .unwrap_or((None, None));
            if local.as_deref().unwrap_or("").is_empty() || domain.is_none() {
                return Err(anyhow!("not a valid email address: `{body}`"));
            }
            push_variant(&mut variants, &value);
            let at_variant = value.replace('@', "[at]");
            let at_spaced = value.replace('@', " (at) ");
            push_variant(&mut variants, &at_variant);
            push_variant(&mut variants, &at_spaced);
            if let Some(l) = &local {
                push_variant(&mut variants, l);
            }
            push_query(&mut queries, &mut qseen, &value, "exact_email", 1.0);
            if deep {
                push_query(&mut queries, &mut qseen, &at_variant, "obfuscated_at", 0.7);
            }
            push_dork(&mut dorks, &mut dseen, &format!("{value} filetype:pdf"), "documents");
            push_dork(&mut dorks, &mut dseen, &format!("\"{value}\" (password OR pass OR leak OR dump)"), "leak_mentions");
            (
                Selector {
                    kind: "email".into(),
                    raw: body.clone(),
                    value: value.clone(),
                    tokens: vec![value.clone()],
                    context_tokens: ctx_tokens.clone(),
                    local_part: local,
                    domain,
                    digits: None,
                },
                value,
            )
        }
        "phone" => {
            let digits = phone_digits(&body).ok_or_else(|| anyhow!("not a valid phone number: `{body}`"))?;
            let normalized = if digits.len() == 10 {
                format!("7{digits}")
            } else if digits.len() == 11 && digits.starts_with('8') {
                format!("7{}", &digits[1..])
            } else {
                digits.clone()
            };
            let e164 = format!("+{normalized}");
            let mut qs: Vec<(String, &str, f32)> = vec![(e164.clone(), "e164", 1.0)];
            if normalized.len() == 11 && normalized.starts_with('7') {
                let d = &normalized[1..];
                let fmt = format!("+7 {} {}-{}-{}", &d[0..3], &d[3..6], &d[6..8], &d[8..10]);
                let nat = format!("8 {} {}-{}-{}", &d[0..3], &d[3..6], &d[6..8], &d[8..10]);
                push_variant(&mut variants, &fmt);
                push_variant(&mut variants, &nat);
                push_variant(&mut variants, &normalized);
                push_variant(&mut variants, d);
                push_variant(&mut variants, &e164);
                qs = vec![
                    (fmt, "formatted", 1.0),
                    (e164.clone(), "e164", 0.95),
                    (nat, "national_8", 0.8),
                    (d.to_string(), "national_10", 0.7),
                ];
                if digits.len() == 10 {
                    notes.push("10-digit phone interpreted as +7 (CIS); raw digits are still searched.".into());
                }
            } else {
                push_variant(&mut variants, &e164);
                push_variant(&mut variants, &normalized);
            }
            for (q, purpose, w) in &qs {
                if !deep && *purpose != "formatted" && *purpose != "e164" {
                    continue;
                }
                push_query(&mut queries, &mut qseen, q, purpose, *w);
            }
            push_dork(&mut dorks, &mut dseen, &format!("{e164} filetype:pdf"), "documents");
            push_dork(&mut dorks, &mut dseen, &format!("\"{e164}\" (contact OR whatsapp OR telegram)"), "messengers");
            (
                Selector {
                    kind: "phone".into(),
                    raw: body.clone(),
                    value: e164,
                    tokens: variants.clone(),
                    context_tokens: ctx_tokens.clone(),
                    local_part: None,
                    domain: None,
                    digits: Some(normalized),
                },
                String::new(),
            )
        }
        "username" => {
            let value = body
                .trim()
                .trim_start_matches('@')
                .trim_matches('/')
                .to_lowercase();
            if value.is_empty() || value.chars().any(char::is_whitespace) {
                return Err(anyhow!("not a valid username: `{body}`"));
            }
            push_variant(&mut variants, &value);
            if deep && value.contains(['_', '-', '.']) {
                push_variant(&mut variants, &value.replace('_', "-"));
                push_variant(&mut variants, &value.replace('_', "."));
                push_variant(&mut variants, &value.replace('-', "_"));
                push_variant(&mut variants, &value.replace('-', "."));
                push_variant(&mut variants, &value.replace(['_', '-', '.'], ""));
            }
            push_query(&mut queries, &mut qseen, &value, "exact_username", 1.0);
            if deep {
                for v in variants.iter().skip(1).take(3) {
                    push_query(&mut queries, &mut qseen, v, "username_separator", 0.55);
                }
            }
            push_dork(&mut dorks, &mut dseen, &format!("{value} site:github.com"), "github");
            push_dork(&mut dorks, &mut dseen, &format!("{value} site:t.me"), "telegram");
            push_dork(&mut dorks, &mut dseen, &format!("\"{value}\" (site:vk.com OR site:ok.ru OR site:x.com OR site:instagram.com)"), "social");
            push_dork(&mut dorks, &mut dseen, &format!("\"@{value}\" (email OR contact OR профиль)"), "mentions");
            (
                Selector {
                    kind: "username".into(),
                    raw: body.clone(),
                    value: value.clone(),
                    tokens: vec![value.clone()],
                    context_tokens: ctx_tokens.clone(),
                    local_part: None,
                    domain: None,
                    digits: None,
                },
                value,
            )
        }
        "name" => {
            let orig = body
                .split_whitespace()
                .map(|t| t.trim_matches(','))
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            let toks = tokens_of(&orig);
            if toks.is_empty() || orig.chars().count() < 2 {
                return Err(anyhow!("name query is too short"));
            }
            let mut token_variants: Vec<String> = Vec::new();
            let cyr = has_cyrillic(&orig);
            if cyr {
                let lat = title_words(&namefind::to_latin(&orig));
                push_variant(&mut token_variants, &orig);
                push_variant(&mut token_variants, &lat);
                notes.push("Cyrillic name also searched in Latin transliteration.".into());
            } else {
                let cyr_v = collapse_ws(&namefind::from_latin(&orig));
                push_variant(&mut token_variants, &orig);
                push_variant(&mut token_variants, &cyr_v);
                notes.push("Latin name also searched in rough Cyrillic transliteration.".into());
            }
            let base_variants = token_variants.clone();
            for v in &base_variants {
                let parts: Vec<&str> = v.split_whitespace().collect();
                if parts.len() == 2 {
                    push_variant(&mut token_variants, &format!("{} {}", parts[1], parts[0]));
                }
            }
            for v in &base_variants {
                let parts: Vec<&str> = v.split_whitespace().collect();
                if parts.len() >= 2 {
                    let first_init = parts[0].chars().next().map(|c| c.to_uppercase().collect::<String>()).unwrap_or_default();
                    let second_init = parts[1].chars().next().map(|c| c.to_uppercase().collect::<String>()).unwrap_or_default();
                    push_variant(&mut token_variants, &format!("{} {}.", parts[0], second_init));
                    push_variant(&mut token_variants, &format!("{} {} {}", parts[0], second_init, parts.last().copied().unwrap_or("")));
                    push_variant(&mut token_variants, &format!("{} {}. {}", first_init, "", parts.last().copied().unwrap_or("")).replace("  ", " "));
                }
            }
            variants = token_variants.clone();

            // Order queries: name+city, full name, swapped, initials.
            if let Some(c) = &city {
                for v in &base_variants {
                    push_query(&mut queries, &mut qseen, &format!("{v} {c}"), "name_city", 1.0);
                }
            }
            for (i, v) in base_variants.iter().enumerate() {
                push_query(
                    &mut queries,
                    &mut qseen,
                    v,
                    if i == 0 { "full_name" } else { "full_name_translit" },
                    if i == 0 { 0.95 } else { 0.85 },
                );
            }
            for v in &base_variants {
                let parts: Vec<&str> = v.split_whitespace().collect();
                if parts.len() == 2 {
                    push_query(&mut queries, &mut qseen, &format!("{} {}", parts[1], parts[0]), "name_reordered", 0.75);
                }
            }
            for v in &base_variants {
                let parts: Vec<&str> = v.split_whitespace().collect();
                if parts.len() >= 2 {
                    let second_init = parts[1].chars().next().map(|c| c.to_uppercase().collect::<String>()).unwrap_or_default();
                    push_query(&mut queries, &mut qseen, &format!("{} {}.", parts[0], second_init), "name_initials", 0.5);
                }
            }
            if city.is_some() {
                for v in &base_variants {
                    push_query(&mut queries, &mut qseen, v, "full_name_no_city", 0.65);
                }
            }
            // Dorks for deep mode.
            let first = base_variants.first().cloned().unwrap_or_else(|| orig.clone());
            let second = base_variants.get(1).cloned().unwrap_or_else(|| first.clone());
            push_dork(&mut dorks, &mut dseen, &format!("\"{first}\" (site:vk.com OR site:ok.ru OR site:t.me)"), "social_profiles");
            push_dork(&mut dorks, &mut dseen, &if has_cyrillic(&first) { format!("\"{first}\" резюме") } else { format!("\"{first}\" resume") }, "resumes");
            push_dork(&mut dorks, &mut dseen, &format!("\"{first}\" filetype:pdf"), "documents");
            if second != first {
                push_dork(&mut dorks, &mut dseen, &format!("\"{second}\" (site:github.com OR site:linkedin.com OR site:habr.com)"), "professional");
            }
            if let Some(c) = &city {
                push_dork(&mut dorks, &mut dseen, &format!("\"{first}\" \"{c}\" (email OR телефон OR контакты OR contact)"), "contacts");
            }

            let lat = if cyr {
                title_words(&namefind::to_latin(&orig))
            } else {
                collapse_ws(&namefind::from_latin(&orig))
            };
            (
                Selector {
                    kind: "name".into(),
                    raw: body.clone(),
                    value: orig.clone(),
                    tokens: toks,
                    context_tokens: ctx_tokens.clone(),
                    local_part: None,
                    domain: None,
                    digits: None,
                },
                lat,
            )
        }
        "hash" => {
            let value = body.trim().to_lowercase();
            let alg = match value.len() {
                32 => "md5",
                40 => "sha1",
                64 => "sha256",
                128 => "sha512",
                _ if value.starts_with("$2") => "bcrypt",
                _ => "hash",
            };
            push_variant(&mut variants, &value);
            push_query(&mut queries, &mut qseen, &value, "exact_hash", 1.0);
            if deep {
                push_query(&mut queries, &mut qseen, &format!("\"{value}\""), "quoted_hash", 0.8);
            }
            push_dork(&mut dorks, &mut dseen, &format!("{value} ({alg} OR leak OR dump OR password)"), "hash_mentions");
            notes.push(format!("Hash algorithm guessed from length/prefix: {alg}."));
            (
                Selector {
                    kind: "hash".into(),
                    raw: body.clone(),
                    value: value.clone(),
                    tokens: vec![value.clone()],
                    context_tokens: ctx_tokens.clone(),
                    local_part: None,
                    domain: None,
                    digits: None,
                },
                value,
            )
        }
        "domain" => {
            let mut value = body.trim().to_lowercase();
            if let Some(rest) = value.strip_prefix("http://").or_else(|| value.strip_prefix("https://")) {
                value = rest.split('/').next().unwrap_or(rest).to_string();
            }
            value = value.trim_start_matches("www.").trim_end_matches('.').to_string();
            if !is_domain(&value) {
                return Err(anyhow!("not a valid domain: `{body}`"));
            }
            push_variant(&mut variants, &value);
            push_query(&mut queries, &mut qseen, &value, "domain", 1.0);
            push_query(&mut queries, &mut qseen, &format!("site:{value}"), "site_dork", 0.9);
            if deep {
                push_query(&mut queries, &mut qseen, &format!("\"@{value}\""), "email_domain", 0.7);
                push_query(&mut queries, &mut qseen, &format!("www.{value}"), "www_host", 0.5);
            }
            push_dork(&mut dorks, &mut dseen, &format!("site:{value} (admin OR login OR contact)"), "site_admin");
            push_dork(&mut dorks, &mut dseen, &format!("site:{value} filetype:pdf"), "site_documents");
            push_dork(&mut dorks, &mut dseen, &format!("\"@{value}\""), "email_mentions");
            (
                Selector {
                    kind: "domain".into(),
                    raw: body.clone(),
                    value: value.clone(),
                    tokens: tokens_of(&value),
                    context_tokens: ctx_tokens.clone(),
                    local_part: None,
                    domain: Some(value.clone()),
                    digits: None,
                },
                value,
            )
        }
        "url" => {
            let value = body.trim().to_string();
            let parsed = url::Url::parse(&value).map_err(|e| anyhow!("not a valid URL: {e}"))?;
            let host = parsed
                .host_str()
                .ok_or_else(|| anyhow!("URL has no host"))?
                .trim_start_matches("www.")
                .to_lowercase();
            push_variant(&mut variants, &value);
            push_variant(&mut variants, &host);
            push_query(&mut queries, &mut qseen, &value, "exact_url", 1.0);
            push_query(&mut queries, &mut qseen, &format!("\"{value}\""), "quoted_url", 0.7);
            push_dork(&mut dorks, &mut dseen, &format!("{value} filetype:pdf"), "url_documents");
            (
                Selector {
                    kind: "url".into(),
                    raw: body.clone(),
                    value,
                    tokens: tokens_of(&host),
                    context_tokens: ctx_tokens.clone(),
                    local_part: None,
                    domain: Some(host),
                    digits: None,
                },
                String::new(),
            )
        }
        _ => {
            // Free text, including dorks typed by hand (`site:x "words"`).
            let value = body.clone();
            push_variant(&mut variants, &value);
            push_query(&mut queries, &mut qseen, &value, "free_text", 1.0);
            if deep {
                push_query(&mut queries, &mut qseen, &format!("\"{value}\""), "free_text_exact", 0.7);
            }
            (
                Selector {
                    kind: "text".into(),
                    raw: body.clone(),
                    value: value.clone(),
                    tokens: tokens_of(&value),
                    context_tokens: ctx_tokens.clone(),
                    local_part: None,
                    domain: None,
                    digits: None,
                },
                value,
            )
        }
    };
    let _ = primary_for_connectors;

    // Cap primary queries and dorks to the mode budget.
    queries.truncate(budget.max_queries);
    dorks.truncate(budget.max_dorks);

    if budget.max_pages == 0 {
        notes.push("Page verification disabled (fetch=0): tiers rely on search metadata only.".into());
    }
    if !deep && (kind == "name" || kind == "username" || kind == "domain") {
        notes.push("Deep mode adds operator dorks and more query variants.".into());
    }

    Ok(Plan {
        input: raw_input,
        mode,
        kind: selector.kind.clone(),
        selector,
        queries,
        dorks,
        variant_values: variants,
        budget,
        engines_requested,
        notes,
    })
}

/// Lower-case word tokens (Unicode alphanumeric, `ё` folded to `е`).
pub fn tokens_of(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        let c = if ch == 'ё' || ch == 'Ё' {
            'е'
        } else {
            ch
        };
        if c.is_alphanumeric() {
            for lc in c.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> SearchOpts {
        SearchOpts::default()
    }

    #[test]
    fn detects_typed_selectors() {
        let p = plan("bobby@test.ru", &opts()).unwrap();
        assert_eq!(p.kind, "email");
        assert_eq!(p.selector.local_part.as_deref(), Some("bobby"));
        assert_eq!(p.selector.domain.as_deref(), Some("test.ru"));
        assert_eq!(p.queries[0].q, "bobby@test.ru");

        let p = plan("@bobby", &opts()).unwrap();
        assert_eq!(p.kind, "username");
        assert_eq!(p.selector.value, "bobby");

        let p = plan("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", &opts()).unwrap();
        assert_eq!(p.kind, "hash");

        let p = plan("example.com", &opts()).unwrap();
        assert_eq!(p.kind, "domain");
        assert_eq!(p.selector.domain.as_deref(), Some("example.com"));

        let p = plan("site:github.com bobby", &opts()).unwrap();
        assert_eq!(p.kind, "text");
        assert_eq!(p.queries[0].q, "site:github.com bobby");
    }

    #[test]
    fn explicit_prefixes_override_detection() {
        let p = plan("username:Иван", &opts()).unwrap();
        assert_eq!(p.kind, "username");
        let p = plan("email:bob@example.com", &opts()).unwrap();
        assert_eq!(p.kind, "email");
        let p = plan("web:Иван Петров", &opts()).unwrap();
        assert_eq!(p.kind, "name");
    }

    #[test]
    fn phone_variants_cover_e164_and_eight() {
        let p = plan("8 (999) 555-66-77", &opts()).unwrap();
        assert_eq!(p.kind, "phone");
        assert_eq!(p.selector.digits.as_deref(), Some("79995556677"));
        let v = &p.variant_values;
        assert!(v.contains(&"+79995556677".to_string()));
        assert!(v.iter().any(|x| x.starts_with("8 999")));
        let d = plan("+7 999 555-66-77", &opts()).unwrap();
        assert_eq!(d.selector.value, "+79995556677");
        assert!(d.variant_values.iter().any(|x| x.contains("999 555-66-77")));
    }

    #[test]
    fn cyrillic_name_gets_translit_reorder_and_city() {
        let mut o = opts();
        o.city = Some("Казань".into());
        let p = plan("Иван Петров", &o).unwrap();
        assert_eq!(p.kind, "name");
        assert_eq!(p.selector.tokens, vec!["иван", "петров"]);
        let qs: Vec<&str> = p.queries.iter().map(|q| q.q.as_str()).collect();
        assert!(qs.contains(&"Иван Петров Казань"));
        assert!(qs.contains(&"Ivan Petrov Казань"));
        assert!(qs.iter().any(|q| q.contains("Petrov Ivan")));
        assert!(p.variant_values.iter().any(|v| v == "Ivan Petrov"));
        assert!(p.variant_values.iter().any(|v| v == "Petrov Ivan"));
    }

    #[test]
    fn latin_lowercase_name_is_recognised() {
        let p = plan("bobby ivanov", &opts()).unwrap();
        assert_eq!(p.kind, "name");
        assert!(p.queries.iter().any(|q| q.q == "bobby ivanov"));
    }

    #[test]
    fn free_text_stays_free_text() {
        let p = plan("rust programming guide", &opts()).unwrap();
        assert_eq!(p.kind, "text");
        assert_eq!(p.queries.len(), 1);
        let p = plan("bobby@test.ru", &opts()).unwrap();
        assert_eq!(p.queries[0].q, "bobby@test.ru");
    }

    #[test]
    fn deep_mode_adds_dorks_and_bigger_budget() {
        let bal = plan("bobby", &opts()).unwrap();
        let mut o = opts();
        o.deep = true;
        let deep = plan("bobby", &o).unwrap();
        assert_eq!(deep.mode, "deep");
        assert!(bal.dorks.is_empty());
        assert!(!deep.dorks.is_empty());
        assert!(deep.budget.max_requests > bal.budget.max_requests);
        assert!(deep.budget.max_pages > bal.budget.max_pages);
        let mut bad = opts();
        bad.mode = "turbo".into();
        assert!(plan("x", &bad).is_err());
    }

    #[test]
    fn rejects_unknown_engines_and_empty_queries() {
        let mut o = opts();
        o.engines = vec!["nope".into()];
        assert!(plan("bobby", &o).is_err());
        assert!(plan("   ", &opts()).is_err());
    }
}
