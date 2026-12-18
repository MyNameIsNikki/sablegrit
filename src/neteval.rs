//! Match confidence tiers T0..T3 for a ranked result.
//!
//! T0 requires the exact selector in fetched page text. T1 needs a strong
//! selector plus a second signal (profile connector or profile-shaped URL
//! with the name slug, handle in title + URL, etc.). T2 is probable
//! (name in title/snippet, name+city, partial identifiers). T3 is weak.

use serde::{Deserialize, Serialize};

use crate::netmatch::{self, name_strength, token_match};
use crate::netplan::{tokens_of, Selector};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MatchInfo {
    /// T0 | T1 | T2 | T3
    pub tier: String,
    pub label: String,
    /// Match confidence, 0..1 (separate from the final discovery score).
    pub score: f32,
    /// True only when the page was fetched and its text inspected.
    pub verified: bool,
    pub in_title: bool,
    pub in_snippet: bool,
    /// None when the page was not fetched successfully.
    pub in_text: Option<bool>,
    pub signals: Vec<String>,
    /// Short excerpts around selector occurrences from the fetched page.
    #[serde(default)]
    pub contexts: Vec<String>,
    /// Why page verification did not happen/failed (set by netsearch).
    #[serde(default)]
    pub fetch_error: Option<String>,
}

pub fn tier_label(tier: &str) -> &'static str {
    match tier {
        "T0" => "confirmed on page",
        "T1" => "strong match",
        "T2" => "probable",
        _ => "weak / possible",
    }
}

pub fn round4(x: f32) -> f32 {
    (x * 10000.0).round() / 10000.0
}

fn push_signal(signals: &mut Vec<String>, s: &str) {
    if !signals.iter().any(|x| x == s) {
        signals.push(s.to_string());
    }
}

fn obfuscated_email_variants(email: &str) -> Vec<String> {
    vec![
        email.replace('@', "[at]"),
        email.replace('@', " [at] "),
        email.replace('@', "(at)"),
        email.replace('@', " (at) "),
    ]
}

/// Evaluate how strongly a result matches the selector.
///
/// `text` is `Some(page_text)` only after a successful page fetch. Contexts
/// are filled separately by [`netmatch::find_context`].
#[allow(unused_assignments)]
pub fn evaluate(
    selector: &Selector,
    variants: &[String],
    title: &str,
    snippet: &str,
    url: &str,
    engines: &[String],
    text: Option<&str>,
) -> MatchInfo {
    let title_f = netmatch::fold(title);
    let snippet_f = netmatch::fold(snippet);
    let url_f = netmatch::fold(url);
    let text_f: Option<String> = text.map(|t| {
        let capped: String = t.chars().take(200_000).collect();
        netmatch::fold(&capped)
    });
    let text_tokens: Option<Vec<String>> = text_f.as_deref().map(tokens_of);
    let title_tokens = tokens_of(&title_f);
    let snippet_tokens = tokens_of(&snippet_f);
    let verified = text.is_some();
    let profile = engines
        .iter()
        .any(|e| matches!(e.as_str(), "github" | "bluesky" | "mastodon"));
    let encyclopedia_only = !engines.is_empty()
        && engines
            .iter()
            .all(|e| matches!(e.as_str(), "wikipedia" | "wayback" | "crt"));

    let mut signals: Vec<String> = Vec::new();
    let mut tier = "T3";
    let mut score = 0.12f32;
    let mut in_title = false;
    let mut in_snippet = false;
    let mut in_text: Option<bool> = text.map(|_| false);

    match selector.kind.as_str() {
        "email" => {
            let email = selector.value.as_str();
            let t_hit = netmatch::contains_email(&title_f, email);
            let s_hit = netmatch::contains_email(&snippet_f, email);
            let x_hit = text_f
                .as_deref()
                .map(|t| netmatch::contains_email(t, email))
                .unwrap_or(false);
            let obf_hit = text_f
                .as_deref()
                .map(|t| {
                    obfuscated_email_variants(email)
                        .iter()
                        .any(|v| t.contains(v.as_str()))
                })
                .unwrap_or(false);
            let local = selector.local_part.as_deref().unwrap_or("");
            let local_in = |t: &str| {
                if local.chars().count() >= 3 {
                    t.contains(local)
                } else {
                    netmatch::handle_in(t, local)
                }
            };
            let lt = local_in(&title_f);
            let ls = local_in(&snippet_f);
            let lx = text_f.as_deref().map(local_in).unwrap_or(false);

            if t_hit {
                push_signal(&mut signals, "exact email in title");
            }
            if s_hit {
                push_signal(&mut signals, "exact email in snippet");
            }
            if x_hit {
                push_signal(&mut signals, "exact email in fetched page");
            }
            if obf_hit && !x_hit {
                push_signal(&mut signals, "obfuscated email variant in fetched page");
            }
            if !x_hit && !obf_hit {
                if lt {
                    push_signal(&mut signals, "local part in title");
                }
                if ls {
                    push_signal(&mut signals, "local part in snippet");
                }
                if lx {
                    push_signal(&mut signals, "local part in fetched page");
                }
            }
            in_title = t_hit;
            in_snippet = s_hit;
            in_text = text.map(|_| x_hit || obf_hit);
            if x_hit {
                tier = "T0";
                score = 0.96 + if t_hit || s_hit { 0.01 } else { 0.0 };
            } else if t_hit || s_hit || obf_hit {
                tier = "T1";
                score = if obf_hit && !t_hit && !s_hit {
                    0.76
                } else if t_hit && s_hit {
                    0.82
                } else {
                    0.78
                };
                if verified {
                    score += 0.01;
                }
            } else if lt || ls || lx {
                tier = "T2";
                score = 0.47 + if lt || ls { 0.05 } else { 0.0 } + if verified { 0.02 } else { 0.0 };
            } else {
                score = 0.12;
            }
        }
        "phone" => {
            let digits = selector.digits.as_deref().unwrap_or("");
            let last10 = netmatch::last_n_digits(digits, 10);
            let last7 = netmatch::last_n_digits(digits, 7);
            let t_hit = netmatch::phone_in_text(title, &last10);
            let s_hit = netmatch::phone_in_text(snippet, &last10);
            let x_hit = text
                .map(|t| netmatch::phone_in_text(t, &last10))
                .unwrap_or(false);
            let partial = !x_hit
                && (netmatch::phone_suffix_in_text(title, &last7)
                    || netmatch::phone_suffix_in_text(snippet, &last7)
                    || text
                        .map(|t| netmatch::phone_suffix_in_text(t, &last7))
                        .unwrap_or(false));

            if t_hit {
                push_signal(&mut signals, "phone in title");
            }
            if s_hit {
                push_signal(&mut signals, "phone in snippet");
            }
            if x_hit {
                push_signal(&mut signals, "phone in fetched page");
            }
            if partial {
                push_signal(&mut signals, "partial phone digits present");
            }
            in_title = t_hit;
            in_snippet = s_hit;
            in_text = text.map(|_| x_hit);
            if x_hit {
                tier = "T0";
                score = 0.95 + if t_hit || s_hit { 0.01 } else { 0.0 };
            } else if t_hit || s_hit {
                tier = "T1";
                score = if t_hit && s_hit { 0.82 } else { 0.78 } + if verified { 0.01 } else { 0.0 };
            } else if partial {
                tier = "T2";
                score = 0.48 + if verified { 0.02 } else { 0.0 };
            } else {
                score = 0.12;
            }
        }
        "hash" => {
            let hash = selector.value.as_str();
            let t_hit = !hash.is_empty() && title_f.contains(hash);
            let s_hit = !hash.is_empty() && snippet_f.contains(hash);
            let x_hit = text_f
                .as_deref()
                .map(|t| !hash.is_empty() && t.contains(hash))
                .unwrap_or(false);
            let prefix: String = hash.chars().take(16).collect();
            let partial = !x_hit
                && !t_hit
                && !s_hit
                && prefix.chars().count() >= 12
                && (title_f.contains(&prefix)
                    || snippet_f.contains(&prefix)
                    || text_f.as_deref().map(|t| t.contains(&prefix)).unwrap_or(false));

            if t_hit {
                push_signal(&mut signals, "hash in title");
            }
            if s_hit {
                push_signal(&mut signals, "hash in snippet");
            }
            if x_hit {
                push_signal(&mut signals, "hash in fetched page");
            }
            if partial {
                push_signal(&mut signals, "hash prefix present");
            }
            in_title = t_hit;
            in_snippet = s_hit;
            in_text = text.map(|_| x_hit);
            if x_hit {
                tier = "T0";
                score = 0.95 + if t_hit || s_hit { 0.01 } else { 0.0 };
            } else if t_hit || s_hit {
                tier = "T1";
                score = if t_hit && s_hit { 0.82 } else { 0.78 } + if verified { 0.01 } else { 0.0 };
            } else if partial {
                tier = "T2";
                score = 0.48;
            } else {
                score = 0.12;
            }
        }
        "username" => {
            let u = selector.value.as_str();
            let u_low = u.trim_start_matches('@').to_ascii_lowercase();
            let profile_exact = crate::netsearch::handle_from_url(url)
                .map(|h| h == u_low || h.split('.').next() == Some(u_low.as_str()))
                .unwrap_or(false);
            let t_hit = netmatch::handle_in(&title_f, u);
            let s_hit = netmatch::handle_in(&snippet_f, u);
            let x_hit = text_f
                .as_deref()
                .map(|t| netmatch::handle_in(t, u))
                .unwrap_or(false);
            let u_hit = netmatch::handle_in(&url_f, u);

            if t_hit {
                push_signal(&mut signals, "username in title");
            }
            if s_hit {
                push_signal(&mut signals, "username in snippet");
            }
            if u_hit {
                push_signal(&mut signals, "username in URL");
            }
            if x_hit {
                push_signal(&mut signals, "username in fetched page");
            }
            if profile {
                if let Some(e) = engines
                    .iter()
                    .find(|e| matches!(e.as_str(), "github" | "bluesky" | "mastodon"))
                {
                    push_signal(&mut signals, &format!("profile connector ({e})"));
                }
                if profile_exact {
                    push_signal(&mut signals, "profile handle matches");
                }
            }
            in_title = t_hit;
            in_snippet = s_hit;
            in_text = text.map(|_| x_hit);
            let strong = (t_hit && (u_hit || x_hit || profile_exact))
                || (x_hit && (t_hit || u_hit || profile_exact))
                || (profile_exact && (s_hit || u_hit || profile))
                || (u_hit && s_hit && profile);
            if strong {
                tier = "T1";
                let count = [t_hit, s_hit, u_hit, x_hit, profile]
                    .iter()
                    .filter(|b| **b)
                    .count();
                score = 0.73 + 0.03 * (count.saturating_sub(2).min(4) as f32)
                    + if verified { 0.015 } else { 0.0 };
                score = score.min(0.88);
            } else if t_hit || s_hit || u_hit || x_hit || profile {
                tier = "T2";
                score = 0.50
                    + if t_hit { 0.05 } else { 0.0 }
                    + if s_hit { 0.02 } else { 0.0 }
                    + if u_hit { 0.03 } else { 0.0 }
                    + if x_hit { 0.04 } else { 0.0 }
                    + if profile { 0.02 } else { 0.0 };
                score = score.min(0.67);
            } else {
                score = 0.12;
            }
        }
        "name" => {
            // Deduplicated full-name variants (drop dotted initials).
            let mut nv: Vec<Vec<String>> = Vec::new();
            for v in variants
                .iter()
                .map(String::as_str)
                .chain(std::iter::once(selector.value.as_str()))
            {
                if v.contains('.') {
                    continue;
                }
                let toks = tokens_of(v);
                if toks.is_empty() || toks.len() > 4 {
                    continue;
                }
                if !nv.iter().any(|x| *x == toks) {
                    nv.push(toks);
                }
            }
            let (t_level, _, _) = name_strength(&nv, &title_tokens);
            let (s_level, _, _) = name_strength(&nv, &snippet_tokens);
            let (x_level, _, _) = match &text_tokens {
                Some(tt) => name_strength(&nv, tt),
                None => (0, 0, 0),
            };
            // URL path words as a pseudo-token stream (slug).
            let slug_src: String = url::Url::parse(url)
                .map(|u| {
                    let mut s = u.path().to_string();
                    if let Some(q) = u.query() {
                        s.push(' ');
                        s.push_str(q);
                    }
                    for ch in ['/', '-', '_', '.', '+', '~', ':', '?', '=', '&'] {
                        s = s.replace(ch, " ");
                    }
                    s
                })
                .unwrap_or_default();
            let slug_tokens = tokens_of(&slug_src);
            let (u_level, _, _) = name_strength(&nv, &slug_tokens);

            let full_t = t_level == 3;
            let full_s = s_level == 3;
            let full_x = x_level == 3;
            let slug_full = u_level == 3;
            let slug_t1 = slug_full && netmatch::profile_url_shape(url) && !encyclopedia_only;

            let hay_meta: Vec<&String> = title_tokens.iter().chain(snippet_tokens.iter()).collect();
            let city_in_meta = selector
                .context_tokens
                .iter()
                .any(|c| c.chars().count() >= 3 && hay_meta.iter().any(|h| token_match(c, h)));
            let city_in_text = text_tokens
                .as_ref()
                .map(|tt| {
                    selector
                        .context_tokens
                        .iter()
                        .any(|c| c.chars().count() >= 3 && tt.iter().any(|h| token_match(c, h)))
                })
                .unwrap_or(false);
            let city_any = city_in_meta || city_in_text;

            if full_t {
                push_signal(&mut signals, "full name in title");
            }
            if full_s {
                push_signal(&mut signals, "full name in snippet");
            }
            if full_x {
                push_signal(&mut signals, "full name in fetched page");
            }
            if slug_full {
                push_signal(&mut signals, "name slug in URL");
            }
            if !full_t && t_level == 2 || !full_s && s_level == 2 || !full_x && x_level == 2 {
                push_signal(&mut signals, "partial name in title/snippet/page");
            }
            if city_in_meta {
                push_signal(&mut signals, "city in title/snippet");
            }
            if city_in_text {
                push_signal(&mut signals, "city in fetched page");
            }
            if profile {
                if let Some(e) = engines
                    .iter()
                    .find(|e| matches!(e.as_str(), "github" | "bluesky" | "mastodon"))
                {
                    push_signal(&mut signals, &format!("profile connector ({e})"));
                }
            }

            in_title = full_t;
            in_snippet = full_s;
            in_text = text.map(|_| full_x || x_level >= 2);

            let full_any = full_t || full_s || full_x;
            let strong = full_any && (profile || slug_t1);
            if strong {
                tier = "T1";
                let mut sc: f32 = 0.72;
                if full_t {
                    sc += 0.03;
                }
                if full_s {
                    sc += 0.015;
                }
                if full_x {
                    sc += 0.04;
                }
                if slug_t1 {
                    sc += 0.03;
                }
                if profile {
                    sc += 0.025;
                }
                if city_in_meta && (full_t || full_x) {
                    sc += 0.025;
                }
                if verified {
                    sc += 0.01;
                }
                score = sc.min(0.88_f32);
            } else if full_any || slug_full {
                tier = "T2";
                let mut sc: f32 = 0.50;
                if full_t {
                    sc += 0.05;
                } else if full_x {
                    sc += 0.04;
                } else if full_s {
                    sc += 0.03;
                }
                if full_t && full_x {
                    sc += 0.02;
                }
                if slug_full {
                    sc += 0.03;
                }
                if city_any {
                    sc += 0.05;
                }
                if profile {
                    sc += 0.02;
                }
                if verified {
                    sc += 0.015;
                }
                if !full_any {
                    sc = 0.45 + if city_any { 0.05 } else { 0.0 };
                }
                score = sc.min(0.68_f32);
            } else {
                let best_level = t_level.max(s_level).max(x_level).max(u_level);
                let mut sc: f32 = if best_level == 2 {
                    0.24
                } else if best_level == 1 {
                    0.17
                } else {
                    0.12
                };
                if t_level >= 2 || x_level >= 2 {
                    sc += 0.04;
                }
                if city_any {
                    sc += 0.04;
                }
                if profile {
                    sc += 0.03;
                }
                score = sc.min(0.42_f32);
            }
        }
        "domain" => {
            let target = selector.domain.as_deref().unwrap_or(&selector.value).to_ascii_lowercase();
            let host = url::Url::parse(url)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
                .unwrap_or_default();
            let host = host.trim_start_matches("www.").to_string();
            let own = host == target || host.ends_with(&format!(".{target}"));
            let mt = !target.is_empty() && title_f.contains(&target);
            let ms = !target.is_empty() && snippet_f.contains(&target);
            let mx = text_f
                .as_deref()
                .map(|t| !target.is_empty() && t.contains(&target))
                .unwrap_or(false);
            if own {
                push_signal(&mut signals, "result is on the target domain");
            }
            if mt {
                push_signal(&mut signals, "domain in title");
            }
            if ms {
                push_signal(&mut signals, "domain in snippet");
            }
            if mx && !own {
                push_signal(&mut signals, "domain in fetched page");
            }
            in_title = mt;
            in_snippet = ms;
            in_text = text.map(|_| mx || own);
            if own {
                tier = "T1";
                score = 0.82 + if verified { 0.02 } else { 0.0 };
            } else if mt || ms || mx {
                tier = "T2";
                score = 0.54
                    + if mt { 0.03 } else { 0.0 }
                    + if verified { 0.02 } else { 0.0 };
            } else {
                tier = "T3";
                score = 0.2;
            }
        }
        "url" => {
            let norm = |s: &str| {
                s.trim()
                    .trim_end_matches('/')
                    .split('#')
                    .next()
                    .unwrap_or(s)
                    .to_ascii_lowercase()
            };
            let target = norm(&selector.value);
            let hit = norm(url);
            let exact = hit == target || hit.starts_with(&format!("{target}/"));
            let same_host = url::Url::parse(url)
                .ok()
                .zip(url::Url::parse(&selector.value).ok())
                .map(|(a, b)| {
                    a.host_str().map(|h| h.trim_start_matches("www.").to_ascii_lowercase())
                        == b.host_str().map(|h| h.trim_start_matches("www.").to_ascii_lowercase())
                })
                .unwrap_or(false);
            let host = url::Url::parse(&selector.value)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.trim_start_matches("www.").to_ascii_lowercase()))
                .unwrap_or_default();
            let mt = !host.is_empty() && title_f.contains(&host);
            let ms = !host.is_empty() && snippet_f.contains(&host);
            let mx = text_f
                .as_deref()
                .map(|t| !host.is_empty() && t.contains(&host))
                .unwrap_or(false);
            if exact {
                push_signal(&mut signals, "result URL equals the selector URL");
            }
            if same_host && !exact {
                push_signal(&mut signals, "same host as selector URL");
            }
            if mt {
                push_signal(&mut signals, "URL host in title");
            }
            if ms || mx {
                push_signal(&mut signals, "URL host in snippet/page");
            }
            in_title = mt;
            in_snippet = ms;
            in_text = text.map(|_| mx);
            if exact {
                tier = "T1";
                score = 0.84 + if verified { 0.02 } else { 0.0 };
            } else if same_host {
                tier = "T2";
                score = 0.58 + if verified { 0.02 } else { 0.0 };
            } else if mt || ms || mx {
                tier = "T2";
                score = 0.52;
            } else {
                tier = "T3";
                score = 0.2;
            }
        }
        _ => {
            // Free text / manual dorks: relevance only, never an identity claim.
            let qtokens: Vec<String> = {
                let mut v: Vec<String> = selector
                    .tokens
                    .iter()
                    .filter(|t| t.chars().count() >= 2)
                    .cloned()
                    .collect();
                if v.is_empty() {
                    v = selector.tokens.clone();
                }
                let mut uniq: Vec<String> = Vec::new();
                for t in v {
                    if !uniq.contains(&t) {
                        uniq.push(t);
                    }
                }
                uniq
            };
            let any_in = |needles: &[String], hay: &[String]| -> usize {
                needles
                    .iter()
                    .filter(|n| hay.iter().any(|h| token_match(n, h)))
                    .count()
            };
            let m_title = any_in(&qtokens, &title_tokens);
            let m_snip = any_in(&qtokens, &snippet_tokens);
            let m_text = text_tokens
                .as_ref()
                .map(|tt| any_in(&qtokens, tt))
                .unwrap_or(0);
            let meta_matched = {
                let mut both = title_tokens.clone();
                both.extend(snippet_tokens.iter().cloned());
                any_in(&qtokens, &both)
            };
            let matched = meta_matched.max(m_text).min(qtokens.len());
            let total = qtokens.len().max(1);
            if m_title > 0 || m_snip > 0 {
                push_signal(&mut signals, "query words in title/snippet");
            }
            if m_text > 0 {
                push_signal(&mut signals, "query words in fetched page");
            }
            in_title = m_title > 0;
            in_snippet = m_snip > 0;
            in_text = text.map(|_| m_text > 0);
            if matched == total && total >= 1 && (m_title > 0 || m_snip > 0) {
                tier = "T2";
                score = 0.56
                    + if m_title > 0 { 0.02 } else { 0.0 }
                    + if verified && m_text > 0 { 0.03 } else { 0.0 };
            } else if matched > 0 || m_title + m_snip > 0 || m_text > 0 {
                tier = "T3";
                let frac = matched as f32 / total as f32;
                score = 0.20 + 0.12 * frac + if m_title > 0 { 0.02 } else { 0.0 };
            } else {
                tier = "T3";
                score = 0.12;
            }
        }
    }

    signals.truncate(10);
    MatchInfo {
        tier: tier.to_string(),
        label: tier_label(tier).to_string(),
        score: round4(score),
        verified,
        in_title,
        in_snippet,
        in_text,
        signals,
        contexts: Vec::new(),
        fetch_error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selector(kind: &str, value: &str) -> Selector {
        Selector {
            kind: kind.into(),
            raw: value.into(),
            value: value.into(),
            tokens: crate::netplan::tokens_of(value),
            context_tokens: vec![],
            local_part: value.split('@').next().map(|s| s.to_string()),
            domain: value.split('@').nth(1).map(|s| s.to_string()),
            digits: if kind == "phone" {
                Some(value.chars().filter(|c| c.is_ascii_digit()).collect())
            } else {
                None
            },
        }
    }

    #[test]
    fn email_tiers_upgrade_only_with_fetched_text() {
        let sel = selector("email", "bob@test.ru");
        let m = evaluate(&sel, &["bob@test.ru".into()], "Contacts — Bob", "Write to bob@test.ru", "https://example.com/contacts", &["duckduckgo".into()], None);
        assert_eq!(m.tier, "T1");
        assert_eq!(m.in_text, None);
        let m = evaluate(&sel, &["bob@test.ru".into()], "Contacts — Bob", "Write to bob@test.ru", "https://example.com/contacts", &["duckduckgo".into()], Some("Our team: write to bob@test.ru for details"));
        assert_eq!(m.tier, "T0");
        assert_eq!(m.in_text, Some(true));
        assert!(m.verified);
        let m = evaluate(&sel, &["bob@test.ru".into()], "Contacts", "Write to bob [at] test.ru", "https://example.com/contacts", &["duckduckgo".into()], Some("write to bob [at] test.ru"));
        assert_eq!(m.tier, "T1");
        let m = evaluate(&sel, &["bob@test.ru".into()], "Bobby's page", "Nothing relevant", "https://example.com/bobby", &["duckduckgo".into()], None);
        assert_eq!(m.tier, "T2");
    }

    #[test]
    fn phone_requires_digit_match_in_page() {
        let sel = selector("phone", "+79995556677");
        let m = evaluate(&sel, &[], "Call 8 999 555-66-77", "no digits here", "https://example.com/", &["duckduckgo".into()], None);
        assert_eq!(m.tier, "T1");
        let m = evaluate(&sel, &[], "Contact", "no digits here", "https://example.com/", &["duckduckgo".into()], Some("Телефон: 8 (999) 555-66-77"));
        assert_eq!(m.tier, "T0");
    }

    #[test]
    fn hash_is_t0_only_when_on_page() {
        let h = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let sel = selector("hash", h);
        let m = evaluate(&sel, &[], "Leak dump", &format!("contains {h}"), "https://example.com/dump", &["duckduckgo".into()], None);
        assert_eq!(m.tier, "T1");
        let m = evaluate(&sel, &[], "Leak dump", "snippet", "https://example.com/dump", &["duckduckgo".into()], Some(&format!("line: {h}")));
        assert_eq!(m.tier, "T0");
    }

    #[test]
    fn username_title_url_is_t1() {
        let sel = selector("username", "bobby");
        let m = evaluate(&sel, &[], "bobby (@bobby) · GitHub", "GitHub profile", "https://github.com/bobby", &["duckduckgo".into()], None);
        assert_eq!(m.tier, "T1");
        let m = evaluate(&sel, &[], "Something else", "mentions bobby once", "https://example.com/page", &["duckduckgo".into()], None);
        assert_eq!(m.tier, "T2");
    }

    #[test]
    fn username_partial_handle_is_not_t1() {
        let sel = selector("username", "torvalds");
        let m = evaluate(
            &sel,
            &[],
            "Nils Torvalds",
            "@ntorvalds.bsky.social · journalist",
            "https://bsky.app/profile/ntorvalds.bsky.social",
            &["bluesky".into()],
            None,
        );
        assert_eq!(m.tier, "T2");
        let m = evaluate(
            &sel,
            &[],
            "Torvalds",
            "",
            "https://bsky.app/profile/torvalds.bsky.social",
            &["bluesky".into()],
            None,
        );
        assert_eq!(m.tier, "T1");
    }

    #[test]
    fn name_city_is_t2_and_profile_is_t1() {
        let mut sel = selector("name", "Иван Петров");
        sel.context_tokens = vec!["казань".into()];
        let variants = vec!["Иван Петров".into(), "Ivan Petrov".into()];
        let m = evaluate(&sel, &variants, "Иван Петров, Казань — знакомства", "Анкета", "https://example.com/id123", &["duckduckgo".into()], None);
        assert_eq!(m.tier, "T2");
        assert!(m.signals.iter().any(|s| s.contains("city")));
        let m = evaluate(&sel, &variants, "Ivan Petrov (@ivanpetrov)", "Bio", "https://github.com/ivanpetrov", &["github".into()], Some("Ivan Petrov — Kazan"));
        assert_eq!(m.tier, "T1");
        // Encyclopedia-only results never become T1 from a name slug.
        let m = evaluate(&sel, &["Ivan Petrov".into()], "Ivan Petrov", "Biography", "https://en.wikipedia.org/wiki/Ivan_Petrov", &["wikipedia".into()], None);
        assert_eq!(m.tier, "T2");
    }

    #[test]
    fn free_text_never_claims_identity() {
        let sel = selector("text", "rust programming guide");
        let m = evaluate(&sel, &["rust programming guide".into()], "Rust Programming Guide", "A guide", "https://example.com/", &["duckduckgo".into()], None);
        assert_eq!(m.tier, "T2");
        assert_ne!(m.tier, "T0");
        assert_ne!(m.tier, "T1");
    }
}
