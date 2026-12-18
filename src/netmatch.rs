//! Low-level text checks shared by matching and page verification.
//!
//! Everything works on already-extracted text. Name matching allows mild
//! Russian inflection only; identifiers (email/phone/hash/username) require
//! exact values, and a T0 tier is only possible from fetched page text.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::netplan::Selector;

/// Lower-case + `ё → е` + `to_lowercase`.
pub fn fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let c = if ch == 'ё' || ch == 'Ё' { 'е' } else { ch };
        for lc in c.to_lowercase() {
            out.push(lc);
        }
    }
    out
}

pub fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Email occurrence with local-part/domain boundaries.
pub fn contains_email(hay_folded: &str, email: &str) -> bool {
    if email.is_empty() {
        return false;
    }
    let mut from = 0usize;
    while let Some(rel) = hay_folded[from..].find(email) {
        let at = from + rel;
        let after = at + email.len();
        let before_ok = hay_folded[..at]
            .chars()
            .next_back()
            .map(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-')))
            .unwrap_or(true);
        let mut after_ok = hay_folded[after..]
            .chars()
            .next()
            .map(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
            .unwrap_or(true);
        // A trailing dot is fine ("write to bob@test.ru."), but "bob@test.ru.net"
        // is a different address.
        if after_ok && hay_folded[after..].starts_with('.') {
            let rest = &hay_folded[after + 1..];
            if rest
                .chars()
                .next()
                .map(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .unwrap_or(false)
            {
                after_ok = false;
            }
        }
        if before_ok && after_ok {
            return true;
        }
        from = at + email.len().max(1);
        if from >= hay_folded.len() {
            break;
        }
    }
    false
}

fn is_handle_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// Username / local-part occurrence where handle characters cannot extend it.
pub fn handle_in(hay_folded: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut from = 0usize;
    while let Some(rel) = hay_folded[from..].find(needle) {
        let at = from + rel;
        let after = at + needle.len();
        let before_ok = hay_folded[..at]
            .chars()
            .next_back()
            .map(|c| !is_handle_char(c))
            .unwrap_or(true);
        let after_ok = hay_folded[after..]
            .chars()
            .next()
            .map(|c| !is_handle_char(c))
            .unwrap_or(true);
        if before_ok && after_ok {
            return true;
        }
        from = at + needle.len().max(1);
        if from >= hay_folded.len() {
            break;
        }
    }
    false
}

/// Mild name/word inflection: exact, or >=5-char common stem for longer words.
pub fn token_match(needle: &str, hay: &str) -> bool {
    if needle == hay {
        return true;
    }
    let nc: Vec<char> = needle.chars().collect();
    let hc: Vec<char> = hay.chars().collect();
    if nc.len() < 5 || hc.len() < 5 {
        return false;
    }
    let common = nc.iter().zip(hc.iter()).take_while(|(a, b)| a == b).count();
    if nc.len() == hc.len() && common + 1 >= nc.len() {
        return true; // казань / казани
    }
    if (nc.starts_with(&hc) || hc.starts_with(&nc))
        && nc.len().abs_diff(hc.len()) <= 2
        && common >= 5
    {
        return true; // петров / петрова, иванов / иванову
    }
    false
}

/// Best name strength across variants: (level, matched, total).
/// Level 3 = full multi-token variant, 2 = 2+ tokens, 1 = one token.
pub fn name_strength(variants: &[Vec<String>], hay: &[String]) -> (u8, usize, usize) {
    let mut best = (0u8, 0usize, 1usize);
    for v in variants {
        let total = v.len();
        if total == 0 {
            continue;
        }
        let matched = v
            .iter()
            .filter(|needle| hay.iter().any(|h| token_match(needle, h)))
            .count();
        let level = if matched == 0 {
            0
        } else if matched == total && total >= 2 {
            3
        } else if matched >= 2 {
            2
        } else {
            1
        };
        let ratio_better = matched * best.2 > best.1 * total;
        let tie_better = matched * best.2 == best.1 * total && matched > best.1;
        if level > best.0 || (level == best.0 && (ratio_better || tie_better)) {
            best = (level, matched, total);
        }
    }
    best
}

/// Profile-shaped URLs where a name slug counts as a second signal.
pub fn profile_url_shape(raw_url: &str) -> bool {
    let Ok(u) = url::Url::parse(raw_url) else {
        return false;
    };
    let host = u.host_str().unwrap_or("").trim_start_matches("www.").to_ascii_lowercase();
    const PROFILE_HOSTS: &[&str] = &[
        "vk.com", "m.vk.com", "ok.ru", "facebook.com", "m.facebook.com", "instagram.com",
        "x.com", "twitter.com", "t.me", "telegram.me", "telegram.dog", "github.com",
        "gitlab.com", "linkedin.com", "habr.com", "career.habr.com", "reddit.com",
        "youtube.com", "youtu.be", "tiktok.com", "threads.net", "bsky.app", "about.me",
        "keybase.io", "orcid.org", "pikabu.ru", "livejournal.com", "last.fm",
        "soundcloud.com", "twitch.tv", "steamcommunity.com", "hh.ru", "avito.ru",
        "behance.net", "dribbble.com", "medium.com", "substack.com", "pinterest.com",
        "flickr.com", "gitbook.io", "sourceforge.net", "codepen.io", "huggingface.co",
    ];
    if PROFILE_HOSTS
        .iter()
        .any(|h| host == *h || host.ends_with(&format!(".{h}")))
    {
        let path = u.path();
        // YouTube channel paths; everything else on a profile host is close enough.
        if host.ends_with("youtube.com") || host == "youtu.be" {
            return path.starts_with("/@") || path.starts_with("/c/") || path.starts_with("/channel/") || path.starts_with("/user/");
        }
        return path.trim_matches('/').split('/').next().map(|s| !s.is_empty()).unwrap_or(false);
    }
    let path = u.path().to_ascii_lowercase();
    path.starts_with("/@")
        || path.starts_with("/u/")
        || path.starts_with("/user/")
        || path.starts_with("/users/")
        || path.starts_with("/profile")
        || path.starts_with("/in/")
        || path.starts_with("/people/")
        || path.starts_with("/members/")
        || path.starts_with("/+")
}

pub fn last_n_digits(s: &str, n: usize) -> String {
    let digits: Vec<char> = s.chars().filter(|c| c.is_ascii_digit()).collect();
    let start = digits.len().saturating_sub(n);
    digits[start..].iter().collect()
}

fn phone_char(c: char) -> bool {
    c.is_ascii_digit() || matches!(c, '+' | ' ' | '(' | ')' | '-' | '.')
}

/// Runs of phone-like characters containing at least 10 digits.
/// Returns (start_byte, end_byte, digits).
pub fn phone_runs(text: &str) -> Vec<(usize, usize, String)> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut last_end = 0usize;
    let mut digits = String::new();
    for (i, ch) in text.char_indices() {
        if phone_char(ch) {
            if start.is_none() {
                start = Some(i);
                digits.clear();
            }
            if ch.is_ascii_digit() {
                digits.push(ch);
            }
            last_end = i + ch.len_utf8();
        } else {
            if let Some(s) = start.take() {
                if digits.len() >= 10 {
                    out.push((s, last_end, std::mem::take(&mut digits)));
                }
                digits.clear();
            }
        }
    }
    if let Some(s) = start {
        if digits.len() >= 10 {
            out.push((s, last_end, digits));
        }
    }
    out
}

/// True if a phone-like run ends with the last 10 digits of the target.
pub fn phone_in_text(text: &str, last10: &str) -> bool {
    if last10.len() < 10 {
        return false;
    }
    let tail10 = last_n_digits(last10, 10);
    phone_runs(text).iter().any(|(_, _, digits)| {
        (10..=15).contains(&digits.len()) && digits.ends_with(&tail10)
    })
}

fn digit_runs(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            cur.push(ch);
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Any digit run ending with `suffix` (used for partial phone T2 signal).
pub fn phone_suffix_in_text(text: &str, suffix: &str) -> bool {
    if suffix.len() < 5 {
        return false;
    }
    digit_runs(text).iter().any(|d| d.ends_with(suffix))
}

fn char_window(s: &str, start: usize, end: usize, radius: usize) -> String {
    let before_total = s[..start].chars().count();
    let before: String = s[..start]
        .chars()
        .rev()
        .take(radius)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let after_total = s[end..].chars().count();
    let after: String = s[end..].chars().take(radius).collect();
    let mut ctx = String::new();
    if before_total > radius {
        ctx.push('…');
    }
    ctx.push_str(&before);
    ctx.push_str(&s[start..end]);
    ctx.push_str(&after);
    if after_total > radius {
        ctx.push('…');
    }
    let cleaned = collapse_ws(&ctx);
    cleaned.chars().take(320).collect()
}

/// Short excerpts around selector occurrences in fetched page text.
pub fn find_context(
    text: &str,
    selector: &Selector,
    variants: &[String],
    max: usize,
) -> Vec<String> {
    if max == 0 || text.is_empty() {
        return Vec::new();
    }
    let folded = fold(text);
    let mut out: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    fn push_ctx(out: &mut Vec<String>, seen: &mut Vec<String>, ctx: String, max: usize) {
        if ctx.is_empty() || out.len() >= max {
            return;
        }
        let key = ctx.to_lowercase();
        if !seen.contains(&key) {
            seen.push(key);
            out.push(ctx);
        }
    }

    if selector.kind == "phone" {
        let digits = selector.digits.as_deref().unwrap_or("");
        let last10 = last_n_digits(digits, 10);
        let runs = phone_runs(&folded);
        let mut found = false;
        for (s, e, d) in &runs {
            if (10..=15).contains(&d.len()) && d.ends_with(&last10) {
                found = true;
                push_ctx(&mut out, &mut seen, char_window(&folded, *s, *e, 80), max);
            }
        }
        if !found && !digits.is_empty() {
            for (rel, _) in folded.match_indices(digits) {
                push_ctx(&mut out, &mut seen, char_window(&folded, rel, rel + digits.len(), 80), max);
            }
        }
        return out;
    }

    let mut needles: Vec<String> = Vec::new();
    let mut push_needle = |s: &str| {
        let t = collapse_ws(&fold(s));
        if t.chars().count() >= 2 && !needles.contains(&t) {
            needles.push(t);
        }
    };

    match selector.kind.as_str() {
        "email" => {
            push_needle(&selector.value);
            push_needle(&selector.value.replace('@', "[at]"));
            push_needle(&selector.value.replace('@', " [at] "));
            push_needle(&selector.value.replace('@', " (at) "));
            push_needle(&selector.value.replace('@', "(at)"));
        }
        "name" => {
            push_needle(&selector.value);
            for v in variants {
                if v.contains('.') || v.split_whitespace().any(|w| w.chars().count() <= 1) {
                    continue;
                }
                push_needle(v);
            }
        }
        "username" => {
            push_needle(&selector.value);
            push_needle(&format!("@{}", selector.value));
        }
        _ => {
            push_needle(&selector.value);
            for v in variants {
                push_needle(v);
            }
        }
    }

    for needle in &needles {
        if out.len() >= max {
            break;
        }
        for (rel, _) in folded.match_indices(needle.as_str()) {
            let corridor = &folded[..rel];
            // For short needles (usernames, names), skip matches embedded in a
            // longer handle/word: check the following character.
            let after = &folded[rel + needle.len()..];
            let next_is_handle = after.chars().next().map(is_handle_char).unwrap_or(false);
            let smooth_name = selector.kind == "name";
            if smooth_name && next_is_handle {
                continue;
            }
            let start = rel;
            let end = rel + needle.len();
            let _ = corridor;
            push_ctx(&mut out, &mut seen, char_window(&folded, start, end, 80), max);
            if out.len() >= max {
                break;
            }
        }
    }
    out
}

/// Extract a plausible publication year from a date-ish string.
pub fn extract_year(s: &str) -> Option<i32> {
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i + 4 <= chars.len() {
        if chars[i..i + 4].iter().all(|c| c.is_ascii_digit()) {
            let before_ok = i == 0 || !chars[i - 1].is_ascii_digit();
            let after_ok = i + 4 == chars.len() || !chars[i + 4].is_ascii_digit();
            if before_ok && after_ok {
                if let Ok(y) = chars[i..i + 4].iter().collect::<String>().parse::<i32>() {
                    if (1990..=2100).contains(&y) {
                        return Some(y);
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn prefix_date(s: &str) -> Option<&str> {
    let b = s.as_bytes();
    if b.len() >= 10
        && b[..10].iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-' || *c == b'/'
            } else {
                c.is_ascii_digit()
            }
        })
    {
        Some(&s[..10])
    } else {
        None
    }
}

/// Client-side lower-bound date filter. Unknown dates are kept.
pub fn since_ok(published: Option<&str>, since: Option<&str>) -> bool {
    let Some(since) = since.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let Some(since_year) = extract_year(since) else {
        return true;
    };
    let Some(pub_s) = published.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let Some(pub_year) = extract_year(pub_s) else {
        return true;
    };
    if pub_year != since_year {
        return pub_year > since_year;
    }
    match (prefix_date(since), prefix_date(pub_s)) {
        (Some(sd), Some(pd)) if since.len() >= 10 => {
            let norm = |x: &str| x.replace('/', "-");
            norm(pd) >= norm(sd)
        }
        _ => true,
    }
}

fn current_year() -> i32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    1970 + (secs / 31_557_600) as i32
}

/// Small freshness bonus input (0..1) for ranking.
pub fn freshness_score(published: Option<&str>) -> f32 {
    let Some(p) = published.map(str::trim).filter(|s| !s.is_empty()) else {
        return 0.45;
    };
    let p_lower = p.to_ascii_lowercase();
    if ["hour", "minute", "day", "week", "month"].iter().any(|w| p_lower.contains(w)) {
        if p_lower.contains("year") {
            return 0.4;
        }
        return 0.85;
    }
    match extract_year(p) {
        Some(y) => {
            let now = current_year();
            if y >= now - 2 {
                1.0
            } else if y >= now - 5 {
                0.75
            } else {
                0.35
            }
        }
        None => 0.45,
    }
}

/// Tokens for a text, folded and lower-cased.
#[cfg(test)]
pub fn text_tokens(s: &str) -> Vec<String> {
    crate::netplan::tokens_of(&fold(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_boundaries() {
        assert!(contains_email("mail bob@test.ru, ok", "bob@test.ru"));
        assert!(contains_email("(bob@test.ru)", "bob@test.ru"));
        assert!(!contains_email("xbob@test.ru", "bob@test.ru"));
        assert!(!contains_email("bob@test.ru.net", "bob@test.ru"));
    }

    #[test]
    fn handle_boundaries() {
        assert!(handle_in("https://x.com/bobby", "bobby"));
        assert!(handle_in("profile @bobby!", "bobby"));
        assert!(!handle_in("bobby2", "bobby"));
        assert!(!handle_in("bobby_ivanov", "bobby"));
    }

    #[test]
    fn token_match_inflects_long_words_only() {
        assert!(token_match("петров", "петрова"));
        assert!(token_match("казань", "казани"));
        assert!(token_match("ivanov", "ivanova"));
        assert!(!token_match("иван", "иванов"));
        assert!(!token_match("alexa", "alexander"));
    }

    #[test]
    fn phone_runs_find_formatted_numbers() {
        let text = "Звоните: 8 (999) 555-66-77 или +7 999 555 66 77.";
        assert!(phone_in_text(text, "9995556677"));
        assert!(phone_in_text("tel 79995556677", "9995556677"));
        assert!(!phone_in_text("order 12345", "9995556677"));
        let runs = phone_runs(text);
        assert_eq!(runs.len(), 2);
        assert!(runs.iter().all(|(_, _, d)| d.ends_with("9995556677")));
        assert!(phone_suffix_in_text("номер 5556677", "5556677"));
    }

    #[test]
    fn since_filter_behaves() {
        assert!(since_ok(Some("2024-05-01"), Some("2020")));
        assert!(!since_ok(Some("2019-12-31"), Some("2020")));
        assert!(since_ok(Some("2024-05-01"), Some("2024-05-01")));
        assert!(!since_ok(Some("2024-04-30"), Some("2024-05-01")));
        assert!(since_ok(None, Some("2020")));
    }

    #[test]
    fn name_strength_prefers_full_matches() {
        let variants = vec![
            vec!["ivan".into(), "petrov".into()],
            vec!["иван".into(), "петров".into()],
        ];
        let hay: Vec<String> = text_tokens("Профиль: Иван Петров, Казань");
        let (lvl, m, t) = name_strength(&variants, &hay);
        assert_eq!((lvl, m, t), (3, 2, 2));
        let hay2: Vec<String> = text_tokens("Иван Кузнецов");
        let (lvl2, _, _) = name_strength(&variants, &hay2);
        assert_eq!(lvl2, 1);
    }

    #[test]
    fn profile_url_shapes() {
        assert!(profile_url_shape("https://vk.com/bobby.ivanov"));
        assert!(profile_url_shape("https://github.com/bobby"));
        assert!(profile_url_shape("https://example.com/@bobby"));
        assert!(!profile_url_shape("https://example.com/news/2024/bobby-ivanov"));
        assert!(!profile_url_shape("https://en.wikipedia.org/wiki/Bobby_Ivanov"));
    }

    #[test]
    fn contexts_find_email_and_phone() {
        let text = "Contact us at Bob@Test.RU for details. Phone: +7 999 555-66-77.";
        let sel = Selector {
            kind: "email".into(),
            raw: "bob@test.ru".into(),
            value: "bob@test.ru".into(),
            tokens: vec!["bob@test.ru".into()],
            context_tokens: vec![],
            local_part: Some("bob".into()),
            domain: Some("test.ru".into()),
            digits: None,
        };
        let ctx = find_context(text, &sel, &["bob@test.ru".into()], 3);
        assert_eq!(ctx.len(), 1);
        assert!(ctx[0].contains("bob@test.ru"), "{ctx:?}");
        let phone = Selector {
            kind: "phone".into(),
            raw: "8 999 555-66-77".into(),
            value: "+79995556677".into(),
            tokens: vec![],
            context_tokens: vec![],
            local_part: None,
            domain: None,
            digits: Some("79995556677".into()),
        };
        let ctx = find_context(text, &phone, &[], 3);
        assert_eq!(ctx.len(), 1);
        assert!(ctx[0].contains("+7 999 555-66-77"), "{ctx:?}");
    }
}
