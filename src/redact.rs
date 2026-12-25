//! Safe Export: PII redaction profiles for dossiers, HTML and PDF.
//!
//! Profiles:
//! - `full`    — no redaction (internal copy, default).
//! - `client`  — masks contact identifiers (emails, phones, IPs, password hashes).
//! - `public`  — additionally masks names/usernames, address lines and raw dump rows.
//!
//! Redaction is deterministic, local and audited via the returned counter.

use regex::Regex;
use std::sync::OnceLock;

pub const PROFILES: [&str; 3] = ["full", "client", "public"];

pub fn valid(profile: &str) -> bool {
    PROFILES.contains(&profile.trim().to_ascii_lowercase().as_str())
}

pub fn normalized(profile: &str) -> String {
    let p = profile.trim().to_ascii_lowercase();
    if valid(&p) {
        p
    } else {
        "full".to_string()
    }
}

fn re_email() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}").unwrap())
}

fn re_hash() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"\$2[aby]?\$\d{2}\$[./A-Za-z0-9]{53}|\b[a-fA-F0-9]{32,64}\b").unwrap()
    })
}

fn re_ip() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap())
}

fn re_phone() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\+?\d[\d\s\-\(\)]{8,}\d").unwrap())
}

fn mask_with(re: &Regex, text: &str, rep: &str, count: &mut usize) -> String {
    let mut n = 0usize;
    let out = re
        .replace_all(text, |_: &regex::Captures| {
            n += 1;
            rep.to_string()
        })
        .into_owned();
    *count += n;
    out
}

fn mask_identifiers_counted(text: &str, count: &mut usize) -> String {
    let s = mask_with(re_email(), text, "[email redacted]", count);
    let s = mask_with(re_hash(), &s, "[hash redacted]", count);
    let s = mask_with(re_ip(), &s, "[ip redacted]", count);
    mask_with(re_phone(), &s, "[phone redacted]", count)
}

fn heading_sensitive(profile: &str, heading: &str) -> bool {
    let h = heading.to_lowercase();
    let contact = ["email", "почт", "phone", "телефон", "тел.", "address", "адрес", "hash", "хеш", "парол", "password"];
    let identity = ["имя", "имена", "name", "ник", "username", "логин", "login", "alias", "псевдоним"];
    if contact.iter().any(|k| h.contains(k)) {
        return true;
    }
    profile == "public" && identity.iter().any(|k| h.contains(k))
}

/// Redact markdown/plain text. Returns the redacted text and the number of redactions.
pub fn redact(text: &str, profile: &str) -> (String, usize) {
    let profile = normalized(profile);
    if profile == "full" {
        return (text.to_string(), 0);
    }
    let mut out = String::with_capacity(text.len());
    let mut count = 0usize;
    let mut heading = String::new();
    let mut in_code = false;
    for line in text.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\r', '\n']);
        let eol = &line[bare.len()..];
        if bare.trim_start().starts_with("```") {
            in_code = !in_code;
            out.push_str(line);
            continue;
        }
        if in_code {
            if profile == "public" && !bare.trim().is_empty() {
                // Public profile removes raw dump rows entirely.
                out.push_str("[raw record redacted: public profile]");
                out.push_str(eol);
                count += 1;
            } else {
                let masked = mask_identifiers_counted(bare, &mut count);
                out.push_str(&masked);
                out.push_str(eol);
            }
            continue;
        }
        let t = bare.trim_start();
        if let Some(h) = t.strip_prefix("## ") {
            heading = h.to_string();
            out.push_str(line);
            continue;
        }
        if t.starts_with("- ") && heading_sensitive(&profile, &heading) {
            out.push_str("- [redacted]");
            out.push_str(eol);
            count += 1;
            continue;
        }
        let masked = mask_identifiers_counted(bare, &mut count);
        out.push_str(&masked);
        out.push_str(eol);
    }
    (out, count)
}

/// Redact HTML output (identifiers everywhere; for `public` also raw JSON records
/// carrying local dump fields are masked token-by-token for emails/phones/hashes).
pub fn redact_html(html: &str, profile: &str) -> (String, usize) {
    let profile = normalized(profile);
    if profile == "full" {
        return (html.to_string(), 0);
    }
    let mut count = 0usize;
    let s = mask_identifiers_counted(html, &mut count);
    (s, count)
}

/// Human-readable audit notice appended to exported documents.
pub fn notice(profile: &str, count: usize) -> String {
    let p = normalized(profile);
    if p == "full" {
        return String::new();
    }
    format!("> Redaction profile: `{p}` — masked {count} value(s).\n")
}

/// Graph/node value masker used by JSON exports (keeps keys, masks values).
#[allow(dead_code)]
pub fn mask_value(kind: &str, value: &str, profile: &str) -> String {
    let p = normalized(profile);
    if p == "full" {
        return value.to_string();
    }
    let mask = match kind {
        "email" => true,
        "phone" => true,
        "ip" => true,
        "hash" | "password_hash" => true,
        "name" => p == "public",
        "username" => p == "public",
        "address" => true,
        _ => false,
    };
    if mask {
        format!("[{kind} redacted]")
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_profiles_behave() {
        let md = "# Dossier\n\n## Email\n\n- neo@example.com\n\n## Имена\n\n- Neo Anderson\n\n## Сырые записи\n\n```\nneo@example.com,neo,+79990000000,5.5.5.5\n```\n";
        assert!(valid("client") && valid("public") && !valid("weird"));
        assert_eq!(normalized("weird"), "full");

        let (full, n) = redact(md, "full");
        assert_eq!(n, 0);
        assert_eq!(full, md);

        let (client, c) = redact(md, "client");
        assert!(c >= 3, "count={c}");
        assert!(!client.contains("neo@example.com"));
        assert!(!client.contains("+79990000000"));
        assert!(!client.contains("5.5.5.5"));
        assert!(client.contains("Neo Anderson"), "client keeps names");
        assert!(client.contains("[email redacted]"));

        let (public, p) = redact(md, "public");
        assert_eq!(p, 3, "public: sensitive list + name list + raw block");
        assert!(!public.contains("Neo Anderson"), "public hides names");
        assert!(public.contains("[redacted]"));
        assert!(public.contains("[raw record redacted: public profile]"));
        assert!(notice("client", 3).contains("masked 3"));
        assert_eq!(notice("full", 3), "");
        assert_eq!(mask_value("email", "a@b.c", "client"), "[email redacted]");
        assert_eq!(mask_value("username", "neo", "client"), "neo");
        assert_eq!(mask_value("username", "neo", "public"), "[username redacted]");
    }
}
