//! Telegram surface: public profile cards and public channel previews.
//!
//! Only `t.me` public pages are read — no login, no userbot, no private API.
//! The desktop client is the analyst's own; this module just parses what a
//! logged-out browser would see.

use anyhow::{anyhow, Result};
use serde_json::{json, Value};

use crate::crawl::{self, CrawlConfig, Fetcher};

/// Accept `@user`, `user`, `t.me/user`, `https://t.me/s/user` and return the bare handle.
pub fn normalize(target: &str) -> Result<String> {
    let mut s = target.trim().to_string();
    if let Some(rest) = s.strip_prefix('@') {
        s = rest.to_string();
    }
    if s.starts_with("http://") || s.starts_with("https://") {
        let u = url::Url::parse(&s)?;
        match u.host_str().unwrap_or("") {
            "t.me" | "www.t.me" | "telegram.me" | "www.telegram.me" | "telegram.dog" => {}
            other => return Err(anyhow!("not a telegram host: {other}")),
        }
        let mut path = u.path().trim_start_matches('/').to_string();
        if let Some(rest) = path.strip_prefix("s/") {
            path = rest.to_string();
        }
        s = path;
    }
    let s = s.split(['?', '#']).next().unwrap_or("").trim().to_string();
    if s.is_empty() {
        return Err(anyhow!("empty telegram handle"));
    }
    if s == "joinchat" || s.starts_with('+') {
        return Err(anyhow!("invite links are private; nothing to read"));
    }
    if !(5..=64).contains(&s.len())
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(anyhow!("invalid telegram handle `{s}`"));
    }
    Ok(s)
}

pub fn probe(target: &str, max_posts: usize) -> Result<Value> {
    let user = normalize(target)?;
    let cfg = CrawlConfig {
        timeout_secs: 20,
        ..Default::default()
    };
    let fetcher = Fetcher::new(&cfg)?;

    let profile_url = url::Url::parse(&format!("https://t.me/{user}"))?;
    let page = fetcher.get(&profile_url)?;
    let html = String::from_utf8_lossy(&page.body).to_string();

    let title = og(&html, "og:title").unwrap_or_default();
    let description = og(&html, "og:description").unwrap_or_default();
    let photo = og(&html, "og:image").unwrap_or_default();
    let kind = if html.contains("tgme_page_extra") {
        "channel-or-group"
    } else if html.contains("tgme_page_title") {
        "profile"
    } else {
        "unknown"
    };
    let extra = between(&html, "tgme_page_extra", "</div>")
        .map(|s| crawl::strip_tags(&s))
        .unwrap_or_default();

    let mut posts = Vec::new();
    if !title.is_empty() {
        let feed_url = url::Url::parse(&format!("https://t.me/s/{user}"))?;
        if let Ok(feed) = fetcher.get(&feed_url) {
            let body = String::from_utf8_lossy(&feed.body).to_string();
            posts = parse_posts(&body, max_posts.clamp(1, 100));
        }
    }

    Ok(json!({
        "input": target,
        "username": user,
        "url": profile_url.as_str(),
        "feed": format!("https://t.me/s/{user}"),
        "title": title,
        "description": description,
        "photo": photo,
        "kind": kind,
        "extra": extra,
        "posts": posts,
        "source": "t.me public preview",
        "note": "logged-out view; private groups and hidden members are out of scope",
    }))
}

fn og(html: &str, prop: &str) -> Option<String> {
    let needle = format!("property=\"{prop}\"");
    let at = html.find(&needle)?;
    let rest = &html[at..];
    let cstart = rest.find("content=\"")? + 9;
    let tail = &rest[cstart..];
    let end = tail.find('"')?;
    Some(html_unescape(&tail[..end]))
}

fn between(html: &str, class: &str, end: &str) -> Option<String> {
    let at = html.find(class)?;
    let rest = &html[at..];
    let tail = &rest[rest.find('>')? + 1..];
    let stop = tail.find(end)?;
    Some(tail[..stop].to_string())
}

fn parse_posts(html: &str, max: usize) -> Vec<Value> {
    let mut out = Vec::new();
    let chunks: Vec<&str> = html.split("tgme_widget_message_wrap").skip(1).collect();
    for chunk in chunks.into_iter().rev().take(max) {
        let id = attr(chunk, "data-post=").unwrap_or_default();
        let date = attr(chunk, "datetime=").unwrap_or_default();
        let views = between(chunk, "tgme_widget_message_views\">", "<")
            .map(|v| v.trim().to_string())
            .unwrap_or_default();
        let text = chunk
            .find("js-message_text")
            .map(|at| {
                let rest = &chunk[at..];
                let start = rest.find('>').map(|i| i + 1).unwrap_or(0);
                let tail = &rest[start..];
                let stop = ["tgme_widget_message_reactions", "tgme_widget_message_footer"]
                    .iter()
                    .filter_map(|k| tail.find(k))
                    .min()
                    .unwrap_or(tail.len().min(4000));
                html_unescape(&crawl::strip_tags(&tail[..stop]))
            })
            .unwrap_or_default();
        if id.is_empty() {
            continue;
        }
        let media = if chunk.contains("tgme_widget_message_photo_wrap")
            || chunk.contains("tgme_widget_message_video")
        {
            "photo/video"
        } else if chunk.contains("tgme_widget_message_document") {
            "document"
        } else {
            ""
        };
        out.push(json!({
            "id": id,
            "url": format!("https://t.me/{}", id.trim_start_matches('@')),
            "date": date,
            "views": views,
            "media": media,
            "text": text.chars().take(1200).collect::<String>(),
        }));
    }
    out
}

fn attr(chunk: &str, key: &str) -> Option<String> {
    let at = chunk.find(key)?;
    let rest = &chunk[at + key.len()..];
    let q = rest.chars().next()?;
    if q != '"' && q != '\'' {
        return None;
    }
    let tail = &rest[1..];
    let end = tail.find(q)?;
    Some(html_unescape(&tail[..end]))
}

fn html_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c == '&' {
            if let Some(rel) = s[i..].find(';') {
                let end = i + rel;
                let ent = &s[i + 1..end];
                let rep: Option<String> = match ent {
                    "amp" => Some("&".into()),
                    "quot" => Some("\"".into()),
                    "apos" | "#39" | "#x27" => Some("'".into()),
                    "lt" => Some("<".into()),
                    "gt" => Some(">".into()),
                    "nbsp" => Some(" ".into()),
                    _ => {
                        let code = if let Some(h) = ent
                            .strip_prefix("#x")
                            .or_else(|| ent.strip_prefix("#X"))
                        {
                            u32::from_str_radix(h, 16).ok()
                        } else {
                            ent.strip_prefix('#').and_then(|d| d.parse::<u32>().ok())
                        };
                        code.and_then(char::from_u32).map(|c| c.to_string())
                    }
                };
                if let Some(r) = rep {
                    out.push_str(&r);
                    while let Some(&(j, _)) = chars.peek() {
                        if j <= end {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    continue;
                }
            }
        }
        out.push(c);
    }
    out
}
