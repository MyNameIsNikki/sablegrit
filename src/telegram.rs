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

/// Archive public channel posts across several `t.me/s/<channel>` pages
/// (`?before=<id>` pagination), optionally saving them into `web.db` as
/// full-text documents with entities. Public GET only, polite delay between
/// pages, no login.
pub fn archive(
    target: &str,
    pages: usize,
    per_page: usize,
    web_db: Option<&std::path::Path>,
) -> Result<Value> {
    let user = normalize(target)?;
    let cfg = CrawlConfig {
        timeout_secs: 20,
        ..Default::default()
    };
    let fetcher = Fetcher::new(&cfg)?;
    let pages = pages.clamp(1, 20);
    let per_page = per_page.clamp(1, 100);
    let mut before: Option<i64> = None;
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut all: Vec<Value> = Vec::new();
    let mut fetched_pages = 0usize;
    let mut warnings: Vec<String> = Vec::new();
    for page in 0..pages {
        let mut feed = format!("https://t.me/s/{user}");
        if let Some(b) = before {
            feed.push_str(&format!("?before={b}"));
        }
        let url = url::Url::parse(&feed)?;
        let body = match fetcher.get(&url) {
            Ok(f) => String::from_utf8_lossy(&f.body).to_string(),
            Err(e) => {
                warnings.push(format!("page {page}: {e}"));
                break;
            }
        };
        let posts = parse_posts_lim(&body, per_page, 6000);
        if posts.is_empty() {
            if page == 0 {
                warnings.push("no public posts found (channel may be private or empty)".into());
            }
            break;
        }
        fetched_pages += 1;
        let mut added = 0usize;
        let mut min_id: Option<i64> = None;
        for p in posts {
            let post_id = p["id"].as_str().unwrap_or("").to_string();
            if let Some(n) = post_id.rsplit('/').next().and_then(|s| s.parse::<i64>().ok()) {
                min_id = Some(min_id.map(|m: i64| m.min(n)).unwrap_or(n));
            }
            if seen.insert(post_id) {
                all.push(p);
                added += 1;
            }
        }
        if added == 0 || min_id.is_none() || min_id == before {
            break;
        }
        before = min_id;
        if page + 1 < pages {
            std::thread::sleep(std::time::Duration::from_millis(400));
        }
    }
    all.sort_by_key(|p| {
        p["id"]
            .as_str()
            .and_then(|s| s.rsplit('/').next())
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0)
    });
    let mut saved = 0usize;
    let mut save_error: Option<String> = None;
    if let Some(db) = web_db {
        let docs: Vec<Value> = all
            .iter()
            .map(|p| {
                let date = p["date"].as_str().unwrap_or("");
                let t = p["text"].as_str().unwrap_or("");
                let mut text = String::new();
                if !date.is_empty() {
                    text.push_str(&format!("[{date}] "));
                }
                text.push_str(t);
                let short_id = p["id"].as_str().unwrap_or("").rsplit('/').next().unwrap_or("").to_string();
                json!({
                    "url": p["url"],
                    "canonical_url": p["url"],
                    "domain": "t.me",
                    "title": format!("Telegram @{user} #{short_id} {date}"),
                    "snippet": t.chars().take(240).collect::<String>(),
                    "published": date,
                    "http_status": 200,
                    "text": text,
                })
            })
            .collect();
        match crate::webindex::save_pages(db, &docs) {
            Ok(n) => saved = n,
            Err(e) => save_error = Some(format!("{e:#}")),
        }
    }
    Ok(json!({
        "channel": user,
        "url": format!("https://t.me/{user}"),
        "feed": format!("https://t.me/s/{user}"),
        "pages_fetched": fetched_pages,
        "count": all.len(),
        "saved": saved,
        "save_error": save_error,
        "warnings": warnings,
        "posts": all,
        "source": "t.me public preview",
        "note": "logged-out public posts only; private channels and hidden members are out of scope",
    }))
}

fn parse_posts(html: &str, max: usize) -> Vec<Value> {
    parse_posts_lim(html, max, 1200)
}

fn parse_posts_lim(html: &str, max: usize, max_chars: usize) -> Vec<Value> {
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
            "text": text.chars().take(max_chars).collect::<String>(),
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
