//! Cross-resolution between the local dump index and the saved open-web store
//! (`web.db`). Links identifiers that appear on both sides, separates
//! web-only / local-only values, merges dated web publications into a
//! timeline and flags attribute mismatches for manual review.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::Result;
use serde_json::{json, Value};

use crate::store::Store;

fn local_recs(store: &Store, selector: &str) -> Vec<crate::models::Record> {
    crate::resolve::resolve(store, selector, 2)
        .map(|r| r.records)
        .unwrap_or_default()
}

fn collect_local(recs: &[crate::models::Record]) -> BTreeMap<&'static str, BTreeSet<String>> {
    let mut m: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    for r in recs {
        let mut put = |kind: &'static str, v: &Option<String>| {
            if let Some(x) = v {
                let t = x.trim();
                if !t.is_empty() {
                    m.entry(kind).or_default().insert(t.to_ascii_lowercase());
                }
            }
        };
        put("email", &r.email);
        put("phone", &r.phone);
        put("username", &r.username);
        put("hash", &r.password_hash);
    }
    m
}

/// Cross-resolve `selector` across local index and `web.db`.
pub fn cross(store: &Store, web_db: &Path, selector: &str, limit: usize) -> Result<Value> {
    let lim = limit.clamp(1, 500);
    let recs = local_recs(store, selector);
    let local = collect_local(&recs);
    let local_total: usize = local.values().map(|s| s.len()).sum();

    let mut web_rows: Vec<Value> = Vec::new();
    let mut web_entities: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if web_db.exists() {
        web_rows = crate::webindex::find_entity(web_db, selector, lim)?;
        for r in &web_rows {
            if let (Some(k), Some(v)) = (r["kind"].as_str(), r["value"].as_str()) {
                web_entities
                    .entry(k.to_string())
                    .or_default()
                    .insert(v.to_ascii_lowercase());
            }
        }
        if let Ok(extra) = crate::webindex::entities_for_selector(web_db, selector, lim * 4) {
            for (k, v) in extra {
                if matches!(k.as_str(), "email" | "phone" | "username") {
                    web_entities.entry(k).or_default().insert(v.to_ascii_lowercase());
                }
            }
        }
    }

    // Identifiers present in both worlds (exact match), with evidence counts.
    let mut confirmed: Vec<Value> = Vec::new();
    let mut local_only: Vec<Value> = Vec::new();
    let mut web_only: Vec<Value> = Vec::new();
    let mut seen_confirmed: BTreeSet<(String, String)> = BTreeSet::new();

    let mut check_local = |kind: &str, value: &str, local_n: usize| {
        let mut web_urls: Vec<String> = Vec::new();
        if web_db.exists() && matches!(kind, "email" | "phone" | "username") {
            if let Ok(rows) = crate::webindex::find_entity(web_db, &format!("{kind}:{value}"), 20) {
                for r in rows {
                    if let Some(u) = r["url"].as_str() {
                        if !web_urls.iter().any(|x| x == u) {
                            web_urls.push(u.to_string());
                        }
                    }
                }
            }
        }
        if local_n > 0 && !web_urls.is_empty() {
            seen_confirmed.insert((kind.to_string(), value.to_string()));
            confirmed.push(json!({
                "kind": kind, "value": value, "tier": "T1",
                "local_records": local_n, "web_documents": web_urls.len(),
                "web_urls": web_urls.iter().take(10).cloned().collect::<Vec<_>>(),
                "note": "same identifier present in the local index and saved web.db evidence",
            }));
        } else if local_n > 0 {
            let in_web_entities = web_entities
                .get(kind)
                .map(|s| s.contains(&value.to_string()))
                .unwrap_or(false);
            if in_web_entities {
                seen_confirmed.insert((kind.to_string(), value.to_string()));
                confirmed.push(json!({
                    "kind": kind, "value": value, "tier": "T1",
                    "local_records": local_n, "web_documents": 1, "web_urls": [],
                    "note": "identifier matched a selector web-document entity",
                }));
            } else {
                local_only.push(json!({"kind": kind, "value": value, "local_records": local_n}));
            }
        }
    };

    for (kind, values) in &local {
        if *kind == "hash" {
            continue;
        }
        for v in values {
            let local_n = recs
                .iter()
                .filter(|r| match *kind {
                    "email" => r.email.as_deref().map(|x| x.eq_ignore_ascii_case(v)).unwrap_or(false),
                    "phone" => r.phone.as_deref().map(|x| x.eq_ignore_ascii_case(v)).unwrap_or(false),
                    "username" => r.username.as_deref().map(|x| x.eq_ignore_ascii_case(v)).unwrap_or(false),
                    _ => false,
                })
                .count();
            check_local(kind, v, local_n);
        }
    }

    for (kind, values) in &web_entities {
        if !matches!(kind.as_str(), "email" | "phone" | "username") {
            continue;
        }
        for v in values {
            let key = (kind.clone(), v.clone());
            if seen_confirmed.contains(&key) {
                continue;
            }
            let local_n = match kind.as_str() {
                "email" => store.lookup("email", v).map(|r| r.len()).unwrap_or(0),
                "phone" => store.lookup("phone", v).map(|r| r.len()).unwrap_or(0),
                "username" => store.lookup("username", v).map(|r| r.len()).unwrap_or(0),
                _ => 0,
            };
            if local_n > 0 {
                seen_confirmed.insert(key.clone());
                confirmed.push(json!({
                    "kind": kind, "value": v, "tier": "T1",
                    "local_records": local_n, "web_documents": 1, "web_urls": [],
                    "note": "web-db entity matched a local index record",
                }));
            } else {
                web_only.push(json!({"kind": kind, "value": v}));
            }
        }
    }

    // Attribute mismatches: both sides know the kind but share no value.
    let mut conflicts: Vec<Value> = Vec::new();
    for kind in ["email", "phone", "username"] {
        let lv: Vec<String> = local.get(kind).map(|s| s.iter().cloned().collect()).unwrap_or_default();
        let wv: Vec<String> = web_entities.get(kind).map(|s| s.iter().cloned().collect()).unwrap_or_default();
        if !lv.is_empty() && !wv.is_empty() && lv != wv {
            conflicts.push(json!({
                "kind": kind,
                "local_values": lv.iter().take(10).cloned().collect::<Vec<_>>(),
                "web_values": wv.iter().take(10).cloned().collect::<Vec<_>>(),
                "note": "identifier sets differ between local index and web.db; review manually",
            }));
        }
    }

    // Timeline: dated web publications + local sources (undated first).
    let mut timeline: Vec<Value> = Vec::new();
    for r in &web_rows {
        let url = r["url"].as_str().unwrap_or("");
        let title = r["title"].as_str().unwrap_or(url);
        let published = r["published"].as_str().unwrap_or("").trim();
        let date = if published.is_empty() { "unknown" } else { &published[..published.len().min(10)] };
        timeline.push(json!({
            "date": date, "kind": r["kind"].as_str().unwrap_or("mention"),
            "value": r["value"].as_str().unwrap_or(""), "title": title, "url": url,
            "source": "web.db",
        }));
    }
    let mut local_sources: BTreeSet<String> = BTreeSet::new();
    for r in &recs {
        if let Some(s) = &r.source {
            local_sources.insert(s.clone());
        }
    }
    for s in &local_sources {
        let n = recs.iter().filter(|r| r.source.as_deref() == Some(s.as_str())).count();
        timeline.push(json!({
            "date": "local", "kind": "local_source", "value": format!("{n} records"),
            "title": s, "url": "", "source": "dump",
        }));
    }
    timeline.sort_by(|a, b| {
        let da = a["date"].as_str().unwrap_or("");
        let db = b["date"].as_str().unwrap_or("");
        let ka = if da == "unknown" || da == "local" { "9999" } else { da };
        let kb = if db == "unknown" || db == "local" { "9999" } else { db };
        ka.cmp(kb)
    });
    timeline.truncate(100);

    Ok(json!({
        "selector": selector,
        "web_db": web_db.display().to_string(),
        "stats": {
            "local_records": recs.len(),
            "local_identifiers": local_total,
            "web_documents": web_rows.len(),
            "web_entities": web_entities.values().map(|s| s.len()).sum::<usize>(),
            "confirmed": confirmed.len(),
            "local_only": local_only.len(),
            "web_only": web_only.len(),
            "conflicts": conflicts.len(),
            "timeline": timeline.len(),
        },
        "confirmed": confirmed,
        "local_only": local_only,
        "web_only": web_only,
        "conflicts": conflicts,
        "timeline": timeline,
        "notice": "Confirmed = exact identifier match on both sides. Conflicts and web-only identifiers need manual review before attribution.",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_resolve_links_web_and_local_identifiers() {
        let tag = format!(
            "sablegrit-cross-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let main = std::env::temp_dir().join(format!("{tag}-main.db"));
        let web = std::env::temp_dir().join(format!("{tag}-web.db"));
        let _ = std::fs::remove_file(&main);
        let _ = std::fs::remove_file(&web);
        let mut store = Store::open(&main).unwrap();
        let rec = crate::models::Record {
            email: Some("neo@example.com".into()),
            phone: None,
            username: Some("neo".into()),
            password_hash: None,
            name: Some("Neo".into()),
            address: None,
            ip: None,
            source: Some("dump1".into()),
            line_no: 1,
            raw: "neo@example.com neo".into(),
        };
        store.insert_many(vec![rec].into_iter()).unwrap();
        let pages = vec![json!({
            "url": "https://example.org/neo",
            "canonical_url": "https://example.org/neo",
            "domain": "example.org",
            "title": "Neo profile",
            "snippet": "contact neo@example.com",
            "published": "2024-05-01",
            "http_status": 200,
            "text": "Neo profile contact neo@example.com alt: trinity@example.com"
        })];
        crate::webindex::save_pages(&web, &pages).unwrap();
        let v = cross(&store, &web, "username:neo", 50).unwrap();
        assert!(v["confirmed"].as_array().unwrap().iter().any(|c| c["kind"] == "email" && c["value"] == "neo@example.com" && c["tier"] == "T1"));
        assert!(v["web_only"].as_array().unwrap().iter().any(|c| c["value"] == "trinity@example.com"));
        assert!(v["conflicts"].as_array().unwrap().iter().any(|c| c["kind"] == "email"));
        assert!(v["timeline"].as_array().unwrap().iter().any(|t| t["date"] == "2024-05-01"));
        let _ = std::fs::remove_file(&main);
        let _ = std::fs::remove_file(&web);
    }
}
