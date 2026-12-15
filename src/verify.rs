use anyhow::Result;
use serde_json::{json, Value};
use std::collections::BTreeSet;

use crate::models::Kind;
use crate::store::Store;

/// Corroboration report: how many independent sources back a selector, and
/// which fields disagree across them (contradictions are surfaced, not merged).
pub fn verify(store: &Store, selector: &str) -> Result<Value> {
    let (kind, value) = Kind::parse(selector);
    let col = match kind.column() {
        Some(c) => c,
        None => {
            return Ok(json!({
                "selector": selector,
                "error": "selector must be email:, phone:, username: or hash:",
            }))
        }
    };
    let recs = store.lookup(col, value)?;
    let sources: BTreeSet<String> = recs
        .iter()
        .filter_map(|r| r.source.clone())
        .collect();
    let distinct_sources = sources.len();

    let names: BTreeSet<String> = recs.iter().filter_map(|r| r.name.clone()).collect();
    let phones: BTreeSet<String> = recs.iter().filter_map(|r| r.phone.clone()).collect();
    let emails: BTreeSet<String> = recs.iter().filter_map(|r| r.email.clone()).collect();

    let contradictions = json!({
        "names": names,
        "phones": phones,
        "emails": emails,
    });

    let confidence = match distinct_sources {
        0 => 0.0,
        1 => 0.35,
        2 => 0.6,
        _ => 0.85,
    };

    Ok(json!({
        "selector": selector,
        "column": col,
        "matches": recs.len(),
        "distinct_sources": distinct_sources,
        "sources": sources,
        "confidence": confidence,
        "contradictions": contradictions,
    }))
}
