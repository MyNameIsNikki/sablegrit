//! Bounded pivot expansion across open-web searches.
//!
//! Level 0 is the user's selector. Each node's search yields pivots
//! (usernames, emails, phones, domains); the best unvisited pivots become
//! child searches up to `depth`. No new data source is involved — it is the
//! same passive public-GET meta-search, just chained with strict budgets.

use std::collections::HashSet;
use std::path::Path;
use std::time::Instant;

use anyhow::Result;
use serde_json::{json, Value};

use crate::netplan::SearchOpts;
use crate::netsearch;

#[derive(Debug, Clone)]
pub struct InvestigateOpts {
    /// Pivot hops below the root selector (0 = only the root search).
    pub depth: usize,
    /// Maximum pivots expanded per node.
    pub max_pivots: usize,
    /// Maximum searches overall (root included).
    pub max_searches: usize,
    /// Wall-clock budget for the whole chain.
    pub max_seconds: u64,
    /// Maximum hits kept per node in the summary.
    pub hits_per_node: usize,
    /// Persist every search into web.db.
    pub save: bool,
}

impl Default for InvestigateOpts {
    fn default() -> Self {
        Self {
            depth: 2,
            max_pivots: 3,
            max_searches: 6,
            max_seconds: 60,
            hits_per_node: 6,
            save: false,
        }
    }
}

const PIVOT_PREFIXES: &[(&str, &str)] = &[
    ("email", "email:"),
    ("phone", "phone:"),
    ("username", "username:"),
    ("domain", "domain:"),
    ("hash", "hash:"),
];

/// Turn a pivot kind/value into a prefixed selector, or None if the kind is not
/// a useful search seed (e.g. `name` or `url`).
pub fn selector_for_pivot(kind: &str, value: &str) -> Option<String> {
    let v = value.trim();
    if v.len() < 3 {
        return None;
    }
    let pre = PIVOT_PREFIXES.iter().find(|(k, _)| *k == kind)?.1;
    let val = if kind == "username" {
        v.trim_start_matches('@').to_ascii_lowercase()
    } else if kind == "email" || kind == "domain" || kind == "hash" {
        v.to_ascii_lowercase()
    } else {
        v.to_string()
    };
    if val.is_empty() {
        return None;
    }
    Some(format!("{pre}{val}"))
}

fn pivot_weight(p: &Value) -> f64 {
    p.get("weight").and_then(|v| v.as_f64()).unwrap_or(0.0)
}

fn node_summary(selector: &str, level: usize, result: &Value, hits_per_node: usize) -> Value {
    let plan = &result["plan"];
    let mut tiers = (0u64, 0u64, 0u64, 0u64);
    let hits = result["hits"].as_array().cloned().unwrap_or_default();
    for h in &hits {
        match h["match_info"]["tier"].as_str().unwrap_or("T3") {
            "T0" => tiers.0 += 1,
            "T1" => tiers.1 += 1,
            "T2" => tiers.2 += 1,
            _ => tiers.3 += 1,
        }
    }
    let top: Vec<Value> = hits
        .iter()
        .take(hits_per_node)
        .map(|h| {
            json!({
                "rank": h["rank"],
                "score": h["score"],
                "url": h["url"],
                "domain": h["domain"],
                "title": h["title"],
                "tier": h["match_info"]["tier"],
                "verified": h["match_info"]["verified"],
                "signals": h["match_info"]["signals"],
            })
        })
        .collect();
    json!({
        "selector": selector,
        "level": level,
        "query": result["query"],
        "kind": plan["kind"],
        "mode": plan["mode"],
        "queries": plan["queries"],
        "stats": result["stats"],
        "tiers": {"T0": tiers.0, "T1": tiers.1, "T2": tiers.2, "T3": tiers.3},
        "returned": hits.len(),
        "top_hits": top,
        "pivots": result["pivots"],
        "connectors": result["connectors"],
        "saved": result.get("saved").cloned(),
    })
}

/// Run the root search and follow high-weight pivots up to `opts.depth`.
pub fn investigate(
    input: &str,
    base: &SearchOpts,
    opts: &InvestigateOpts,
    web_db: Option<&Path>,
) -> Result<Value> {
    let depth = opts.depth.min(3);
    let max_pivots = opts.max_pivots.clamp(1, 6);
    let max_searches = opts.max_searches.clamp(1, 20);
    let hits_per_node = opts.hits_per_node.clamp(1, 20);
    let total_secs = opts.max_seconds.clamp(5, 300);
    let started = Instant::now();
    let deadline = started + std::time::Duration::from_secs(total_secs);

    let mut root_opts = base.clone();
    root_opts.max_seconds = Some(root_opts.max_seconds.unwrap_or(total_secs).min(total_secs));

    let root_result = netsearch::search(input, &root_opts, if opts.save { web_db } else { None })?;
    let root_sel = root_result["plan"]["selector"]["kind"]
        .as_str()
        .map(|k| format!("{k}:{}", root_result["plan"]["selector"]["value"].as_str().unwrap_or(input)))
        .unwrap_or_else(|| input.to_string());
    let root_key = root_sel.to_ascii_lowercase();

    let mut visited: HashSet<String> = HashSet::new();
    visited.insert(root_key.clone());
    let mut nodes = vec![node_summary(&root_sel, 0, &root_result, hits_per_node)];
    let mut edges: Vec<Value> = Vec::new();
    let mut searches = 1usize;
    let mut truncated = false;
    let mut budget_hit = false;

    // frontier: (parent selector, parent search result pivots, level)
    let mut frontier: Vec<(String, Vec<Value>, usize)> =
        vec![(root_sel.clone(), root_result["pivots"].as_array().cloned().unwrap_or_default(), 0)];

    'bfs: while let Some((parent, pivots, level)) = frontier.pop() {
        if level >= depth {
            continue;
        }
        let mut ranked: Vec<(f64, String, Value)> = pivots
            .iter()
            .filter_map(|p| {
                let kind = p["kind"].as_str()?;
                let value = p["value"].as_str()?;
                let sel = selector_for_pivot(kind, value)?;
                if visited.contains(&sel.to_ascii_lowercase()) {
                    return None;
                }
                Some((pivot_weight(p), sel, p.clone()))
            })
            .collect();
        ranked.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        let mut expanded_here = 0usize;
        for (_, sel, p) in ranked {
            if expanded_here >= max_pivots {
                truncated = true;
                break;
            }
            let key = sel.to_ascii_lowercase();
            if visited.contains(&key) {
                continue;
            }
            if searches >= max_searches {
                truncated = true;
                break 'bfs;
            }
            let now = Instant::now();
            if now >= deadline {
                budget_hit = true;
                truncated = true;
                break 'bfs;
            }
            let remaining = deadline.saturating_duration_since(now).as_secs();
            if remaining < 3 {
                budget_hit = true;
                truncated = true;
                break 'bfs;
            }
            let mut child = base.clone();
            child.mode = "fast".into();
            child.deep = false;
            child.limit = base.limit.min(8).max(1);
            child.fetch = Some(base.fetch.unwrap_or(2).min(2));
            let child_secs = remaining.saturating_sub(1).clamp(3, 30);
            child.max_seconds = Some(child_secs);
            child.timeout = Some(base.timeout.unwrap_or(10).min(child_secs).clamp(3, 30));
            visited.insert(key);
            let res = netsearch::search(&sel, &child, if opts.save { web_db } else { None })?;
            searches += 1;
            expanded_here += 1;
            edges.push(json!({
                "from": parent,
                "to": sel,
                "level": level + 1,
                "via": {
                    "kind": p["kind"],
                    "value": p["value"],
                    "hint": p["hint"],
                    "weight": p["weight"],
                    "count": p["count"],
                    "sources": p["sources"],
                }
            }));
            nodes.push(node_summary(&sel, level + 1, &res, hits_per_node));
            frontier.push((
                sel,
                res["pivots"].as_array().cloned().unwrap_or_default(),
                level + 1,
            ));
            if res["stats"]["budget_hit"].as_bool().unwrap_or(false)
                || res["stats"]["deadline_hit"].as_bool().unwrap_or(false)
            {
                // A child hit its own budget: keep the summary but stop
                // spending more of the shared budget.
                truncated = true;
                break 'bfs;
            }
        }
    }

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let reached_depth = nodes
        .iter()
        .filter_map(|n| n["level"].as_u64())
        .max()
        .unwrap_or(0);
    Ok(json!({
        "input": input,
        "root": root_sel,
        "depth_requested": depth,
        "depth_reached": reached_depth,
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "searches": searches,
            "nodes": nodes.len(),
            "edges": edges.len(),
            "elapsed_ms": elapsed_ms,
            "truncated": truncated,
            "budget_hit": budget_hit,
            "max_searches": max_searches,
            "max_pivots": max_pivots,
            "max_seconds": total_secs,
        },
        "notice": "Pivot expansion runs the same passive public-GET meta-search on pivots surfaced by results. T0/T1 are confirmed/strong matches; verify T2/T3 by hand before drawing conclusions."
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_prefixes_and_filtering() {
        assert_eq!(
            selector_for_pivot("username", "@Torvalds").as_deref(),
            Some("username:torvalds")
        );
        assert_eq!(
            selector_for_pivot("email", "Bob@Test.RU").as_deref(),
            Some("email:bob@test.ru")
        );
        assert_eq!(
            selector_for_pivot("domain", "Example.com").as_deref(),
            Some("domain:example.com")
        );
        assert_eq!(
            selector_for_pivot("phone", "+79995556677").as_deref(),
            Some("phone:+79995556677")
        );
        assert_eq!(
            selector_for_pivot("hash", "ABCDEF123456").as_deref(),
            Some("hash:abcdef123456")
        );
        assert!(selector_for_pivot("name", "Ivan Petrov").is_none());
        assert!(selector_for_pivot("url", "https://example.com/x").is_none());
        assert!(selector_for_pivot("username", "ab").is_none());
    }
}
