//! Batch runner: process a list of selectors one by one, append JSONL
//! incrementally (crash-safe, resumable), with per-line error isolation.

use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::store::Store;

#[derive(Debug, Clone)]
pub struct BatchOpts {
    /// hybrid | web | investigate
    pub kind: String,
    pub mode: String,
    pub limit: usize,
    pub fetch: Option<usize>,
    pub timeout: Option<u64>,
    pub max_seconds: Option<u64>,
    pub save: bool,
    pub out: PathBuf,
    pub resume: bool,
    pub max_lines: usize,
}

impl Default for BatchOpts {
    fn default() -> Self {
        Self {
            kind: "hybrid".into(),
            mode: "fast".into(),
            limit: 10,
            fetch: None,
            timeout: None,
            max_seconds: None,
            save: false,
            out: PathBuf::from("batch-results.jsonl"),
            resume: true,
            max_lines: 10_000,
        }
    }
}

fn read_selectors(input: &Path, max_lines: usize) -> Result<Vec<String>> {
    let text = std::fs::read_to_string(input).with_context(|| format!("read {}", input.display()))?;
    let mut out = Vec::new();
    for line in text.lines() {
        let s = line.trim().trim_start_matches('\u{feff}');
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        let first = s.split(',').next().unwrap_or(s).trim().trim_matches('"').trim();
        if first.is_empty() || first.eq_ignore_ascii_case("selector") {
            continue;
        }
        out.push(first.to_string());
        if out.len() >= max_lines {
            break;
        }
    }
    Ok(out)
}

fn existing_selectors(path: &Path) -> HashSet<String> {
    let mut set = HashSet::new();
    let Ok(f) = std::fs::File::open(path) else { return set };
    for line in BufReader::new(f).lines().map_while(|l| l.ok()) {
        if let Ok(v) = serde_json::from_str::<Value>(&line) {
            if let Some(s) = v["selector"].as_str() {
                set.insert(s.to_string());
            }
        }
    }
    set
}

fn compact_hits(kind: &str, v: &Value) -> Vec<Value> {
    match kind {
        "hybrid" => v["hits"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|h| {
                json!({
                    "score": h["score"], "lexical": h["lexical"], "semantic": h["semantic"],
                    "matched_fields": h["matched_fields"], "concepts": h["concepts"],
                    "record": h["record"]
                })
            })
            .collect(),
        "investigate" => v["nodes"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|n| {
                json!({
                    "selector": n["selector"], "level": n["level"], "tiers": n["tiers"],
                    "returned": n["returned"],
                    "top_hits": n["top_hits"]
                })
            })
            .collect(),
        _ => v["hits"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|h| {
                json!({
                    "rank": h["rank"], "score": h["score"], "url": h["url"], "title": h["title"],
                    "tier": h["match_info"]["tier"], "verified": h["match_info"]["verified"],
                    "signals": h["match_info"]["signals"]
                })
            })
            .collect(),
    }
}

pub fn run(store: &Store, input: &Path, opts: &BatchOpts, web_db: Option<&Path>) -> Result<Value> {
    let kind = opts.kind.to_ascii_lowercase();
    if !matches!(kind.as_str(), "hybrid" | "web" | "investigate") {
        anyhow::bail!("batch kind must be hybrid, web or investigate");
    }
    let selectors = read_selectors(input, opts.max_lines)?;
    let done = if opts.resume { existing_selectors(&opts.out) } else { HashSet::new() };
    if let Some(parent) = opts.out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).ok();
        }
    }
    let started = Instant::now();
    let mut processed = 0usize;
    let mut skipped = 0usize;
    let mut failed = 0usize;
    let mut total_hits = 0usize;
    let mut strong = 0usize;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&opts.out)
        .with_context(|| format!("open {}", opts.out.display()))?;

    for sel in &selectors {
        if done.contains(sel) {
            skipped += 1;
            continue;
        }
        let t0 = Instant::now();
        let result: Result<(Value, usize, usize)> = match kind.as_str() {
            "hybrid" => crate::hybrid::hybrid_search(store, sel, opts.limit).map(|v| {
                let n = v["hits"].as_array().map(|a| a.len()).unwrap_or(0);
                (v, n, 0)
            }),
            "web" => {
                let so = crate::netplan::SearchOpts {
                    mode: opts.mode.clone(),
                    limit: opts.limit.clamp(1, 100),
                    fetch: opts.fetch,
                    timeout: opts.timeout,
                    max_seconds: opts.max_seconds.or(Some(25)),
                    ..crate::netplan::SearchOpts::default()
                };
                let wdb = if opts.save { web_db } else { None };
                crate::netsearch::search(sel, &so, wdb).map(|v| {
                    let n = v["hits"].as_array().map(|a| a.len()).unwrap_or(0);
                    let s = v["stats"]["verified_strong"].as_u64().unwrap_or(0) as usize;
                    (v, n, s)
                })
            }
            _ => {
                let so = crate::netplan::SearchOpts {
                    mode: "fast".into(),
                    limit: opts.limit.min(8).clamp(1, 100),
                    fetch: opts.fetch.or(Some(2)),
                    timeout: opts.timeout,
                    ..crate::netplan::SearchOpts::default()
                };
                let io = crate::netpivot::InvestigateOpts {
                    max_seconds: opts.max_seconds.unwrap_or(45).clamp(5, 300),
                    max_pivots: 2,
                    max_searches: 4,
                    save: opts.save,
                    ..crate::netpivot::InvestigateOpts::default()
                };
                let wdb = if opts.save { web_db } else { None };
                crate::netpivot::investigate(sel, &so, &io, wdb).map(|v| {
                    let n = v["stats"]["edges"].as_u64().unwrap_or(0) as usize;
                    let s = v["nodes"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|nd| nd["tiers"]["T0"].as_u64().unwrap_or(0) + nd["tiers"]["T1"].as_u64().unwrap_or(0))
                        .sum::<u64>() as usize;
                    (v, n, s)
                })
            }
        };
        let line = match result {
            Ok((v, hits, strong_n)) => {
                processed += 1;
                total_hits += hits;
                strong += strong_n;
                json!({
                    "selector": sel, "kind": kind, "ok": true,
                    "ts": crate::report::now_iso8601(),
                    "elapsed_ms": t0.elapsed().as_millis() as u64,
                    "hits": hits, "strong": strong_n,
                    "top": compact_hits(&kind, &v),
                })
            }
            Err(e) => {
                failed += 1;
                json!({
                    "selector": sel, "kind": kind, "ok": false, "error": e.to_string(),
                    "ts": crate::report::now_iso8601(),
                    "elapsed_ms": t0.elapsed().as_millis() as u64,
                })
            }
        };
        writeln!(file, "{}", serde_json::to_string(&line)?)?;
        file.flush()?;
        println!(
            "[batch] {} {} -> {}",
            sel,
            if line["ok"] == true { "ok" } else { "ERR" },
            if line["ok"] == true { format!("{} hits, strong {}", line["hits"], line["strong"]) } else { line["error"].as_str().unwrap_or("").to_string() }
        );
    }

    Ok(json!({
        "input": input.display().to_string(),
        "out": opts.out.display().to_string(),
        "kind": kind,
        "total": selectors.len(),
        "processed": processed,
        "skipped": skipped,
        "failed": failed,
        "hits": total_hits,
        "strong": strong,
        "elapsed_ms": started.elapsed().as_millis() as u64,
        "resume": opts.resume,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors_parse_and_resume() {
        let dir = std::env::temp_dir().join(format!("sg-batch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let inp = dir.join("in.txt");
        std::fs::write(&inp, "\u{feff}# comment\nemail:a@b.c\n\n\"username:vasya\"\nselector\nfoo,bar\n").unwrap();
        let sels = read_selectors(&inp, 100).unwrap();
        assert_eq!(sels, vec!["email:a@b.c", "username:vasya", "foo"]);
        let out = dir.join("out.jsonl");
        std::fs::write(&out, "{\"selector\":\"email:a@b.c\"}\nnot json\n").unwrap();
        let done = existing_selectors(&out);
        assert!(done.contains("email:a@b.c"));
        assert_eq!(done.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
