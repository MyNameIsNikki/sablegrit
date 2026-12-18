//! Model Context Protocol server: lets an MCP client (Claude Desktop, Gemini,
//! any agent runtime) call the local Sablegrit index as tools.
//!
//! Two transports share one dispatcher:
//!   * stdio  — `sablegrit mcp` (the classic local MCP server)
//!   * HTTP   — `POST /mcp` on the dashboard (JSON-RPC, no sessions)
//!
//! Everything is read-only over the local database. Network tools (`wmn`,
//! `telegram`, `crawl`, `plugin`) perform the same passive checks as the CLI
//! and never log in, bypass a CAPTCHA, or download executables.

use anyhow::Result;
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crate::store::Store;
use crate::{
    crawl, extract, graphx, meta, misp, namefind, netpivot, netplan, netsearch, photos, plugins, report, resolve, telegram, verify,
    watch, webindex, webwatch, wmn, hybrid, batch,
};

pub const PROTOCOL_VERSION: &str = "2025-06-18";
pub const SERVER_NAME: &str = "sablegrit";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

const INSTRUCTIONS: &str = "Local-first OSINT workstation. The index holds \
leaked dumps you ingested, plus profiles you saved from WhatsMyName. Start with \
sablegrit_stats, then sablegrit_search / sablegrit_lookup by selector \
(email:, phone:, username:, hash:). sablegrit_resolve builds identity clusters \
and a graph; sablegrit_verify returns corroboration and contradictions; \
sablegrit_dossier renders Markdown/STIX/MISP/HTML. Network tools are passive \
and read-only: no login, no CAPTCHA bypass, no file execution. Record a legal \
basis with `sablegrit subject set` before working on a real person. Dossiers, \
graphs, verify and STIX are also exposed as `sablegrit://dossier/{selector}` \
style resources (see resources/templates/list). Prompts hold short review playbooks; resources/subscribe reports index changes on the stdio transport.";

/// Subscribed resource URIs (one stdio session per process, so a global is enough).
fn subscriptions() -> &'static Mutex<Vec<String>> {
    static SUBS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
    SUBS.get_or_init(|| Mutex::new(Vec::new()))
}

fn subscribe(uri: &str) {
    if let Ok(mut subs) = subscriptions().lock() {
        if !subs.iter().any(|u| u == uri) {
            subs.push(uri.to_string());
        }
    }
}

fn unsubscribe(uri: &str) {
    if let Ok(mut subs) = subscriptions().lock() {
        subs.retain(|u| u != uri);
    }
}

fn change_watch_uris() -> Vec<String> {
    let mut uris = Vec::new();
    if let Ok(subs) = subscriptions().lock() {
        for uri in subs.iter() {
            uris.push(uri.clone());
        }
    }
    uris.sort();
    uris.dedup();
    uris
}

fn latest_mtime(db: &Path) -> Option<std::time::SystemTime> {
    let mut paths = vec![db.to_path_buf()];
    paths.push(PathBuf::from(format!("{}-wal", db.display())));
    paths.push(PathBuf::from(format!("{}-shm", db.display())));
    paths
        .iter()
        .filter_map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok())
        .max()
}

/// Watch the database files and emit `notifications/resources/updated` for
/// every subscribed URI when another process changes the index.
fn spawn_index_watcher(db: PathBuf, out: Arc<Mutex<std::io::Stdout>>) {
    let mut last = latest_mtime(&db);
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(1));
        let current = latest_mtime(&db);
        if current.is_none() || current == last {
            continue;
        }
        last = current;
        let uris = change_watch_uris();
        if uris.is_empty() {
            continue;
        }
        let mut handle = match out.lock() {
            Ok(h) => h,
            Err(_) => continue,
        };
        for uri in uris {
            let note = json!({
                "jsonrpc": "2.0",
                "method": "notifications/resources/updated",
                "params": { "uri": uri }
            });
            if let Ok(line) = serde_json::to_string(&note) {
                let _ = writeln!(handle, "{line}");
            }
        }
        let _ = handle.flush();
    });
}

fn text(s: impl Into<String>) -> Value {
    json!({ "content": [ { "type": "text", "text": s.into() } ] })
}

fn json_text(v: &Value) -> Value {
    text(serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string()))
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn arg_usize(args: &Value, key: &str) -> Option<usize> {
    args.get(key)
        .and_then(|v| v.as_u64().map(|n| n as usize).or_else(|| v.as_str().and_then(|s| s.parse().ok())))
}

fn arg_bool(args: &Value, key: &str) -> bool {
    args.get(key)
        .map(|v| v.as_bool().unwrap_or_else(|| v.as_str() == Some("true") || v.as_u64() == Some(1)))
        .unwrap_or(false)
}

fn split_list(args: &Value, key: &str) -> Vec<String> {
    match args.get(key) {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .flat_map(|s| s.split(','))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) => s
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn tool(name: &str, description: &str, properties: Value, required: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": { "type": "object", "properties": properties, "required": required }
    })
}

fn selector_prop() -> Value {
    json!({ "type": "string", "description": "Typed selector: email:sam@example.com, phone:+15551234567, username:bobby or hash:<md5|sha1|sha256|bcrypt>. The prefix decides which column is queried." })
}

pub fn tool_defs() -> Value {
    json!([
        tool(
            "sablegrit_stats",
            "Report index health: total records, per-source counts, and whether FTS5 is enabled. Call this first in a session to confirm the local database has data to search and to learn which source labels exist for filtering sablegrit_search.",
            json!({}),
            json!([])
        ),
        tool(
            "sablegrit_search",
            "Smart local search over ingested dump records: multi-token AND, prefix and substring matching, Cyrillic↔Latin transliteration, phone-digit normalization, typo fallback, key:value filters (email:, phone:, username:, name:, source:, address:, ip:, hash:), relevance scores, match explanations and facets. Returns ranked records with source label, line number, summary, score, matched fields and per-term match info. Fragments like a surname, domain or partial handle work; use sablegrit_lookup when you already hold a complete email, phone, username or hash.",
            json!({
                "query": { "type": "string", "description": "Words or fragment to match, e.g. bobby or gmail.com" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20 },
                "source": { "type": "string", "description": "Only rows from this ingested source label" }
            }),
            json!(["query"])
        ),
        tool(
            "sablegrit_lookup",
            "Exact match on one typed selector (email:, phone:, username:, hash:) across every ingested source. Returns all records that carry that identifier. Use it once the identifier is precise; prefer sablegrit_search for partial strings.",
            json!({ "selector": selector_prop() }),
            json!(["selector"])
        ),
        tool(
            "sablegrit_resolve",
            "Cluster identities from a selector by expanding shared identifiers up to `hops` links. Returns clusters with scores and Admiralty grades, a node/edge graph, and a chronological timeline. Use it to see which accounts plausibly belong to one person; treat clusters as hypotheses, not proof.",
            json!({
                "selector": selector_prop(),
                "hops": { "type": "integer", "minimum": 1, "maximum": 3, "default": 2, "description": "How many identifier links to follow; higher is broader and noisier" }
            }),
            json!(["selector"])
        ),
        tool(
            "sablegrit_verify",
            "Corroborate a selector across independent sources: distinct source count, confidence score, Admiralty grade, and explicit contradictions (conflicting names, phones, emails). Use it to judge whether a match is real or an artefact of one noisy dump.",
            json!({ "selector": selector_prop() }),
            json!(["selector"])
        ),
        tool(
            "sablegrit_dossier",
            "Render an evidence dossier for a selector as markdown (default), STIX 2.1 bundle, MISP 2.4 event, or self-contained HTML with a force graph. Returns the document text, cites provenance and confidence, and never invents facts; markdown is the most token-efficient format.",
            json!({
                "selector": selector_prop(),
                "format": { "type": "string", "enum": ["markdown", "stix", "misp", "html"], "default": "markdown" }
            }),
            json!(["selector"])
        ),
        tool(
            "sablegrit_wmn",
            "Check whether a username exists on public sites from the WhatsMyName dataset (about 690 sites), optionally filtered by site-name substrings or categories, with an optional second pass on the profile URL. Returns found profile URLs and per-site errors; hits are weak signals that still need human review. Passive: one GET per site, no login.",
            json!({
                "username": { "type": "string", "description": "Username to check; no @ and no URL" },
                "site": { "type": "string", "description": "Comma list of site-name substrings, e.g. github,reddit" },
                "cats": { "type": "string", "description": "Comma list of WhatsMyName categories, e.g. social,tech" },
                "limit": { "type": "integer", "description": "0 = all sites", "default": 0 },
                "deep": { "type": "boolean", "description": "Second pass on uri_pretty; hits are weak signals" }
            }),
            json!(["username"])
        ),
        tool(
            "sablegrit_name",
            "Find a person's photo candidates and social profiles from a full name (ФИО). Matches the local index in Cyrillic and Latin transliteration, links identifiers into clusters, then (online) checks discovered usernames on WhatsApp/WhatsMyName, public t.me previews for avatar photos and GitHub people search. Returns local records, clusters, profiles, photo URLs, and ready-made search links. Every candidate is a lead that must be confirmed by eye; offline mode skips the network.",
            json!({
                "name": { "type": "string", "description": "Full name, e.g. 'Иван Петров' or 'Ivan Petrov'" },
                "city": { "type": "string", "description": "Optional city for search links" },
                "offline": { "type": "boolean", "description": "true = local index and links only, no network calls", "default": false },
                "deep": { "type": "boolean", "description": "WMN weak-signal second pass", "default": false },
                "limit_sites": { "type": "integer", "minimum": 0, "maximum": 700, "default": 150 },
                "max_usernames": { "type": "integer", "minimum": 1, "maximum": 20, "default": 5 },
                "timeout": { "type": "integer", "minimum": 3, "maximum": 30, "default": 8 }
            }),
            json!(["name"])
        ),
        tool(
            "sablegrit_web",
            "Open-web discovery for a person selector: federated meta-search across keyless public sources (DuckDuckGo HTML, Wikipedia, Hacker News, GitHub users, Bluesky, Mastodon, Wayback CDX, crt.sh; plus SearXNG/Brave/Google CSE when configured), with a typed query planner, RRF fusion, cross-source dedupe, match tiers T0-T3, and verification of top results in downloaded page text. Accepts typed prefixes (email:, phone:, username:, name:/фио:, hash:, domain:, site:, url:, web:). Returns plan, ranked hits with explanations/contexts, facets, pivots for the next hop and connector statuses. Never uploads local dumps; public GET only; no CAPTCHA bypass. T0/T1 means the selector was confirmed on the fetched page or in a strong profile match; names need at least two signals and are leads, not proof.",
            json!({
                "query": { "type": "string", "description": "What to search: email, phone, @username, full name, hash, domain, URL or free text" },
                "mode": { "type": "string", "enum": ["fast", "balanced", "deep"], "default": "balanced" },
                "deep": { "type": "boolean", "description": "Shorthand for mode=deep (more variants, dorks and pages)", "default": false },
                "engines": { "type": "array", "items": { "type": "string" }, "description": "Optional connector ids to restrict to (duckduckgo, searxng, brave, google_cse, wikipedia, hackernews, github, bluesky, mastodon, wayback, crt)" },
                "since": { "type": "string", "description": "Lower date bound, e.g. 2020 or 2020-06-01" },
                "lang": { "type": "string", "description": "Language hint, ru/en/..." },
                "region": { "type": "string", "description": "Region hint for DuckDuckGo, e.g. ru-ru or us-en" },
                "city": { "type": "string", "description": "Optional city for name queries and match context" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20 },
                "fetch": { "type": "integer", "minimum": 0, "maximum": 20, "description": "Top pages to fetch for selector verification (default: mode budget)" },
                "timeout": { "type": "integer", "minimum": 3, "maximum": 30, "description": "Per-request timeout in seconds" },
                "max_seconds": { "type": "integer", "minimum": 5, "maximum": 180, "description": "Whole-search time budget" },
                "save": { "type": "boolean", "description": "Persist the run, hits, fetched snapshots and entities into web.db next to the local index", "default": false }
            }),
            json!(["query"])
        ),
        tool(
            "sablegrit_hybrid",
            "Hybrid local search over indexed records: strong lexical search (multi-token, translit, phones, typos) plus RU/EN concept expansion (email/почта, nick/ник, leak/утечка …) and character-trigram cosine rerank (translit-aware). Fully offline, model-free. Returns ranked hits with lexical/semantic scores, matched fields and concepts.",
            json!({
                "query": { "type": "string", "description": "Natural query in Russian or English, e.g. 'почта иванова' or 'ник vasya'" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 20 },
                "model": { "type": "string", "description": "Optional sentence-embedding ONNX model path for neural rerank (needs onnx feature and vocab.txt next to it)" }
            }),
            json!(["query"])
        ),
        tool(
            "sablegrit_investigate",
            "Deep pivot chain over the open web: runs a root search, then BFS-expands top pivots (usernames, emails, phones, domains, hashes) into new searches within a shared wall-clock and search-count budget. Returns a graph of nodes (per-selector plans, tiers and top hits), edges with provenance (via which pivot), connector statuses and stats. Optionally saves every hop into web.db. Public GET only.",
            json!({
                "query": { "type": "string", "description": "Root selector or free text" },
                "mode": { "type": "string", "enum": ["fast", "balanced", "deep"], "default": "balanced" },
                "engines": { "type": "array", "items": { "type": "string" } },
                "since": { "type": "string" },
                "lang": { "type": "string" },
                "region": { "type": "string" },
                "city": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 6 },
                "fetch": { "type": "integer", "minimum": 0, "maximum": 20 },
                "timeout": { "type": "integer", "minimum": 3, "maximum": 30 },
                "depth": { "type": "integer", "minimum": 1, "maximum": 3, "default": 2 },
                "pivots": { "type": "integer", "minimum": 1, "maximum": 8, "default": 3, "description": "Max pivots expanded per node" },
                "max_searches": { "type": "integer", "minimum": 1, "maximum": 20, "default": 6 },
                "max_seconds": { "type": "integer", "minimum": 5, "maximum": 300, "default": 60 },
                "save": { "type": "boolean", "default": false }
            }),
            json!(["query"])
        ),
        tool(
            "sablegrit_graph",
            "Graph analytics over the local identity resolution for a selector: connected components, weighted PageRank, Brandes betweenness, label-propagation communities with modularity, top hubs, plus exports (graphml/gexf/dot). Returns JSON analysis or raw export text.",
            json!({
                "selector": { "type": "string", "description": "email:/phone:/username:/hash: or raw value" },
                "hops": { "type": "integer", "minimum": 1, "maximum": 3, "default": 2 },
                "format": { "type": "string", "enum": ["json", "graphml", "gexf", "dot"], "default": "json" }
            }),
            json!(["selector"])
        ),
        tool(
            "sablegrit_extract",
            "Extract text from a local document/archive/image: PDF, ZIP, DOCX/XLSX/PPTX/ODT/ODS, TAR/GZ, HTML, RTF, EML, plain text; images via tesseract OCR when available and ocr=true. Returns kind, extracted text (capped in MCP response), part count and warnings. Pure local file read.",
            json!({
                "path": { "type": "string", "description": "Local file path" },
                "ocr": { "type": "boolean", "default": false }
            }),
            json!(["path"])
        ),
        tool(
            "sablegrit_photos",
            "Scan a local folder of photos/videos: SHA-256, dimensions, perceptual dHash, face regions/signatures, EXIF/GPS, optional OCR; groups exact and near duplicates and GPS places. Read-only local scan.",
            json!({
                "path": { "type": "string", "description": "Folder to scan" },
                "recursive": { "type": "boolean", "default": true },
                "ocr": { "type": "boolean", "default": false },
                "threshold": { "type": "number", "default": 0.88 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 20000, "default": 2000 }
            }),
            json!(["path"])
        ),
        tool(
            "sablegrit_batch",
            "Batch-run a selector list file through hybrid local search, open-web search, or pivot investigation. Appends JSONL after each line to out and resumes by skipping selectors already present (unless no_resume). Per-selector errors do not abort the batch. Use kind=hybrid for fast fully-local batches, kind=web or investigate for network batches with save=true to persist to web.db.",
            json!({
                "input": { "type": "string", "description": "Input file with one selector per line" },
                "kind": { "type": "string", "enum": ["hybrid", "web", "investigate"], "default": "hybrid" },
                "mode": { "type": "string", "enum": ["fast", "balanced", "deep"], "default": "fast" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 10 },
                "fetch": { "type": "integer", "minimum": 0, "maximum": 20 },
                "timeout": { "type": "integer", "minimum": 3, "maximum": 30 },
                "max_seconds": { "type": "integer", "minimum": 5, "maximum": 300 },
                "save": { "type": "boolean", "default": false },
                "out": { "type": "string", "description": "JSONL output path (default batch-results.jsonl)" },
                "no_resume": { "type": "boolean", "default": false },
                "max_lines": { "type": "integer", "minimum": 1, "maximum": 1000000, "default": 10000 }
            }),
            json!(["input"])
        ),
        tool(
            "sablegrit_webwatch",
            "Monitor selectors on the open web: add/ls/rm watches, run due watches (or one watch, or all with force), list alerts (new_hit and tier_up), and ack alerts. Watches keep a seen-hits baseline in web.db; each run executes the normal public-GET search pipeline with its budgets and saves snapshots. action=ls is read-only for listing; action=run performs network requests.",
            json!({
                "action": { "type": "string", "enum": ["ls", "add", "rm", "run", "alerts", "ack"], "default": "ls" },
                "selector": { "type": "string", "description": "Selector for add, e.g. username:torvalds or email:a@b.c" },
                "note": { "type": "string" },
                "mode": { "type": "string", "enum": ["fast", "balanced", "deep"], "default": "balanced" },
                "engines": { "type": "array", "items": { "type": "string" } },
                "interval": { "type": "integer", "minimum": 60, "maximum": 2592000, "default": 3600 },
                "since": { "type": "string" },
                "lang": { "type": "string" },
                "region": { "type": "string" },
                "city": { "type": "string" },
                "target": { "type": "string", "description": "Watch id or selector for rm/run" },
                "force": { "type": "boolean", "default": false, "description": "With run: run all watches regardless of due time" },
                "unread": { "type": "boolean", "default": false },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50 },
                "id": { "type": "integer", "description": "Alert id for ack" },
                "all": { "type": "boolean", "default": false, "description": "With ack: acknowledge all unread" }
            }),
            json!(["action"])
        ),
        tool(
            "sablegrit_telegram",
            "Fetch a public t.me profile (title, bio, subscriber count, photo) and recent posts with dates and view counts. Accepts @username, a bare username, or t.me links. Public pages only; private channels and invite links are rejected.",
            json!({
                "target": { "type": "string", "description": "@username, username, or https://t.me/username" },
                "posts": { "type": "integer", "minimum": 1, "maximum": 20, "default": 8 }
            }),
            json!(["target"])
        ),
        tool(
            "sablegrit_meta",
            "Extract metadata from a local photo or video: sha256, size, image dimensions, EXIF tags, GPS coordinates, and ffprobe streams when available. Returns JSON; EXIF and GPS are null when the file carries none.",
            json!({ "path": { "type": "string", "description": "Absolute path or path under the home folder" } }),
            json!(["path"])
        ),
        tool(
            "sablegrit_crawl",
            "Passive same-origin crawl of a public URL for triage: obeys robots.txt, applies a deny-list and binary sniffing, and returns status, title, extracted text and links per page, plus blocked URLs with reasons. Never logs in, downloads files or executes anything; execution is none by design.",
            json!({
                "url": { "type": "string", "description": "Seed URL; must be http(s) and not on the deny-list" },
                "depth": { "type": "integer", "minimum": 0, "maximum": 2, "default": 1 },
                "max_pages": { "type": "integer", "minimum": 1, "maximum": 20, "default": 6 }
            }),
            json!(["url"])
        ),
        tool(
            "sablegrit_wayback",
            "List Wayback Machine CDX snapshots for a URL without touching the live target. Returns timestamps, original URLs, status codes and MIME types, collapsed by day; use it to inspect history when the site is down or changed.",
            json!({
                "url": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 40 }
            }),
            json!(["url"])
        ),
        tool(
            "sablegrit_plugin",
            "Run one read-only enrichment plugin: crtsh (certificate-transparency subdomains), dns (A records), github (public profile), hibp (breach exposure; needs SABLEGRIT_HIBP_KEY), or dorks (ready-made search URLs). GET only, no login; a missing key returns a clear error instead of a silent skip.",
            json!({
                "name": { "type": "string", "enum": ["crtsh", "dns", "github", "hibp", "dorks"] },
                "target": { "type": "string", "description": "Domain for crtsh/dns, username for github, email/selector for hibp, selector for dorks" }
            }),
            json!(["name", "target"])
        ),
        tool(
            "sablegrit_watch_list",
            "List watchlist selectors with notes, last-check time, last record count and unread alert totals. Use it to see which identities are being tracked before running further checks.",
            json!({}),
            json!([])
        ),
        tool(
            "sablegrit_alerts",
            "Return recent watchlist alerts (unread by default, or the last 200 with all=true) with severity and message. Alerts fire when record counts change, records disappear, or the contradiction set shifts between sources.",
            json!({ "all": { "type": "boolean", "default": false } }),
            json!([])
        )
    ])
}

/// Execute one tool. `args` are the MCP call arguments.
pub fn call(store: &mut Store, name: &str, args: &Value) -> Result<Value> {
    match name {
        "sablegrit_stats" => {
            let mut sources = Vec::new();
            for (source, records) in store.sources()? {
                sources.push(json!({ "source": source, "records": records }));
            }
            Ok(json_text(&json!({
                "records": store.total()?,
                "fts5": store.has_fts(),
                "sources": sources
            })))
        }
        "sablegrit_search" => {
            let query = arg_str(args, "query").unwrap_or_default();
            let limit = arg_usize(args, "limit").unwrap_or(20).clamp(1, 100);
            let source = arg_str(args, "source");
            let res = store.smart_search(query, limit, source)?;
            let rows: Vec<Value> = res
                .hits
                .iter()
                .map(|h| {
                    let r = &h.record;
                    json!({
                        "source": r.source,
                        "line_no": r.line_no,
                        "summary": crate::models::summarize(r),
                        "raw": r.raw.chars().take(240).collect::<String>(),
                        "score": h.score,
                        "complete": h.complete,
                        "matched_fields": h.matched_fields,
                        "matches": h.matches,
                    })
                })
                .collect();
            Ok(json_text(&json!({
                "query": res.query,
                "terms": res.terms,
                "total": res.total,
                "fuzzy": res.fuzzy,
                "name_like": res.name_like,
                "facets": res.facets,
                "records": rows
            })))
        }
        "sablegrit_lookup" => {
            let selector = arg_str(args, "selector").unwrap_or_default();
            let (kind, value) = crate::models::Kind::parse(selector);
            let Some(column) = kind.column() else {
                return Ok(json!({
                    "content": [{ "type": "text", "text": "selector needs a prefix: email:, phone:, username:, hash:" }],
                    "isError": true
                }));
            };
            let rows = store.lookup(column, value)?;
            let out: Vec<Value> = rows
                .iter()
                .map(|r| {
                    json!({
                        "source": r.source,
                        "line_no": r.line_no,
                        "summary": crate::models::summarize(r),
                        "raw": r.raw.chars().take(240).collect::<String>(),
                    })
                })
                .collect();
            Ok(json_text(&json!({ "selector": selector, "matches": out.len(), "records": out })))
        }
        "sablegrit_resolve" => {
            let selector = arg_str(args, "selector").unwrap_or_default();
            let hops = arg_usize(args, "hops").unwrap_or(2).clamp(1, 3);
            let res = resolve::resolve(store, selector, hops)?;
            Ok(json_text(&resolve::as_json(&res)))
        }
        "sablegrit_verify" => {
            let selector = arg_str(args, "selector").unwrap_or_default();
            Ok(json_text(&verify::verify(store, selector)?))
        }
        "sablegrit_dossier" => {
            let selector = arg_str(args, "selector").unwrap_or_default();
            let wdb = crate::webindex::default_path(store.path());
            match arg_str(args, "format").unwrap_or("markdown") {
                "stix" => Ok(json_text(&report::stix(store, selector)?)),
                "misp" => Ok(json_text(&misp::event(store, selector)?)),
                "html" => {
                    let html = report::html_with(store, selector, Some(&wdb))?;
                    Ok(text(html))
                }
                _ => Ok(text(report::dossier_with(store, selector, Some(&wdb))?)),
            }
        }
        "sablegrit_wmn" => {
            let username = arg_str(args, "username").unwrap_or_default();
            let opts = wmn::ScanOpts {
                limit: arg_usize(args, "limit").unwrap_or(0),
                deep: arg_bool(args, "deep"),
                sites: split_list(args, "site"),
                cats: split_list(args, "cats"),
                ..Default::default()
            };
            let v = wmn::scan_with(username, &opts)?;
            let found: Vec<Value> = v["found"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|f| json!({ "site": f["name"], "category": f["category"], "url": f["url"] }))
                        .collect()
                })
                .unwrap_or_default();
            let weak: Vec<Value> = v["weak"]
                .as_array()
                .map(|a| a.iter().take(40).map(|f| json!({ "site": f["name"], "url": f["url"], "signal": f["signal"] })).collect())
                .unwrap_or_default();
            Ok(json_text(&json!({
                "username": v["username"],
                "checked": v["checked"],
                "found_count": v["found_count"],
                "weak_count": v["weak_count"],
                "not_found": v["not_found"],
                "inconclusive": v["inconclusive"],
                "errors": v["errors"],
                "elapsed_ms": v["elapsed_ms"],
                "site_filter": v["site_filter"],
                "found": found,
                "weak": weak,
                "note": v["note"],
            })))
        }
        "sablegrit_name" => {
            let name = arg_str(args, "name").unwrap_or_default();
            let opts = namefind::NameOpts {
                city: arg_str(args, "city").map(|s| s.to_string()),
                online: !arg_bool(args, "offline"),
                deep: arg_bool(args, "deep"),
                limit_sites: arg_usize(args, "limit_sites").unwrap_or(150),
                max_usernames: arg_usize(args, "max_usernames").unwrap_or(5).clamp(1, 20),
                timeout: arg_usize(args, "timeout").unwrap_or(8) as u64,
                proxy: None,
                lang: arg_str(args, "lang").map(|s| s.to_string()),
            };
            let v = namefind::find(store, name, &opts)?;
            Ok(json_text(&v))
        }
        "sablegrit_web" => {
            let query = arg_str(args, "query").unwrap_or_default();
            let mut engines = split_list(args, "engines");
            for e in &mut engines {
                *e = e.to_ascii_lowercase();
            }
            let mode = arg_str(args, "mode").unwrap_or("balanced").to_string();
            let opts = netplan::SearchOpts {
                mode,
                deep: arg_bool(args, "deep"),
                engines,
                since: arg_str(args, "since").map(|s| s.to_string()),
                lang: arg_str(args, "lang").map(|s| s.to_string()),
                region: arg_str(args, "region").map(|s| s.to_string()),
                limit: arg_usize(args, "limit").unwrap_or(20).clamp(1, 100),
                city: arg_str(args, "city").map(|s| s.to_string()),
                fetch: arg_usize(args, "fetch"),
                timeout: arg_usize(args, "timeout").map(|n| n as u64),
                max_seconds: arg_usize(args, "max_seconds").map(|n| n as u64),
                proxy: None,
            };
            let web_db = if arg_bool(args, "save") {
                Some(webindex::default_path(store.path()))
            } else {
                None
            };
            let v = netsearch::search(query, &opts, web_db.as_deref())?;
            Ok(json_text(&v))
        }
        "sablegrit_hybrid" => {
            let query = arg_str(args, "query").unwrap_or_default();
            let limit = arg_usize(args, "limit").unwrap_or(20).clamp(1, 500);
            let model = arg_str(args, "model").map(PathBuf::from);
            Ok(json_text(&hybrid::hybrid_search_model(store, query, limit, model.as_deref())?))
        }
        "sablegrit_investigate" => {
            let query = arg_str(args, "query").unwrap_or_default();
            let mut engines = split_list(args, "engines");
            for e in &mut engines {
                *e = e.to_ascii_lowercase();
            }
            let opts = netplan::SearchOpts {
                mode: arg_str(args, "mode").unwrap_or("balanced").to_string(),
                deep: false,
                engines,
                since: arg_str(args, "since").map(|s| s.to_string()),
                lang: arg_str(args, "lang").map(|s| s.to_string()),
                region: arg_str(args, "region").map(|s| s.to_string()),
                limit: arg_usize(args, "limit").unwrap_or(6).clamp(1, 100),
                city: arg_str(args, "city").map(|s| s.to_string()),
                fetch: arg_usize(args, "fetch"),
                timeout: arg_usize(args, "timeout").map(|n| n as u64),
                max_seconds: None,
                proxy: None,
            };
            let iopts = netpivot::InvestigateOpts {
                depth: arg_usize(args, "depth").unwrap_or(2).clamp(1, 3),
                max_pivots: arg_usize(args, "pivots").unwrap_or(3).clamp(1, 8),
                max_searches: arg_usize(args, "max_searches").unwrap_or(6).clamp(1, 20),
                max_seconds: arg_usize(args, "max_seconds").unwrap_or(60).clamp(5, 300) as u64,
                save: arg_bool(args, "save"),
                ..netpivot::InvestigateOpts::default()
            };
            let web_db = if iopts.save { Some(webindex::default_path(store.path())) } else { None };
            let v = netpivot::investigate(query, &opts, &iopts, web_db.as_deref())?;
            Ok(json_text(&v))
        }
        "sablegrit_graph" => {
            let selector = arg_str(args, "selector").unwrap_or_default();
            let hops = arg_usize(args, "hops").unwrap_or(2).clamp(1, 3);
            let res = resolve::resolve(store, selector, hops)?;
            match arg_str(args, "format").unwrap_or("json") {
                "graphml" => Ok(text(graphx::graphml(&res))),
                "gexf" => Ok(text(graphx::gexf(&res))),
                "dot" => Ok(text(graphx::dot(&res))),
                _ => {
                    let a = graphx::analyze(&res);
                    Ok(json_text(&graphx::as_json(&res, &a)))
                }
            }
        }
        "sablegrit_extract" => {
            let path = arg_str(args, "path").unwrap_or_default();
            let ocr = arg_bool(args, "ocr");
            let ex = extract::extract_file(Path::new(path), ocr);
            let text: String = ex.text.chars().take(40_000).collect();
            Ok(json_text(&json!({
                "path": path, "kind": ex.kind, "parts": ex.parts,
                "warnings": ex.warnings, "chars": ex.text.chars().count(), "text": text
            })))
        }
        "sablegrit_photos" => {
            let path = arg_str(args, "path").unwrap_or_default();
            let opts = photos::ScanOpts {
                recursive: args.get("recursive").and_then(|v| v.as_bool()).unwrap_or(true),
                ocr: arg_bool(args, "ocr"),
                threshold: args.get("threshold").and_then(|v| v.as_f64()).unwrap_or(0.88).clamp(0.5, 1.0) as f32,
                max_files: arg_usize(args, "limit").unwrap_or(2000).clamp(1, 20_000),
            };
            let v = photos::scan(Path::new(path), &opts)?;
            Ok(json_text(&v))
        }
        "sablegrit_batch" => {
            let input = arg_str(args, "input").unwrap_or_default();
            let opts = batch::BatchOpts {
                kind: arg_str(args, "kind").unwrap_or("hybrid").to_string(),
                mode: arg_str(args, "mode").unwrap_or("fast").to_string(),
                limit: arg_usize(args, "limit").unwrap_or(10).clamp(1, 500),
                fetch: arg_usize(args, "fetch"),
                timeout: arg_usize(args, "timeout").map(|n| n as u64),
                max_seconds: arg_usize(args, "max_seconds").map(|n| n as u64),
                save: arg_bool(args, "save"),
                out: PathBuf::from(arg_str(args, "out").unwrap_or("batch-results.jsonl")),
                resume: !arg_bool(args, "no_resume"),
                max_lines: arg_usize(args, "max_lines").unwrap_or(10_000).clamp(1, 1_000_000),
            };
            let wdb = webindex::default_path(store.path());
            let v = batch::run(store, Path::new(input), &opts, Some(&wdb))?;
            Ok(json_text(&v))
        }
        "sablegrit_webwatch" => {
            let wdb = webindex::default_path(store.path());
            match arg_str(args, "action").unwrap_or("ls") {
                "add" => {
                    let opts = webwatch::WatchOpts {
                        note: arg_str(args, "note").map(|s| s.to_string()),
                        mode: arg_str(args, "mode").unwrap_or("balanced").to_string(),
                        engines: split_list(args, "engines"),
                        since: arg_str(args, "since").map(|s| s.to_string()),
                        lang: arg_str(args, "lang").map(|s| s.to_string()),
                        region: arg_str(args, "region").map(|s| s.to_string()),
                        city: arg_str(args, "city").map(|s| s.to_string()),
                        interval_secs: arg_usize(args, "interval").unwrap_or(3600) as u64,
                        fetch: arg_usize(args, "fetch"),
                        timeout: arg_usize(args, "timeout").map(|n| n as u64),
                        max_seconds: arg_usize(args, "max_seconds").map(|n| n as u64),
                    };
                    Ok(json_text(&webwatch::add(&wdb, &arg_str(args, "selector").unwrap_or_default(), &opts)?))
                }
                "rm" => Ok(json_text(&webwatch::remove(&wdb, &arg_str(args, "target").or_else(|| arg_str(args, "selector")).unwrap_or_default())?)),
                "run" => {
                    let target = arg_str(args, "target").or_else(|| arg_str(args, "selector")).map(|s| s.to_string());
                    Ok(json_text(&webwatch::run(&wdb, target.as_deref(), arg_bool(args, "force"))?))
                }
                "alerts" => Ok(json_text(&webwatch::alerts(&wdb, arg_bool(args, "unread"), arg_usize(args, "limit").unwrap_or(50))?)),
                "ack" => {
                    let id = arg_usize(args, "id").map(|x| x as i64);
                    Ok(json_text(&webwatch::ack(&wdb, id, arg_bool(args, "all"))?))
                }
                _ => Ok(json_text(&webwatch::list(&wdb)?)),
            }
        }
        "sablegrit_telegram" => {
            let target = arg_str(args, "target").unwrap_or_default();
            let posts = arg_usize(args, "posts").unwrap_or(8).clamp(1, 20);
            Ok(json_text(&telegram::probe(target, posts)?))
        }
        "sablegrit_meta" => {
            let path = arg_str(args, "path").unwrap_or_default();
            let p = std::path::PathBuf::from(path);
            let p = if p.exists() {
                p
            } else {
                match std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
                    Some(home) => std::path::PathBuf::from(home).join(path),
                    None => p,
                }
            };
            Ok(json_text(&meta::extract(&p)?))
        }
        "sablegrit_crawl" => {
            let url = arg_str(args, "url").unwrap_or_default();
            let mut cfg = crawl::CrawlConfig::default();
            cfg.max_depth = arg_usize(args, "depth").unwrap_or(1).min(2);
            cfg.max_pages = arg_usize(args, "max_pages").unwrap_or(6).clamp(1, 20);
            Ok(json_text(&crawl::crawl(url, &cfg)?))
        }
        "sablegrit_wayback" => {
            let url = arg_str(args, "url").unwrap_or_default();
            let limit = arg_usize(args, "limit").unwrap_or(40).clamp(1, 200);
            Ok(json_text(&crawl::wayback(url, limit)?))
        }
        "sablegrit_plugin" => {
            let plugin = arg_str(args, "name").unwrap_or_default();
            let target = arg_str(args, "target").unwrap_or_default();
            Ok(json_text(&plugins::run(plugin, target)?))
        }
        "sablegrit_watch_list" => Ok(json_text(&watch::list(store)?)),
        "sablegrit_alerts" => Ok(json_text(&watch::alerts(store, arg_bool(args, "all"))?)),
        other => Ok(json!({
            "content": [{ "type": "text", "text": format!("unknown tool: {other}") }],
            "isError": true
        })),
    }
}

fn resource_list() -> Value {
    json!({
        "resources": [
            { "uri": "sablegrit://stats", "name": "Index statistics", "mimeType": "application/json" },
            { "uri": "sablegrit://sources", "name": "Ingested databases", "mimeType": "application/json" },
            { "uri": "sablegrit://watchlist", "name": "Watchlist", "mimeType": "application/json" },
            { "uri": "sablegrit://alerts", "name": "Unread alerts", "mimeType": "application/json" }
        ]
    })
}

fn resource_templates() -> Value {
    json!({
        "resourceTemplates": [
            {
                "uriTemplate": "sablegrit://dossier/{selector}",
                "name": "dossier",
                "description": "Markdown dossier for email:/phone:/username:/hash: selector.",
                "mimeType": "text/markdown"
            },
            {
                "uriTemplate": "sablegrit://graph/{selector}",
                "name": "graph",
                "description": "Identity clusters, graph and timeline as JSON.",
                "mimeType": "application/json"
            },
            {
                "uriTemplate": "sablegrit://verify/{selector}",
                "name": "verify",
                "description": "Corroboration, confidence and contradictions as JSON.",
                "mimeType": "application/json"
            },
            {
                "uriTemplate": "sablegrit://stix/{selector}",
                "name": "stix",
                "description": "STIX 2.1 bundle for the selector.",
                "mimeType": "application/json"
            },
            {
                "uriTemplate": "sablegrit://misp/{selector}",
                "name": "misp",
                "description": "MISP 2.4 event for the selector.",
                "mimeType": "application/json"
            }
        ]
    })
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Read one `sablegrit://` resource. `None` means unknown URI.
fn resource_read(store: &Store, uri: &str) -> Result<Option<(&'static str, String)>> {
    let rest = match uri.strip_prefix("sablegrit://") {
        Some(r) => r.trim_end_matches('/'),
        None => return Ok(None),
    };
    let (kind, raw) = match rest.split_once('/') {
        Some((k, v)) => (k, v),
        None => (rest, ""),
    };
    let selector = percent_decode(raw);

    let text = match kind {
        "stats" => {
            let sources: Vec<Value> = store
                .sources()?
                .into_iter()
                .map(|(source, records)| json!({ "source": source, "records": records }))
                .collect();
            serde_json::to_string_pretty(&json!({
                "records": store.total()?,
                "fts5": store.has_fts(),
                "sources": sources
            }))?
        }
        "sources" => serde_json::to_string_pretty(&json!({ "sources": store.sources()? }))?,
        "watchlist" => serde_json::to_string_pretty(&watch::list(store)?)?,
        "alerts" => serde_json::to_string_pretty(&watch::alerts(store, false)?)?,
        "dossier" if !selector.is_empty() => report::dossier_with(store, &selector, Some(&crate::webindex::default_path(store.path())))?,
        "graph" if !selector.is_empty() => {
            serde_json::to_string_pretty(&resolve::as_json(&resolve::resolve(store, &selector, 2)?))?
        }
        "verify" if !selector.is_empty() => {
            serde_json::to_string_pretty(&verify::verify(store, &selector)?)?
        }
        "stix" if !selector.is_empty() => serde_json::to_string_pretty(&report::stix(store, &selector)?)?,
        "misp" if !selector.is_empty() => serde_json::to_string_pretty(&misp::event(store, &selector)?)?,
        _ => return Ok(None),
    };

    let mime = match kind {
        "dossier" => "text/markdown",
        _ => "application/json",
    };
    Ok(Some((mime, text)))
}

fn prompt_defs() -> Value {
    json!({
        "prompts": [
            {
                "name": "contradiction_review",
                "description": "Explain every contradiction for a selector, source by source, with Admiralty grades.",
                "arguments": [
                    { "name": "selector", "description": "email:/phone:/username:/hash: selector", "required": true }
                ]
            },
            {
                "name": "dossier_sanity",
                "description": "Audit a dossier for gaps, inflated confidence and missing passive checks.",
                "arguments": [
                    { "name": "selector", "description": "email:/phone:/username:/hash: selector", "required": true }
                ]
            },
            {
                "name": "identity_hypothesis",
                "description": "Turn clusters into a falsifiable identity hypothesis with caveats.",
                "arguments": [
                    { "name": "selector", "description": "email:/phone:/username:/hash: selector", "required": true }
                ]
            }
        ]
    })
}

fn prompt_get(name: &str, args: &Value) -> Option<Value> {
    let selector = args["selector"].as_str().unwrap_or("the current subject").trim();
    let selector = if selector.is_empty() { "the current subject" } else { selector };

    let (description, body) = match name {
        "contradiction_review" => (
            format!("Contradiction review for {selector}"),
            format!(
                "Review contradictions for {selector}.\n\
                 1. Call sablegrit_verify with selector = {selector}.\n\
                 2. If needed, read sablegrit://dossier/{selector} for the raw records.\n\
                 3. For every conflicting name, phone or email, list which source claims what.\n\
                 4. Grade each source on the Admiralty scale (A1..F6) and say whether the conflict is recency, OCR noise, or a real second person.\n\
                 5. Do not pick a winner without evidence. State which extra source would settle it.\n\
                 Never invent values that are not in the index. Answer in the user's language."
            ),
        ),
        "dossier_sanity" => (
            format!("Dossier audit for {selector}"),
            format!(
                "Audit the dossier for {selector}.\n\
                 1. Call sablegrit_resolve (hops 2) and sablegrit_verify.\n\
                 2. Check: how many independent sources support each identifier; which fields are single-source; whether the confidence score is justified; whether the timeline has gaps.\n\
                 3. List concrete gaps, then the passive next steps (wmn sites, telegram, crawl, plugins) that would close them.\n\
                 Be blunt about weak evidence. Answer in the user's language."
            ),
        ),
        "identity_hypothesis" => (
            format!("Identity hypothesis for {selector}"),
            format!(
                "Build a falsifiable identity hypothesis for {selector}.\n\
                 1. Call sablegrit_resolve with hops 2 to get clusters and the graph.\n\
                 2. For each cluster, name the identifiers that link it and the score.\n\
                 3. Separate what is proven by two independent sources from what is inferred.\n\
                 4. State what observation would falsify the merge (e.g. a different person owns one identifier).\n\
                 Answer in the user's language."
            ),
        ),
        _ => return None,
    };

    Some(json!({
        "description": description,
        "messages": [
            { "role": "user", "content": { "type": "text", "text": body } }
        ]
    }))
}

fn error_response(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Dispatch one JSON-RPC message. Notifications (no `id`) return `None`.
pub fn handle(store: &mut Store, req: &Value) -> Option<Value> {
    let id = req.get("id").cloned()?;
    let method = req.get("method").and_then(Value::as_str).unwrap_or_default();

    let result: Value = match method {
        "initialize" => json!({
            "protocolVersion": req["params"]["protocolVersion"]
                .as_str()
                .filter(|v| !v.is_empty())
                .unwrap_or(PROTOCOL_VERSION),
            "capabilities": {
                "tools": { "listChanged": false },
                "resources": { "listChanged": false },
                "prompts": { "listChanged": false }
            },
            "serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION },
            "instructions": INSTRUCTIONS
        }),
        "ping" => json!({}),
        "tools/list" => json!({ "tools": tool_defs() }),
        "resources/list" => resource_list(),
        "resources/templates/list" => resource_templates(),
        "resources/read" => {
            let uri = req["params"]["uri"].as_str().unwrap_or_default();
            match resource_read(store, uri) {
                Ok(Some((mime, text))) => json!({
                    "contents": [ { "uri": uri, "mimeType": mime, "text": text } ]
                }),
                Ok(None) => {
                    return Some(error_response(&id, -32602, &format!("unknown resource: {uri}")))
                }
                Err(e) => {
                    return Some(error_response(&id, -32603, &format!("resource failed: {e:#}")))
                }
            }
        }
        "resources/subscribe" => {
            let uri = req["params"]["uri"].as_str().unwrap_or_default();
            subscribe(uri);
            json!({})
        }
        "resources/unsubscribe" => {
            let uri = req["params"]["uri"].as_str().unwrap_or_default();
            unsubscribe(uri);
            json!({})
        }
        "prompts/list" => prompt_defs(),
        "prompts/get" => {
            let name = req["params"]["name"].as_str().unwrap_or_default();
            let args = req["params"].get("arguments").cloned().unwrap_or_else(|| json!({}));
            match prompt_get(name, &args) {
                Some(v) => v,
                None => {
                    return Some(error_response(&id, -32602, &format!("unknown prompt: {name}")))
                }
            }
        }
        "tools/call" => {
            let name = req["params"]["name"].as_str().unwrap_or_default();
            let args = req["params"].get("arguments").cloned().unwrap_or_else(|| json!({}));
            match call(store, name, &args) {
                Ok(v) => v,
                Err(e) => json!({
                    "content": [{ "type": "text", "text": format!("tool failed: {e:#}") }],
                    "isError": true
                }),
            }
        }
        other => return Some(error_response(&id, -32601, &format!("method not found: {other}"))),
    };

    Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

/// Serve MCP over stdio until the client closes the pipe.
pub fn serve_stdio(store: &mut Store, db: &Path) -> Result<()> {
    let stdin = std::io::stdin();
    let out = Arc::new(Mutex::new(std::io::stdout()));
    spawn_index_watcher(db.to_path_buf(), Arc::clone(&out));

    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let err = error_response(&Value::Null, -32700, &format!("parse error: {e}"));
                if let Ok(mut handle) = out.lock() {
                    writeln!(handle, "{}", serde_json::to_string(&err)?)?;
                    handle.flush()?;
                }
                continue;
            }
        };
        if let Some(resp) = handle(store, &req) {
            if let Ok(mut handle) = out.lock() {
                writeln!(handle, "{}", serde_json::to_string(&resp)?)?;
                handle.flush()?;
            }
        }
    }
    Ok(())
}
