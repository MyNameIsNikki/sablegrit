//! Persistent open-web search store (`web.db`), kept separate from the local
//! dump index. Stores executed queries, connector health, deduplicated web
//! hits, fetched page text and extracted entities, with FTS5 over web pages.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use rusqlite::{params, Connection};
use serde_json::{json, Value};

use crate::netmatch;

pub struct FetchedPage {
    pub canonical_url: String,
    pub final_url: String,
    pub http_status: u16,
    pub sha256: String,
    pub text: String,
    pub entities: Vec<(String, String)>,
}

#[derive(Debug, Default, Clone)]
pub struct SaveStats {
    pub query_id: i64,
    pub documents: usize,
    pub fetched: usize,
    pub hits: usize,
    pub entities: usize,
}

/// `web.db` lives next to the main database.
pub fn default_path(main_db: &Path) -> PathBuf {
    main_db
        .parent()
        .map(|p| p.join("web.db"))
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("web.db"))
}

fn now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Minimal UTC formatter (YYYY-MM-DDTHH:MM:SSZ), no chrono dependency.
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

pub fn open(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).ok();
        }
    }
    let conn = Connection::open(path)?;
    init(&conn)?;
    Ok(conn)
}

pub fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        r#"
        PRAGMA journal_mode=WAL;
        PRAGMA busy_timeout=5000;
        CREATE TABLE IF NOT EXISTS web_queries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            input TEXT NOT NULL,
            kind TEXT,
            mode TEXT,
            engines TEXT,
            result_count INTEGER DEFAULT 0,
            elapsed_ms INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS connector_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            query_id INTEGER,
            ts TEXT NOT NULL,
            engine TEXT NOT NULL,
            status TEXT,
            requests INTEGER DEFAULT 0,
            hits INTEGER DEFAULT 0,
            errors INTEGER DEFAULT 0,
            ms INTEGER DEFAULT 0,
            last_error TEXT
        );
        CREATE TABLE IF NOT EXISTS web_documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            canonical_url TEXT NOT NULL UNIQUE,
            url TEXT,
            domain TEXT,
            title TEXT,
            snippet TEXT,
            published TEXT,
            first_seen TEXT,
            last_seen TEXT,
            fetched INTEGER DEFAULT 0,
            http_status INTEGER,
            content_sha256 TEXT,
            text TEXT
        );
        CREATE TABLE IF NOT EXISTS web_hits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            query_id INTEGER,
            document_id INTEGER,
            rank INTEGER,
            score REAL,
            rrf REAL,
            tier TEXT,
            verified INTEGER DEFAULT 0,
            engines TEXT,
            queries TEXT,
            signals TEXT,
            contexts TEXT
        );
        CREATE TABLE IF NOT EXISTS web_entities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            document_id INTEGER,
            kind TEXT NOT NULL,
            value TEXT NOT NULL,
            UNIQUE(document_id, kind, value)
        );
        CREATE INDEX IF NOT EXISTS idx_web_documents_domain ON web_documents(domain);
        CREATE INDEX IF NOT EXISTS idx_web_entities_value ON web_entities(kind, value);
        CREATE INDEX IF NOT EXISTS idx_web_hits_query ON web_hits(query_id);
        CREATE VIRTUAL TABLE IF NOT EXISTS web_fts USING fts5(
            document_id UNINDEXED, title, text, snippet,
            tokenize = 'unicode61 remove_diacritics 2'
        );
        "#,
    )?;
    Ok(())
}

fn is_email_token(tok: &str) -> bool {
    let t = tok.trim_matches(|c: char| matches!(c, '.' | ',' | ';' | ':' | ')' | '(' | '<' | '>' | '"' | '\''));
    let Some((local, domain)) = t.split_once('@') else {
        return false;
    };
    if local.is_empty() || local.len() > 64 || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    local
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'))
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

/// Lightweight entity extraction from already-fetched page text.
pub fn extract_entities(text: &str) -> Vec<(String, String)> {
    fn push(out: &mut Vec<(String, String)>, kind: &str, value: String) {
        if out.len() < 80 && !out.iter().any(|(k, v)| k == kind && v == &value) {
            out.push((kind.to_string(), value));
        }
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for tok in text.split_whitespace().take(60_000) {
        if out.len() >= 80 {
            break;
        }
        if tok.contains('@') && is_email_token(tok) {
            let t = tok.trim_matches(|c: char| {
                matches!(c, '.' | ',' | ';' | ':' | ')' | '(' | '<' | '>' | '"' | '\'' | '!' | '?')
            });
            push(&mut out, "email", t.to_ascii_lowercase());
        }
    }
    for (_, _, digits) in netmatch::phone_runs(text).into_iter().take(20) {
        if (10..=15).contains(&digits.len()) {
            push(&mut out, "phone", format!("+{digits}"));
        }
    }
    for tok in text.split_whitespace().take(60_000) {
        if out.len() >= 80 {
            break;
        }
        if tok.len() < 12 || !tok.contains("://") {
            continue;
        }
        let t = tok.trim_matches(|c: char| {
            matches!(c, '.' | ',' | ';' | ':' | ')' | '(' | '<' | '>' | '"' | '\'' | '!' | '?')
        });
        if let Some(handle) = crate::netsearch::handle_from_url(t) {
            push(&mut out, "username", handle.to_ascii_lowercase());
        }
    }
    out
}

fn upsert_document(
    conn: &Connection,
    hit: &Value,
    page: Option<&FetchedPage>,
    ts: &str,
) -> Result<i64> {
    let canonical = hit["canonical_url"].as_str().unwrap_or("").trim();
    if canonical.is_empty() {
        return Ok(0);
    }
    let url = hit["url"].as_str().unwrap_or(canonical);
    let domain = hit["domain"].as_str().unwrap_or("");
    let title = hit["title"].as_str().unwrap_or("");
    let snippet = hit["snippet"].as_str().unwrap_or("");
    let published = hit["published"].as_str();
    let existing: Option<i64> = conn
        .query_row(
            "SELECT id FROM web_documents WHERE canonical_url = ?1",
            params![canonical],
            |r| r.get(0),
        )
        .ok();
    let id = if let Some(id) = existing {
        conn.execute(
            "UPDATE web_documents SET last_seen = ?1,
                title = CASE WHEN length(?2) > length(COALESCE(title,'')) THEN ?2 ELSE title END,
                snippet = CASE WHEN length(?3) > length(COALESCE(snippet,'')) THEN ?3 ELSE snippet END,
                published = COALESCE(?4, published)
             WHERE id = ?5",
            params![ts, title, snippet, published, id],
        )?;
        id
    } else {
        conn.execute(
            "INSERT INTO web_documents
                (canonical_url, url, domain, title, snippet, published, first_seen, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
            params![canonical, url, domain, title, snippet, published, ts],
        )?;
        conn.last_insert_rowid()
    };
    if let Some(p) = page {
        conn.execute(
            "UPDATE web_documents SET fetched = 1, http_status = ?1, content_sha256 = ?2,
                text = ?3, url = ?4, last_seen = ?5 WHERE id = ?6",
            params![
                p.http_status as i64,
                p.sha256,
                p.text,
                p.final_url,
                ts,
                id
            ],
        )?;
        conn.execute(
            "DELETE FROM web_fts WHERE document_id = ?1",
            params![id],
        )?;
        let final_title = if title.is_empty() {
            p.final_url.as_str()
        } else {
            title
        };
        conn.execute(
            "INSERT INTO web_fts (document_id, title, text, snippet) VALUES (?1, ?2, ?3, ?4)",
            params![id, final_title, p.text, snippet],
        )?;
        for (kind, value) in &p.entities {
            conn.execute(
                "INSERT OR IGNORE INTO web_entities (document_id, kind, value) VALUES (?1, ?2, ?3)",
                params![id, kind, value],
            )?;
        }
    }
    Ok(id)
}

fn json_list(v: Option<&Value>) -> String {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str())
            .collect::<Vec<_>>()
            .join(","),
        _ => String::new(),
    }
}

/// Persist fetched or archived pages directly into web.db (without a search
/// run). Each item accepts: url/canonical_url, final_url, domain, title,
/// snippet, published, http_status, sha256, text. Entities are extracted from
/// the text automatically; FTS is updated. Returns the number of documents.
pub fn save_pages(path: &Path, items: &[Value]) -> Result<usize> {
    let mut conn = open(path)?;
    let tx = conn.transaction()?;
    let ts = now_iso();
    let mut n = 0usize;
    for it in items {
        let url = it["url"]
            .as_str()
            .or_else(|| it["final_url"].as_str())
            .or_else(|| it["canonical_url"].as_str())
            .unwrap_or("")
            .trim();
        if url.is_empty() {
            continue;
        }
        let canonical = it["canonical_url"].as_str().unwrap_or(url);
        let text = it["text"].as_str().unwrap_or("");
        if text.trim().is_empty() && it.get("text").is_some() {
            continue;
        }
        let domain = it["domain"].as_str().map(|s| s.to_string()).unwrap_or_else(|| {
            url::Url::parse(url)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.trim_start_matches("www.").to_string()))
                .unwrap_or_default()
        });
        let sha = it["sha256"].as_str().map(|s| s.to_string()).unwrap_or_else(|| {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(text.as_bytes());
            hex::encode(h.finalize())
        });
        let final_title = it["title"].as_str().unwrap_or("");
        let hit = json!({
            "url": url,
            "canonical_url": canonical,
            "domain": domain,
            "title": final_title,
            "snippet": it["snippet"].as_str().unwrap_or(""),
            "published": it["published"].as_str(),
        });
        let mut entities = extract_entities(text);
        if let Some(h) = crate::netsearch::handle_from_url(url) {
            entities.push(("username".to_string(), h.to_ascii_lowercase()));
        }
        entities.sort();
        entities.dedup();
        let page = FetchedPage {
            canonical_url: canonical.to_string(),
            final_url: it["final_url"].as_str().unwrap_or(url).to_string(),
            http_status: it["http_status"].as_u64().unwrap_or(200) as u16,
            sha256: sha,
            text: text.to_string(),
            entities,
        };
        let id = upsert_document(&tx, &hit, Some(&page), &ts)?;
        if id > 0 {
            n += 1;
        }
    }
    tx.commit()?;
    Ok(n)
}

/// Persist one finished search run: query row, connector health, documents,
/// fetched text (FTS-indexed), hits and entities.
pub fn save_run(
    path: &Path,
    result: &Value,
    pages: &[FetchedPage],
    elapsed_ms: u64,
) -> Result<SaveStats> {
    let mut conn = open(path)?;
    let tx = conn.transaction()?;
    let ts = now_iso();
    let plan = &result["plan"];
    let input = plan["input"].as_str().unwrap_or("");
    let kind = plan["kind"].as_str().unwrap_or("");
    let mode = plan["mode"].as_str().unwrap_or("");
    let engines = plan["engines_requested"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    let hits = result["hits"].as_array().cloned().unwrap_or_default();
    tx.execute(
        "INSERT INTO web_queries (ts, input, kind, mode, engines, result_count, elapsed_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![ts, input, kind, mode, engines, hits.len() as i64, elapsed_ms as i64],
    )?;
    let query_id = tx.last_insert_rowid();
    let mut stats = SaveStats {
        query_id,
        ..Default::default()
    };

    if let Some(list) = result["connectors"].as_array() {
        for c in list {
            let status = c["status"].as_str().unwrap_or("");
            if status == "not_applicable" {
                continue;
            }
            tx.execute(
                "INSERT INTO connector_runs
                    (query_id, ts, engine, status, requests, hits, errors, ms, last_error)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    query_id,
                    ts,
                    c["id"].as_str().unwrap_or(""),
                    status,
                    c["requests"].as_i64().unwrap_or(0),
                    c["hits"].as_i64().unwrap_or(0),
                    c["errors"].as_i64().unwrap_or(0),
                    c["ms"].as_i64().unwrap_or(0),
                    c["last_error"].as_str(),
                ],
            )?;
        }
    }

    let page_for = |canon: &str| -> Option<&FetchedPage> {
        pages.iter().find(|p| p.canonical_url == canon)
    };
    for h in &hits {
        let canonical = h["canonical_url"].as_str().unwrap_or("");
        let page = page_for(canonical);
        let doc_id = upsert_document(&tx, h, page, &ts)?;
        if doc_id == 0 {
            continue;
        }
        stats.documents += 1;
        if page.is_some() {
            stats.fetched += 1;
            stats.entities += page.map(|p| p.entities.len()).unwrap_or(0);
        }
        let mi = &h["match_info"];
        tx.execute(
            "INSERT INTO web_hits
                (query_id, document_id, rank, score, rrf, tier, verified, engines, queries, signals, contexts)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                query_id,
                doc_id,
                h["rank"].as_i64().unwrap_or(0),
                h["score"].as_f64().unwrap_or(0.0),
                h["rrf"].as_f64().unwrap_or(0.0),
                mi["tier"].as_str().unwrap_or("T3"),
                if mi["verified"].as_bool().unwrap_or(false) { 1 } else { 0 },
                json_list(h.get("engines")),
                json_list(h.get("queries")),
                json_list(mi.get("signals")),
                json_list(mi.get("contexts")),
            ],
        )?;
        stats.hits += 1;
    }
    tx.commit()?;
    Ok(stats)
}

/// Open an existing `web.db` without creating an empty one.
pub fn open_existing(path: &Path) -> Result<Connection> {
    if !path.exists() {
        return Err(anyhow::anyhow!(
            "web.db not found at {} — run `sablegrit web ... --save` first",
            path.display()
        ));
    }
    open(path)
}

fn row_to_json(conn: &Connection, sql: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Vec<Value>> {
    let mut stmt = conn.prepare(sql)?;
    let names: Vec<String> = stmt.column_names().into_iter().map(|s| s.to_string()).collect();
    let rows = stmt.query_map(args, |row| {
        let mut obj = serde_json::Map::new();
        for (i, name) in names.iter().enumerate() {
            let val: rusqlite::types::Value = row.get(i)?;
            let j = match val {
                rusqlite::types::Value::Null => Value::Null,
                rusqlite::types::Value::Integer(n) => serde_json::json!(n),
                rusqlite::types::Value::Real(f) => serde_json::json!(f),
                rusqlite::types::Value::Text(s) => Value::String(s),
                rusqlite::types::Value::Blob(_) => Value::Null,
            };
            obj.insert(name.clone(), j);
        }
        Ok(Value::Object(obj))
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// Saved search runs, newest first.
pub fn history(path: &Path, limit: usize) -> Result<Vec<Value>> {
    let conn = open_existing(path)?;
    let lim = limit.clamp(1, 500) as i64;
    row_to_json(
        &conn,
        "SELECT id, ts, input, kind, mode, engines, result_count, elapsed_ms
         FROM web_queries ORDER BY id DESC LIMIT ?1",
        &[&lim],
    )
}

fn fts_query(raw: &str) -> String {
    let toks: Vec<String> = raw
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '@' && c != '.' && c != '-')
        .map(|t| t.trim_matches(|c: char| matches!(c, '.' | '-' | '@')))
        .filter(|t| t.chars().count() >= 2)
        .map(|t| format!("\"{}\"*", t.replace('"', "")))
        .collect();
    toks.join(" AND ")
}

/// Full-text search over snapshots stored in `web.db`.
pub fn search_pages(path: &Path, query: &str, limit: usize) -> Result<Vec<Value>> {
    let conn = open_existing(path)?;
    let q = fts_query(query);
    if q.is_empty() {
        return Ok(Vec::new());
    }
    let lim = limit.clamp(1, 200) as i64;
    row_to_json(
        &conn,
        "SELECT d.id, d.domain, d.canonical_url AS url, d.title, d.http_status, d.published,
                d.first_seen, d.last_seen, snippet(web_fts, 2, '«', '»', '…', 18) AS excerpt
         FROM web_fts JOIN web_documents d ON d.id = web_fts.document_id
         WHERE web_fts MATCH ?1 ORDER BY rank LIMIT ?2",
        &[&q, &lim],
    )
}

/// Documents and entities linked to a saved selector.
/// All entity values (from every document that mentions `selector`) — used by
/// cross-resolution to see sibling identifiers on the same web pages.
pub fn entities_for_selector(path: &Path, selector: &str, limit: usize) -> Result<Vec<(String, String)>> {
    let conn = open_existing(path)?;
    let (kind, value) = split_selector(selector);
    let lim = limit.clamp(1, 500) as i64;
    let loose = if kind == "email" {
        format!("%{}@%", value.split('@').next().unwrap_or(""))
    } else {
        format!("%{value}%")
    };
    let mut st = conn.prepare(
        "SELECT DISTINCT e2.kind, e2.value
         FROM web_documents d
         JOIN web_entities e2 ON e2.document_id = d.id
         WHERE d.canonical_url = ?1
            OR d.id IN (SELECT document_id FROM web_entities WHERE value = ?1 OR value LIKE ?2)
         LIMIT ?3",
    )?;
    let rows = st.query_map(params![value, loose, lim], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn find_entity(path: &Path, selector: &str, limit: usize) -> Result<Vec<Value>> {
    let conn = open_existing(path)?;
    let (kind, value) = split_selector(selector);
    let lim = limit.clamp(1, 500) as i64;
    let mut out = Vec::new();
    let exact = row_to_json(
        &conn,
        "SELECT e.kind, e.value, d.id AS document_id, d.domain, d.canonical_url AS url,
                d.title, d.published, d.last_seen, substr(COALESCE(d.text,''), 1, 300) AS excerpt
         FROM web_entities e JOIN web_documents d ON d.id = e.document_id
         WHERE e.value = ?1 OR d.canonical_url = ?1
         ORDER BY d.last_seen DESC LIMIT ?2",
        &[&value, &lim],
    )?;
    out.extend(exact);
    if matches!(kind.as_str(), "email" | "username" | "phone") && out.len() < lim as usize {
        let loose = if kind == "email" {
            format!("%{}@%", value.split('@').next().unwrap_or(""))
        } else {
            format!("%{}%", value)
        };
        let more = row_to_json(
            &conn,
            "SELECT e.kind, e.value, d.id AS document_id, d.domain, d.canonical_url AS url,
                    d.title, d.published, d.last_seen, substr(COALESCE(d.text,''), 1, 300) AS excerpt
             FROM web_entities e JOIN web_documents d ON d.id = e.document_id
             WHERE e.value LIKE ?1 ORDER BY d.last_seen DESC LIMIT ?2",
            &[&loose, &lim],
        )?;
        for m in more {
            let dup = out.iter().any(|x| {
                x["document_id"] == m["document_id"] && x["kind"] == m["kind"] && x["value"] == m["value"]
            });
            if !dup && out.len() < lim as usize {
                out.push(m);
            }
        }
    }
    if out.is_empty() {
        let like = format!("%{}%", value);
        out.extend(row_to_json(
            &conn,
            "SELECT d.id AS document_id, d.domain, d.canonical_url AS url, d.title, d.published,
                    d.last_seen, substr(COALESCE(d.text,''), 1, 300) AS excerpt
             FROM web_documents d
             WHERE d.canonical_url LIKE ?1 OR d.title LIKE ?1 OR d.text LIKE ?1
             ORDER BY d.last_seen DESC LIMIT ?2",
            &[&like, &lim],
        )?);
    }
    Ok(out)
}

fn split_selector(selector: &str) -> (String, String) {
    let s = selector.trim();
    if let Some((p, rest)) = s.split_once(':') {
        let p = p.to_ascii_lowercase();
        if matches!(p.as_str(), "email" | "phone" | "username" | "domain" | "url" | "hash" | "name") {
            let mut v = rest.trim().to_string();
            if p == "phone" {
                let digits: String = v.chars().filter(|c| c.is_ascii_digit()).collect();
                if digits.len() >= 10 {
                    v = format!("+{digits}");
                }
            }
            if p == "email" || p == "domain" || p == "url" || p == "username" {
                v = v.to_ascii_lowercase();
            }
            return (p, v);
        }
    }
    let low = s.to_ascii_lowercase();
    if low.contains('@') && !low.starts_with('@') {
        return ("email".into(), low);
    }
    if low.starts_with('@') {
        return ("username".into(), low.trim_start_matches('@').to_string());
    }
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 10 && digits.len() >= s.len() * 2 / 3 {
        return ("phone".into(), format!("+{digits}"));
    }
    ("text".into(), low)
}

/// Stored documents, optionally filtered by domain substring.
pub fn list_documents(path: &Path, domain: Option<&str>, limit: usize) -> Result<Vec<Value>> {
    let conn = open_existing(path)?;
    let lim = limit.clamp(1, 1000) as i64;
    match domain.map(str::trim).filter(|d| !d.is_empty()) {
        Some(d) => {
            let like = format!("%{}%", d.to_ascii_lowercase());
            row_to_json(
                &conn,
                "SELECT id, domain, canonical_url AS url, title, published, fetched, http_status,
                        first_seen, last_seen, length(COALESCE(text,'')) AS text_len
                 FROM web_documents WHERE lower(domain) LIKE ?1 OR lower(canonical_url) LIKE ?1
                 ORDER BY last_seen DESC LIMIT ?2",
                &[&like, &lim],
            )
        }
        None => row_to_json(
            &conn,
            "SELECT id, domain, canonical_url AS url, title, published, fetched, http_status,
                    first_seen, last_seen, length(COALESCE(text,'')) AS text_len
             FROM web_documents ORDER BY last_seen DESC LIMIT ?1",
            &[&lim],
        ),
    }
}

pub fn stats(path: &Path) -> Result<Value> {
    let conn = open_existing(path)?;
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap_or(0) };
    let mut top = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT domain, COUNT(*) AS n FROM web_documents WHERE domain <> '' GROUP BY domain ORDER BY n DESC LIMIT 12",
    )?;
    if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))) {
        for (d, n) in rows.flatten() {
            top.push(serde_json::json!({ "domain": d, "documents": n }));
        }
    }
    Ok(serde_json::json!({
        "path": path.display().to_string(),
        "queries": count("SELECT COUNT(*) FROM web_queries"),
        "connector_runs": count("SELECT COUNT(*) FROM connector_runs"),
        "documents": count("SELECT COUNT(*) FROM web_documents"),
        "fetched": count("SELECT COUNT(*) FROM web_documents WHERE fetched = 1"),
        "hits": count("SELECT COUNT(*) FROM web_hits"),
        "entities": count("SELECT COUNT(*) FROM web_entities"),
        "fts_rows": count("SELECT COUNT(*) FROM web_fts"),
        "top_domains": top,
    }))
}

/// Delete documents/hits/entities older than `days` (queries stay as an audit trail).
pub fn prune(path: &Path, days: u32) -> Result<Value> {
    let mut conn = open_existing(path)?;
    let cutoff_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
        - (days as i64) * 86_400;
    let days_epoch = cutoff_secs.div_euclid(86_400);
    let z = days_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    if mo <= 2 {
        y += 1;
    }
    let cutoff = format!("{y:04}-{mo:02}-{d:02}T00:00:00Z");
    let tx = conn.transaction()?;
    tx.execute(
        "DELETE FROM web_fts WHERE document_id IN (SELECT id FROM web_documents WHERE COALESCE(last_seen,'') < ?1)",
        params![cutoff],
    )?;
    tx.execute(
        "DELETE FROM web_entities WHERE document_id IN (SELECT id FROM web_documents WHERE COALESCE(last_seen,'') < ?1)",
        params![cutoff],
    )?;
    tx.execute(
        "DELETE FROM web_hits WHERE document_id IN (SELECT id FROM web_documents WHERE COALESCE(last_seen,'') < ?1)",
        params![cutoff],
    )?;
    let docs = tx.execute(
        "DELETE FROM web_documents WHERE COALESCE(last_seen,'') < ?1",
        params![cutoff],
    )?;
    tx.commit()?;
    Ok(serde_json::json!({ "cutoff": cutoff, "days": days, "documents_deleted": docs }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn saves_and_indexes_fetched_page() {
        let path = std::env::temp_dir().join(format!(
            "sablegrit-webindex-{}-{}.db",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        let result = json!({
            "plan": {"input": "bob@test.ru", "kind": "email", "mode": "balanced", "engines_requested": ["duckduckgo"]},
            "connectors": [{"id": "duckduckgo", "status": "ok", "requests": 1, "hits": 1, "errors": 0, "ms": 12}],
            "hits": [{
                "rank": 1, "score": 0.9, "rrf": 0.02, "url": "https://example.com/contact",
                "canonical_url": "https://example.com/contact", "domain": "example.com",
                "title": "Contact Bob", "snippet": "bob@test.ru", "engines": ["duckduckgo"],
                "queries": ["bob@test.ru"], "published": null,
                "match_info": {"tier": "T0", "verified": true, "signals": ["email found"], "contexts": ["mail bob@test.ru"]}
            }]
        });
        let page = FetchedPage {
            canonical_url: "https://example.com/contact".into(),
            final_url: "https://example.com/contact".into(),
            http_status: 200,
            sha256: "abc".into(),
            text: "Contact Bob at bob@test.ru or +7 999 555-66-77 today".into(),
            entities: vec![
                ("email".into(), "bob@test.ru".into()),
                ("phone".into(), "+79995556677".into()),
            ],
        };
        let st = save_run(&path, &result, &[page], 123).unwrap();
        assert_eq!(st.hits, 1);
        assert_eq!(st.fetched, 1);
        assert_eq!(st.entities, 2);
        let conn = open(&path).unwrap();
        let docs: i64 = conn
            .query_row("SELECT COUNT(*) FROM web_documents WHERE fetched = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(docs, 1);
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM web_fts WHERE web_fts MATCH 'contact'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
        let e: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM web_entities WHERE kind='email' AND value='bob@test.ru'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(e, 1);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }

    #[test]
    fn history_fts_entities_prune() {
        let path = std::env::temp_dir().join(format!(
            "sablegrit-webindex-hist-{}-{}.db",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        let result = json!({
            "plan": {"input": "bob@test.ru", "kind": "email", "mode": "balanced", "engines_requested": ["github"]},
            "connectors": [],
            "hits": [{
                "rank": 1, "score": 0.9, "rrf": 0.02, "url": "https://example.com/contact",
                "canonical_url": "https://example.com/contact", "domain": "example.com",
                "title": "Contact Bob", "snippet": "bob@test.ru", "engines": ["github"],
                "queries": ["bob@test.ru"], "published": null,
                "match_info": {"tier": "T0", "verified": true, "signals": [], "contexts": []}
            }]
        });
        let page = FetchedPage {
            canonical_url: "https://example.com/contact".into(),
            final_url: "https://example.com/contact".into(),
            http_status: 200,
            sha256: "abc".into(),
            text: "Contact Bob at bob@test.ru or +7 999 555-66-77, profile https://github.com/bobbybob".into(),
            entities: extract_entities("Contact Bob at bob@test.ru or +7 999 555-66-77, profile https://github.com/bobbybob"),
        };
        assert!(page.entities.iter().any(|(k, v)| k == "username" && v == "bobbybob"));
        save_run(&path, &result, &[page], 10).unwrap();
        let hist = history(&path, 10).unwrap();
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0]["input"], "bob@test.ru");
        let pages = search_pages(&path, "Contact", 10).unwrap();
        assert_eq!(pages.len(), 1);
        assert!(pages[0]["excerpt"].as_str().unwrap_or("").contains("bob@test.ru"));
        let ents = find_entity(&path, "email:bob@test.ru", 10).unwrap();
        assert!(!ents.is_empty());
        let docs = list_documents(&path, Some("example.com"), 10).unwrap();
        assert_eq!(docs.len(), 1);
        let st = stats(&path).unwrap();
        assert_eq!(st["documents"], 1);
        let pr = prune(&path, 0).unwrap();
        assert_eq!(pr["documents_deleted"], 0);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }

    #[test]
    fn extracts_emails_and_phones() {
        let ents = extract_entities("Mail: <Alice@Example.com>, (bob@test.ru). Call +7 (999) 555-66-77!");
        assert!(ents.iter().any(|(k, v)| k == "email" && v == "alice@example.com"));
        assert!(ents.iter().any(|(k, v)| k == "email" && v == "bob@test.ru"));
        assert!(ents.iter().any(|(k, v)| k == "phone" && v.ends_with("79995556677")));
        assert!(!is_email_token("not@"));
    }
}
