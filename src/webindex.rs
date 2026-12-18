//! Persistent open-web search store (`web.db`), kept separate from the local
//! dump index. Stores executed queries, connector health, deduplicated web
//! hits, fetched page text and extracted entities, with FTS5 over web pages.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use rusqlite::{params, Connection};
use serde_json::Value;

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
    fn extracts_emails_and_phones() {
        let ents = extract_entities("Mail: <Alice@Example.com>, (bob@test.ru). Call +7 (999) 555-66-77!");
        assert!(ents.iter().any(|(k, v)| k == "email" && v == "alice@example.com"));
        assert!(ents.iter().any(|(k, v)| k == "email" && v == "bob@test.ru"));
        assert!(ents.iter().any(|(k, v)| k == "phone" && v.ends_with("79995556677")));
        assert!(!is_email_token("not@"));
    }
}
