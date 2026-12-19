//! Persistent local job queue in `web.db`.
//!
//! Heavy operations (open-web search, pivot investigation, hybrid search,
//! Telegram channel archive, site crawl) can be queued as rows and executed by
//! `sablegrit jobs run` or the `watchd` loop. State survives restarts; no
//! external broker or daemon infrastructure is required.

use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

use crate::store::Store;

pub const KINDS: &[&str] = &["web", "investigate", "hybrid", "tgcrawl", "sitecrawl", "playbook"];

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,
            params TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'queued',
            result TEXT,
            error TEXT,
            created_ts INTEGER NOT NULL,
            started_ts INTEGER,
            finished_ts INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status, id);",
    )?;
    Ok(())
}

fn open_db(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    init_schema(&conn)?;
    Ok(conn)
}

fn job_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let result: Option<String> = row.get(5)?;
    let params_s: String = row.get(2)?;
    Ok(json!({
        "id": row.get::<_, i64>(0)?,
        "kind": row.get::<_, String>(1)?,
        "params": serde_json::from_str::<Value>(&params_s).unwrap_or(Value::Null),
        "status": row.get::<_, String>(3)?,
        "error": row.get::<_, Option<String>>(4)?,
        "result": result.as_deref().and_then(|s| serde_json::from_str::<Value>(s).ok()),
        "created_ts": row.get::<_, i64>(6)?,
        "started_ts": row.get::<_, Option<i64>>(7)?,
        "finished_ts": row.get::<_, Option<i64>>(8)?,
    }))
}

pub fn enqueue(web_db: &Path, kind: &str, params: Value) -> Result<Value> {
    let kind = kind.trim().to_ascii_lowercase();
    if !KINDS.contains(&kind.as_str()) {
        return Err(anyhow!(
            "unknown job kind `{kind}` (expected one of: {})",
            KINDS.join(", ")
        ));
    }
    let conn = open_db(web_db)?;
    let now = unix_now();
    conn.execute(
        "INSERT INTO jobs (kind, params, status, created_ts) VALUES (?1, ?2, 'queued', ?3)",
        params![kind, serde_json::to_string(&params)?, now],
    )?;
    let id = conn.last_insert_rowid();
    Ok(json!({"id": id, "kind": kind, "status": "queued", "created_ts": now, "db": web_db.display().to_string()}))
}

pub fn list(web_db: &Path, limit: usize, status: Option<&str>) -> Result<Value> {
    if !web_db.exists() {
        return Ok(json!({"jobs": [], "count": 0, "queued": 0, "running": 0, "done": 0, "error": 0, "cancelled": 0}));
    }
    let conn = open_db(web_db)?;
    let lim = limit.clamp(1, 500) as i64;
    let rows: Vec<Value> = match status {
        Some(s) if !s.trim().is_empty() => {
            let mut st = conn.prepare(
                "SELECT id, kind, params, status, error, result, created_ts, started_ts, finished_ts
                 FROM jobs WHERE status = ?1 ORDER BY id DESC LIMIT ?2",
            )?;
            let mapped = st.query_map(params![s.trim(), lim], job_from_row)?;
            mapped.collect::<Result<Vec<_>, _>>()?
        }
        _ => {
            let mut st = conn.prepare(
                "SELECT id, kind, params, status, error, result, created_ts, started_ts, finished_ts
                 FROM jobs ORDER BY id DESC LIMIT ?1",
            )?;
            let mapped = st.query_map(params![lim], job_from_row)?;
            mapped.collect::<Result<Vec<_>, _>>()?
        }
    };
    let mut counts = std::collections::HashMap::new();
    {
        let mut st = conn.prepare("SELECT status, COUNT(*) FROM jobs GROUP BY status")?;
        let it = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        for x in it {
            let (k, v) = x?;
            counts.insert(k, v);
        }
    }
    let c = |k: &str| counts.get(k).copied().unwrap_or(0);
    Ok(json!({
        "db": web_db.display().to_string(),
        "jobs": rows.iter().map(|j| {
            let mut v = j.clone();
            if let Some(obj) = v.as_object_mut() {
                if let Some(r) = obj.get("result").and_then(|x| x.as_object()) {
                    let mut compact = serde_json::Map::new();
                    for k in ["query", "hits", "returned", "strong", "nodes", "edges", "count", "saved"] {
                        if let Some(val) = r.get(k) {
                            compact.insert(k.into(), val.clone());
                        }
                    }
                    if !compact.is_empty() {
                        obj.insert("summary".into(), Value::Object(compact));
                    }
                }
            }
            v
        }).collect::<Vec<_>>(),
        "count": rows.len(),
        "total": counts.values().sum::<i64>(),
        "queued": c("queued"), "running": c("running"), "done": c("done"),
        "error": c("error"), "cancelled": c("cancelled"),
    }))
}

pub fn get(web_db: &Path, id: i64) -> Result<Value> {
    if !web_db.exists() {
        anyhow::bail!("job not found: {id}");
    }
    let conn = open_db(web_db)?;
    let j: Option<Value> = conn
        .query_row(
            "SELECT id, kind, params, status, error, result, created_ts, started_ts, finished_ts
             FROM jobs WHERE id = ?1",
            params![id],
            job_from_row,
        )
        .optional()?;
    j.ok_or_else(|| anyhow!("job not found: {id}"))
}

pub fn cancel(web_db: &Path, id: i64) -> Result<Value> {
    if !web_db.exists() {
        anyhow::bail!("job not found: {id}");
    }
    let conn = open_db(web_db)?;
    let n = conn.execute(
        "UPDATE jobs SET status = 'cancelled', finished_ts = ?1 WHERE id = ?2 AND status = 'queued'",
        params![unix_now(), id],
    )?;
    Ok(json!({"id": id, "cancelled": n > 0}))
}

fn s(params: &Value, key: &str) -> Option<String> {
    params[key].as_str().map(|x| x.trim().to_string()).filter(|x| !x.is_empty())
}

fn engines_of(params: &Value) -> Vec<String> {
    match &params["engines"] {
        Value::Array(a) => a.iter().filter_map(|x| x.as_str()).map(|x| x.trim().to_ascii_lowercase()).filter(|x| !x.is_empty()).collect(),
        Value::String(x) => x.split(',').map(|p| p.trim().to_ascii_lowercase()).filter(|p| !p.is_empty()).collect(),
        _ => Vec::new(),
    }
}

fn search_opts(params: &Value, default_limit: usize) -> crate::netplan::SearchOpts {
    crate::netplan::SearchOpts {
        mode: s(params, "mode").unwrap_or_else(|| "balanced".into()),
        deep: params["deep"].as_bool().unwrap_or(false),
        engines: engines_of(params),
        since: s(params, "since"),
        lang: s(params, "lang"),
        region: s(params, "region"),
        limit: params["limit"].as_u64().map(|x| x as usize).unwrap_or(default_limit),
        city: s(params, "city"),
        fetch: params["fetch"].as_u64().map(|x| x as usize),
        timeout: params["timeout"].as_u64(),
        max_seconds: params["max_seconds"].as_u64(),
        proxy: s(params, "proxy"),
    }
}

fn compact_web_result(mut r: Value, save: bool) -> Value {
    if let Some(arr) = r["hits"].as_array().cloned() {
        let top: Vec<Value> = arr
            .into_iter()
            .take(10)
            .map(|h| {
                json!({
                    "rank": h["rank"], "score": h["score"], "url": h["url"], "title": h["title"],
                    "engines": h["engines"],
                    "tier": h["match_info"]["tier"], "verified": h["match_info"]["verified"],
                    "signals": h["match_info"]["signals"],
                })
            })
            .collect();
        r["hits"] = Value::Array(top);
    }
    // Pivots are useful but cap them to keep job rows small.
    if let Some(p) = r["pivots"].as_array().cloned() {
        r["pivots"] = Value::Array(p.into_iter().take(20).collect());
    }
    // The full run is persisted in web.db when save=true; drop bulky fields.
    if save {
        if let Some(o) = r.as_object_mut() {
            o.remove("plan");
            o.remove("facets");
            o.remove("connectors");
            o.remove("notice");
        }
    }
    r
}

fn execute(store: &mut Store, web_db: &Path, kind: &str, params: &Value) -> Result<Value> {
    match kind {
        "web" => {
            let query = s(params, "query").ok_or_else(|| anyhow!("web job needs `query`"))?;
            let opts = search_opts(params, 15);
            let r = crate::netsearch::search(&query, &opts, Some(web_db))?;
            Ok(compact_web_result(r, true))
        }
        "investigate" => {
            let query = s(params, "query").ok_or_else(|| anyhow!("investigate job needs `query`"))?;
            let mut opts = search_opts(params, 6);
            if opts.max_seconds.is_none() {
                opts.max_seconds = Some(params["max_seconds"].as_u64().unwrap_or(45));
            }
            let iopts = crate::netpivot::InvestigateOpts {
                depth: params["depth"].as_u64().map(|x| x as usize).unwrap_or(2),
                max_pivots: params["pivots"].as_u64().or_else(|| params["max_pivots"].as_u64()).map(|x| x as usize).unwrap_or(2),
                max_searches: params["max_searches"].as_u64().map(|x| x as usize).unwrap_or(4),
                max_seconds: params["max_seconds"].as_u64().unwrap_or(45),
                hits_per_node: 6,
                save: true,
            };
            let r = crate::netpivot::investigate(&query, &opts, &iopts, Some(web_db))?;
            Ok(r)
        }
        "hybrid" => {
            let query = s(params, "query").ok_or_else(|| anyhow!("hybrid job needs `query`"))?;
            let limit = params["limit"].as_u64().map(|x| x as usize).unwrap_or(20);
            let model = s(params, "model").map(std::path::PathBuf::from);
            crate::hybrid::hybrid_search_model(store, &query, limit, model.as_deref())
        }
        "tgcrawl" => {
            let target = s(params, "target").or_else(|| s(params, "channel")).or_else(|| s(params, "query"))
                .ok_or_else(|| anyhow!("tgcrawl job needs `target`"))?;
            let pages = params["pages"].as_u64().map(|x| x as usize).unwrap_or(3);
            let per_page = params["per_page"].as_u64().or_else(|| params["max_posts"].as_u64()).map(|x| x as usize).unwrap_or(50);
            let save = params["save"].as_bool().unwrap_or(true);
            let mut r = crate::telegram::archive(&target, pages, per_page, if save { Some(web_db) } else { None })?;
            if r["posts"].as_array().map(|a| a.len() > 30).unwrap_or(false) {
                let posts = r["posts"].as_array().cloned().unwrap_or_default();
                let total = posts.len();
                let tail = posts.into_iter().rev().take(30).collect::<Vec<_>>();
                let mut tail = tail;
                tail.reverse();
                r["posts"] = Value::Array(tail);
                r["posts_truncated"] = json!(format!("showing last 30 of {total}; full posts are in web.db when saved"));
            }
            Ok(r)
        }
        "sitecrawl" => {
            let url = s(params, "url").or_else(|| s(params, "target")).ok_or_else(|| anyhow!("sitecrawl job needs `url`"))?;
            let cfg = crate::crawl::CrawlConfig {
                max_pages: params["max_pages"].as_u64().map(|x| x as usize).unwrap_or(20),
                max_depth: params["depth"].as_u64().map(|x| x as usize).unwrap_or(2),
                allow_private: false,
                timeout_secs: params["timeout"].as_u64().unwrap_or(15),
                delay_ms: params["delay_ms"].as_u64().unwrap_or(300),
                proxy: s(params, "proxy"),
            };
            let mut r = crate::crawl::crawl(&url, &cfg)?;
            let save = params["save"].as_bool().unwrap_or(true);
            if save {
                let pages = r["pages"].as_array().cloned().unwrap_or_default();
                let n = crate::webindex::save_pages(web_db, &pages)?;
                r["saved"] = json!(n);
            }
            Ok(r)
        }
        "playbook" => {
            let name = s(params, "name").or_else(|| s(params, "playbook")).unwrap_or_else(|| "quick".into());
            let selector = s(params, "selector").or_else(|| s(params, "query")).or_else(|| s(params, "target")).ok_or_else(|| anyhow!("playbook job needs `selector`"))?;
            let out = s(params, "out").map(std::path::PathBuf::from);
            let case = s(params, "case");
            let basis = s(params, "basis");
            crate::playbook::run(store, web_db, &name, &selector, out.as_deref(), case.as_deref(), basis.as_deref())
        }
        other => Err(anyhow!("unsupported job kind `{other}`")),
    }
}

fn finish(conn: &Connection, id: i64, status: &str, result: Option<&Value>, error: Option<&str>, ts: i64) -> Result<()> {
    conn.execute(
        "UPDATE jobs SET status = ?1, result = ?2, error = ?3, finished_ts = ?4 WHERE id = ?5",
        params![
            status,
            result.map(|v| serde_json::to_string(v).unwrap_or_default()),
            error,
            ts,
            id
        ],
    )?;
    Ok(())
}

/// Run one queued job (or the given id if still queued). Returns the updated
/// job row.
pub fn run_job(store: &mut Store, web_db: &Path, id: Option<i64>) -> Result<Value> {
    let conn = open_db(web_db)?;
    let job: Option<(i64, String, String)> = match id {
        Some(jid) => {
            let row = conn
                .query_row(
                    "SELECT id, kind, params FROM jobs WHERE id = ?1 AND status = 'queued'",
                    params![jid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            match row {
                Some(x) => Some(x),
                None => {
                    let existing = get(web_db, jid)?;
                    return Ok(json!({"ok": false, "job": existing, "note": "job is not queued"}));
                }
            }
        }
        None => conn
            .query_row(
                "SELECT id, kind, params FROM jobs WHERE status = 'queued' ORDER BY id ASC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?,
    };
    let Some((jid, kind, params_s)) = job else {
        return Ok(json!({"ok": true, "idle": true, "note": "no queued jobs"}));
    };
    let started = unix_now();
    conn.execute(
        "UPDATE jobs SET status = 'running', started_ts = ?1, error = NULL WHERE id = ?2",
        params![started, jid],
    )?;
    drop(conn);
    let params: Value = serde_json::from_str(&params_s).unwrap_or_else(|_| json!({}));
    let started_i = Instant::now();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        execute(store, web_db, &kind, &params)
    }));
    let conn = open_db(web_db)?;
    let now = unix_now();
    let ok = match outcome {
        Ok(Ok(v)) => {
            finish(&conn, jid, "done", Some(&v), None, now)?;
            true
        }
        Ok(Err(e)) => {
            finish(&conn, jid, "error", None, Some(&format!("{e:#}")), now)?;
            false
        }
        Err(_) => {
            finish(&conn, jid, "error", None, Some("job panicked"), now)?;
            false
        }
    };
    let mut job = get(web_db, jid)?;
    if let Some(o) = job.as_object_mut() {
        o.insert("elapsed_ms".into(), json!(started_i.elapsed().as_millis() as u64));
    }
    Ok(json!({"ok": ok, "job": job}))
}

/// Drain queued jobs (up to `max_jobs`; 0 = all currently queued, bounded by 1000).
pub fn run_queue(store: &mut Store, web_db: &Path, max_jobs: usize) -> Result<Value> {
    let started = Instant::now();
    let cap = if max_jobs == 0 { 1000 } else { max_jobs.min(1000) };
    let mut jobs: Vec<Value> = Vec::new();
    let mut ok = 0usize;
    let mut failed = 0usize;
    for _ in 0..cap {
        let r = run_job(store, web_db, None)?;
        if r["idle"].as_bool() == Some(true) {
            break;
        }
        if r["ok"].as_bool() == Some(true) {
            ok += 1;
        } else {
            failed += 1;
        }
        jobs.push(r["job"].clone());
    }
    Ok(json!({
        "db": web_db.display().to_string(),
        "processed": jobs.len(), "ok": ok, "failed": failed,
        "jobs": jobs,
        "elapsed_ms": started.elapsed().as_millis() as u64,
    }))
}

/// Queue statistics + pending count (without opening the main index).
pub fn summary(web_db: &Path) -> Result<Value> {
    let l = list(web_db, 10, None)?;
    Ok(json!({
        "total": l["total"], "queued": l["queued"], "running": l["running"],
        "done": l["done"], "error": l["error"], "cancelled": l["cancelled"],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_web(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "sablegrit-jobs-{}-{}-{}.db",
            tag,
            std::process::id(),
            unix_now()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn enqueue_list_cancel_and_run_hybrid() {
        let db_main = temp_web("main");
        let db_web = temp_web("web");
        let mut store = Store::open(&db_main).unwrap();
        let e1 = enqueue(&db_web, "hybrid", json!({"query": "ivan", "limit": 3})).unwrap();
        let e2 = enqueue(&db_web, "web", json!({"query": "neo"})).unwrap();
        assert!(enqueue(&db_web, "bogus", json!({})).is_err());
        let l = list(&db_web, 10, None).unwrap();
        assert_eq!(l["queued"], 2);
        let c = cancel(&db_web, e2["id"].as_i64().unwrap()).unwrap();
        assert_eq!(c["cancelled"], true);
        let r = run_queue(&mut store, &db_web, 0).unwrap();
        assert_eq!(r["processed"], 1);
        assert_eq!(r["ok"], 1);
        let j = get(&db_web, e1["id"].as_i64().unwrap()).unwrap();
        assert_eq!(j["status"], "done");
        assert!(j["result"]["hits"].is_array());
        let s = summary(&db_web).unwrap();
        assert_eq!(s["done"], 1);
        assert_eq!(s["cancelled"], 1);
        let _ = std::fs::remove_file(&db_main);
        let _ = std::fs::remove_file(&db_web);
    }
}
