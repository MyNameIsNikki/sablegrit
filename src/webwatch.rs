//! Web monitoring: scheduled differential re-runs of a selector against the
//! open-web pipeline. Every run is saved to `web.db`; new hits and match-tier
//! upgrades become alerts. Public GET only, same budgets and ethics as `web`.
//!
//! State lives in `web.db` next to the main index:
//!   web_watches       - watched selectors and their search options
//!   web_watch_seen    - hit URLs seen for each watch
//!   web_watch_alerts  - new_hit / tier_up alerts with ack flag

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

use crate::netplan::SearchOpts;
use crate::netsearch;
use crate::report::now_iso8601;
use crate::webindex;

const WEB_DB_MISSING: &str = "web.db not found - run `sablegrit web ... --save` or `sablegrit webwatch add` first";

/// Options for a watched selector (also used for a one-off run).
#[derive(Debug, Clone)]
pub struct WatchOpts {
    pub note: Option<String>,
    pub mode: String,
    pub engines: Vec<String>,
    pub since: Option<String>,
    pub lang: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub interval_secs: u64,
    pub fetch: Option<usize>,
    pub timeout: Option<u64>,
    pub max_seconds: Option<u64>,
}

impl Default for WatchOpts {
    fn default() -> Self {
        Self {
            note: None,
            mode: "balanced".into(),
            engines: Vec::new(),
            since: None,
            lang: None,
            region: None,
            city: None,
            interval_secs: 3600,
            fetch: None,
            timeout: None,
            max_seconds: None,
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct WatchRow {
    id: i64,
    selector: String,
    note: Option<String>,
    mode: String,
    engines: Vec<String>,
    since: Option<String>,
    lang: Option<String>,
    region: Option<String>,
    city: Option<String>,
    interval_secs: u64,
    fetch: Option<usize>,
    timeout: Option<u64>,
    max_seconds: Option<u64>,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS web_watches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            selector TEXT NOT NULL UNIQUE,
            note TEXT,
            mode TEXT NOT NULL DEFAULT 'balanced',
            engines TEXT,
            since TEXT,
            lang TEXT,
            region TEXT,
            city TEXT,
            interval_secs INTEGER NOT NULL DEFAULT 3600,
            fetch INTEGER,
            timeout INTEGER,
            max_seconds INTEGER,
            active INTEGER NOT NULL DEFAULT 1,
            created TEXT NOT NULL,
            last_run TEXT,
            last_run_ts INTEGER,
            last_status TEXT,
            last_hits INTEGER
        );
        CREATE TABLE IF NOT EXISTS web_watch_seen (
            watch_id INTEGER NOT NULL,
            url TEXT NOT NULL,
            title TEXT,
            tier TEXT,
            rank INTEGER,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            PRIMARY KEY (watch_id, url)
        );
        CREATE TABLE IF NOT EXISTS web_watch_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            watch_id INTEGER NOT NULL,
            ts TEXT NOT NULL,
            kind TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'info',
            url TEXT,
            title TEXT,
            tier TEXT,
            prev_tier TEXT,
            engines TEXT,
            payload TEXT,
            ack INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_web_watch_alerts_watch ON web_watch_alerts(watch_id, ack);
        CREATE TABLE IF NOT EXISTS web_watch_snapshots (
            watch_id INTEGER NOT NULL,
            url TEXT NOT NULL,
            ts TEXT NOT NULL,
            sha256 TEXT,
            title TEXT,
            text TEXT,
            PRIMARY KEY (watch_id, url)
        );
        CREATE TABLE IF NOT EXISTS web_watch_diffs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            watch_id INTEGER NOT NULL,
            url TEXT NOT NULL,
            ts TEXT NOT NULL,
            prev_sha TEXT,
            sha TEXT,
            title TEXT,
            added_lines INTEGER NOT NULL DEFAULT 0,
            removed_lines INTEGER NOT NULL DEFAULT 0,
            added_entities TEXT,
            removed_entities TEXT,
            diff TEXT,
            alert_id INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_web_watch_diffs_watch ON web_watch_diffs(watch_id, id);
        "#,
    )?;
    Ok(())
}

fn open_watch_db(path: &Path, create: bool) -> Result<Connection> {
    if create {
        let conn = webindex::open(path)?;
        init_schema(&conn)?;
        Ok(conn)
    } else if path.exists() {
        let conn = webindex::open(path)?;
        init_schema(&conn)?;
        Ok(conn)
    } else {
        anyhow::bail!(WEB_DB_MISSING)
    }
}

fn tier_rank(tier: &str) -> u8 {
    match tier {
        "T0" => 0,
        "T1" => 1,
        "T2" => 2,
        _ => 3,
    }
}

fn tier_improved(prev: Option<&str>, cur: &str) -> bool {
    match prev {
        Some(p) if !p.is_empty() => tier_rank(cur) < tier_rank(p),
        _ => false,
    }
}

fn tier_severity(tier: &str) -> &'static str {
    match tier {
        "T0" | "T1" => "high",
        "T2" => "medium",
        _ => "info",
    }
}

fn split_engines(s: &str) -> Vec<String> {
    s.split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

fn parse_target(target: &str) -> Option<i64> {
    let t = target.trim();
    if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
        t.parse::<i64>().ok()
    } else {
        None
    }
}

/// Add or update a web watch. Returns JSON `{id, created, selector, interval_secs}`.
pub fn add(web_db: &Path, selector: &str, opts: &WatchOpts) -> Result<Value> {
    let selector = selector.trim();
    if selector.is_empty() {
        anyhow::bail!("empty selector");
    }
    let mode = opts.mode.trim().to_lowercase();
    if !["fast", "balanced", "deep"].contains(&mode.as_str()) {
        anyhow::bail!("mode must be fast, balanced or deep");
    }
    let conn = open_watch_db(web_db, true)?;
    let existed: Option<i64> = conn
        .query_row(
            "SELECT id FROM web_watches WHERE selector = ?1",
            params![selector],
            |r| r.get(0),
        )
        .optional()?;
    let engines = if opts.engines.is_empty() {
        None
    } else {
        Some(opts.engines.join(","))
    };
    let interval = opts.interval_secs.clamp(60, 30 * 24 * 3600) as i64;
    conn.execute(
        "INSERT INTO web_watches
            (selector, note, mode, engines, since, lang, region, city, interval_secs, fetch, timeout, max_seconds, active, created)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 1, ?13)
         ON CONFLICT(selector) DO UPDATE SET
            note = COALESCE(excluded.note, web_watches.note),
            mode = excluded.mode,
            engines = excluded.engines,
            since = excluded.since,
            lang = excluded.lang,
            region = excluded.region,
            city = excluded.city,
            interval_secs = excluded.interval_secs,
            fetch = excluded.fetch,
            timeout = excluded.timeout,
            max_seconds = excluded.max_seconds,
            active = 1",
        params![
            selector,
            opts.note,
            mode,
            engines,
            opts.since,
            opts.lang,
            opts.region,
            opts.city,
            interval,
            opts.fetch.map(|x| x as i64),
            opts.timeout.map(|x| x as i64),
            opts.max_seconds.map(|x| x as i64),
            now_iso8601(),
        ],
    )?;
    let id: i64 = conn.query_row(
        "SELECT id FROM web_watches WHERE selector = ?1",
        params![selector],
        |r| r.get(0),
    )?;
    Ok(json!({
        "id": id,
        "created": existed.is_none(),
        "selector": selector,
        "mode": mode,
        "interval_secs": interval,
        "next_run": "on first run / after interval",
    }))
}

fn watch_rows(conn: &Connection, where_sql: &str) -> Result<Vec<WatchRow>> {
    let sql = format!(
        "SELECT id, selector, note, mode, engines, since, lang, region, city, interval_secs,
                fetch, timeout, max_seconds
         FROM web_watches {where_sql} ORDER BY id"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |r| {
        let engines: Option<String> = r.get(4)?;
        Ok(WatchRow {
            id: r.get(0)?,
            selector: r.get(1)?,
            note: r.get(2)?,
            mode: r.get::<_, String>(3)?,
            engines: engines.as_deref().map(split_engines).unwrap_or_default(),
            since: r.get(5)?,
            lang: r.get(6)?,
            region: r.get(7)?,
            city: r.get(8)?,
            interval_secs: r.get::<_, i64>(9)?.max(60) as u64,
            fetch: r.get::<_, Option<i64>>(10)?.map(|x| x.max(0) as usize),
            timeout: r.get::<_, Option<i64>>(11)?.map(|x| x.max(0) as u64),
            max_seconds: r.get::<_, Option<i64>>(12)?.map(|x| x.max(0) as u64),
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// List watches with unread alert counts and due time.
pub fn list(web_db: &Path) -> Result<Value> {
    let conn = open_watch_db(web_db, false)?;
    let now = unix_now();
    let mut stmt = conn.prepare(
        "SELECT w.id, w.selector, w.note, w.mode, w.engines, w.interval_secs, w.created,
                w.last_run, w.last_run_ts, w.last_status, w.last_hits, w.active,
                (SELECT COUNT(*) FROM web_watch_alerts a WHERE a.watch_id = w.id AND a.ack = 0),
                (SELECT COUNT(*) FROM web_watch_seen s WHERE s.watch_id = w.id)
         FROM web_watches w ORDER BY w.id",
    )?;
    let rows = stmt.query_map([], |r| {
        let last_run_ts: Option<i64> = r.get(8)?;
        let interval: i64 = r.get(5)?;
        let next_due_ts = last_run_ts.map(|t| t + interval);
        let due = match next_due_ts {
            None => true,
            Some(t) => now >= t,
        };
        let engines: Option<String> = r.get(4)?;
        Ok(json!({
            "id": r.get::<_, i64>(0)?,
            "selector": r.get::<_, String>(1)?,
            "note": r.get::<_, Option<String>>(2)?,
            "mode": r.get::<_, String>(3)?,
            "engines": engines.as_deref().map(split_engines).unwrap_or_default(),
            "interval_secs": interval,
            "created": r.get::<_, String>(6)?,
            "last_run": r.get::<_, Option<String>>(7)?,
            "last_run_ts": last_run_ts,
            "last_status": r.get::<_, Option<String>>(9)?,
            "last_hits": r.get::<_, Option<i64>>(10)?,
            "active": r.get::<_, i64>(11)? != 0,
            "unread": r.get::<_, i64>(12)?,
            "seen": r.get::<_, i64>(13)?,
            "next_due_ts": next_due_ts,
            "due": due,
        }))
    })?;
    let watches: Vec<Value> = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    let unread: i64 = conn.query_row(
        "SELECT COUNT(*) FROM web_watch_alerts WHERE ack = 0",
        [],
        |r| r.get(0),
    )?;
    Ok(json!({
        "db": web_db.display().to_string(),
        "watches": watches,
        "count": watches.len(),
        "unread": unread,
        "due": watches.iter().filter(|w| w["due"].as_bool() == Some(true)).count(),
    }))
}

/// Stop watching. `target` is an id or an exact selector.
pub fn remove(web_db: &Path, target: &str) -> Result<Value> {
    let conn = open_watch_db(web_db, false)?;
    let id: Option<i64> = if let Some(id) = parse_target(target) {
        conn.query_row("SELECT id FROM web_watches WHERE id = ?1", params![id], |r| r.get(0)).optional()?
    } else {
        conn.query_row(
            "SELECT id FROM web_watches WHERE selector = ?1",
            params![target.trim()],
            |r| r.get(0),
        )
        .optional()?
    };
    let Some(id) = id else {
        return Ok(json!({ "removed": false, "target": target }));
    };
    conn.execute("DELETE FROM web_watch_alerts WHERE watch_id = ?1", params![id])?;
    conn.execute("DELETE FROM web_watch_seen WHERE watch_id = ?1", params![id])?;
    conn.execute("DELETE FROM web_watches WHERE id = ?1", params![id])?;
    Ok(json!({ "removed": true, "id": id, "target": target }))
}

/// Alerts across all watches (newest first).
pub fn alerts(web_db: &Path, unread_only: bool, limit: usize) -> Result<Value> {
    let conn = open_watch_db(web_db, false)?;
    let lim = limit.clamp(1, 500) as i64;
    let sql = format!(
        "SELECT a.id, a.watch_id, w.selector, a.ts, a.kind, a.severity, a.url, a.title,
                a.tier, a.prev_tier, a.engines, a.ack, a.payload
         FROM web_watch_alerts a LEFT JOIN web_watches w ON w.id = a.watch_id
         {} ORDER BY a.id DESC LIMIT ?1",
        if unread_only { "WHERE a.ack = 0" } else { "" }
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![lim], |r| {
        Ok(json!({
            "id": r.get::<_, i64>(0)?,
            "watch_id": r.get::<_, i64>(1)?,
            "selector": r.get::<_, Option<String>>(2)?,
            "ts": r.get::<_, String>(3)?,
            "kind": r.get::<_, String>(4)?,
            "severity": r.get::<_, String>(5)?,
            "url": r.get::<_, Option<String>>(6)?,
            "title": r.get::<_, Option<String>>(7)?,
            "tier": r.get::<_, Option<String>>(8)?,
            "prev_tier": r.get::<_, Option<String>>(9)?,
            "engines": r.get::<_, Option<String>>(10)?,
            "ack": r.get::<_, i64>(11)? != 0,
            "payload": r.get::<_, Option<String>>(12)?,
        }))
    })?;
    let alerts: Vec<Value> = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    let unread: i64 = conn.query_row(
        "SELECT COUNT(*) FROM web_watch_alerts WHERE ack = 0",
        [],
        |r| r.get(0),
    )?;
    Ok(json!({
        "alerts": alerts,
        "count": alerts.len(),
        "unread": unread,
        "unread_only": unread_only,
    }))
}

/// Acknowledge one alert by id, or all unread alerts when `all` is true.
pub fn ack(web_db: &Path, id: Option<i64>, all: bool) -> Result<Value> {
    let conn = open_watch_db(web_db, false)?;
    let n = if all {
        conn.execute("UPDATE web_watch_alerts SET ack = 1 WHERE ack = 0", [])?
    } else if let Some(id) = id {
        conn.execute("UPDATE web_watch_alerts SET ack = 1 WHERE id = ?1", params![id])?
    } else {
        0
    };
    let unread: i64 = conn.query_row(
        "SELECT COUNT(*) FROM web_watch_alerts WHERE ack = 0",
        [],
        |r| r.get(0),
    )?;
    Ok(json!({ "acked": n, "unread": unread }))
}

fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

fn norm_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.trim_end().to_string())
        .filter(|l| !l.trim().is_empty())
        .take(600)
        .collect()
}

/// Line-level LCS diff (capped at 600 non-empty lines per side). Returns
/// `(added, removed, preview)` where preview lines are prefixed with `+`/`-`.
pub fn diff_lines(old: &str, new: &str) -> (usize, usize, Vec<String>) {
    let a = norm_lines(old);
    let b = norm_lines(new);
    let (n, m) = (a.len(), b.len());
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in 1..=n {
        for j in 1..=m {
            dp[i][j] = if a[i - 1] == b[j - 1] {
                dp[i - 1][j - 1] + 1
            } else {
                dp[i - 1][j].max(dp[i][j - 1])
            };
        }
    }
    let (mut i, mut j) = (n, m);
    let mut rev: Vec<String> = Vec::new();
    let mut added = 0usize;
    let mut removed = 0usize;
    while i > 0 || j > 0 {
        if i > 0 && j > 0 && a[i - 1] == b[j - 1] {
            i -= 1;
            j -= 1;
        } else if i > 0 && (j == 0 || dp[i - 1][j] >= dp[i][j - 1]) {
            removed += 1;
            if rev.len() < 80 {
                let s: String = a[i - 1].chars().take(200).collect();
                rev.push(format!("-{s}"));
            }
            i -= 1;
        } else {
            added += 1;
            if rev.len() < 80 {
                let s: String = b[j - 1].chars().take(200).collect();
                rev.push(format!("+{s}"));
            }
            j -= 1;
        }
    }
    rev.reverse();
    (added, removed, rev)
}

fn entity_keys(text: &str) -> HashSet<String> {
    webindex::extract_entities(text)
        .into_iter()
        .map(|(k, v)| format!("{k}:{}", v.to_ascii_lowercase()))
        .collect()
}

/// Watch 2.0: compare fetched page text with the stored snapshot for this
/// (watch, url). On change writes a diff row and a `content_changed` alert.
/// First sight only records the snapshot and returns `None`.
#[allow(clippy::too_many_arguments)]
fn record_snapshot(
    conn: &Connection,
    watch_id: i64,
    url: &str,
    title: &str,
    text: &str,
    tier: &str,
    now: &str,
    engines: &str,
) -> Result<Option<Value>> {
    if text.trim().is_empty() {
        return Ok(None);
    }
    let sha = sha256_hex(text);
    let prev: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT sha256, text FROM web_watch_snapshots WHERE watch_id = ?1 AND url = ?2",
            params![watch_id, url],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((psha, ptext)) = prev {
        let ptext = ptext.unwrap_or_default();
        if psha != sha && ptext != text {
            let (added, removed, preview) = diff_lines(&ptext, text);
            let pe = entity_keys(&ptext);
            let ne = entity_keys(text);
            let mut ae: Vec<String> = ne.difference(&pe).cloned().collect();
            ae.sort();
            let mut re: Vec<String> = pe.difference(&ne).cloned().collect();
            re.sort();
            let entity_changed = !ae.is_empty() || !re.is_empty();
            let severity = if entity_changed || matches!(tier, "T0" | "T1") {
                "high"
            } else {
                "info"
            };
            let payload = json!({
                "url": url, "title": title, "tier": tier, "prev_sha": psha, "sha": sha,
                "added_lines": added, "removed_lines": removed,
                "added_entities": ae, "removed_entities": re, "diff_preview": preview,
            })
            .to_string();
            conn.execute(
                "INSERT INTO web_watch_diffs
                    (watch_id, url, ts, prev_sha, sha, title, added_lines, removed_lines, added_entities, removed_entities, diff)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    watch_id, url, now, psha, sha, title, added as i64, removed as i64,
                    json!(ae).to_string(), json!(re).to_string(), preview.join("\n")
                ],
            )?;
            let diff_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO web_watch_alerts
                    (watch_id, ts, kind, severity, url, title, tier, prev_tier, engines, payload, ack)
                 VALUES (?1, ?2, 'content_changed', ?3, ?4, ?5, ?6, NULL, ?7, ?8, 0)",
                params![watch_id, now, severity, url, title, tier, engines, payload],
            )?;
            let alert_id = conn.last_insert_rowid();
            conn.execute(
                "UPDATE web_watch_diffs SET alert_id = ?1 WHERE id = ?2",
                params![alert_id, diff_id],
            )?;
            conn.execute(
                "INSERT INTO web_watch_snapshots (watch_id, url, ts, sha256, title, text)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(watch_id, url) DO UPDATE SET ts = excluded.ts, sha256 = excluded.sha256, title = excluded.title, text = excluded.text",
                params![watch_id, url, now, sha, title, text],
            )?;
            return Ok(Some(json!({
                "kind": "content_changed", "severity": severity, "url": url, "title": title,
                "tier": tier, "diff_id": diff_id, "added_lines": added, "removed_lines": removed,
                "added_entities": ae, "removed_entities": re, "engines": engines,
            })));
        }
        if psha != sha {
            conn.execute(
                "UPDATE web_watch_snapshots SET ts = ?1, sha256 = ?2, title = ?3, text = ?4 WHERE watch_id = ?5 AND url = ?6",
                params![now, sha, title, text, watch_id, url],
            )?;
        }
        return Ok(None);
    }
    conn.execute(
        "INSERT INTO web_watch_snapshots (watch_id, url, ts, sha256, title, text) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![watch_id, url, now, sha, title, text],
    )?;
    Ok(None)
}

/// Watch 2.0: list recorded content diffs (optionally for one watch id/selector).
pub fn diffs(web_db: &Path, target: Option<&str>, limit: usize) -> Result<Value> {
    let conn = open_watch_db(web_db, true)?;
    let lim = limit.clamp(1, 500) as i64;
    let mut out: Vec<Value> = Vec::new();
    let sql = "SELECT d.id, w.selector, d.watch_id, d.url, d.ts, d.prev_sha, d.sha, d.title,
                      d.added_lines, d.removed_lines, d.added_entities, d.removed_entities, d.diff, d.alert_id
               FROM web_watch_diffs d LEFT JOIN web_watches w ON w.id = d.watch_id";
    let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<Value> {
        let ae: Option<String> = r.get(10)?;
        let re: Option<String> = r.get(11)?;
        let parse = |s: Option<String>| -> Value {
            s.and_then(|x| serde_json::from_str::<Value>(&x).ok()).unwrap_or_else(|| json!([]))
        };
        Ok(json!({
            "id": r.get::<_, i64>(0)?,
            "selector": r.get::<_, Option<String>>(1)?,
            "watch_id": r.get::<_, i64>(2)?,
            "url": r.get::<_, String>(3)?,
            "ts": r.get::<_, String>(4)?,
            "prev_sha": r.get::<_, Option<String>>(5)?,
            "sha": r.get::<_, Option<String>>(6)?,
            "title": r.get::<_, Option<String>>(7)?,
            "added_lines": r.get::<_, i64>(8)?,
            "removed_lines": r.get::<_, i64>(9)?,
            "added_entities": parse(ae),
            "removed_entities": parse(re),
            "diff": r.get::<_, Option<String>>(12)?,
            "alert_id": r.get::<_, Option<i64>>(13)?,
        }))
    };
    if let Some(t) = target.map(str::trim).filter(|s| !s.is_empty()) {
        let cond = if let Some(id) = parse_target(t) { id } else { -1 };
        let sel = t.replace('\'', "''");
        let q = format!("{sql} WHERE d.watch_id = {cond} OR w.selector = '{sel}' ORDER BY d.id DESC LIMIT {lim}");
        let mut st = conn.prepare(&q)?;
        let rows = st.query_map([], |r| map_row(r))?;
        for x in rows {
            out.push(x?);
        }
    } else {
        let q = format!("{sql} ORDER BY d.id DESC LIMIT {lim}");
        let mut st = conn.prepare(&q)?;
        let rows = st.query_map([], |r| map_row(r))?;
        for x in rows {
            out.push(x?);
        }
    }
    Ok(json!({ "db": web_db.display().to_string(), "count": out.len(), "diffs": out }))
}

/// Run one watch: execute the search, diff hits against seen URLs, append alerts.
fn run_one(web_db: &Path, row: &WatchRow) -> Result<Value> {
    let started = Instant::now();
    let opts = SearchOpts {
        mode: row.mode.clone(),
        deep: false,
        engines: row.engines.clone(),
        since: row.since.clone(),
        lang: row.lang.clone(),
        region: row.region.clone(),
        limit: 15,
        city: row.city.clone(),
        fetch: row.fetch,
        timeout: row.timeout,
        max_seconds: row.max_seconds,
        proxy: None,
    };
    let now = now_iso8601();
    let now_ts = unix_now();

    let search_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        netsearch::search(&row.selector, &opts, Some(web_db))
    }));
    let outcome: Result<Value> = match search_res {
        Ok(r) => r,
        Err(_) => Err(anyhow::anyhow!("search panicked")),
    };

    let conn = open_watch_db(web_db, true)?;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    match outcome {
        Err(e) => {
            let err = format!("{e:#}");
            conn.execute(
                "UPDATE web_watches SET last_run = ?1, last_run_ts = ?2, last_status = 'error' WHERE id = ?3",
                params![now, now_ts, row.id],
            )?;
            Ok(json!({
                "id": row.id, "selector": row.selector, "status": "error", "error": err,
                "hits": 0, "new": 0, "tier_up": 0, "gone": 0, "changed": 0, "alerts": [],
                "elapsed_ms": elapsed_ms,
            }))
        }
        Ok(result) => {
            let hits = result["hits"].as_array().cloned().unwrap_or_default();
            let mut seen: HashMap<String, (Option<String>, Option<i64>)> = HashMap::new();
            {
                let mut st = conn.prepare("SELECT url, tier, rank FROM web_watch_seen WHERE watch_id = ?1")?;
                let rows = st.query_map(params![row.id], |r| {
                    Ok((r.get::<_, String>(0)?, (r.get::<_, Option<String>>(1)?, r.get::<_, Option<i64>>(2)?)))
                })?;
                for x in rows {
                    let (u, meta) = x?;
                    seen.insert(u, meta);
                }
            }
            let mut present: HashSet<String> = HashSet::new();
            let mut new_count = 0usize;
            let mut up_count = 0usize;
            let mut alerts_out: Vec<Value> = Vec::new();
            let mut changed_count = 0usize;
            for h in &hits {
                let url = h["canonical_url"]
                    .as_str()
                    .or_else(|| h["url"].as_str())
                    .unwrap_or("")
                    .to_string();
                if url.is_empty() || !present.insert(url.clone()) {
                    continue;
                }
                let tier = h["match_info"]["tier"].as_str().unwrap_or("T3").to_string();
                let title = h["title"].as_str().unwrap_or("").to_string();
                let engines = h["engines"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","))
                    .unwrap_or_default();
                let rank = h["rank"].as_i64().or_else(|| h["rank"].as_u64().map(|x| x as i64));
                let prev = seen.get(&url).cloned();
                let mut kind: Option<&str> = None;
                let mut prev_tier: Option<String> = None;
                match &prev {
                    None => {
                        kind = Some("new_hit");
                        new_count += 1;
                    }
                    Some((pt, _)) => {
                        if tier_improved(pt.as_deref(), &tier) {
                            kind = Some("tier_up");
                            prev_tier = pt.clone();
                            up_count += 1;
                        }
                    }
                }
                if prev.is_none() {
                    conn.execute(
                        "INSERT INTO web_watch_seen (watch_id, url, title, tier, rank, first_seen, last_seen)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                        params![row.id, url, title, tier, rank, now],
                    )?;
                } else {
                    conn.execute(
                        "UPDATE web_watch_seen SET title = ?1, tier = ?2, rank = ?3, last_seen = ?4
                         WHERE watch_id = ?5 AND url = ?6",
                        params![title, tier, rank, now, row.id, url],
                    )?;
                }
                if let Some(k) = kind {
                    let severity = if k == "tier_up" { "high" } else { tier_severity(&tier) };
                    let payload = json!({
                        "url": url, "title": title, "tier": tier, "prev_tier": prev_tier,
                        "engines": engines, "snippet": h["snippet"], "match": h["match_info"],
                    })
                    .to_string();
                    conn.execute(
                        "INSERT INTO web_watch_alerts
                            (watch_id, ts, kind, severity, url, title, tier, prev_tier, engines, payload, ack)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0)",
                        params![row.id, now, k, severity, url, title, tier, prev_tier, engines, payload],
                    )?;
                    alerts_out.push(json!({
                        "kind": k, "severity": severity, "url": url, "title": title,
                        "tier": tier, "prev_tier": prev_tier, "engines": engines,
                    }));
                }
                // Watch 2.0: content snapshot diff for saved page text.
                let doc: Option<(Option<String>, Option<String>, Option<String>)> = conn
                    .query_row(
                        "SELECT content_sha256, title, text FROM web_documents WHERE canonical_url = ?1 OR url = ?1 LIMIT 1",
                        params![url],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                if let Some((_, dtitle, dtext)) = doc {
                    let t = dtext.unwrap_or_default();
                    let dt = dtitle.unwrap_or_default();
                    let snap_title = if dt.trim().is_empty() { title.as_str() } else { dt.as_str() };
                    if let Some(a) = record_snapshot(&conn, row.id, &url, snap_title, &t, &tier, &now, &engines)? {
                        changed_count += 1;
                        alerts_out.push(a);
                    }
                }
            }
            let gone = seen.keys().filter(|u| !present.contains(*u)).count();
            conn.execute(
                "UPDATE web_watches SET last_run = ?1, last_run_ts = ?2, last_status = 'ok', last_hits = ?3 WHERE id = ?4",
                params![now, now_ts, hits.len() as i64, row.id],
            )?;
            Ok(json!({
                "id": row.id, "selector": row.selector, "status": "ok",
                "hits": hits.len(), "new": new_count, "tier_up": up_count, "gone": gone,
                "changed": changed_count, "alerts": alerts_out,
                "verified_strong": result["stats"]["verified_strong"],
                "elapsed_ms": elapsed_ms,
            }))
        }
    }
}

/// Run a single watch (id or selector), or every due watch (`force` runs all).
pub fn run(web_db: &Path, target: Option<&str>, force: bool) -> Result<Value> {
    let started = Instant::now();
    let conn = open_watch_db(web_db, true)?;
    let now = unix_now();
    let rows = match target {
        Some(t) if !t.trim().is_empty() => {
            if let Some(id) = parse_target(t) {
                watch_rows(&conn, &format!("WHERE id = {}", id))?
            } else {
                let sel = t.trim().replace('\'', "''");
                watch_rows(&conn, &format!("WHERE selector = '{}'", sel))?
            }
        }
        _ if force => watch_rows(&conn, "")?,
        _ => {
            let all = watch_rows(&conn, "")?;
            // Filter by due time in SQL to keep one source of truth.
            let mut due_ids: HashSet<i64> = HashSet::new();
            {
                let mut st = conn.prepare(
                    "SELECT id FROM web_watches WHERE last_run_ts IS NULL OR ?1 >= last_run_ts + interval_secs",
                )?;
                let ids = st.query_map(params![now], |r| r.get::<_, i64>(0))?;
                for x in ids {
                    due_ids.insert(x?);
                }
            }
            all.into_iter().filter(|w| due_ids.contains(&w.id)).collect()
        }
    };
    drop(conn);

    let mut out: Vec<Value> = Vec::new();
    let mut errors: Vec<Value> = Vec::new();
    let mut created_total = 0usize;
    if let Some(t) = target {
        if rows.is_empty() && !t.trim().is_empty() {
            anyhow::bail!("web watch not found: {t}");
        }
    }
    for row in &rows {
        let v = run_one(web_db, row)?;
        created_total += v["alerts"].as_array().map(|a| a.len()).unwrap_or(0);
        if v["status"] == "error" {
            errors.push(json!({ "id": row.id, "selector": row.selector, "error": v["error"] }));
        }
        out.push(v);
    }
    let delivery = crate::notify::deliver_pending(web_db, 50, false)
        .unwrap_or_else(|e| json!({"configured": [], "sent": 0, "failed": 0, "error": format!("{e:#}")}));
    Ok(json!({
        "db": web_db.display().to_string(),
        "checked": out.len(),
        "alerts_created": created_total,
        "watches": out,
        "errors": errors,
        "delivery": delivery,
        "elapsed_ms": started.elapsed().as_millis() as u64,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "sablegrit-webwatch-{}-{}-{}.db",
            tag,
            std::process::id(),
            unix_now()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn tier_ranking_and_improvement() {
        assert!(tier_improved(Some("T2"), "T1"));
        assert!(tier_improved(Some("T3"), "T0"));
        assert!(!tier_improved(Some("T1"), "T2"));
        assert!(!tier_improved(Some("T1"), "T1"));
        assert!(!tier_improved(None, "T0"));
        assert_eq!(tier_severity("T0"), "high");
        assert_eq!(tier_severity("T3"), "info");
    }

    #[test]
    fn add_list_alert_ack_remove() {
        let db = temp_db("crud");
        let opts = WatchOpts {
            interval_secs: 600,
            engines: vec!["github".into(), "duckduckgo".into()],
            ..Default::default()
        };
        let a = add(&db, "username:torvalds", &opts).unwrap();
        assert_eq!(a["created"], true);
        assert_eq!(a["interval_secs"], 600);
        let a2 = add(&db, "username:torvalds", &opts).unwrap();
        assert_eq!(a2["created"], false);

        let l = list(&db).unwrap();
        assert_eq!(l["count"], 1);
        assert_eq!(l["due"], 1);
        assert_eq!(l["watches"][0]["engines"][1], "duckduckgo");

        // Simulate a previously-seen hit that is now T0: run_one diff logic is
        // exercised through direct SQL + alerts listing below.
        let conn = open_watch_db(&db, true).unwrap();
        conn.execute(
            "INSERT INTO web_watch_alerts (watch_id, ts, kind, severity, url, title, tier, ack)
             VALUES (?1, ?2, 'new_hit', 'high', 'https://example.com/u', 'Example', 'T1', 0)",
            params![a["id"].as_i64().unwrap(), now_iso8601()],
        )
        .unwrap();
        drop(conn);
        let al = alerts(&db, true, 10).unwrap();
        assert_eq!(al["count"], 1);
        assert_eq!(al["alerts"][0]["selector"], "username:torvalds");
        let acked = ack(&db, None, true).unwrap();
        assert_eq!(acked["acked"], 1);
        assert_eq!(alerts(&db, true, 10).unwrap()["count"], 0);

        let rm = remove(&db, "username:torvalds").unwrap();
        assert_eq!(rm["removed"], true);
        assert_eq!(list(&db).unwrap()["count"], 0);

        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(db.with_extension("db-wal"));
        let _ = std::fs::remove_file(db.with_extension("db-shm"));
    }

    #[test]
    fn snapshots_and_content_diffs() {
        let (a, r, p) = diff_lines("alpha\nbeta\ngamma", "alpha\nbeta changed\ngamma\ndelta");
        assert_eq!(a, 2);
        assert_eq!(r, 1);
        assert!(p.iter().any(|l| l.starts_with("+delta")));
        assert!(p.iter().any(|l| l.starts_with("-beta")));

        let db = temp_db("diff");
        let opts = WatchOpts { interval_secs: 600, ..Default::default() };
        let w = add(&db, "username:neo", &opts).unwrap();
        let id = w["id"].as_i64().unwrap();
        let conn = open_watch_db(&db, true).unwrap();
        let first = record_snapshot(&conn, id, "https://example.org/u", "Profile", "contact: old@example.com\nstatus: single", "T1", "2026-01-01T00:00:00Z", "github").unwrap();
        assert!(first.is_none(), "first sight records snapshot only");
        let same = record_snapshot(&conn, id, "https://example.org/u", "Profile", "contact: old@example.com\nstatus: single", "T1", "2026-01-02T00:00:00Z", "github").unwrap();
        assert!(same.is_none(), "unchanged text makes no diff");
        let changed = record_snapshot(&conn, id, "https://example.org/u", "Profile", "contact: neo@example.org\nstatus: married\nphone: +79990000000", "T1", "2026-01-03T00:00:00Z", "github").unwrap().expect("changed");
        assert_eq!(changed["kind"], "content_changed");
        assert_eq!(changed["severity"], "high");
        assert!(changed["added_entities"].as_array().unwrap().iter().any(|x| x.as_str().unwrap().contains("neo@example.org")));
        assert!(changed["removed_entities"].as_array().unwrap().iter().any(|x| x.as_str().unwrap().contains("old@example.com")));
        drop(conn);
        let d = diffs(&db, Some("username:neo"), 10).unwrap();
        assert_eq!(d["count"], 1);
        assert_eq!(d["diffs"][0]["url"], "https://example.org/u");
        assert_eq!(d["diffs"][0]["selector"], "username:neo");
        assert_eq!(alerts(&db, true, 10).unwrap()["alerts"][0]["kind"], "content_changed");
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(db.with_extension("db-wal"));
        let _ = std::fs::remove_file(db.with_extension("db-shm"));
    }
}
