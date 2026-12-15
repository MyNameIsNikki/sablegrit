//! Watchlist + alerts: keep an eye on selectors without re-reading dossiers.
//!
//! A watch stores the last seen record count and a signature of the
//! contradiction set. `watch run` re-resolves every selector locally (no
//! network) and appends an alert when the picture changed: new rows appeared,
//! rows disappeared, or the sources started disagreeing differently.

use anyhow::{Context, Result};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::report::now_iso8601;
use crate::store::Store;
use crate::{resolve, verify};

fn signature(contradictions: &Value) -> String {
    let canonical = serde_json::to_string(contradictions).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())[..16].to_string()
}

/// Add or update a watch. Returns (id, created_now).
pub fn add(store: &Store, selector: &str, note: Option<&str>) -> Result<(i64, bool)> {
    let selector = selector.trim();
    if selector.is_empty() {
        anyhow::bail!("empty selector");
    }
    let existed: Option<i64> = store
        .conn()
        .query_row("SELECT id FROM watchlist WHERE selector = ?1", params![selector], |r| r.get(0))
        .optional()?;
    store.conn().execute(
        "INSERT INTO watchlist (selector, note, created, last_records)
         VALUES (?1, ?2, ?3, -1)
         ON CONFLICT(selector) DO UPDATE SET note = COALESCE(excluded.note, watchlist.note)",
        params![selector, note, now_iso8601()],
    )?;
    let id: i64 = store.conn().query_row(
        "SELECT id FROM watchlist WHERE selector = ?1",
        params![selector],
        |r| r.get(0),
    )?;
    Ok((id, existed.is_none()))
}

pub fn remove(store: &Store, selector: &str) -> Result<bool> {
    let conn = store.conn();
    conn.execute(
        "DELETE FROM alerts WHERE watch_id IN (SELECT id FROM watchlist WHERE selector = ?1)",
        params![selector],
    )?;
    let n = conn.execute("DELETE FROM watchlist WHERE selector = ?1", params![selector])?;
    Ok(n > 0)
}

pub fn list(store: &Store) -> Result<Value> {
    let conn = store.conn();
    let mut stmt = conn.prepare(
        "SELECT w.id, w.selector, w.note, w.created, w.last_run, w.last_records,
                (SELECT COUNT(*) FROM alerts a WHERE a.watch_id = w.id AND a.seen = 0)
         FROM watchlist w ORDER BY w.id",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(json!({
            "id": r.get::<_, i64>(0)?,
            "selector": r.get::<_, String>(1)?,
            "note": r.get::<_, Option<String>>(2)?,
            "created": r.get::<_, String>(3)?,
            "last_run": r.get::<_, Option<String>>(4)?,
            "last_records": r.get::<_, i64>(5)?,
            "unread": r.get::<_, i64>(6)?,
        }))
    })?;
    let watch: Vec<Value> = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    let unread: i64 = conn.query_row(
        "SELECT COUNT(*) FROM alerts WHERE seen = 0",
        [],
        |r| r.get(0),
    )?;
    Ok(json!({ "watch": watch, "count": watch.len(), "unread": unread }))
}

/// Re-check every watch locally and append alerts for changes.
pub fn run(store: &Store) -> Result<Value> {
    let entries: Vec<(i64, String, i64, Option<String>)> = {
        let conn = store.conn();
        let mut stmt = conn.prepare(
            "SELECT id, selector, last_records, last_sig FROM watchlist ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };

    let now = now_iso8601();
    let mut checked = 0usize;
    let mut created: Vec<Value> = Vec::new();
    let mut errors: Vec<Value> = Vec::new();

    for (id, selector, last_records, last_sig) in entries {
        let (records, sources, sig) = match resolve::resolve(store, &selector, 2)
            .and_then(|res| verify::verify(store, &selector).map(|v| (res, v)))
        {
            Ok((res, ver)) => {
                let sources = ver["distinct_sources"].as_u64().unwrap_or(0);
                (res.records.len() as i64, sources, signature(&ver["contradictions"]))
            }
            Err(e) => {
                errors.push(json!({ "selector": selector, "error": format!("{e:#}") }));
                continue;
            }
        };
        checked += 1;

        let mut findings: Vec<(&str, String)> = Vec::new();
        if last_records >= 0 {
            if records > last_records {
                findings.push((
                    "info",
                    format!(
                        "новые записи: +{} (было {}, стало {}) · источников {}",
                        records - last_records,
                        last_records,
                        records,
                        sources
                    ),
                ));
            } else if records < last_records {
                findings.push((
                    "warn",
                    format!(
                        "записи исчезли: {} (было {}, стало {}) · источников {}",
                        last_records - records,
                        last_records,
                        records,
                        sources
                    ),
                ));
            }
            if last_sig.as_deref().is_some_and(|s| s != sig) {
                findings.push((
                    "high",
                    "изменился набор противоречий между источниками — проверь вручную".to_string(),
                ));
            }
        }

        for (severity, message) in &findings {
            store.conn().execute(
                "INSERT INTO alerts (watch_id, created, severity, message, seen)
                 VALUES (?1, ?2, ?3, ?4, 0)",
                params![id, now, severity, message],
            )?;
            created.push(json!({
                "selector": selector,
                "severity": severity,
                "message": message,
            }));
        }

        store.conn().execute(
            "UPDATE watchlist SET last_run = ?1, last_records = ?2, last_sig = ?3 WHERE id = ?4",
            params![now, records, sig, id],
        )?;
    }

    Ok(json!({
        "checked": checked,
        "new_alerts": created,
        "new_alert_count": created.len(),
        "errors": errors,
        "note": "local only: watch run does not touch the network",
    }))
}

pub fn alerts(store: &Store, all: bool) -> Result<Value> {
    let conn = store.conn();
    let sql = if all {
        "SELECT a.id, w.selector, a.created, a.severity, a.message, a.seen
         FROM alerts a JOIN watchlist w ON w.id = a.watch_id
         ORDER BY a.id DESC LIMIT 200"
    } else {
        "SELECT a.id, w.selector, a.created, a.severity, a.message, a.seen
         FROM alerts a JOIN watchlist w ON w.id = a.watch_id
         WHERE a.seen = 0 ORDER BY a.id DESC LIMIT 200"
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], |r| {
        Ok(json!({
            "id": r.get::<_, i64>(0)?,
            "selector": r.get::<_, String>(1)?,
            "created": r.get::<_, String>(2)?,
            "severity": r.get::<_, String>(3)?,
            "message": r.get::<_, String>(4)?,
            "seen": r.get::<_, i64>(5)? != 0,
        }))
    })?;
    let alerts: Vec<Value> = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    let unread: i64 = conn
        .query_row("SELECT COUNT(*) FROM alerts WHERE seen = 0", [], |r| r.get(0))
        .context("counting unread alerts")?;
    Ok(json!({ "alerts": alerts, "count": alerts.len(), "unread": unread }))
}

/// Mark every unread alert as seen. Returns how many were updated.
pub fn ack(store: &Store) -> Result<usize> {
    Ok(store
        .conn()
        .execute("UPDATE alerts SET seen = 1 WHERE seen = 0", [])?)
}
