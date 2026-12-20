//! Case Story Engine: merged timeline, case comparison, periodic digest and
//! workspace diagnostics. Read-only over local SQLite databases and case dirs.

use crate::casefile;
use crate::cross;
use crate::report::now_iso8601;
use crate::store::Store;
use crate::webindex;
use crate::webwatch;
use anyhow::{bail, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn has_table(conn: &Connection, name: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
        params![name],
        |_| Ok(()),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

fn iso_from_secs(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn chain_events(dir: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(dir.join("chain.jsonl")).unwrap_or_default();
    let mut out = Vec::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let action = v["action"].as_str().unwrap_or("event");
        let title = match action {
            "note" => v["note"].as_str().unwrap_or("note").to_string(),
            "add" => v["path"].as_str().unwrap_or("file").to_string(),
            "init" => format!("case {} initialized ({})", v["case"].as_str().unwrap_or(""), v["basis"].as_str().unwrap_or("")),
            other => other.to_string(),
        };
        out.push(json!({
            "ts": v["ts"].as_str().unwrap_or(""),
            "kind": format!("custody_{action}"),
            "title": title,
            "ref": v["sha256"].as_str().unwrap_or(""),
            "sha256": v["sha256"],
            "actor": v["actor"],
            "hash": v["hash"],
        }));
    }
    out
}

/// Unified chronological timeline for a case or selector.
/// Merges local evidence items, custody-chain events, web/cross timeline and
/// watch content diffs. No network access.
pub fn timeline(store: Option<&Store>, web_db: &Path, target: &str, limit: usize) -> Result<Value> {
    let target = target.trim();
    if target.is_empty() {
        bail!("case name or selector required");
    }
    let lim = limit.clamp(1, 2000);
    let mut events: Vec<Value> = Vec::new();
    let mut subject: Option<String> = None;
    let mut case_name: Option<String> = None;

    if let Ok(c) = casefile::show(web_db, target) {
        case_name = c["name"].as_str().map(|s| s.to_string());
        let subj = c["subject"].as_str().unwrap_or("").trim().to_string();
        if !subj.is_empty() {
            subject = Some(subj);
        }
        if let Some(arr) = c["items"].as_array() {
            for it in arr {
                events.push(json!({
                    "ts": it["added"],
                    "kind": format!("item_{}", it["kind"].as_str().unwrap_or("item")),
                    "title": it["title"].as_str().filter(|s| !s.is_empty()).or(it["ref"].as_str()).unwrap_or(""),
                    "ref": it["ref"],
                    "url": it["url"],
                    "sha256": it["sha256"],
                    "note": it["note"],
                    "source": "case",
                }));
            }
        }
        if let Some(dir) = c["dir"].as_str() {
            events.extend(chain_events(Path::new(dir)));
        }
    } else {
        subject = Some(target.to_string());
    }

    if let Some(sel) = subject.clone() {
        if let Some(st) = store {
            if let Ok(cr) = cross::cross(st, web_db, &sel, 200) {
                if let Some(arr) = cr["timeline"].as_array() {
                    for e in arr {
                        let mut x = e.clone();
                        let d = e["date"].as_str().unwrap_or("");
                        x["ts"] = json!(if d == "unknown" || d == "local" { "" } else { d });
                        x["title"] = json!(e["title"].as_str().filter(|s| !s.is_empty()).unwrap_or_else(|| e["value"].as_str().unwrap_or("")));
                        x["source"] = json!("cross");
                        events.push(x);
                    }
                }
            }
        }
        let watch_target = if case_name.is_some() { Some(sel.as_str()) } else { Some(target) };
        if let Ok(d) = webwatch::diffs(web_db, watch_target, 200) {
            if let Some(arr) = d["diffs"].as_array() {
                for df in arr {
                    events.push(json!({
                        "ts": df["ts"],
                        "kind": "watch_diff",
                        "title": format!(
                            "{} (+{} / -{} lines)",
                            df["title"].as_str().filter(|s| !s.is_empty()).or(df["url"].as_str()).unwrap_or("content changed"),
                            df["added_lines"].as_i64().unwrap_or(0),
                            df["removed_lines"].as_i64().unwrap_or(0)
                        ),
                        "url": df["url"],
                        "ref": df["sha"],
                        "selector": df["selector"],
                        "source": "webwatch",
                    }));
                }
            }
        }
    }

    events.sort_by(|a, b| {
        a["ts"].as_str().unwrap_or("").cmp(b["ts"].as_str().unwrap_or(""))
    });
    let total = events.len();
    if events.len() > lim {
        let skip = events.len() - lim;
        events.drain(0..skip);
    }
    Ok(json!({
        "target": target,
        "case": case_name,
        "subject": subject,
        "count": events.len(),
        "total": total,
        "events": events,
        "note": "merged local timeline (case items, custody chain, cross web timeline, watch diffs); timestamps are UTC where known",
    }))
}

/// Compare two cases: added / removed / changed items by `(kind, ref)`.
pub fn compare(web_db: &Path, a: &str, b: &str) -> Result<Value> {
    let ca = casefile::show(web_db, a)?;
    let cb = casefile::show(web_db, b)?;
    let map = |c: &Value| -> BTreeMap<String, Value> {
        let mut m = BTreeMap::new();
        for it in c["items"].as_array().into_iter().flatten() {
            let key = format!(
                "{}:{}",
                it["kind"].as_str().unwrap_or("item"),
                it["ref"].as_str().unwrap_or("")
            );
            m.insert(key, it.clone());
        }
        m
    };
    let ma = map(&ca);
    let mb = map(&cb);
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    for (k, v) in &mb {
        match ma.get(k) {
            None => added.push(json!({"key": k, "item": v})),
            Some(prev) => {
                if prev["sha256"] != v["sha256"] || prev["title"] != v["title"] || prev["note"] != v["note"] {
                    changed.push(json!({"key": k, "before": prev, "after": v}));
                }
            }
        }
    }
    for (k, v) in &ma {
        if !mb.contains_key(k) {
            removed.push(json!({"key": k, "item": v}));
        }
    }
    Ok(json!({
        "a": {"name": ca["name"], "subject": ca["subject"], "items": ca["item_count"], "custody_ok": ca["custody"]["ok"]},
        "b": {"name": cb["name"], "subject": cb["subject"], "items": cb["item_count"], "custody_ok": cb["custody"]["ok"]},
        "common": ma.keys().filter(|k| mb.contains_key(*k)).count(),
        "added": added,
        "removed": removed,
        "changed": changed,
        "summary": {
            "added": added.len(), "removed": removed.len(), "changed": changed.len(),
            "common": ma.keys().filter(|k| mb.contains_key(*k)).count(),
        },
    }))
}

/// Periodic digest: unacknowledged alerts, Watch 2.0 diffs and case activity
/// within the last `hours`.
pub fn digest(web_db: &Path, hours: u32, limit: usize) -> Result<Value> {
    let lim = limit.clamp(1, 500) as i64;
    let h = hours.clamp(1, 24 * 30) as i64;
    let cutoff = iso_from_secs(now_secs() - h * 3600);
    let conn = webindex::open(web_db)?;
    let mut alerts: Vec<Value> = Vec::new();
    if has_table(&conn, "web_watch_alerts") {
        let mut st = conn.prepare(
            "SELECT a.id, w.selector, a.ts, a.kind, a.severity, COALESCE(a.url,''), COALESCE(a.title,''), COALESCE(a.tier,'')
             FROM web_watch_alerts a LEFT JOIN web_watches w ON w.id = a.watch_id
             WHERE a.ack = 0 AND a.ts >= ?1 ORDER BY a.ts DESC LIMIT ?2",
        )?;
        let rows = st.query_map(params![cutoff, lim], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "selector": r.get::<_, Option<String>>(1)?,
                "ts": r.get::<_, String>(2)?,
                "kind": r.get::<_, String>(3)?,
                "severity": r.get::<_, String>(4)?,
                "url": r.get::<_, String>(5)?,
                "title": r.get::<_, String>(6)?,
                "tier": r.get::<_, String>(7)?,
            }))
        })?;
        for r in rows {
            alerts.push(r?);
        }
    }
    let diffs: Vec<Value> = webwatch::diffs(web_db, None, lim as usize)
        .map(|v| {
            v["diffs"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|d| d["ts"].as_str().unwrap_or("") >= cutoff.as_str())
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let mut cases: Vec<Value> = Vec::new();
    if has_table(&conn, "cases") {
        let mut st = conn.prepare(
            "SELECT name, COALESCE(title,''), COALESCE(subject,''), created, COALESCE(updated,'')
             FROM cases WHERE created >= ?1 OR COALESCE(updated,'') >= ?1 ORDER BY COALESCE(updated, created) DESC LIMIT ?2",
        )?;
        let rows = st.query_map(params![cutoff, lim], |r| {
            Ok(json!({
                "name": r.get::<_, String>(0)?,
                "title": r.get::<_, String>(1)?,
                "subject": r.get::<_, String>(2)?,
                "created": r.get::<_, String>(3)?,
                "updated": r.get::<_, String>(4)?,
            }))
        })?;
        for r in rows {
            cases.push(r?);
        }
    }
    let high = alerts.iter().filter(|a| a["severity"] == "high").count();
    Ok(json!({
        "generated": now_iso8601(),
        "hours": h,
        "since": cutoff,
        "counts": {"alerts": alerts.len(), "high": high, "diffs": diffs.len(), "cases": cases.len()},
        "alerts": alerts,
        "diffs": diffs,
        "cases": cases,
    }))
}

/// Compact Markdown digest for channels or reports.
pub fn digest_md(d: &Value) -> String {
    let c = &d["counts"];
    let mut s = format!(
        "# Sablegrit digest — {}h\n\n_{} → {}_\n\n**alerts:** {} (high {}) · **diffs:** {} · **cases:** {}\n\n",
        d["hours"], d["since"], d["generated"], c["alerts"], c["high"], c["diffs"], c["cases"]
    );
    if let Some(al) = d["alerts"].as_array().filter(|a| !a.is_empty()) {
        s.push_str("## Alerts\n");
        for a in al {
            s.push_str(&format!(
                "- **{}** [{}] `{}` — {} ({})\n",
                a["severity"].as_str().unwrap_or("info"),
                a["kind"].as_str().unwrap_or(""),
                a["selector"].as_str().unwrap_or(""),
                a["title"].as_str().filter(|x| !x.is_empty()).or(a["url"].as_str()).unwrap_or(""),
                a["ts"].as_str().unwrap_or("")
            ));
        }
        s.push('\n');
    }
    if let Some(df) = d["diffs"].as_array().filter(|a| !a.is_empty()) {
        s.push_str("## Content diffs\n");
        for x in df {
            s.push_str(&format!(
                "- `{}` {} — +{} / -{} ({} lines)\n",
                x["selector"].as_str().unwrap_or(""),
                x["url"].as_str().unwrap_or(""),
                x["added_lines"].as_i64().unwrap_or(0),
                x["removed_lines"].as_i64().unwrap_or(0),
                x["added_lines"].as_i64().unwrap_or(0) + x["removed_lines"].as_i64().unwrap_or(0)
            ));
        }
        s.push('\n');
    }
    if let Some(cs) = d["cases"].as_array().filter(|a| !a.is_empty()) {
        s.push_str("## Cases\n");
        for x in cs {
            s.push_str(&format!(
                "- `{}` {} — {}\n",
                x["name"].as_str().unwrap_or(""),
                x["title"].as_str().unwrap_or(""),
                x["updated"].as_str().filter(|t| !t.is_empty()).or(x["created"].as_str()).unwrap_or("")
            ));
        }
    }
    s
}

/// Workspace health check: local index, FTS integrity, web.db, custody chains.
pub fn doctor(store: &Store, web_db: &Path) -> Result<Value> {
    use rusqlite::Connection;
    let mut out = json!({"ok": true, "checks": []});
    let mut checks: Vec<Value> = Vec::new();
    let mut ok_all = true;
    let push = |name: &str, ok: bool, detail: Value, checks: &mut Vec<Value>, ok_all: &mut bool| {
        if !ok {
            *ok_all = false;
        }
        checks.push(json!({"check": name, "ok": ok, "detail": detail}));
    };
    let conn = store.conn();
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap_or_else(|e| format!("error: {e}"));
    push("local.integrity", integrity == "ok", json!(integrity), &mut checks, &mut ok_all);
    let records: i64 = conn.query_row("SELECT COUNT(*) FROM records", [], |r| r.get(0)).unwrap_or(0);
    push("local.records", true, json!({"records": records}), &mut checks, &mut ok_all);
    let has_fts: bool = has_table(conn, "records_fts");
    if has_fts {
        let fts: std::result::Result<usize, _> = conn.execute(
            "INSERT INTO records_fts(records_fts) VALUES('integrity-check')",
            [],
        );
        let fts_ok = fts.is_ok();
        push("local.fts", fts_ok, json!(fts.map(|_| "ok".to_string()).unwrap_or_else(|e| format!("error: {e}"))), &mut checks, &mut ok_all);
    } else {
        push("local.fts", true, json!("no records_fts table"), &mut checks, &mut ok_all);
    }
    if web_db.exists() {
        match webindex::stats(web_db) {
            Ok(st) => push("web.db", true, st, &mut checks, &mut ok_all),
            Err(e) => push("web.db", false, json!(format!("{e:#}")), &mut checks, &mut ok_all),
        }
        let w = Connection::open(web_db)?;
        let wi: String = w.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap_or_else(|e| format!("error: {e}"));
        push("web.db.integrity", wi == "ok", json!(wi), &mut checks, &mut ok_all);
        if has_table(&w, "cases") {
            let mut st = w.prepare("SELECT name, dir FROM cases ORDER BY id")?;
            let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for r in rows {
                let (name, dir) = r?;
                match crate::evidence::verify(Path::new(&dir)) {
                    Ok(v) => push(&format!("case.{name}"), v["ok"].as_bool().unwrap_or(false), json!({"entries": v["entries"], "files": v["files"], "issues": v["issues"]}), &mut checks, &mut ok_all),
                    Err(e) => push(&format!("case.{name}"), false, json!(format!("{e:#}")), &mut checks, &mut ok_all),
                }
            }
        }
    } else {
        push("web.db", true, json!("not created yet"), &mut checks, &mut ok_all);
    }
    out["ok"] = json!(ok_all);
    out["db"] = json!(store.path().display().to_string());
    out["web_db"] = json!(web_db.display().to_string());
    out["checks"] = json!(checks);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Record;

    #[test]
    fn timeline_digest_compare_offline() {
        let dir = std::env::temp_dir().join(format!("sablegrit-story-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let web_db = dir.join("web.db");
        let store = {
            let mut s = Store::open(&dir.join("local.db")).unwrap();
            let rec = Record {
                email: Some("neo@example.com".into()),
                username: Some("neo".into()),
                name: Some("Neo".into()),
                source: Some("demo".into()),
                raw: "neo@example.com,neo,Neo".into(),
                ..Default::default()
            };
            s.insert_many(vec![rec].into_iter()).unwrap();
            s
        };
        webindex::open(&web_db).unwrap();
        let c = casefile::new(&web_db, "alpha", Some("Alpha"), Some("username:neo"), "consent", None).unwrap();
        assert_eq!(c["name"], "alpha");
        casefile::add_note(&web_db, "alpha", "first note").unwrap();
        let b = casefile::new(&web_db, "beta", Some("Beta"), Some("username:neo"), "consent", None).unwrap();
        assert_eq!(b["name"], "beta");
        let tl = timeline(Some(&store), &web_db, "alpha", 100).unwrap();
        assert!(tl["events"].as_array().unwrap().iter().any(|e| e["kind"] == "custody_note"));
        let cmp = compare(&web_db, "alpha", "beta").unwrap();
        assert!(cmp["summary"]["common"].as_u64().is_some());
        let d = digest(&web_db, 24, 20).unwrap();
        assert!(d["counts"]["cases"].as_u64().unwrap() >= 1);
        let md = digest_md(&d);
        assert!(md.contains("alpha"));
        let doc = doctor(&store, &web_db).unwrap();
        assert!(doc["ok"].as_bool().unwrap(), "doctor: {doc}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
