//! Identity Merge 2.0: persisted analyst decisions (confirm / reject / unsure)
//! about links between two selectors, applied to graphs, cross-resolution and
//! dossiers. Decisions are local audit records in `web.db`.

use crate::report::now_iso8601;
use crate::webindex;
use anyhow::{bail, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::path::Path;

fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS identity_decisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subject TEXT NOT NULL,
            target TEXT NOT NULL,
            decision TEXT NOT NULL,
            note TEXT,
            actor TEXT NOT NULL DEFAULT 'sablegrit',
            ts TEXT NOT NULL,
            UNIQUE(subject, target)
        );
        CREATE INDEX IF NOT EXISTS idx_identity_subject ON identity_decisions(subject, target);
        "#,
    )?;
    Ok(())
}

fn open(web_db: &Path) -> Result<Connection> {
    let conn = webindex::open(web_db)?;
    init(&conn)?;
    Ok(conn)
}

fn valid_decision(d: &str) -> bool {
    matches!(d, "confirm" | "reject" | "unsure")
}

fn norm_selector(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

fn row_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?,
        "subject": r.get::<_, String>(1)?,
        "target": r.get::<_, String>(2)?,
        "decision": r.get::<_, String>(3)?,
        "note": r.get::<_, Option<String>>(4)?,
        "actor": r.get::<_, String>(5)?,
        "ts": r.get::<_, String>(6)?,
    }))
}

/// Record or update a decision for the link `(subject, target)`.
pub fn set(
    web_db: &Path,
    subject: &str,
    target: &str,
    decision: &str,
    note: Option<&str>,
    actor: Option<&str>,
) -> Result<Value> {
    let a = norm_selector(subject);
    let b = norm_selector(target);
    if a.is_empty() || b.is_empty() {
        bail!("both selectors are required");
    }
    if a == b {
        bail!("cannot decide a link between the same selector");
    }
    let d = decision.trim().to_ascii_lowercase();
    if !valid_decision(&d) {
        bail!("invalid decision `{decision}` (use confirm | reject | unsure)");
    }
    let who = actor.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("sablegrit");
    let conn = open(web_db)?;
    let ts = now_iso8601();
    conn.execute(
        "INSERT INTO identity_decisions(subject, target, decision, note, actor, ts)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(subject, target) DO UPDATE SET decision=excluded.decision, note=excluded.note, actor=excluded.actor, ts=excluded.ts",
        params![a, b, d, note.map(str::trim).filter(|s| !s.is_empty()), who, ts],
    )?;
    let id: i64 = conn.query_row(
        "SELECT id FROM identity_decisions WHERE subject=?1 AND target=?2",
        params![a, b],
        |r| r.get(0),
    )?;
    let v = conn.query_row(
        "SELECT id, subject, target, decision, note, actor, ts FROM identity_decisions WHERE id=?1",
        params![id],
        row_json,
    )?;
    Ok(json!({"saved": true, "decision": v}))
}

/// List stored decisions (optionally for one selector on either side).
pub fn list(web_db: &Path, selector: Option<&str>) -> Result<Value> {
    let conn = open(web_db)?;
    let mut out = Vec::new();
    if let Some(sel) = selector.map(norm_selector).filter(|s| !s.is_empty()) {
        let mut st = conn.prepare(
            "SELECT id, subject, target, decision, note, actor, ts FROM identity_decisions
             WHERE subject = ?1 OR target = ?1 ORDER BY ts DESC, id DESC",
        )?;
        let rows = st.query_map(params![sel], row_json)?;
        for r in rows {
            out.push(r?);
        }
    } else {
        let mut st = conn.prepare(
            "SELECT id, subject, target, decision, note, actor, ts FROM identity_decisions ORDER BY ts DESC, id DESC",
        )?;
        let rows = st.query_map([], row_json)?;
        for r in rows {
            out.push(r?);
        }
    }
    Ok(json!({"count": out.len(), "decisions": out}))
}

/// Delete one decision, all decisions for a selector, or everything.
pub fn clear(web_db: &Path, subject: Option<&str>, target: Option<&str>) -> Result<Value> {
    let conn = open(web_db)?;
    let n = match (
        subject.map(norm_selector).filter(|s| !s.is_empty()),
        target.map(norm_selector).filter(|s| !s.is_empty()),
    ) {
        (Some(a), Some(b)) => conn.execute(
            "DELETE FROM identity_decisions WHERE (subject=?1 AND target=?2) OR (subject=?2 AND target=?1)",
            params![a, b],
        )?,
        (Some(a), None) => conn.execute(
            "DELETE FROM identity_decisions WHERE subject=?1 OR target=?1",
            params![a],
        )?,
        (None, None) => conn.execute("DELETE FROM identity_decisions", [])?,
        (None, Some(_)) => bail!("subject required when target is given"),
    };
    Ok(json!({"removed": n}))
}

fn lookup(conn: &Connection, a: &str, b: &str) -> Result<Option<String>> {
    let d: Option<String> = conn
        .query_row(
            "SELECT decision FROM identity_decisions
             WHERE (subject=?1 AND target=?2) OR (subject=?2 AND target=?1)
             ORDER BY ts DESC LIMIT 1",
            params![a, b],
            |r| r.get(0),
        )
        .optional()?;
    Ok(d)
}

/// Annotate graph edges with stored decisions and drop rejected edges.
/// `graph` is the JSON from `/api/graph` (`nodes`, `edges`, ...).
pub fn apply_graph(web_db: &Path, graph: &mut Value) -> Value {
    let mut summary = json!({"confirmed": 0, "rejected": 0, "unsure": 0, "available": false});
    let Ok(conn) = open(web_db) else {
        return summary;
    };
    summary["available"] = json!(true);
    let norm = |x: &str| x.strip_prefix("id:").unwrap_or(x).to_string();
    let mut confirmed = 0usize;
    let mut rejected = 0usize;
    let mut unsure = 0usize;
    let mut kept: Vec<Value> = Vec::new();
    if let Some(edges) = graph.get_mut("edges").and_then(|e| e.as_array_mut()) {
        for mut e in edges.drain(..) {
            let from = norm(e["from"].as_str().unwrap_or(""));
            let to = norm(e["to"].as_str().unwrap_or(""));
            let d = lookup(&conn, &from, &to).ok().flatten();
            match d.as_deref() {
                Some("reject") => {
                    rejected += 1;
                    continue;
                }
                Some("confirm") => {
                    confirmed += 1;
                    e["identity"] = json!("confirm");
                }
                Some("unsure") => {
                    unsure += 1;
                    e["identity"] = json!("unsure");
                }
                _ => {}
            }
            kept.push(e);
        }
        *edges = kept;
    }
    // Map identifier decisions onto record->identifier edges of the resolved graph:
    // reject hides the rejected alias edge + isolates its node, confirm links the
    // two identifier nodes with an explicit `identity` edge.
    let decisions = list(web_db, None)
        .ok()
        .and_then(|v| v["decisions"].as_array().cloned())
        .unwrap_or_default();
    let nodes: Vec<String> = graph["nodes"]
        .as_array()
        .map(|a| a.iter().filter_map(|n| n["id"].as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    let mut extra_edges: Vec<Value> = Vec::new();
    let mut hide_nodes: Vec<String> = Vec::new();
    for d in &decisions {
        let dec = d["decision"].as_str().unwrap_or("");
        let subj = d["subject"].as_str().unwrap_or("");
        let targ = d["target"].as_str().unwrap_or("");
        let find = |key: &str| {
            nodes
                .iter()
                .find(|n| norm(n) == key)
                .cloned()
        };
        let (Some(sn), Some(tn)) = (find(subj), find(targ)) else { continue };
        match dec {
            "reject" => {
                let before = graph["edges"].as_array().map(|a| a.len()).unwrap_or(0);
                if let Some(edges) = graph["edges"].as_array_mut() {
                    let recs_with_subject: Vec<String> = edges
                        .iter()
                        .filter(|x| x["to"] == json!(sn) && x["from"].as_str().map(|f| f.starts_with("rec:")).unwrap_or(false))
                        .filter_map(|x| x["from"].as_str().map(|s| s.to_string()))
                        .collect();
                    edges.retain(|e| {
                        let f = e["from"].as_str().unwrap_or("");
                        let t = e["to"].as_str().unwrap_or("");
                        let touches_target = f == tn || t == tn;
                        if !touches_target || f == sn || t == sn {
                            return true;
                        }
                        let other = if f == tn { t } else { f };
                        if other.starts_with("rec:") && recs_with_subject.iter().any(|r| r == other) {
                            return false;
                        }
                        true
                    });
                }
                let after = graph["edges"].as_array().map(|a| a.len()).unwrap_or(0);
                if before > after {
                    rejected += before - after;
                }
                hide_nodes.push(tn.clone());
            }
            "confirm" => {
                if let Some(edges) = graph["edges"].as_array_mut() {
                    let mut linked = false;
                    let direct = edges.iter().any(|e| {
                        let f = e["from"].as_str().unwrap_or("");
                        let t = e["to"].as_str().unwrap_or("");
                        (f == sn && t == tn) || (f == tn && t == sn)
                    });
                    let recs_with_subject: Vec<String> = edges
                        .iter()
                        .filter(|x| x["to"] == json!(sn) && x["from"].as_str().map(|f| f.starts_with("rec:")).unwrap_or(false))
                        .filter_map(|x| x["from"].as_str().map(|s| s.to_string()))
                        .collect();
                    for e in edges.iter_mut() {
                        let f = e["from"].as_str().unwrap_or("");
                        let t = e["to"].as_str().unwrap_or("");
                        if (f == sn && t == tn) || (f == tn && t == sn) {
                            e["identity"] = json!("confirm");
                            linked = true;
                        } else if t == tn && f.starts_with("rec:") && recs_with_subject.iter().any(|r| r == f) {
                            e["identity"] = json!("confirm");
                            linked = true;
                        }
                    }
                    if !linked {
                        extra_edges.push(json!({"from": sn, "to": tn, "kind": "identity", "weight": 0.95, "identity": "confirm"}));
                        confirmed += 1;
                    } else if !direct {
                        confirmed += 1;
                    }
                }
            }
            "unsure" => {
                if let Some(edges) = graph["edges"].as_array_mut() {
                    for e in edges.iter_mut() {
                        let f = e["from"].as_str().unwrap_or("");
                        let t = e["to"].as_str().unwrap_or("");
                        if (f == sn && t == tn) || (f == tn && t == sn) {
                            e["identity"] = json!("unsure");
                            unsure += 1;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(edges) = graph["edges"].as_array_mut() {
        edges.extend(extra_edges);
    }
    if !hide_nodes.is_empty() {
        if let Some(edges) = graph["edges"].as_array() {
            let live: Vec<String> = hide_nodes
                .iter()
                .filter(|h| !edges.iter().any(|e| e["from"] == json!(**h) || e["to"] == json!(**h)))
                .cloned()
                .collect();
            if let Some(nodes) = graph["nodes"].as_array_mut() {
                nodes.retain(|n| !n["id"].as_str().map(|x| live.iter().any(|h| h == x)).unwrap_or(false));
            }
        }
    }
    summary["confirmed"] = json!(confirmed);
    summary["rejected"] = json!(rejected);
    summary["unsure"] = json!(unsure);
    graph["identity"] = summary.clone();
    summary
}

/// Markdown block for dossiers/reports.
pub fn decisions_md(web_db: &Path, selector: &str) -> String {
    let Ok(v) = list(web_db, Some(selector)) else {
        return String::new();
    };
    let Some(arr) = v["decisions"].as_array().filter(|a| !a.is_empty()) else {
        return String::new();
    };
    let mut s = String::from("## Решения по связям (Identity Merge)\n\n");
    for d in arr {
        s.push_str(&format!(
            "- **{}** `{}` ↔ `{}`{}\n",
            d["decision"].as_str().unwrap_or(""),
            d["subject"].as_str().unwrap_or(""),
            d["target"].as_str().unwrap_or(""),
            d["note"].as_str().filter(|n| !n.is_empty()).map(|n| format!(" — {n}")).unwrap_or_default()
        ));
    }
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisions_roundtrip_and_graph_filter() {
        let dir = std::env::temp_dir().join(format!("sablegrit-identity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let web_db = dir.join("web.db");
        let s = set(&web_db, "username:neo", "email:neo@example.com", "confirm", Some("same avatar"), Some("analyst")).unwrap();
        assert_eq!(s["decision"]["decision"], "confirm");
        set(&web_db, "username:neo", "phone:+79990000000", "reject", None, None).unwrap();
        assert!(set(&web_db, "a", "b", "maybe", None, None).is_err());
        let l = list(&web_db, Some("email:neo@example.com")).unwrap();
        assert_eq!(l["count"], 1);
        assert_eq!(list(&web_db, None).unwrap()["count"], 2);
        let mut g = json!({
            "nodes": [],
            "edges": [
                {"from": "username:neo", "to": "email:neo@example.com", "kind": "shared"},
                {"from": "username:neo", "to": "phone:+79990000000", "kind": "shared"},
                {"from": "username:neo", "to": "name:Neo", "kind": "shared"}
            ]
        });
        let sm = apply_graph(&web_db, &mut g);
        assert_eq!(sm["confirmed"], 1);
        assert_eq!(sm["rejected"], 1);
        assert_eq!(g["edges"].as_array().unwrap().len(), 2);
        assert_eq!(g["edges"][0]["identity"], "confirm");
        assert!(decisions_md(&web_db, "username:neo").contains("same avatar"));
        let c = clear(&web_db, Some("phone:+79990000000"), None).unwrap();
        assert_eq!(c["removed"], 1);
        // audit row kept in history? confirm row remains
        assert_eq!(list(&web_db, None).unwrap()["count"], 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
