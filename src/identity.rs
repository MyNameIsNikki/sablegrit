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

/// Auto-suggest merge candidates: identifier pairs that co-occur on the same
/// local record and have no stored analyst decision yet.
pub fn suggest(res: &crate::resolve::Resolution, web_db: Option<&Path>, limit: usize) -> Value {
    use std::collections::{BTreeMap, HashMap, HashSet};
    let mut by_id: HashMap<&str, &crate::resolve::Node> = HashMap::new();
    for n in &res.nodes {
        by_id.insert(n.id.as_str(), n);
    }
    let is_ident = |n: &crate::resolve::Node| {
        !matches!(n.kind.as_str(), "record" | "selector" | "source")
    };
    // record id -> identifiers linked to it
    let mut rec_idents: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut direct_pairs: Vec<(String, String)> = Vec::new();
    for e in &res.edges {
        let a = by_id.get(e.from.as_str()).copied();
        let b = by_id.get(e.to.as_str()).copied();
        if let (Some(x), Some(y)) = (a, b) {
            if x.kind == "record" && is_ident(y) && e.kind == "has" {
                rec_idents.entry(x.id.clone()).or_default().push(y.id.clone());
            } else if y.kind == "record" && is_ident(x) && e.kind == "has" {
                rec_idents.entry(y.id.clone()).or_default().push(x.id.clone());
            } else if is_ident(x) && is_ident(y) {
                direct_pairs.push((x.id.clone(), y.id.clone()));
            }
        }
    }
    let mut decided: HashSet<(String, String)> = HashSet::new();
    if let Some(db) = web_db {
        if let Ok(v) = list(db, None) {
            for d in v["decisions"].as_array().into_iter().flatten() {
                let s = d["subject"].as_str().unwrap_or("").to_lowercase();
                let t = d["target"].as_str().unwrap_or("").to_lowercase();
                decided.insert((s.clone(), t.clone()));
                decided.insert((t, s));
            }
        }
    }
    let mut counts: BTreeMap<(String, String), (usize, Vec<String>)> = BTreeMap::new();
    for (rec, mut ids) in rec_idents {
        ids.sort();
        ids.dedup();
        for i in 0..ids.len() {
            for j in (i + 1)..ids.len() {
                let (a, b) = (ids[i].clone(), ids[j].clone());
                let key = if a <= b { (a, b) } else { (b, a) };
                let ent = counts.entry(key).or_insert_with(|| (0, Vec::new()));
                ent.0 += 1;
                if ent.1.len() < 5 {
                    ent.1.push(rec.clone());
                }
            }
        }
    }
    for (a, b) in direct_pairs {
        let key = if a <= b { (a, b) } else { (b, a) };
        let ent = counts.entry(key).or_insert_with(|| (0, Vec::new()));
        ent.0 += 1;
    }
    let key_of = |id: &str| -> String {
        match by_id.get(id) {
            Some(n) => format!("{}:{}", n.kind, n.label).to_lowercase(),
            None => id.strip_prefix("id:").unwrap_or(id).to_lowercase(),
        }
    };
    let mut cands: Vec<Value> = Vec::new();
    for ((a, b), (count, recs)) in counts {
        let ka = key_of(&a);
        let kb = key_of(&b);
        if decided.contains(&(ka.clone(), kb.clone())) || decided.contains(&(kb.clone(), ka.clone())) {
            continue;
        }
        let (Some(na), Some(nb)) = (by_id.get(a.as_str()), by_id.get(b.as_str())) else { continue };
        let score = (0.45 + 0.1 * (count.min(5) as f64)).min(0.95);
        cands.push(json!({
            "a": {"key": ka, "id": na.id, "kind": na.kind, "label": na.label},
            "b": {"key": kb, "id": nb.id, "kind": nb.kind, "label": nb.label},
            "shared_records": count,
            "records": recs,
            "score": (score * 100.0).round() / 100.0,
            "reasons": [format!("co-occur in {count} local record(s)")],
            "suggested": "confirm",
        }));
    }
    cands.sort_by(|x, y| {
        let sx = x["score"].as_f64().unwrap_or(0.0);
        let sy = y["score"].as_f64().unwrap_or(0.0);
        sy.partial_cmp(&sx).unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| x["a"]["key"].as_str().unwrap_or("").cmp(y["a"]["key"].as_str().unwrap_or("")))
    });
    let total = cands.len();
    cands.truncate(limit.max(1));
    json!({
        "selector": res.selector,
        "count": cands.len(),
        "total": total,
        "candidates": cands,
        "notice": "co-occurrence is a hint, not proof: confirm or reject each candidate with `identity set`",
    })
}

fn resolve_node<'a>(res: &'a crate::resolve::Resolution, key: &str) -> Option<&'a crate::resolve::Node> {
    let k = key.trim().to_lowercase();
    let stripped = k.strip_prefix("id:").unwrap_or(&k);
    res.nodes.iter().find(|n| {
        let id = n.id.to_lowercase();
        let id_s = id.strip_prefix("id:").unwrap_or(&id);
        id == k
            || id_s == stripped
            || format!("{}:{}", n.kind, n.label).to_lowercase() == stripped
            || n.label.to_lowercase() == stripped
    })
}

/// Shortest path between two selectors in the resolved local graph (undirected BFS).
pub fn shortest_path(res: &crate::resolve::Resolution, from: &str, to: &str, max_hops: usize) -> Value {
    use std::collections::{HashMap, VecDeque};
    let Some(src) = resolve_node(res, from) else {
        return json!({"found": false, "error": format!("start node `{from}` not found"), "from": from, "to": to});
    };
    let Some(dst) = resolve_node(res, to) else {
        return json!({"found": false, "error": format!("target node `{to}` not found"), "from": from, "to": to});
    };
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for e in &res.edges {
        adj.entry(e.from.as_str()).or_default().push(e.to.as_str());
        adj.entry(e.to.as_str()).or_default().push(e.from.as_str());
    }
    let max_hops = max_hops.clamp(1, 8);
    let mut prev: HashMap<&str, &str> = HashMap::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut q: VecDeque<(&str, usize)> = VecDeque::new();
    q.push_back((src.id.as_str(), 0));
    seen.insert(src.id.as_str());
    let mut found = false;
    while let Some((u, d)) = q.pop_front() {
        if u == dst.id {
            found = true;
            break;
        }
        if d >= max_hops {
            continue;
        }
        if let Some(ns) = adj.get(u) {
            for &w in ns {
                if seen.insert(w) {
                    prev.insert(w, u);
                    q.push_back((w, d + 1));
                }
            }
        }
    }
    if !found {
        return json!({"found": false, "from": src.id, "to": dst.id, "max_hops": max_hops, "selector": res.selector});
    }
    let mut chain = vec![dst.id.as_str()];
    let mut cur = dst.id.as_str();
    while let Some(&p) = prev.get(cur) {
        chain.push(p);
        cur = p;
    }
    chain.reverse();
    let node_by_id: HashMap<&str, &crate::resolve::Node> = res.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let nodes: Vec<Value> = chain
        .iter()
        .filter_map(|id| node_by_id.get(id))
        .map(|n| json!({"id": n.id, "kind": n.kind, "label": n.label}))
        .collect();
    let mut edges: Vec<Value> = Vec::new();
    for w in chain.windows(2) {
        if let Some(e) = res.edges.iter().find(|e| {
            (e.from == w[0] && e.to == w[1]) || (e.from == w[1] && e.to == w[0])
        }) {
            edges.push(json!({"from": e.from, "to": e.to, "kind": e.kind, "weight": e.weight}));
        }
    }
    json!({
        "found": true,
        "selector": res.selector,
        "from": src.id,
        "to": dst.id,
        "hops": chain.len().saturating_sub(1),
        "nodes": nodes,
        "edges": edges,
    })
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


#[cfg(test)]
mod wave25_tests {
    use super::*;
    use crate::resolve::{Edge, Node, Resolution};

    fn node(id: &str, kind: &str, label: &str) -> Node {
        Node { id: id.into(), kind: kind.into(), label: label.into(), weight: 1.0 }
    }
    fn edge(a: &str, b: &str, kind: &str) -> Edge {
        Edge { from: a.into(), to: b.into(), kind: kind.into(), weight: 1.0 }
    }
    fn sample() -> Resolution {
        Resolution {
            selector: "username:neo".into(),
            records: Vec::new(),
            nodes: vec![
                node("id:username:neo", "username", "neo"),
                node("id:email:neo@example.com", "email", "neo@example.com"),
                node("id:phone:+79990000000", "phone", "+79990000000"),
                node("rec:demo:1", "record", "demo:1"),
                node("rec:demo:2", "record", "demo:2"),
                node("src:demo", "source", "demo"),
            ],
            edges: vec![
                edge("rec:demo:1", "id:username:neo", "has"),
                edge("rec:demo:1", "id:email:neo@example.com", "has"),
                edge("rec:demo:2", "id:email:neo@example.com", "has"),
                edge("rec:demo:2", "id:phone:+79990000000", "has"),
            ],
            clusters: Vec::new(),
            timeline: Vec::new(),
        }
    }

    #[test]
    fn suggest_and_shortest_path() {
        let res = sample();
        let s = suggest(&res, None, 10);
        assert_eq!(s["total"], 2);
        let top = &s["candidates"][0];
        assert!(s["candidates"].as_array().unwrap().iter().any(|c| {
            (c["a"]["key"] == "email:neo@example.com" && c["b"]["key"] == "username:neo")
                || (c["b"]["key"] == "email:neo@example.com" && c["a"]["key"] == "username:neo")
        }));
        assert!(top["score"].as_f64().unwrap() >= 0.5);
        let p = shortest_path(&res, "username:neo", "phone:+79990000000", 4);
        assert_eq!(p["found"], true);
        assert_eq!(p["hops"], 4, "username -> rec1 -> email -> rec2 -> phone");
        let p2 = shortest_path(&res, "username:neo", "phone:+79990000000", 2);
        assert_eq!(p2["found"], false);
        assert_eq!(shortest_path(&res, "nope", "neo", 2)["found"], false);
    }
}
