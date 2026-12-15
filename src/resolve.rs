//! Identity resolution: turn loose leak rows into a person-graph, weighted
//! clusters and a timeline. No magic — just shared-identifier linking with
//! explicit provenance and a confidence score you can argue with.

use anyhow::Result;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::models::{Kind, Record};
use crate::store::Store;

#[derive(Debug, Clone, Serialize)]
pub struct Node {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub kind: String,
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Cluster {
    pub key: String,
    pub identifiers: Vec<String>,
    pub sources: Vec<String>,
    pub records: usize,
    pub score: f64,
    pub confidence: String,
}

pub struct Resolution {
    pub selector: String,
    pub records: Vec<Record>,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub clusters: Vec<Cluster>,
    pub timeline: Vec<Value>,
}

/// Pull every record that can plausibly belong to the selector, then grow the
/// set through shared identifiers (username -> email -> phone -> ...).
pub fn resolve(store: &Store, selector: &str, hops: usize) -> Result<Resolution> {
    let (kind, value) = Kind::parse(selector);
    let mut records: Vec<Record> = if kind == Kind::Unknown {
        store.search(selector, 500)?
    } else {
        store.lookup(kind.column().unwrap_or("raw"), value)?
    };

    let mut known: BTreeSet<(String, String)> = BTreeSet::new();
    for r in &records {
        for id in identifiers(r) {
            known.insert(id);
        }
    }

    // Expand by hops: every identifier we discovered is itself a query.
    for _ in 0..hops.max(1).min(3) {
        let mut fresh: Vec<Record> = Vec::new();
        for (kind_name, val) in &known {
            let col = match kind_name.as_str() {
                "email" => "email",
                "phone" => "phone",
                "username" => "username",
                "hash" => "password_hash",
                _ => continue,
            };
            for r in store.lookup(col, val)? {
                if !records.iter().any(|x| same_row(x, &r)) {
                    fresh.push(r);
                }
            }
        }
        if fresh.is_empty() {
            break;
        }
        for r in fresh {
            for id in identifiers(&r) {
                known.insert(id);
            }
            records.push(r);
        }
    }

    let graph = build_graph(selector, &records);
    let clusters = cluster(&records);
    let timeline = timeline(&records);

    Ok(Resolution {
        selector: selector.to_string(),
        records,
        nodes: graph.0,
        edges: graph.1,
        clusters,
        timeline,
    })
}

fn same_row(a: &Record, b: &Record) -> bool {
    a.source == b.source && a.line_no == b.line_no
}

fn identifiers(r: &Record) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(v) = &r.email {
        out.push(("email".into(), v.clone()));
    }
    if let Some(v) = &r.phone {
        out.push(("phone".into(), v.clone()));
    }
    if let Some(v) = &r.username {
        out.push(("username".into(), v.clone()));
    }
    if let Some(v) = &r.password_hash {
        out.push(("hash".into(), v.clone()));
    }
    out
}

fn build_graph(selector: &str, records: &[Record]) -> (Vec<Node>, Vec<Edge>) {
    let mut nodes: BTreeMap<String, Node> = BTreeMap::new();
    let mut edges: Vec<Edge> = Vec::new();
    let mut seen_edges: BTreeSet<(String, String, String)> = BTreeSet::new();

    let root = "sel:root".to_string();
    nodes.insert(
        root.clone(),
        Node {
            id: root.clone(),
            kind: "selector".into(),
            label: selector.to_string(),
            weight: 1.0,
        },
    );

    for r in records {
        let rec_id = format!(
            "rec:{}:{}",
            r.source.as_deref().unwrap_or("?"),
            r.line_no
        );
        if nodes.contains_key(&rec_id) {
            continue;
        }
        nodes.insert(
            rec_id.clone(),
            Node {
                id: rec_id.clone(),
                kind: "record".into(),
                label: format!("{}:{}", r.source.as_deref().unwrap_or("?"), r.line_no),
                weight: 0.4,
            },
        );
        push_edge(&mut edges, &mut seen_edges, &root, &rec_id, "match", 1.0);

        for (kind_name, val) in identifiers(r) {
            let id = format!("id:{kind_name}:{val}");
            nodes.entry(id.clone()).or_insert_with(|| Node {
                id: id.clone(),
                kind: kind_name.clone(),
                label: val.clone(),
                weight: 0.8,
            });
            push_edge(&mut edges, &mut seen_edges, &rec_id, &id, "has", 0.9);
        }

        if let Some(name) = &r.name {
            let id = format!("name:{}", name.to_lowercase());
            nodes.entry(id.clone()).or_insert_with(|| Node {
                id: id.clone(),
                kind: "name".into(),
                label: name.clone(),
                weight: 0.6,
            });
            push_edge(&mut edges, &mut seen_edges, &rec_id, &id, "named", 0.6);
        }

        if let Some(src) = &r.source {
            let id = format!("src:{src}");
            nodes.entry(id.clone()).or_insert_with(|| Node {
                id: id.clone(),
                kind: "source".into(),
                label: src.clone(),
                weight: 0.5,
            });
            push_edge(&mut edges, &mut seen_edges, &rec_id, &id, "from", 0.4);
        }
    }

    (nodes.into_values().collect(), edges)
}

fn push_edge(
    edges: &mut Vec<Edge>,
    seen: &mut BTreeSet<(String, String, String)>,
    from: &str,
    to: &str,
    kind: &str,
    weight: f64,
) {
    if !seen.insert((from.to_string(), to.to_string(), kind.to_string())) {
        return;
    }
    edges.push(Edge {
        from: from.to_string(),
        to: to.to_string(),
        kind: kind.to_string(),
        weight,
    });
}

/// Connected components over shared identifiers.
fn cluster(records: &[Record]) -> Vec<Cluster> {
    let mut by_id: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (i, r) in records.iter().enumerate() {
        for id in identifiers(r) {
            by_id.entry(id).or_default().push(i);
        }
    }

    let mut parent: Vec<usize> = (0..records.len()).collect();
    fn find(p: &mut Vec<usize>, i: usize) -> usize {
        let mut i = i;
        while p[i] != i {
            p[i] = p[p[i]];
            i = p[i];
        }
        i
    }
    for idxs in by_id.values() {
        for w in idxs.windows(2) {
            let a = find(&mut parent, w[0]);
            let b = find(&mut parent, w[1]);
            if a != b {
                parent[a] = b;
            }
        }
    }

    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..records.len() {
        let root = find(&mut parent, i);
        groups.entry(root).or_default().push(i);
    }

    let mut out = Vec::new();
    for (_, idxs) in groups {
        let mut ids: BTreeSet<String> = BTreeSet::new();
        let mut sources: BTreeSet<String> = BTreeSet::new();
        for &i in &idxs {
            let r = &records[i];
            for (k, v) in identifiers(r) {
                ids.insert(format!("{k}:{v}"));
            }
            if let Some(s) = &r.source {
                sources.insert(s.clone());
            }
        }
        let count = idxs.len();
        let src_count = sources.len();
        let id_count = ids.len();
        let score = {
            let base = (0.10 * count as f64 + 0.10 * id_count as f64).min(1.0);
            let source_factor = match src_count {
                0 => 0.0,
                1 => 0.45,
                2 => 0.7,
                _ => 0.9,
            };
            (base * source_factor).min(0.95)
        };
        let confidence = match src_count {
            0 | 1 => "C3",
            2 => "B2",
            _ => "A1",
        };
        let first = idxs[0];
        let key = records[first]
            .username
            .clone()
            .or_else(|| records[first].email.clone())
            .unwrap_or_else(|| format!("cluster:{first}"));
        out.push(Cluster {
            key,
            identifiers: ids.into_iter().collect(),
            sources: sources.into_iter().collect(),
            records: count,
            score: (score * 100.0).round() / 100.0,
            confidence: confidence.to_string(),
        });
    }
    out.sort_by(|a, b| b.records.cmp(&a.records));
    out
}

fn timeline(records: &[Record]) -> Vec<Value> {
    let mut ordered = records.to_vec();
    ordered.sort_by(|a, b| {
        a.source
            .cmp(&b.source)
            .then(a.line_no.cmp(&b.line_no))
    });
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for (order, r) in ordered.iter().enumerate().take(200) {
        let key = format!("{}:{}", r.source.as_deref().unwrap_or("?"), r.line_no);
        if !seen.insert(key) {
            continue;
        }
        out.push(json!({
            "order": order + 1,
            "source": r.source.clone().unwrap_or_default(),
            "line": r.line_no,
            "summary": crate::models::summarize(r),
            "identifiers": identifiers(r).into_iter().map(|(k, v)| format!("{k}:{v}")).collect::<Vec<_>>(),
        }));
    }
    out
}

pub fn as_json(res: &Resolution) -> Value {
    json!({
        "selector": res.selector,
        "records": res.records.len(),
        "clusters": res.clusters,
        "graph": {
            "nodes": res.nodes,
            "edges": res.edges,
        },
        "timeline": res.timeline,
    })
}
