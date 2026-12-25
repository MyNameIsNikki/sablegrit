//! Graph analytics over identity resolutions: connected components, weighted
//! PageRank, Brandes betweenness, label-propagation communities, modularity,
//! plus GraphML / GEXF / DOT exports for Gephi, Cytoscape, Obsidian, Neo4j.

use anyhow::Result;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::Path;

use crate::resolve::Resolution;

#[derive(Debug, Clone, serde::Serialize)]
pub struct Component {
    pub id: usize,
    pub size: usize,
    pub nodes: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Community {
    pub id: usize,
    pub size: usize,
    pub nodes: Vec<String>,
    pub top_kinds: Vec<(String, usize)>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Analysis {
    pub nodes: usize,
    pub edges: usize,
    pub density: f64,
    pub components: Vec<Component>,
    pub communities: Vec<Community>,
    pub modularity: f64,
    pub pagerank: Vec<(String, f64)>,
    pub betweenness: Vec<(String, f64)>,
    pub degree: Vec<(String, usize)>,
    pub top_hubs: Vec<String>,
}

struct G {
    n: usize,
    labels: Vec<String>,
    kinds: Vec<String>,
    adj: Vec<Vec<(usize, f64)>>,
    und: Vec<Vec<(usize, f64)>>,
    wsum: f64,
}

fn build(res: &Resolution) -> G {
    let n = res.nodes.len();
    let idx: HashMap<&str, usize> = res
        .nodes
        .iter()
        .enumerate()
        .map(|(i, nd)| (nd.id.as_str(), i))
        .collect();
    let mut adj = vec![Vec::new(); n];
    let mut und = vec![Vec::new(); n];
    let mut wsum = 0.0;
    for e in &res.edges {
        let (Some(&a), Some(&b)) = (idx.get(e.from.as_str()), idx.get(e.to.as_str())) else {
            continue;
        };
        let w = if e.weight > 0.0 { e.weight } else { 1.0 };
        adj[a].push((b, w));
        und[a].push((b, w));
        if a != b {
            und[b].push((a, w));
        }
        wsum += w;
    }
    G {
        n,
        labels: res.nodes.iter().map(|x| x.label.clone()).collect(),
        kinds: res.nodes.iter().map(|x| x.kind.clone()).collect(),
        adj,
        und,
        wsum,
    }
}

fn pagerank(g: &G) -> Vec<f64> {
    let n = g.n;
    if n == 0 {
        return Vec::new();
    }
    let d = 0.85f64;
    let mut pr = vec![1.0 / n as f64; n];
    let out_sum: Vec<f64> = g.adj.iter().map(|e| e.iter().map(|x| x.1).sum()).collect();
    for _ in 0..40 {
        let mut next = vec![(1.0 - d) / n as f64; n];
        let mut dangling = 0.0;
        for i in 0..n {
            if out_sum[i] <= 0.0 {
                dangling += pr[i];
                continue;
            }
            for &(j, w) in &g.adj[i] {
                next[j] += d * pr[i] * (w / out_sum[i]);
            }
        }
        if dangling > 0.0 {
            for v in next.iter_mut() {
                *v += d * dangling / n as f64;
            }
        }
        pr = next;
    }
    pr
}

fn components(g: &G) -> Vec<Vec<usize>> {
    let mut seen = vec![false; g.n];
    let mut out = Vec::new();
    for s in 0..g.n {
        if seen[s] {
            continue;
        }
        let mut q = VecDeque::new();
        q.push_back(s);
        seen[s] = true;
        let mut comp = Vec::new();
        while let Some(u) = q.pop_front() {
            comp.push(u);
            for &(v, _) in &g.und[u] {
                if !seen[v] {
                    seen[v] = true;
                    q.push_back(v);
                }
            }
        }
        comp.sort_unstable();
        out.push(comp);
    }
    out
}

/// Brandes betweenness centrality on the undirected graph.
fn betweenness(g: &G) -> Vec<f64> {
    let n = g.n;
    let mut cb = vec![0.0f64; n];
    if n > 600 {
        return cb;
    }
    for s in 0..n {
        let mut stack: Vec<usize> = Vec::new();
        let mut pred: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut sigma = vec![0.0f64; n];
        let mut dist = vec![-1i64; n];
        sigma[s] = 1.0;
        dist[s] = 0;
        let mut q = VecDeque::new();
        q.push_back(s);
        while let Some(v) = q.pop_front() {
            stack.push(v);
            for &(w, _) in &g.und[v] {
                if dist[w] < 0 {
                    dist[w] = dist[v] + 1;
                    q.push_back(w);
                }
                if dist[w] == dist[v] + 1 {
                    sigma[w] += sigma[v];
                    pred[w].push(v);
                }
            }
        }
        let mut delta = vec![0.0f64; n];
        while let Some(w) = stack.pop() {
            for &v in &pred[w] {
                delta[v] += (sigma[v] / sigma[w]) * (1.0 + delta[w]);
            }
            if w != s {
                cb[w] += delta[w];
            }
        }
    }
    for c in cb.iter_mut() {
        *c /= 2.0;
    }
    cb
}

/// Deterministic label propagation for communities (weighted).
fn community_labels(g: &G) -> Vec<usize> {
    let n = g.n;
    let mut label: Vec<usize> = (0..n).collect();
    if n == 0 {
        return label;
    }
    for _ in 0..25 {
        let mut changed = false;
        for i in 0..n {
            if g.und[i].is_empty() {
                continue;
            }
            let mut scores: HashMap<usize, f64> = HashMap::new();
            for &(j, w) in &g.und[i] {
                *scores.entry(label[j]).or_insert(0.0) += w;
            }
            let best = scores
                .iter()
                .max_by(|a, b| {
                    a.1.partial_cmp(b.1)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| b.0.cmp(a.0))
                })
                .map(|(k, _)| *k)
                .unwrap_or(label[i]);
            if best != label[i] {
                label[i] = best;
                changed = true;
            }
        }
        // compact labels deterministically
        let mut remap = HashMap::new();
        let mut next = 0usize;
        for l in label.iter_mut() {
            *l = *remap.entry(*l).or_insert_with(|| {
                let v = next;
                next += 1;
                v
            });
        }
        if !changed {
            break;
        }
    }
    label
}

fn modularity(g: &G, label: &[usize], k: usize) -> f64 {
    if g.wsum <= 0.0 || k == 0 {
        return 0.0;
    }
    let m2 = 2.0 * g.wsum;
    let deg: Vec<f64> = g.und.iter().map(|e| e.iter().map(|x| x.1).sum()).collect();
    let mut tot = vec![0.0f64; k];
    for i in 0..g.n {
        tot[label[i]] += deg[i];
    }
    let mut inw = vec![0.0f64; k];
    for i in 0..g.n {
        for &(j, w) in &g.und[i] {
            if label[i] == label[j] {
                inw[label[i]] += w;
            }
        }
    }
    // inw counts each undirected edge twice (once from each endpoint) when symmetric
    let mut q = 0.0;
    for c in 0..k {
        q += (inw[c] / m2) - (tot[c] / m2).powi(2);
    }
    q
}

pub fn analyze(res: &Resolution) -> Analysis {
    let g = build(res);
    let pr = pagerank(&g);
    let cb = betweenness(&g);
    let comps = components(&g);
    let label = community_labels(&g);
    let k = label.iter().copied().max().map(|m| m + 1).unwrap_or(0);
    let modq = modularity(&g, &label, k);

    let mut prs: Vec<usize> = (0..g.n).collect();
    prs.sort_by(|&a, &b| {
        pr[b].partial_cmp(&pr[a])
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| g.labels[a].cmp(&g.labels[b]))
    });
    let pagerank: Vec<(String, f64)> = prs
        .iter()
        .map(|&i| (g.labels[i].clone(), round6(pr[i])))
        .collect();
    let mut cbs: Vec<usize> = (0..g.n).collect();
    cbs.sort_by(|&a, &b| {
        cb[b].partial_cmp(&cb[a])
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| g.labels[a].cmp(&g.labels[b]))
    });
    let betweenness: Vec<(String, f64)> = cbs
        .iter()
        .map(|&i| (g.labels[i].clone(), round6(cb[i])))
        .collect();
    let deg: Vec<usize> = g.und.iter().map(|e| e.len()).collect();
    let mut ds: Vec<usize> = (0..g.n).collect();
    ds.sort_by(|&a, &b| {
        deg[b]
            .cmp(&deg[a])
            .then_with(|| g.labels[a].cmp(&g.labels[b]))
    });
    let degree: Vec<(String, usize)> = ds.iter().map(|&i| (g.labels[i].clone(), deg[i])).collect();

    let mut comp_out = Vec::new();
    let mut cs: Vec<&Vec<usize>> = comps.iter().collect();
    cs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a[0].cmp(&b[0])));
    for (ci, c) in cs.iter().enumerate() {
        comp_out.push(Component {
            id: ci,
            size: c.len(),
            nodes: c.iter().map(|&i| g.labels[i].clone()).collect(),
        });
    }

    let mut comm_nodes: Vec<Vec<usize>> = vec![Vec::new(); k];
    for i in 0..g.n {
        comm_nodes[label[i]].push(i);
    }
    let mut comms: Vec<Vec<usize>> = comm_nodes.into_iter().filter(|v| !v.is_empty()).collect();
    comms.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a[0].cmp(&b[0])));
    let mut comm_out = Vec::new();
    for (ci, nodes) in comms.iter().enumerate() {
        let mut kinds: HashMap<&str, usize> = HashMap::new();
        for &i in nodes {
            *kinds.entry(g.kinds[i].as_str()).or_insert(0) += 1;
        }
        let mut top_kinds: Vec<(String, usize)> =
            kinds.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        top_kinds.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        comm_out.push(Community {
            id: ci,
            size: nodes.len(),
            nodes: nodes.iter().map(|&i| g.labels[i].clone()).collect(),
            top_kinds,
        });
    }

    let top_hubs: Vec<String> = degree
        .iter()
        .filter(|(_, d)| *d > 1)
        .take(8)
        .map(|(l, _)| l.clone())
        .collect();

    let density = if g.n > 1 {
        let possible = (g.n * (g.n - 1)) as f64;
        let edges = res.edges.len() as f64;
        round6((2.0 * edges / possible).min(1.0))
    } else {
        0.0
    };

    Analysis {
        nodes: g.n,
        edges: res.edges.len(),
        density,
        components: comp_out,
        communities: comm_out,
        modularity: round6(modq),
        pagerank,
        betweenness,
        degree,
        top_hubs,
    }
}

fn round6(x: f64) -> f64 {
    (x * 1_000_000.0).round() / 1_000_000.0
}

fn esc_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn graphml(res: &Resolution) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">\n  <key id=\"kind\" for=\"node\" attr.name=\"kind\" attr.type=\"string\"/>\n  <key id=\"weight\" for=\"node\" attr.name=\"weight\" attr.type=\"double\"/>\n  <key id=\"edge_kind\" for=\"edge\" attr.name=\"kind\" attr.type=\"string\"/>\n  <key id=\"edge_weight\" for=\"edge\" attr.name=\"weight\" attr.type=\"double\"/>\n  <graph edgedefault=\"undirected\">\n",
    );
    for n in &res.nodes {
        out.push_str(&format!(
            "    <node id=\"{}\">\n      <data key=\"kind\">{}</data>\n      <data key=\"weight\">{}</data>\n    </node>\n",
            esc_xml(&n.id),
            esc_xml(&n.kind),
            n.weight
        ));
    }
    for (i, e) in res.edges.iter().enumerate() {
        out.push_str(&format!(
            "    <edge id=\"e{i}\" source=\"{}\" target=\"{}\">\n      <data key=\"edge_kind\">{}</data>\n      <data key=\"edge_weight\">{}</data>\n    </edge>\n",
            esc_xml(&e.from),
            esc_xml(&e.to),
            esc_xml(&e.kind),
            e.weight
        ));
    }
    out.push_str("  </graph>\n</graphml>\n");
    out
}

pub fn gexf(res: &Resolution) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<gexf xmlns=\"http://www.gexf.net/1.2draft\" version=\"1.2\">\n  <meta><creator>sablegrit</creator></meta>\n  <graph mode=\"static\" defaultedgetype=\"undirected\">\n    <attributes class=\"node\">\n      <attribute id=\"kind\" title=\"kind\" type=\"string\"/>\n    </attributes>\n    <nodes>\n",
    );
    for n in &res.nodes {
        out.push_str(&format!(
            "      <node id=\"{}\" label=\"{}\" weight=\"{}\"><attvalues><attvalue for=\"kind\" value=\"{}\"/></attvalues></node>\n",
            esc_xml(&n.id),
            esc_xml(&n.label),
            n.weight,
            esc_xml(&n.kind)
        ));
    }
    out.push_str("    </nodes>\n    <edges>\n");
    for (i, e) in res.edges.iter().enumerate() {
        out.push_str(&format!(
            "      <edge id=\"{i}\" source=\"{}\" target=\"{}\" label=\"{}\" weight=\"{}\"/>\n",
            esc_xml(&e.from),
            esc_xml(&e.to),
            esc_xml(&e.kind),
            e.weight
        ));
    }
    out.push_str("    </edges>\n  </graph>\n</gexf>\n");
    out
}

pub fn dot(res: &Resolution) -> String {
    let mut out = String::from("graph sablegrit {\n  rankdir=LR;\n  node [shape=box, style=\"rounded,filled\", fillcolor=\"#f4f1ea\", fontname=\"Helvetica\"];\n");
    for n in &res.nodes {
        let color = match n.kind.as_str() {
            "email" => "#ffe0b2",
            "phone" => "#c8e6c9",
            "username" => "#bbdefb",
            "name" => "#e1bee7",
            "hash" | "password_hash" => "#ffcdd2",
            "ip" => "#b2dfdb",
            _ => "#eeeeee",
        };
        out.push_str(&format!(
            "  \"{}\" [label=\"{}\\n({})\", fillcolor=\"{}\"];\n",
            esc_dot(&n.id),
            esc_dot(&n.label),
            esc_dot(&n.kind),
            color
        ));
    }
    for e in &res.edges {
        out.push_str(&format!(
            "  \"{}\" -- \"{}\" [label=\"{}\", penwidth={:.1}];\n",
            esc_dot(&e.from),
            esc_dot(&e.to),
            esc_dot(&e.kind),
            (e.weight.clamp(0.5, 6.0))
        ));
    }
    out.push_str("}\n");
    out
}

/// Neo4j Cypher script creating the resolved graph (MERGE nodes and edges).
pub fn cypher(res: &Resolution) -> String {
    let mut out = String::from("// Sablegrit graph export -> Neo4j Cypher\n");
    for n in &res.nodes {
        out.push_str(&format!(
            "MERGE (n:`{}` {{id: '{}'}}) SET n.label = '{}', n.weight = {};\n",
            n.kind.replace('`', ""),
            n.id.replace('\\', "\\\\").replace('\'', "\\'"),
            n.label.replace('\\', "\\\\").replace('\'', "\\'"),
            n.weight
        ));
    }
    for e in &res.edges {
        out.push_str(&format!(
            "MATCH (a {{id: '{}'}}), (b {{id: '{}'}}) MERGE (a)-[:`{}` {{weight: {}}}]->(b);\n",
            e.from.replace('\\', "\\\\").replace('\'', "\\'"),
            e.to.replace('\\', "\\\\").replace('\'', "\\'"),
            e.kind.replace('`', "").to_uppercase(),
            e.weight
        ));
    }
    out.push_str(&format!(
        "// selector: {}\n// nodes: {} · edges: {}\n",
        res.selector.replace('\n', " "),
        res.nodes.len(),
        res.edges.len()
    ));
    out
}

fn esc_dot(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Export resolution graph to `.graphml`, `.gexf`, `.dot`/`.gv` or `.json`.
pub fn export(res: &Resolution, path: &Path) -> Result<String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    let (content, kind) = match ext.as_str() {
        "graphml" | "xml" => (graphml(res), "graphml"),
        "gexf" => (gexf(res), "gexf"),
        "dot" | "gv" => (dot(res), "dot"),
        "cypher" | "cql" => (cypher(res), "cypher"),
        "json" => (
            serde_json::to_string_pretty(&crate::resolve::as_json(res))?,
            "json",
        ),
        other => anyhow::bail!("unsupported graph export extension: .{other} (use .graphml/.gexf/.dot/.json)"),
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, content)?;
    Ok(kind.to_string())
}

/// JSON view: resolution graph plus analytics.
pub fn as_json(res: &Resolution, a: &Analysis) -> Value {
    json!({
        "selector": res.selector,
        "nodes": res.nodes,
        "edges": res.edges,
        "clusters": res.clusters,
        "timeline": res.timeline,
        "analytics": a,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolve::{Edge, Node};

    fn node(id: &str, kind: &str, label: &str) -> Node {
        Node {
            id: id.into(),
            kind: kind.into(),
            label: label.into(),
            weight: 1.0,
        }
    }
    fn edge(a: &str, b: &str, w: f64) -> Edge {
        Edge {
            from: a.into(),
            to: b.into(),
            kind: "shared".into(),
            weight: w,
        }
    }

    #[test]
    fn components_communities_pagerank() {
        let res = Resolution {
            selector: "email:a@b.c".into(),
            records: Vec::new(),
            nodes: vec![
                node("email:a@b.c", "email", "a@b.c"),
                node("username:alice", "username", "alice"),
                node("phone:+79990000000", "phone", "+79990000000"),
                node("email:x@y.z", "email", "x@y.z"),
                node("username:bob", "username", "bob"),
            ],
            edges: vec![
                edge("email:a@b.c", "username:alice", 2.0),
                edge("username:alice", "phone:+79990000000", 1.0),
                edge("email:x@y.z", "username:bob", 1.0),
            ],
            clusters: Vec::new(),
            timeline: Vec::new(),
        };
        let a = analyze(&res);
        assert_eq!(a.nodes, 5);
        assert_eq!(a.components.len(), 2);
        assert_eq!(a.components[0].size, 3);
        assert_eq!(a.communities.len(), 2);
        assert!(a.pagerank[0].0 == "alice" || a.pagerank[0].0 == "+79990000000", "{:?}", a.pagerank);
        // alice is the only bridge in the 3-node component
        assert_eq!(a.betweenness[0].0, "alice");
        assert!(a.betweenness[0].1 > 0.0);
        assert!(a.modularity > 0.2);
        let x = graphml(&res);
        assert!(x.contains("email:a@b.c"));
        assert!(gexf(&res).contains("username:alice"));
        assert!(dot(&res).contains("\"username:alice\" --"));
    }

    #[test]
    fn empty_resolution_is_safe() {
        let res = Resolution {
            selector: "x".into(),
            records: Vec::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
            clusters: Vec::new(),
            timeline: Vec::new(),
        };
        let a = analyze(&res);
        assert_eq!(a.nodes, 0);
        assert_eq!(a.modularity, 0.0);
        assert!(a.top_hubs.is_empty());
    }

    #[test]
    fn export_picks_extension() {
        let dir = std::env::temp_dir().join(format!("sg-graphx-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let res = Resolution {
            selector: "s".into(),
            records: Vec::new(),
            nodes: vec![node("n1", "username", "n1")],
            edges: Vec::new(),
            clusters: Vec::new(),
            timeline: Vec::new(),
        };
        let p = dir.join("g.dot");
        assert_eq!(export(&res, &p).unwrap(), "dot");
        assert!(std::fs::read_to_string(&p).unwrap().contains("n1"));
        assert!(export(&res, &dir.join("g.txt")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
