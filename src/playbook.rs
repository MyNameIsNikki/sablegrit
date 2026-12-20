//! Auto-pivot playbooks: declarative JSON recipes that chain a selector through
//! the open-web pipeline, cross-resolution, the local identity graph, dossiers
//! and the case evidence locker. No arbitrary code, no authentication, public
//! GET only — the same budgets and ethics as the individual commands.
//!
//! Playbooks are read from `SABLEGRIT_PLAYBOOKS_DIR`, `./playbooks`,
//! `%APPDATA%/sablegrit/playbooks` (or `~/.config/sablegrit/playbooks`) and
//! merged with three builtins: `local`, `quick`, `deep`.
//!
//! Step object: `{ "op": "...", "on_error": "continue", ...params }`.
//! Ops: `web`, `plugin`, `tgcrawl`, `cross`, `graph`, `dossier`, `case`.
//! Template vars: `{selector}`, `{kind}`, `{value}`, `{name}`, `{out}`,
//! `{web_db}`, `{case}` (set by a `case` step or `--case`).

use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};

use crate::report::now_iso8601;
use crate::store::Store;
use crate::{casefile, cross, graphx, netplan, netsearch, pdf, plugins, report, resolve, telegram, webindex};

#[derive(Debug, Clone, serde::Serialize)]
pub struct Step {
    pub op: String,
    pub params: Value,
    pub continue_on_error: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Playbook {
    pub name: String,
    pub about: String,
    pub steps: Vec<Step>,
    pub source: String,
}

const OPS: &[&str] = &["web", "plugin", "tgcrawl", "cross", "graph", "dossier", "case"];
pub const MAX_STEPS: usize = 12;

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 40
        && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn step(op: &str, params: Value) -> Step {
    Step {
        op: op.to_string(),
        params,
        continue_on_error: false,
    }
}

fn soft_step(op: &str, params: Value) -> Step {
    Step {
        op: op.to_string(),
        params,
        continue_on_error: true,
    }
}

fn builtins() -> Vec<Playbook> {
    vec![
        Playbook {
            name: "local".into(),
            about: "offline: cross-resolve local index vs web.db, graph analytics, markdown dossier, case locker".into(),
            steps: vec![
                step("cross", json!({"limit": 100})),
                step("graph", json!({"hops": 2})),
                step("dossier", json!({"format": "md"})),
                step("case", json!({"sync": true, "limit": 50})),
            ],
            source: "builtin".into(),
        },
        Playbook {
            name: "quick".into(),
            about: "fast open-web search saved to web.db, cross-resolve, graph, markdown dossier, case locker".into(),
            steps: vec![
                soft_step(
                    "web",
                    json!({"mode": "fast", "limit": 8, "fetch": 3, "max_seconds": 30, "save": true}),
                ),
                step("cross", json!({"limit": 100})),
                step("graph", json!({"hops": 2})),
                step("dossier", json!({"format": "md"})),
                step("case", json!({"sync": true, "limit": 50})),
            ],
            source: "builtin".into(),
        },
        Playbook {
            name: "deep".into(),
            about: "balanced open-web search saved to web.db, cross-resolve, graph, markdown + PDF dossier, case locker".into(),
            steps: vec![
                soft_step(
                    "web",
                    json!({"mode": "balanced", "limit": 15, "fetch": 6, "max_seconds": 75, "save": true}),
                ),
                step("cross", json!({"limit": 100})),
                step("graph", json!({"hops": 2})),
                step("dossier", json!({"format": "md"})),
                step("dossier", json!({"format": "pdf"})),
                step("case", json!({"sync": true, "limit": 80})),
            ],
            source: "builtin".into(),
        },
    ]
}

fn playbook_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(d) = std::env::var("SABLEGRIT_PLAYBOOKS_DIR") {
        if !d.trim().is_empty() {
            dirs.push(PathBuf::from(d));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("playbooks"));
    }
    if let Ok(app) = std::env::var("APPDATA") {
        dirs.push(PathBuf::from(app).join("sablegrit").join("playbooks"));
    } else if let Ok(home) = std::env::var("HOME") {
        dirs.push(PathBuf::from(home).join(".config").join("sablegrit").join("playbooks"));
    }
    dirs
}

/// Validate and parse one declarative playbook object.
pub fn parse_playbook(v: &Value, source: &str) -> Result<Playbook> {
    let name = v["name"].as_str().unwrap_or("").trim().to_ascii_lowercase();
    if !valid_name(&name) {
        bail!("invalid playbook name `{name}` (allowed: a-z 0-9 _ -, max 40)");
    }
    let about = v["about"]
        .as_str()
        .unwrap_or("declarative pivot playbook")
        .trim()
        .chars()
        .take(240)
        .collect::<String>();
    let arr = v["steps"]
        .as_array()
        .ok_or_else(|| anyhow!("playbook `{name}`: `steps` must be an array"))?;
    if arr.is_empty() {
        bail!("playbook `{name}`: needs at least one step");
    }
    if arr.len() > MAX_STEPS {
        bail!("playbook `{name}`: too many steps (max {MAX_STEPS})");
    }
    let mut steps = Vec::new();
    for (i, s) in arr.iter().enumerate() {
        let op = s["op"].as_str().unwrap_or("").trim().to_ascii_lowercase();
        if !OPS.contains(&op.as_str()) {
            bail!("playbook `{name}` step {}: unknown op `{op}` (have: {})", i + 1, OPS.join(", "));
        }
        let co = match s.get("on_error").and_then(Value::as_str) {
            Some("continue") => true,
            Some("stop") | None => false,
            Some(other) => bail!("playbook `{name}` step {}: on_error must be `continue` or `stop`, got `{other}`", i + 1),
        };
        let mut params = s.clone();
        if let Some(o) = params.as_object_mut() {
            o.remove("op");
            o.remove("on_error");
        }
        steps.push(Step { op, params, continue_on_error: co });
    }
    Ok(Playbook { name, about, steps, source: source.to_string() })
}

/// All playbooks: builtins first, then JSON files from configured directories.
pub fn all() -> Vec<Playbook> {
    let mut out = builtins();
    let mut seen: std::collections::BTreeSet<String> = out.iter().map(|p| p.name.clone()).collect();
    for dir in playbook_dirs() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        let mut paths: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
        paths.sort();
        for path in paths {
            if path.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&text) else { continue };
            let Ok(pb) = parse_playbook(&v, &path.display().to_string()) else { continue };
            if seen.insert(pb.name.clone()) {
                out.push(pb);
            }
        }
    }
    out
}

/// Validate one playbook file or all discovered playbooks.
pub fn check(file: Option<&Path>) -> Result<Value> {
    let mut items: Vec<Value> = Vec::new();
    let mut all_ok = true;
    if let Some(p) = file {
        match std::fs::read_to_string(p)
            .map_err(anyhow::Error::from)
            .and_then(|t| serde_json::from_str::<Value>(&t).map_err(anyhow::Error::from))
            .and_then(|v| parse_playbook(&v, &p.display().to_string()))
        {
            Ok(pb) => items.push(json!({"file": p.display().to_string(), "name": pb.name, "steps": pb.steps.len(), "valid": true})),
            Err(e) => {
                all_ok = false;
                items.push(json!({"file": p.display().to_string(), "valid": false, "error": format!("{e:#}")}));
            }
        }
    } else {
        for pb in builtins() {
            items.push(json!({"name": pb.name, "source": pb.source, "steps": pb.steps.len(), "valid": true}));
        }
        for dir in playbook_dirs() {
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            for e in rd.filter_map(|e| e.ok()) {
                let p = e.path();
                if p.extension().and_then(|x| x.to_str()) != Some("json") {
                    continue;
                }
                let res = std::fs::read_to_string(&p)
                    .map_err(anyhow::Error::from)
                    .and_then(|t| serde_json::from_str::<Value>(&t).map_err(anyhow::Error::from))
                    .and_then(|v| parse_playbook(&v, &p.display().to_string()));
                match res {
                    Ok(pb) => items.push(json!({"file": p.display().to_string(), "name": pb.name, "source": "file", "steps": pb.steps.len(), "valid": true})),
                    Err(err) => {
                        all_ok = false;
                        items.push(json!({"file": p.display().to_string(), "source": "file", "valid": false, "error": format!("{err:#}")}));
                    }
                }
            }
        }
    }
    Ok(json!({"ok": all_ok, "count": items.len(), "invalid": items.iter().filter(|i| i["valid"] == false).count(), "playbooks": items}))
}

pub fn list() -> Value {
    let items: Vec<Value> = all()
        .iter()
        .map(|p| {
            json!({
                "name": p.name,
                "about": p.about,
                "steps": p.steps.len(),
                "ops": p.steps.iter().map(|s| s.op.clone()).collect::<Vec<_>>(),
                "source": p.source,
            })
        })
        .collect();
    json!({ "playbooks": items, "count": items.len(), "max_steps": MAX_STEPS })
}

pub fn get(name: &str) -> Result<Playbook> {
    let n = name.trim().to_ascii_lowercase();
    all()
        .into_iter()
        .find(|p| p.name == n)
        .ok_or_else(|| {
            let known: Vec<String> = all().into_iter().map(|p| p.name).collect();
            anyhow!("unknown playbook `{name}` (have: {})", known.join(", "))
        })
}

/// Render `{var}` placeholders from `vars`.
pub fn render(tmpl: &str, vars: &[(String, String)]) -> String {
    let mut s = tmpl.to_string();
    for (k, v) in vars {
        s = s.replace(&format!("{{{k}}}"), v);
    }
    s
}

fn var<'a>(vars: &'a [(String, String)], key: &str) -> &'a str {
    vars.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()).unwrap_or("")
}

fn set_var(vars: &mut Vec<(String, String)>, key: &str, value: &str) {
    if let Some(slot) = vars.iter_mut().find(|(k, _)| k == key) {
        slot.1 = value.to_string();
    } else {
        vars.push((key.to_string(), value.to_string()));
    }
}

fn split_selector(selector: &str) -> (&str, &str) {
    match selector.split_once(':') {
        Some((k, v)) if matches!(k, "email" | "phone" | "username" | "name" | "ip" | "address" | "source") => (k, v),
        _ => ("any", selector),
    }
}

fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 32 {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

fn tp(params: &Value, key: &str, vars: &[(String, String)]) -> Option<String> {
    params.get(key).and_then(Value::as_str).map(|s| render(s, vars)).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn p_usize(params: &Value, key: &str, default: usize, max: usize) -> usize {
    params
        .get(key)
        .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
        .map(|x| x as usize)
        .unwrap_or(default)
        .min(max)
}

fn p_bool(params: &Value, key: &str, default: bool) -> bool {
    params.get(key).map(|v| v.as_bool().unwrap_or_else(|| v.as_str() == Some("true") || v.as_u64() == Some(1))).unwrap_or(default)
}

#[allow(clippy::too_many_arguments)]
fn run_step(
    store: &Store,
    web_db: &Path,
    pb: &Playbook,
    step: &Step,
    vars: &mut Vec<(String, String)>,
) -> Result<(Value, Option<String>)> {
    let p = &step.params;
    let out_dir = PathBuf::from(var(vars, "out"));
    let selector = var(vars, "selector").to_string();
    match step.op.as_str() {
        "web" => {
            let query = tp(p, "query", vars).unwrap_or_else(|| var(vars, "value").to_string());
            let save = p_bool(p, "save", true);
            let engines = match &p["engines"] {
                Value::Array(a) => a.iter().filter_map(|x| x.as_str()).map(|x| x.to_string()).collect(),
                Value::String(s) => s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
                _ => Vec::new(),
            };
            let opts = netplan::SearchOpts {
                mode: tp(p, "mode", vars).unwrap_or_else(|| "fast".into()),
                deep: p_bool(p, "deep", false),
                engines,
                since: tp(p, "since", vars),
                lang: tp(p, "lang", vars),
                region: tp(p, "region", vars),
                limit: p_usize(p, "limit", 8, 25),
                city: tp(p, "city", vars),
                fetch: Some(p_usize(p, "fetch", 3, 10)),
                timeout: p.get("timeout").and_then(Value::as_u64),
                max_seconds: Some(p.get("max_seconds").and_then(Value::as_u64).unwrap_or(45).clamp(5, 180)),
                proxy: None,
            };
            let r = netsearch::search(&query, &opts, if save { Some(web_db) } else { None })?;
            let hits = r["hits"].as_array().cloned().unwrap_or_default();
            let top: Vec<Value> = hits
                .iter()
                .take(5)
                .map(|h| json!({"url": h["url"], "title": h["title"], "tier": h["match_info"]["tier"]}))
                .collect();
            let stats = r["stats"].clone();
            Ok((
                json!({
                    "query": query,
                    "mode": opts.mode,
                    "hits": hits.len(),
                    "saved": save && web_db.exists(),
                    "stats": stats,
                    "top_hits": top,
                }),
                None,
            ))
        }
        "plugin" => {
            let name = tp(p, "name", vars).ok_or_else(|| anyhow!("plugin step needs `name`"))?;
            let target = tp(p, "target", vars).unwrap_or_else(|| var(vars, "value").to_string());
            let r = plugins::run(&name, &target)?;
            let ok = r["ok"].as_bool().unwrap_or(false);
            let summary = json!({
                "plugin": name,
                "target": target,
                "ok": ok,
                "error": r["error"],
                "has_result": r.get("result").map(|x| !x.is_null()).unwrap_or(false),
            });
            if !ok {
                bail!("plugin `{name}` failed: {}", r["error"].as_str().unwrap_or("unknown error"));
            }
            Ok((summary, None))
        }
        "tgcrawl" => {
            let channel = tp(p, "channel", vars)
                .or_else(|| tp(p, "target", vars))
                .unwrap_or_else(|| var(vars, "value").to_string());
            let pages = p_usize(p, "pages", 2, 20);
            let per_page = p_usize(p, "per_page", 50, 100);
            let save = p_bool(p, "save", true);
            let r = telegram::archive(&channel, pages, per_page, if save { Some(web_db) } else { None })?;
            Ok((
                json!({
                    "channel": r["channel"],
                    "posts": r["posts"].as_array().map(|a| a.len()).unwrap_or(0),
                    "saved": save,
                }),
                None,
            ))
        }
        "cross" => {
            let limit = p_usize(p, "limit", 100, 500);
            let c = cross::cross(store, web_db, &selector, limit)?;
            Ok((
                json!({
                    "stats": c["stats"],
                    "confirmed": c["confirmed"].as_array().map(|a| a.len()).unwrap_or(0),
                    "conflicts": c["conflicts"].as_array().map(|a| a.len()).unwrap_or(0),
                }),
                None,
            ))
        }
        "graph" => {
            let hops = p_usize(p, "hops", 2, 3).clamp(1, 3);
            let res = resolve::resolve(store, &selector, hops)?;
            let a = graphx::analyze(&res);
            let g = graphx::as_json(&res, &a);
            let _ = std::fs::create_dir_all(&out_dir);
            let path = out_dir.join("graph.json");
            std::fs::write(&path, serde_json::to_string_pretty(&g)? + "\n")?;
            Ok((
                json!({
                    "nodes": res.nodes.len(),
                    "edges": res.edges.len(),
                    "communities": a.communities.len(),
                    "modularity": (a.modularity * 10000.0).round() / 10000.0,
                    "out": path.display().to_string(),
                }),
                Some(path.display().to_string()),
            ))
        }
        "dossier" => {
            let format = tp(p, "format", vars).unwrap_or_else(|| "md".into()).to_ascii_lowercase();
            let ext = match format.as_str() {
                "md" | "markdown" => "md",
                "html" => "html",
                "pdf" => "pdf",
                other => bail!("dossier step: unknown format `{other}` (md, html, pdf)"),
            };
            let _ = std::fs::create_dir_all(&out_dir);
            let path = match tp(p, "path", vars) {
                Some(x) => PathBuf::from(x),
                None => out_dir.join(format!("dossier.{ext}")),
            };
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = std::fs::create_dir_all(parent);
                }
            }
            let bytes = match ext {
                "md" => {
                    let md = report::dossier_with(store, &selector, Some(web_db))?;
                    std::fs::write(&path, md)?;
                    std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) as usize
                }
                "html" => {
                    let html = report::html_with(store, &selector, Some(web_db))?;
                    std::fs::write(&path, html)?;
                    std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) as usize
                }
                _ => {
                    let theme = tp(p, "theme", vars).unwrap_or_else(|| "dark".into());
                    pdf::write_with(store, &selector, &path, &theme, Some(web_db))?
                }
            };
            let shown = path.display().to_string();
            Ok((json!({"format": ext, "path": shown, "bytes": bytes}), Some(shown)))
        }
        "case" => {
            let basis = tp(p, "basis", vars).unwrap_or_else(|| "consent".into());
            if !crate::consent::valid(&basis) {
                bail!("case step: unknown legal basis `{basis}`");
            }
            let raw = tp(p, "case", vars).unwrap_or_default();
            let case_name = if raw.is_empty() || raw == "auto" || raw == "{case}" {
                if var(vars, "case").is_empty() {
                    casefile::auto_name(&pb.name, &selector)
                } else {
                    var(vars, "case").to_string()
                }
            } else {
                raw
            };
            if !casefile::exists(web_db, &case_name) {
                casefile::new(web_db, &case_name, Some(&selector), Some(&selector), &basis, None)?;
            }
            set_var(vars, "case", &case_name);
            let mut synced = 0i64;
            if p_bool(p, "sync", true) {
                let limit = p_usize(p, "limit", 50, 500);
                let s = casefile::sync(web_db, &case_name, &selector, limit)?;
                synced = s["added"].as_i64().or_else(|| s["added"].as_u64().map(|x| x as i64)).unwrap_or(0);
            }
            casefile::add_note(
                web_db,
                &case_name,
                &format!("playbook `{}` ({}) ran for {} at {}", pb.name, step.op, selector, now_iso8601()),
            )?;
            let info = casefile::show(web_db, &case_name)?;
            Ok((
                json!({
                    "case": case_name,
                    "dir": info["dir"],
                    "synced": synced,
                    "items": info["item_count"],
                }),
                None,
            ))
        }
        other => bail!("unsupported playbook op `{other}`"),
    }
}

/// Run a playbook for one selector. Writes artifacts to `out` (default
/// `./pivot-<name>-<slug>`), creates/updates a case when a `case` step runs.
pub fn run(
    store: &Store,
    web_db: &Path,
    name: &str,
    selector: &str,
    out: Option<&Path>,
    case: Option<&str>,
    basis: Option<&str>,
) -> Result<Value> {
    let selector = selector.trim();
    if selector.is_empty() {
        bail!("empty selector");
    }
    let pb = get(name)?;
    if !web_db.exists() {
        let _ = webindex::open(web_db)?;
    }
    let started = Instant::now();
    let (kind, value) = split_selector(selector);
    let out_dir = out
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from(format!("pivot-{}-{}", pb.name, slug(value))));
    std::fs::create_dir_all(&out_dir)?;
    let mut vars: Vec<(String, String)> = vec![
        ("selector".into(), selector.to_string()),
        ("kind".into(), kind.to_string()),
        ("value".into(), value.to_string()),
        ("name".into(), pb.name.clone()),
        ("out".into(), out_dir.display().to_string()),
        ("web_db".into(), web_db.display().to_string()),
        ("case".into(), case.unwrap_or("").to_string()),
    ];
    if let Some(b) = basis {
        vars.push(("basis".into(), b.to_string()));
    }
    let mut steps_out: Vec<Value> = Vec::new();
    let mut files: Vec<String> = Vec::new();
    let mut all_ok = true;
    let mut case_name: Option<String> = case.map(|s| s.to_string());
    for (idx, st) in pb.steps.iter().enumerate() {
        let t0 = Instant::now();
        let res = run_step(store, web_db, &pb, st, &mut vars);
        let ms = t0.elapsed().as_millis() as u64;
        match res {
            Ok((summary, file)) => {
                if let Some(f) = file {
                    if !files.contains(&f) {
                        files.push(f);
                    }
                }
                if st.op == "case" {
                    case_name = summary["case"].as_str().map(|s| s.to_string());
                }
                steps_out.push(json!({
                    "n": idx + 1, "op": st.op, "ok": true, "ms": ms, "summary": summary
                }));
            }
            Err(e) => {
                let err = format!("{e:#}");
                steps_out.push(json!({
                    "n": idx + 1, "op": st.op, "ok": false, "ms": ms, "error": err,
                    "continued": st.continue_on_error
                }));
                if !st.continue_on_error {
                    all_ok = false;
                    break;
                }
            }
        }
    }
    let mut out = json!({
        "playbook": pb.name,
        "about": pb.about,
        "selector": selector,
        "kind": kind,
        "value": value,
        "ok": all_ok,
        "out": out_dir.display().to_string(),
        "files": files,
        "case": case_name,
        "steps": steps_out,
        "elapsed_ms": started.elapsed().as_millis() as u64,
        "finished": now_iso8601(),
        "notice": "passive public GET only; T0/T1 confirmed, T2/T3 need manual review; case evidence is local",
    });
    // Compact summary of the produced artifacts for scripts / MCP clients.
    let mut summary = serde_json::Map::new();
    for s in out["steps"].as_array().cloned().unwrap_or_default() {
        let op = s["op"].as_str().unwrap_or("");
        if let Some(sum) = s.get("summary") {
            match op {
                "cross" => { summary.insert("cross".into(), sum["stats"].clone()); }
                "graph" => { summary.insert("graph".into(), sum.clone()); }
                "dossier" => {
                    if s["summary"]["format"] == "pdf" {
                        summary.insert("dossier_pdf".into(), sum.clone());
                    } else if s["summary"]["format"] == "html" {
                        summary.insert("dossier_html".into(), sum.clone());
                    } else {
                        summary.insert("dossier_md".into(), sum.clone());
                    }
                }
                "case" => { summary.insert("case".into(), sum.clone()); }
                "web" => { summary.insert("web".into(), sum.clone()); }
                "tgcrawl" => { summary.insert("tgcrawl".into(), sum.clone()); }
                "plugin" => { summary.insert("plugin".into(), sum.clone()); }
                _ => {}
            }
        }
    }
    out["summary"] = Value::Object(summary);
    let _ = std::fs::write(out_dir.join("playbook-result.json"), serde_json::to_string_pretty(&out)? + "\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Record;
    use crate::store::Store;

    #[test]
    fn playbook_parse_validate_and_render() {
        let p = parse_playbook(
            &json!({"name":"custom","about":"x","steps":[{"op":"web","mode":"fast"},{"op":"cross","on_error":"continue"}]}),
            "mem",
        )
        .unwrap();
        assert_eq!(p.name, "custom");
        assert_eq!(p.steps.len(), 2);
        assert!(p.steps[1].continue_on_error);
        assert!(parse_playbook(&json!({"name":"x","steps":[]}), "mem").is_err());
        assert!(parse_playbook(&json!({"name":"x","steps":[{"op":"shell"}]}), "mem").is_err());
        assert!(parse_playbook(&json!({"name":"bad name","steps":[{"op":"cross"}]}), "mem").is_err());
        let many: Vec<Value> = (0..13).map(|_| json!({"op":"cross"})).collect();
        assert!(parse_playbook(&json!({"name":"many","steps":many}), "mem").is_err());
        let vars = vec![
            ("value".to_string(), "neo".to_string()),
            ("selector".to_string(), "username:neo".to_string()),
            ("out".to_string(), "/tmp/o".to_string()),
        ];
        assert_eq!(render("{selector} -> {out}/dossier.md", &vars), "username:neo -> /tmp/o/dossier.md");
        let l = list();
        let names: Vec<&str> = l["playbooks"].as_array().unwrap().iter().filter_map(|x| x["name"].as_str()).collect();
        for n in ["local", "quick", "deep"] {
            assert!(names.contains(&n), "missing builtin {n}");
        }
    }

    #[test]
    fn local_playbook_runs_offline() {
        let dir = std::env::temp_dir().join(format!("sablegrit-pb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("s.db");
        let web_db = dir.join("web.db");
        let out = dir.join("out");
        let mut store = Store::open(&db).unwrap();
        store
            .insert_many(
                vec![Record {
                    email: Some("neo@example.com".into()),
                    username: Some("neo".into()),
                    name: Some("Neo".into()),
                    source: Some("demo".into()),
                    ..Default::default()
                }]
                .into_iter(),
            )
            .unwrap();
        let r = run(&store, &web_db, "local", "username:neo", Some(&out), None, Some("consent")).unwrap();
        assert_eq!(r["ok"], true, "run failed: {r}");
        assert_eq!(r["steps"].as_array().unwrap().len(), 4);
        assert!(out.join("dossier.md").exists());
        assert!(out.join("graph.json").exists());
        assert!(out.join("playbook-result.json").exists());
        assert!(r["summary"]["case"]["case"].as_str().is_some());
        let case = r["summary"]["case"]["case"].as_str().unwrap();
        let case_dir = r["summary"]["case"]["dir"].as_str().unwrap_or("");
        assert!(case_dir.contains(case), "case dir {case_dir} should contain {case}");
        assert!(r["files"].as_array().unwrap().iter().any(|f| f.as_str().unwrap().ends_with("dossier.md")));
        assert!(r["summary"]["cross"]["local_only"].as_u64().unwrap_or(0) >= 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
