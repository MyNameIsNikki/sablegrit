//! Local dashboard: axum on 127.0.0.1, single embedded page, JSON API.
//! Binds loopback only — this is a workstation tool, not a public service.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::Result;
use axum::{
    body::Body,
    extract::{Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;

use crate::crawl::{self, CrawlConfig};
use crate::{graphx, hybrid, jobs, netpivot, notify};
use crate::models::Kind;
use crate::store::Store;
use crate::{audit, casefile, connectors, consent, cross, engines, evidence, face, identity, ingest, llm, mcp, meta, misp, namefind, netplan, netsearch, pdf, playbook, plugins, report, resolve, story, telegram, verify, watch, webindex, webwatch, wmn};

#[derive(Clone)]
pub struct AppState {
    db: Arc<Mutex<Store>>,
    db_path: PathBuf,
    started: Instant,
}

pub struct ApiError(StatusCode, String);

impl ApiError {
    fn bad(msg: impl std::fmt::Display) -> Self {
        ApiError(StatusCode::BAD_REQUEST, msg.to_string())
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, self.1).into_response()
    }
}

type ApiResult = Result<Json<Value>, ApiError>;

#[derive(Deserialize)]
struct SelQ {
    sel: String,
    #[serde(default)]
    hops: Option<usize>,
    #[serde(default)]
    theme: Option<String>,
    #[serde(default)]
    redact: Option<String>,
    #[serde(default)]
    format: Option<String>,
}

#[derive(Deserialize)]
struct SearchQ {
    q: String,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    source: Option<String>,
}

#[derive(Deserialize)]
struct UploadQ {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    source: Option<String>,
}

#[derive(Deserialize)]
struct SourceQ {
    name: String,
}

#[derive(Deserialize)]
struct MetaQ {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct AuditQ {
    /// Comma-separated selectors (or bare values).
    ids: String,
    #[serde(default)]
    online: Option<u8>,
}

#[derive(Deserialize)]
struct CrawlQ {
    url: String,
    #[serde(default)]
    depth: Option<usize>,
    #[serde(default)]
    pages: Option<usize>,
    #[serde(default)]
    proxy: Option<String>,
}

#[derive(Deserialize)]
struct IngestReq {
    path: String,
    source: String,
}

#[derive(Deserialize)]
struct TgQ {
    t: String,
    #[serde(default)]
    posts: Option<usize>,
}

#[derive(Deserialize)]
struct RunQ {
    name: String,
    target: String,
}

#[derive(Deserialize)]
struct EnginesQ {
    path: String,
    #[serde(default)]
    public_url: Option<String>,
    #[serde(default)]
    match_dir: Option<String>,
}

#[derive(Deserialize)]
struct WmnQ {
    u: String,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    cats: Option<String>,
    #[serde(default)]
    site: Option<String>,
    #[serde(default)]
    deep: Option<u8>,
    #[serde(default)]
    save: Option<u8>,
}

#[derive(Deserialize)]
struct ConsentQ {
    sel: String,
}

#[derive(Deserialize)]
struct FaceQ {
    path: String,
    #[serde(default)]
    match_dir: Option<String>,
    #[serde(default)]
    threshold: Option<f32>,
    #[serde(default)]
    model: Option<String>,
}

#[derive(Deserialize)]
struct EvidenceQ {
    dir: String,
    #[serde(default)]
    theme: Option<String>,
}

pub fn run(store: Store, db_path: PathBuf, host: String, port: u16) -> Result<()> {
    let state = AppState {
        db: Arc::new(Mutex::new(store)),
        db_path,
        started: Instant::now(),
    };
    let app = Router::new()
        .route("/", get(index))
        .route("/api/stats", get(stats))
        .route("/api/sources", get(sources))
        .route("/api/search", get(search))
        .route("/api/lookup", get(lookup))
        .route("/api/resolve", get(resolve_sel))
        .route("/api/verify", get(verify_sel))
        .route("/api/dossier", get(dossier))
        .route("/api/dossier.pdf", get(dossier_pdf))
        .route("/api/report", get(report_html))
        .route("/api/meta", get(meta_extract))
        .route("/api/crawl", get(crawl_url))
        .route("/api/tg", get(tg_probe))
        .route("/api/plugins", get(plugin_list))
        .route("/api/plugin", get(plugin_run))
        .route("/api/engines", get(engines_inspect))
        .route("/api/stix", get(stix_bundle))
        .route("/api/misp", get(misp_event))
        .route("/api/wmn", get(wmn_scan))
        .route("/api/name", get(name_find))
        .route("/api/web", get(web_search))
        .route("/api/web/engines", get(web_engines))
        .route("/api/webdb", get(webdb_get))
        .route("/api/webwatch", get(webwatch_get))
        .route("/api/tgcrawl", get(tgcrawl_get))
        .route("/api/jobs", get(jobs_get))
        .route("/api/cross", get(cross_get))
        .route("/api/case", get(case_get))
        .route("/api/playbook", get(playbook_get))
    .route("/api/story", get(story_get))
    .route("/api/identity", get(identity_get))
    .route("/api/narrative", get(narrative_get))
    .route("/api/doctor", get(doctor_get))
        .route("/api/hybrid", get(hybrid_get))
        .route("/api/investigate", get(investigate_get))
        .route("/api/graph", get(graph_get))
        .route("/api/audit", get(self_audit))
        .route("/api/consent", get(consent_status))
        .route("/api/subjects", get(subject_list))
        .route("/api/face", get(face_scan))
        .route("/api/evidence", get(evidence_verify))
        .route("/api/evidence.pdf", get(evidence_pdf))
        .route("/api/ingest", post(ingest_dump))
        .route("/api/upload", post(upload))
        .route("/api/uploads", get(uploads))
        .route("/api/watch", get(watch_list).post(watch_add))
        .route("/api/watch/run", post(watch_run_http))
        .route("/api/alerts", get(alerts_list))
        .route("/api/alerts/ack", post(alerts_ack))
        .route("/mcp", post(mcp_http))
        .route("/api/source", delete(drop_source))
        .with_state(state);

    let addr = format!("{host}:{port}");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(&addr).await?;
        println!("[+] sablegrit console → http://{addr}");
        println!("[=] loopback only. ctrl-c to stop.");
        axum::serve(listener, app).await?;
        Ok::<(), anyhow::Error>(())
    })
}

async fn index() -> Html<&'static str> {
    Html(include_str!("web/index.html"))
}

fn lock(state: &AppState) -> Result<std::sync::MutexGuard<'_, Store>> {
    state.db.lock().map_err(|_| anyhow::anyhow!("db lock poisoned"))
}

async fn stats(State(state): State<AppState>) -> ApiResult {
    let v = (|| -> Result<Value> {
        let store = lock(&state)?;
        let secs = state.started.elapsed().as_secs();
        Ok(json!({
            "records": store.total()?,
            "fts": store.has_fts(),
            "sources": store.sources()?.iter().map(|(s, n)| json!({"source": s, "records": n})).collect::<Vec<_>>(),
            "uptime": format!("{}m{:02}s", secs / 60, secs % 60),
            "db": state.db_path.display().to_string(),
        }))
    })()?;
    Ok(Json(v))
}

async fn sources(State(state): State<AppState>) -> ApiResult {
    let v = (|| -> Result<Value> {
        let store = lock(&state)?;
        Ok(json!(store.sources()?))
    })()?;
    Ok(Json(v))
}

async fn search(State(state): State<AppState>, Query(q): Query<SearchQ>) -> ApiResult {
    let v = (|| -> Result<Value> {
        let store = lock(&state)?;
        let limit = q.limit.unwrap_or(100).clamp(1, 1000);
        Ok(json!(store.smart_search(&q.q, limit, q.source.as_deref())?))
    })()?;
    Ok(Json(v))
}

async fn lookup(State(state): State<AppState>, Query(q): Query<SelQ>) -> ApiResult {
    let v = (|| -> Result<Value> {
        let store = lock(&state)?;
        let (kind, value) = Kind::parse(&q.sel);
        let recs = match kind.column() {
            Some(col) => store.lookup(col, value)?,
            None => store.search(&q.sel, 200)?,
        };
        Ok(json!(recs))
    })()?;
    Ok(Json(v))
}

async fn resolve_sel(State(state): State<AppState>, Query(q): Query<SelQ>) -> ApiResult {
    let v = (|| -> Result<Value> {
        let store = lock(&state)?;
        let res = resolve::resolve(&store, &q.sel, q.hops.unwrap_or(2))?;
        Ok(resolve::as_json(&res))
    })()?;
    Ok(Json(v))
}

async fn verify_sel(State(state): State<AppState>, Query(q): Query<SelQ>) -> ApiResult {
    let v = (|| -> Result<Value> {
        let store = lock(&state)?;
        Ok(verify::verify(&store, &q.sel)?)
    })()?;
    Ok(Json(v))
}

async fn dossier(State(state): State<AppState>, Query(q): Query<SelQ>) -> ApiResult {
    let profile = crate::redact::normalized(q.redact.as_deref().unwrap_or("full"));
    let v = (|| -> Result<Value> {
        let store = lock(&state)?;
        let wdb = webindex::default_path(&state.db_path);
        let fmt = q.format.as_deref().unwrap_or("markdown");
        let (mut body, count) = if fmt == "html" {
            let html = report::html_with(&store, &q.sel, Some(&wdb))?;
            crate::redact::redact_html(&html, &profile)
        } else {
            let mut md = report::dossier_with(&store, &q.sel, Some(&wdb))?;
            md.push_str(&crate::identity::decisions_md(&wdb, &q.sel));
            crate::redact::redact(&md, &profile)
        };
        let notice = crate::redact::notice(&profile, count);
        if !notice.is_empty() {
            if fmt == "html" {
                body.push_str(&format!("<footer><hr>{}</footer>", notice.replace('>', "").trim()));
            } else {
                body.push('\n');
                body.push_str(&notice);
            }
        }
        Ok(json!({
            "selector": q.sel,
            "format": fmt,
            "markdown": body,
            "redaction": profile,
            "redactions": count,
            "notice": notice,
        }))
    })()?;
    Ok(Json(v))
}

async fn dossier_pdf(
    State(state): State<AppState>,
    Query(q): Query<SelQ>,
) -> Result<impl IntoResponse, ApiError> {
    let store = state.db.clone();
    let sel = q.sel.clone();
    let theme = q.theme.unwrap_or_else(|| "dark".to_string());
    let profile = crate::redact::normalized(q.redact.as_deref().unwrap_or("full"));
    let wdb = webindex::default_path(&state.db_path);
    let data = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let guard = store
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        pdf::bytes_with_profile(&guard, &sel, &theme, Some(&wdb), &profile)
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
    Ok(([(header::CONTENT_TYPE, "application/pdf")], data))
}

async fn self_audit(State(state): State<AppState>, Query(q): Query<AuditQ>) -> ApiResult {
    let targets: Vec<String> = q
        .ids
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if targets.is_empty() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "no ids given".into()));
    }
    let online = q.online.unwrap_or(0) != 0;
    let store = state.db.clone();
    let v = tokio::task::spawn_blocking(move || -> Result<Value> {
        let guard = store
            .lock()
            .map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        audit::audit(&guard, &targets, online)
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
    Ok(Json(v))
}

async fn report_html(State(state): State<AppState>, Query(q): Query<SelQ>) -> ApiResult {
    let body = (|| -> Result<String> {
        let store = lock(&state)?;
        let wdb = webindex::default_path(&state.db_path);
        report::html_with(&store, &q.sel, Some(&wdb))
    })()?;
    Ok(Json(json!({ "selector": q.sel, "html": body })))
}

async fn meta_extract(State(_state): State<AppState>, Query(q): Query<MetaQ>) -> ApiResult {
    let path = (|| -> Result<PathBuf> {
        if let Some(p) = q.path.filter(|p| !p.trim().is_empty()) {
            let pb = PathBuf::from(p);
            if !pb.is_file() {
                return Err(anyhow::anyhow!("not a file: {}", pb.display()));
            }
            return Ok(pb);
        }
        if let Some(name) = q.name.filter(|n| !n.trim().is_empty()) {
            if let Some(found) = find_file(&name) {
                return Ok(found);
            }
            return Err(anyhow::anyhow!("`{name}` not found in home folders"));
        }
        Err(anyhow::anyhow!("pass ?path= or ?name="))
    })()?;
    let v = meta::extract(&path)?;
    Ok(Json(v))
}

async fn crawl_url(State(_state): State<AppState>, Query(q): Query<CrawlQ>) -> ApiResult {
    let cfg = CrawlConfig {
        max_pages: q.pages.unwrap_or(6).clamp(1, 30),
        max_depth: q.depth.unwrap_or(1).clamp(0, 3),
        proxy: q.proxy,
        ..Default::default()
    };
    let url = q.url.clone();
    let v = tokio::task::spawn_blocking(move || crawl::crawl(&url, &cfg))
        .await
        .map_err(|e| ApiError::bad(format!("task: {e}")))??;
    Ok(Json(v))
}

async fn tg_probe(Query(q): Query<TgQ>) -> ApiResult {
    let posts = q.posts.unwrap_or(10).clamp(1, 50);
    let target = q.t.clone();
    let v = tokio::task::spawn_blocking(move || telegram::probe(&target, posts))
        .await
        .map_err(|e| ApiError::bad(format!("task: {e}")))??;
    Ok(Json(v))
}

async fn plugin_list() -> ApiResult {
    Ok(Json(plugins::list()))
}

async fn plugin_run(Query(q): Query<RunQ>) -> ApiResult {
    let (name, target) = (q.name.clone(), q.target.clone());
    let v = tokio::task::spawn_blocking(move || plugins::run(&name, &target))
        .await
        .map_err(|e| ApiError::bad(format!("task: {e}")))??;
    Ok(Json(v))
}

async fn engines_inspect(Query(q): Query<EnginesQ>) -> ApiResult {
    let path = PathBuf::from(q.path.clone());
    if !path.is_file() {
        return Err(ApiError::bad(format!("not a file: {}", path.display())));
    }
    let public_url = q.public_url.clone();
    let match_dir = q.match_dir.clone();
    let v = tokio::task::spawn_blocking(move || {
        let mut v = engines::analyze(&path, public_url.as_deref())?;
        if let Some(dir) = match_dir {
            let dh = engines::dhash(&path)?;
            v["local_match"] = engines::scan_dir(Path::new(&dir), dh, 50)?;
        }
        Ok::<Value, anyhow::Error>(v)
    })
    .await
    .map_err(|e| ApiError::bad(format!("task: {e}")))??;
    Ok(Json(v))
}

async fn stix_bundle(State(state): State<AppState>, Query(q): Query<SelQ>) -> ApiResult {
    let v = (|| -> Result<Value> {
        let store = lock(&state)?;
        report::stix(&store, &q.sel)
    })()?;
    Ok(Json(v))
}

async fn misp_event(State(state): State<AppState>, Query(q): Query<SelQ>) -> ApiResult {
    let v = (|| -> Result<Value> {
        let store = lock(&state)?;
        misp::event(&store, &q.sel)
    })()?;
    Ok(Json(v))
}

async fn wmn_scan(State(state): State<AppState>, Query(q): Query<WmnQ>) -> ApiResult {
    let username = q.u.clone();
    let opts = wmn::ScanOpts {
        limit: q.limit.unwrap_or(0),
        concurrency: 16,
        timeout: 12,
        refresh: false,
        deep: q.deep.unwrap_or(0) == 1,
        cats: q
            .cats
            .as_deref()
            .map(|s| {
                s.split(',')
                    .map(|c| c.trim().to_string())
                    .filter(|c| !c.is_empty())
                    .collect()
            })
            .unwrap_or_default(),
        sites: q
            .site
            .as_deref()
            .map(|s| {
                s.split(',')
                    .map(|c| c.trim().to_string())
                    .filter(|c| !c.is_empty())
                    .collect()
            })
            .unwrap_or_default(),
        proxy: None,
    };
    let v = tokio::task::spawn_blocking(move || wmn::scan_with(&username, &opts))
        .await
        .map_err(|e| ApiError::bad(format!("task: {e}")))??;
    if q.save.unwrap_or(0) == 1 {
        let u = v["username"].as_str().unwrap_or(&q.u).to_string();
        let store = state.db.clone();
        let result = v.clone();
        let saved = tokio::task::spawn_blocking(move || -> Result<usize> {
            let mut guard = store.lock().map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
            wmn::save(&mut guard, &result, &u, "wmn")
        })
        .await
        .map_err(|e| ApiError::bad(format!("task: {e}")))??;
        let mut out = v;
        out["saved"] = json!(saved);
        return Ok(Json(out));
    }
    Ok(Json(v))
}

#[derive(Deserialize)]
struct NameQ {
    q: String,
    #[serde(default)]
    city: Option<String>,
    #[serde(default)]
    offline: Option<u8>,
    #[serde(default)]
    deep: Option<u8>,
    #[serde(default)]
    limit_sites: Option<usize>,
    #[serde(default)]
    max_usernames: Option<usize>,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    lang: Option<String>,
}

async fn name_find(State(state): State<AppState>, Query(q): Query<NameQ>) -> ApiResult {
    let store = state.db.clone();
    let opts = namefind::NameOpts {
        city: q.city.clone(),
        online: q.offline.unwrap_or(0) != 1,
        deep: q.deep.unwrap_or(0) == 1,
        limit_sites: q.limit_sites.unwrap_or(150),
        max_usernames: q.max_usernames.unwrap_or(5),
        timeout: q.timeout.unwrap_or(8),
        proxy: None,
        lang: q.lang.clone(),
    };
    let query = q.q.clone();
    let v = tokio::task::spawn_blocking(move || -> Result<Value> {
        let guard = store.lock().map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        namefind::find(&guard, &query, &opts)
    })
    .await
    .map_err(|e| ApiError::bad(format!("task: {e}")))??;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct WebQ {
    q: String,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    deep: Option<u8>,
    #[serde(default)]
    engines: Option<String>,
    #[serde(default)]
    since: Option<String>,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    city: Option<String>,
    #[serde(default)]
    fetch: Option<usize>,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    max_seconds: Option<u64>,
    #[serde(default)]
    proxy: Option<String>,
    #[serde(default)]
    save: Option<u8>,
}

#[derive(Deserialize, Default)]
struct HybridQ {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn hybrid_get(State(state): State<AppState>, Query(q): Query<HybridQ>) -> ApiResult {
    let query = q.q.unwrap_or_default();
    let limit = q.limit.unwrap_or(20).clamp(1, 500);
    let v = (|| -> Result<Value> {
        let store = lock(&state)?;
        hybrid::hybrid_search(&store, &query, limit)
    })()?;
    Ok(Json(v))
}

#[derive(Deserialize, Default)]
struct InvestQ {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    deep: Option<u8>,
    #[serde(default)]
    engines: Option<String>,
    #[serde(default)]
    since: Option<String>,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    city: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    fetch: Option<usize>,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    depth: Option<usize>,
    #[serde(default)]
    pivots: Option<usize>,
    #[serde(default)]
    max_searches: Option<usize>,
    #[serde(default)]
    max_seconds: Option<u64>,
    #[serde(default)]
    save: Option<u8>,
    #[serde(default)]
    proxy: Option<String>,
}

async fn investigate_get(State(state): State<AppState>, Query(q): Query<InvestQ>) -> ApiResult {
    let opts = netplan::SearchOpts {
        mode: q.mode.unwrap_or_else(|| "balanced".into()),
        deep: q.deep.unwrap_or(0) != 0,
        engines: q
            .engines
            .as_deref()
            .map(|s| s.split(',').map(|e| e.trim().to_ascii_lowercase()).filter(|e| !e.is_empty()).collect())
            .unwrap_or_default(),
        since: q.since,
        lang: q.lang,
        region: q.region,
        limit: q.limit.unwrap_or(6).clamp(1, 100),
        city: q.city,
        fetch: q.fetch,
        timeout: q.timeout,
        max_seconds: None,
        proxy: q.proxy,
    };
    let iopts = netpivot::InvestigateOpts {
        depth: q.depth.unwrap_or(2).clamp(1, 3),
        max_pivots: q.pivots.unwrap_or(3).clamp(1, 8),
        max_searches: q.max_searches.unwrap_or(6).clamp(1, 20),
        max_seconds: q.max_seconds.unwrap_or(60).clamp(5, 300),
        save: q.save.unwrap_or(0) != 0,
        ..netpivot::InvestigateOpts::default()
    };
    let web_db = iopts.save.then(|| webindex::default_path(&state.db_path));
    let query = q.q.unwrap_or_default();
    let v = tokio::task::spawn_blocking(move || netpivot::investigate(&query, &opts, &iopts, web_db.as_deref()))
        .await
        .map_err(|e| ApiError::bad(format!("task: {e}")))??;
    Ok(Json(v))
}

#[derive(Deserialize, Default)]
struct GraphQ {
    #[serde(default)]
    sel: Option<String>,
    #[serde(default)]
    hops: Option<usize>,
    #[serde(default)]
    format: Option<String>,
}

async fn graph_get(State(state): State<AppState>, Query(q): Query<GraphQ>) -> ApiResult {
    let sel = q.sel.unwrap_or_default();
    let hops = q.hops.unwrap_or(2).clamp(1, 3);
    let fmt = q.format.unwrap_or_else(|| "json".into());
    let v = (|| -> Result<Value> {
        let store = lock(&state)?;
        let res = resolve::resolve(&store, &sel, hops)?;
        let a = graphx::analyze(&res);
        let mut out = graphx::as_json(&res, &a);
        identity::apply_graph(&webindex::default_path(&state.db_path), &mut out);
        if let Some(o) = out.as_object_mut() {
            o.insert("selector".into(), json!(sel));
            let ex = match fmt.as_str() {
                "graphml" => Some(graphx::graphml(&res)),
                "gexf" => Some(graphx::gexf(&res)),
                "dot" => Some(graphx::dot(&res)),
                "cypher" => Some(graphx::cypher(&res)),
                _ => None,
            };
            if let Some(t) = ex {
                o.insert("format".into(), json!(fmt));
                o.insert("export".into(), json!(t));
            }
        }
        Ok(out)
    })()?;
    Ok(Json(v))
}

#[derive(Deserialize, Default)]
struct WebdbQ {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    sel: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    days: Option<u32>,
}

async fn webdb_get(State(state): State<AppState>, Query(q): Query<WebdbQ>) -> ApiResult {
    let wdb = webindex::default_path(&state.db_path);
    let limit = q.limit.unwrap_or(30).clamp(1, 500);
    let v = match q.action.as_deref().unwrap_or("history") {
        "history" => json!({ "history": webindex::history(&wdb, limit)? }),
        "search" => json!({ "query": q.q.clone().unwrap_or_default(), "pages": webindex::search_pages(&wdb, q.q.as_deref().unwrap_or(""), limit)? }),
        "entity" => json!({ "selector": q.sel.clone().unwrap_or_default(), "mentions": webindex::find_entity(&wdb, q.sel.as_deref().unwrap_or(""), limit)? }),
        "docs" => json!({ "documents": webindex::list_documents(&wdb, q.domain.as_deref(), limit)? }),
        "stats" => webindex::stats(&wdb)?,
        "prune" => webindex::prune(&wdb, q.days.unwrap_or(30))?,
        other => return Err(ApiError::bad(format!("unknown action: {other}"))),
    };
    Ok(Json(v))
}

#[derive(Deserialize, Default)]
struct WebwatchQ {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    selector: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    engines: Option<String>,
    #[serde(default)]
    interval: Option<u64>,
    #[serde(default)]
    since: Option<String>,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    city: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    fetch: Option<usize>,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    max_seconds: Option<u64>,
    #[serde(default)]
    force: Option<u8>,
    #[serde(default)]
    unread: Option<u8>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    id: Option<i64>,
    #[serde(default)]
    all: Option<u8>,
    #[serde(default)]
    retry: Option<u8>,
}

async fn webwatch_get(State(state): State<AppState>, Query(q): Query<WebwatchQ>) -> ApiResult {
    let wdb = webindex::default_path(&state.db_path);
    let action = q.action.clone().unwrap_or_else(|| "ls".into());
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let v = match action.as_str() {
        "add" => {
            let opts = webwatch::WatchOpts {
                note: q.note.clone(),
                mode: q.mode.clone().unwrap_or_else(|| "balanced".into()),
                engines: q.engines.as_deref().map(|s| s.split(',').map(|e| e.trim().to_ascii_lowercase()).filter(|e| !e.is_empty()).collect()).unwrap_or_default(),
                since: q.since.clone(),
                lang: q.lang.clone(),
                region: q.region.clone(),
                city: q.city.clone(),
                interval_secs: q.interval.unwrap_or(3600).clamp(60, 2_592_000),
                fetch: q.fetch,
                timeout: q.timeout,
                max_seconds: q.max_seconds,
            };
            webwatch::add(&wdb, q.selector.as_deref().unwrap_or(""), &opts)?
        }
        "rm" => webwatch::remove(&wdb, q.target.as_deref().or(q.selector.as_deref()).unwrap_or(""))?,
        "alerts" => webwatch::alerts(&wdb, q.unread.unwrap_or(0) != 0, limit)?,
        "ack" => webwatch::ack(&wdb, q.id, q.all.unwrap_or(0) != 0)?,
        "run" => {
            let target = q.target.clone().or_else(|| q.selector.clone());
            let force = q.force.unwrap_or(0) != 0;
            let wdb2 = wdb.clone();
            tokio::task::spawn_blocking(move || webwatch::run(&wdb2, target.as_deref(), force))
                .await
                .map_err(|e| ApiError::bad(format!("task: {e}")))??
        }
        "deliver" => notify::deliver_pending(&wdb, limit, q.retry.unwrap_or(0) != 0)?,
        "delivery" => notify::status(&wdb, limit)?,
        "diffs" => webwatch::diffs(&wdb, q.target.as_deref().or(q.selector.as_deref()), limit)?,
        _ => webwatch::list(&wdb)?,
    };
    Ok(Json(v))
}

#[derive(Deserialize)]
struct CrossQ {
    #[serde(default, alias = "selector")]
    sel: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn cross_get(State(state): State<AppState>, Query(q): Query<CrossQ>) -> ApiResult {
    let sel = q.sel.unwrap_or_default();
    if sel.trim().is_empty() {
        return Err(ApiError::bad("sel is required"));
    }
    let wdb = webindex::default_path(&state.db_path);
    let limit = q.limit.unwrap_or(100);
    let arc = state.db.clone();
    let v = tokio::task::spawn_blocking(move || -> Result<Value> {
        let store = arc.lock().map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        cross::cross(&store, &wdb, &sel, limit)
    })
    .await
    .map_err(|e| ApiError::bad(format!("task: {e}")))?
    .map_err(ApiError::from)?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct CaseQ {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    basis: Option<String>,
    #[serde(default)]
    dir: Option<String>,
    #[serde(default)]
    doc: Option<String>,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default, alias = "sel")]
    selector: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    out: Option<String>,
}

async fn case_get(State(state): State<AppState>, Query(q): Query<CaseQ>) -> ApiResult {
    let wdb = webindex::default_path(&state.db_path);
    let action = q.action.clone().unwrap_or_else(|| "ls".into());
    let name = q.name.clone().unwrap_or_default();
    let lim = q.limit.unwrap_or(100).clamp(1, 500);
    let need_name = || -> Result<String> {
        if name.trim().is_empty() {
            anyhow::bail!("name is required");
        }
        Ok(name.trim().to_string())
    };
    match action.as_str() {
        "new" => {
            let n = need_name()?;
            let basis = q.basis.clone().unwrap_or_else(|| "consent".into());
            let dir = q.dir.as_ref().map(std::path::PathBuf::from);
            let v = casefile::new(&wdb, &n, q.title.as_deref(), q.subject.as_deref(), &basis, dir.as_deref())?;
            Ok(Json(v))
        }
        "ls" => Ok(Json(casefile::list(&wdb)?)),
        "show" => {
            let n = need_name()?;
            Ok(Json(casefile::show(&wdb, &n)?))
        }
        "add-doc" => {
            let n = need_name()?;
            let doc = q.doc.clone().or_else(|| q.selector.clone()).unwrap_or_default();
            Ok(Json(casefile::add_doc(&wdb, &n, &doc, q.note.as_deref())?))
        }
        "add-file" => {
            let n = need_name()?;
            let f = q.file.clone().unwrap_or_default();
            if f.trim().is_empty() {
                return Err(ApiError::bad("file is required"));
            }
            Ok(Json(casefile::add_file(&wdb, &n, std::path::Path::new(&f), q.source.as_deref(), q.note.as_deref())?))
        }
        "note" => {
            let n = need_name()?;
            let text = q.text.clone().or_else(|| q.note.clone()).unwrap_or_default();
            Ok(Json(casefile::add_note(&wdb, &n, &text)?))
        }
        "sync" => {
            let n = need_name()?;
            let sel = q.selector.clone().or_else(|| q.doc.clone()).unwrap_or_default();
            Ok(Json(casefile::sync(&wdb, &n, &sel, lim)?))
        }
        "report" => {
            let n = need_name()?;
            let arc = state.db.clone();
            let md = tokio::task::spawn_blocking(move || -> Result<String> {
                let store = arc.lock().map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
                casefile::report_md(Some(&store), &wdb, &n)
            })
            .await
            .map_err(|e| ApiError::bad(format!("task: {e}")))?
            .map_err(ApiError::from)?;
            Ok(Json(json!({ "name": name, "markdown": md })))
        }
        "export" => {
            let n = need_name()?;
            let out = q.out.as_ref().map(std::path::PathBuf::from);
            let arc = state.db.clone();
            let v = tokio::task::spawn_blocking(move || -> Result<Value> {
                let store = arc.lock().map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
                casefile::export(Some(&store), &wdb, &n, out.as_deref())
            })
            .await
            .map_err(|e| ApiError::bad(format!("task: {e}")))?
            .map_err(ApiError::from)?;
            Ok(Json(v))
        }
        other => Err(ApiError::bad(format!("unknown case action `{other}` (new|ls|show|add-doc|add-file|note|sync|report|export)"))),
    }
}

#[derive(Deserialize)]
struct PlaybookQ {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, alias = "sel")]
    selector: Option<String>,
    #[serde(default)]
    out: Option<String>,
    #[serde(default)]
    case: Option<String>,
    #[serde(default)]
    basis: Option<String>,
}

async fn playbook_get(State(state): State<AppState>, Query(q): Query<PlaybookQ>) -> ApiResult {
    let wdb = webindex::default_path(&state.db_path);
    let action = q.action.clone().unwrap_or_else(|| "ls".into());
    match action.as_str() {
        "show" => {
            let name = q.name.clone().unwrap_or_default();
            let p = playbook::get(&name)?;
            Ok(Json(serde_json::to_value(&p).map_err(|e| ApiError::bad(format!("{e:#}")))?))
        }
        "run" => {
            let name = q.name.clone().unwrap_or_else(|| "quick".into());
            let sel = q.selector.clone().unwrap_or_default();
            if sel.trim().is_empty() {
                return Err(ApiError::bad("sel is required"));
            }
            let out = q.out.as_ref().map(std::path::PathBuf::from);
            let case = q.case.clone();
            let basis = q.basis.clone();
            let arc = state.db.clone();
            let v = tokio::task::spawn_blocking(move || -> Result<Value> {
                let store = arc.lock().map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
                playbook::run(&store, &wdb, &name, &sel, out.as_deref(), case.as_deref(), basis.as_deref())
            })
            .await
            .map_err(|e| ApiError::bad(format!("task: {e}")))?
            .map_err(ApiError::from)?;
            Ok(Json(v))
        }
        _ => Ok(Json(playbook::list())),
    }
}

#[derive(Deserialize, Default)]
struct StoryQ {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default, alias = "selector")]
    sel: Option<String>,
    #[serde(default)]
    a: Option<String>,
    #[serde(default)]
    b: Option<String>,
    #[serde(default)]
    hours: Option<u32>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    md: Option<u8>,
    #[serde(default)]
    deliver: Option<u8>,
}

async fn story_get(State(state): State<AppState>, Query(q): Query<StoryQ>) -> ApiResult {
    let wdb = webindex::default_path(&state.db_path);
    let action = q.action.clone().unwrap_or_else(|| "timeline".into());
    let limit = q.limit.unwrap_or(200);
    match action.as_str() {
        "compare" => {
            let a = q.a.clone().unwrap_or_default();
            let b = q.b.clone().unwrap_or_default();
            if a.trim().is_empty() || b.trim().is_empty() {
                return Err(ApiError::bad("a and b are required"));
            }
            let v = tokio::task::spawn_blocking(move || story::compare(&wdb, &a, &b))
                .await
                .map_err(|e| ApiError::bad(format!("task: {e}")))?
                .map_err(ApiError::from)?;
            Ok(Json(v))
        }
        "digest" => {
            let hours = q.hours.unwrap_or(24);
            let md = q.md.unwrap_or(0) != 0;
            if q.deliver.unwrap_or(0) != 0 {
                let wdb2 = wdb.clone();
                let res = tokio::task::spawn_blocking(move || notify::send_digest(&wdb2, hours, limit))
                    .await
                    .map_err(|e| ApiError::bad(format!("task: {e}")))?;
                return match res {
                    Ok(v) => Ok(Json(v)),
                    Err(e) => Err(ApiError::bad(format!("{e:#}"))),
                };
            }
            let v = tokio::task::spawn_blocking(move || story::digest(&wdb, hours, limit))
                .await
                .map_err(|e| ApiError::bad(format!("task: {e}")))?
                .map_err(ApiError::from)?;
            if md {
                let text = story::digest_md(&v);
                Ok(Json(json!({"markdown": text, "digest": v})))
            } else {
                Ok(Json(v))
            }
        }
        _ => {
            let target = q.target.clone().or(q.sel.clone()).unwrap_or_default();
            if target.trim().is_empty() {
                return Err(ApiError::bad("target (case or selector) is required"));
            }
            let arc = state.db.clone();
            let v = tokio::task::spawn_blocking(move || -> Result<Value> {
                let store = arc.lock().map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
                story::timeline(Some(&store), &wdb, &target, limit)
            })
            .await
            .map_err(|e| ApiError::bad(format!("task: {e}")))?
            .map_err(ApiError::from)?;
            Ok(Json(v))
        }
    }
}

#[derive(Deserialize, Default)]
struct IdentityQ {
    #[serde(default)]
    action: Option<String>,
    #[serde(default, alias = "selector")]
    sel: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    decision: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    a: Option<String>,
    #[serde(default)]
    b: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    hops: Option<usize>,
}

async fn identity_get(State(state): State<AppState>, Query(q): Query<IdentityQ>) -> ApiResult {
    let wdb = webindex::default_path(&state.db_path);
    let action = q.action.clone().unwrap_or_else(|| "ls".into());
    let arc = state.db.clone();
    let v = tokio::task::spawn_blocking(move || -> Result<Value> {
        match action.as_str() {
            "set" | "add" => identity::set(
                &wdb,
                q.subject.as_deref().unwrap_or(""),
                q.target.as_deref().unwrap_or(""),
                q.decision.as_deref().unwrap_or("confirm"),
                q.note.as_deref(),
                q.actor.as_deref(),
            ),
            "rm" | "clear" | "delete" => identity::clear(&wdb, q.subject.as_deref().or(q.sel.as_deref()), q.target.as_deref()),
            "suggest" => {
                let sel = q.sel.as_deref().or(q.subject.as_deref()).unwrap_or("");
                if sel.trim().is_empty() {
                    return Err(anyhow::anyhow!("sel is required for suggest"));
                }
                let store = arc.lock().map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
                let res = resolve::resolve(&store, sel, q.hops.unwrap_or(2).clamp(1, 3))?;
                Ok(identity::suggest(&res, Some(&wdb), q.limit.unwrap_or(25)))
            }
            "path" => {
                let from = q.a.as_deref().or(q.sel.as_deref()).unwrap_or("");
                let to = q.b.as_deref().or(q.target.as_deref()).unwrap_or("");
                if from.trim().is_empty() || to.trim().is_empty() {
                    return Err(anyhow::anyhow!("a and b selectors are required for path"));
                }
                let store = arc.lock().map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
                let res = resolve::resolve(&store, from, 3)?;
                Ok(identity::shortest_path(&res, from, to, q.hops.unwrap_or(6)))
            }
            _ => identity::list(&wdb, q.sel.as_deref().or(q.subject.as_deref())),
        }
    })
    .await
    .map_err(|e| ApiError::bad(format!("task: {e}")))?
    .map_err(ApiError::from)?;
    Ok(Json(v))
}

#[derive(Deserialize, Default)]
struct NarrativeQ {
    #[serde(default, alias = "selector")]
    sel: Option<String>,
    #[serde(default)]
    max_chars: Option<usize>,
}

async fn narrative_get(State(state): State<AppState>, Query(q): Query<NarrativeQ>) -> ApiResult {
    let sel = q.sel.unwrap_or_default();
    if sel.trim().is_empty() {
        return Err(ApiError::bad("sel is required"));
    }
    let max_chars = q.max_chars.unwrap_or(12000);
    let wdb = webindex::default_path(&state.db_path);
    let arc = state.db.clone();
    let v = tokio::task::spawn_blocking(move || -> Result<Value> {
        let store = arc.lock().map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        llm::narrative(&store, &wdb, &sel, max_chars)
    })
    .await
    .map_err(|e| ApiError::bad(format!("task: {e}")))?
    .map_err(ApiError::from)?;
    Ok(Json(v))
}

async fn doctor_get(State(state): State<AppState>) -> ApiResult {
    let wdb = webindex::default_path(&state.db_path);
    let arc = state.db.clone();
    let v = tokio::task::spawn_blocking(move || -> Result<Value> {
        let store = arc.lock().map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        story::doctor(&store, &wdb)
    })
    .await
    .map_err(|e| ApiError::bad(format!("task: {e}")))?
    .map_err(ApiError::from)?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct TgcrawlQ {
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    pages: Option<usize>,
    #[serde(default)]
    per_page: Option<usize>,
    #[serde(default)]
    save: Option<u8>,
}

async fn tgcrawl_get(State(state): State<AppState>, Query(q): Query<TgcrawlQ>) -> ApiResult {
    let wdb = webindex::default_path(&state.db_path);
    let target = q.target.unwrap_or_default();
    if target.trim().is_empty() {
        return Err(ApiError::bad("target is required (channel handle or t.me URL)"));
    }
    let pages = q.pages.unwrap_or(3).clamp(1, 20);
    let per_page = q.per_page.unwrap_or(50).clamp(1, 100);
    let save = q.save.unwrap_or(1) != 0;
    let v = tokio::task::spawn_blocking(move || {
        telegram::archive(&target, pages, per_page, if save { Some(&wdb) } else { None })
    })
    .await
    .map_err(|e| ApiError::bad(format!("task: {e}")))??;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct JobsQ {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    id: Option<i64>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    engines: Option<String>,
    #[serde(default)]
    since: Option<String>,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    city: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    fetch: Option<usize>,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    max_seconds: Option<u64>,
    #[serde(default)]
    pages: Option<usize>,
    #[serde(default)]
    per_page: Option<usize>,
    #[serde(default)]
    max_pages: Option<usize>,
    #[serde(default)]
    depth: Option<usize>,
    #[serde(default)]
    save: Option<u8>,
    #[serde(default)]
    max: Option<usize>,
    #[serde(default)]
    status: Option<String>,
}

async fn jobs_get(State(state): State<AppState>, Query(q): Query<JobsQ>) -> ApiResult {
    let wdb = webindex::default_path(&state.db_path);
    let action = q.action.clone().unwrap_or_else(|| "ls".into());
    let v = match action.as_str() {
        "add" => {
            let kind = q.kind.clone().unwrap_or_default();
            let mut map = serde_json::Map::new();
            let mut put = |k: &str, v: Option<Value>| {
                if let Some(v) = v {
                    if !v.is_null() {
                        map.insert(k.into(), v);
                    }
                }
            };
            put("query", q.query.clone().map(Value::String));
            put("target", q.target.clone().map(Value::String));
            put("url", q.url.clone().map(Value::String));
            put("mode", q.mode.clone().map(Value::String));
            put("engines", q.engines.clone().map(Value::String));
            put("since", q.since.clone().map(Value::String));
            put("lang", q.lang.clone().map(Value::String));
            put("region", q.region.clone().map(Value::String));
            put("city", q.city.clone().map(Value::String));
            put("limit", q.limit.map(|x| json!(x)));
            put("fetch", q.fetch.map(|x| json!(x)));
            put("timeout", q.timeout.map(|x| json!(x)));
            put("max_seconds", q.max_seconds.map(|x| json!(x)));
            put("pages", q.pages.map(|x| json!(x)));
            put("per_page", q.per_page.map(|x| json!(x)));
            put("max_pages", q.max_pages.map(|x| json!(x)));
            put("depth", q.depth.map(|x| json!(x)));
            put("save", q.save.map(|x| json!(x != 0)));
            jobs::enqueue(&wdb, &kind, Value::Object(map))?
        }
        "show" => {
            let id = q.id.ok_or_else(|| ApiError::bad("id is required"))?;
            jobs::get(&wdb, id)?
        }
        "cancel" => {
            let id = q.id.ok_or_else(|| ApiError::bad("id is required"))?;
            jobs::cancel(&wdb, id)?
        }
        "run" => {
            let max = q.max.unwrap_or(0);
            let arc = state.db.clone();
            let wdb2 = wdb.clone();
            tokio::task::spawn_blocking(move || -> Result<Value> {
                let mut store = arc.lock().map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
                jobs::run_queue(&mut store, &wdb2, max)
            })
            .await
            .map_err(|e| ApiError::bad(format!("task: {e}")))?
            .map_err(ApiError::from)?
        }
        _ => jobs::list(&wdb, q.limit.unwrap_or(30), q.status.as_deref())?,
    };
    Ok(Json(v))
}

async fn web_engines() -> ApiResult {
    Ok(Json(json!(connectors::catalog())))
}

async fn web_search(State(state): State<AppState>, Query(q): Query<WebQ>) -> ApiResult {
    let opts = netplan::SearchOpts {
        mode: q.mode.unwrap_or_else(|| "balanced".into()),
        deep: q.deep.unwrap_or(0) != 0,
        engines: q
            .engines
            .as_deref()
            .map(|s| {
                s.split(',')
                    .map(|e| e.trim().to_ascii_lowercase())
                    .filter(|e| !e.is_empty())
                    .collect()
            })
            .unwrap_or_default(),
        since: q.since,
        lang: q.lang,
        region: q.region,
        limit: q.limit.unwrap_or(20).clamp(1, 100),
        city: q.city,
        fetch: q.fetch,
        timeout: q.timeout,
        max_seconds: q.max_seconds,
        proxy: q.proxy,
    };
    let web_db = (q.save.unwrap_or(0) != 0).then(|| webindex::default_path(&state.db_path));
    let query = q.q.clone();
    let v = tokio::task::spawn_blocking(move || netsearch::search(&query, &opts, web_db.as_deref()))
        .await
        .map_err(|e| ApiError::bad(format!("task: {e}")))??;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct WatchReq {
    selector: String,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Deserialize)]
struct AlertsQ {
    #[serde(default)]
    all: Option<u8>,
}

async fn watch_list(State(state): State<AppState>) -> ApiResult {
    let store = lock(&state)?;
    Ok(Json(watch::list(&store)?))
}

async fn watch_add(State(state): State<AppState>, Json(req): Json<WatchReq>) -> ApiResult {
    let (id, created) = {
        let store = lock(&state)?;
        watch::add(&store, &req.selector, req.note.as_deref())?
    };
    Ok(Json(json!({ "id": id, "created": created })))
}

async fn watch_run_http(State(state): State<AppState>) -> ApiResult {
    let db = state.db.clone();
    let v = tokio::task::spawn_blocking(move || -> Result<Value> {
        let store = db.lock().map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        watch::run(&store)
    })
    .await
    .map_err(|e| ApiError::bad(format!("task: {e}")))??;
    Ok(Json(v))
}

async fn alerts_list(State(state): State<AppState>, Query(q): Query<AlertsQ>) -> ApiResult {
    let store = lock(&state)?;
    Ok(Json(watch::alerts(&store, q.all.unwrap_or(0) == 1)?))
}

async fn alerts_ack(State(state): State<AppState>) -> ApiResult {
    let store = lock(&state)?;
    Ok(Json(json!({ "acked": watch::ack(&store)? })))
}

/// MCP over HTTP: one JSON-RPC message per POST, no sessions. Enough for
/// clients that speak the streamable-HTTP transport without SSE.
async fn mcp_http(State(state): State<AppState>, Json(req): Json<Value>) -> Response {
    let db = state.db.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<Option<Value>> {
        let mut store = db.lock().map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        Ok(mcp::handle(&mut store, &req))
    })
    .await;

    match result {
        Ok(Ok(Some(v))) => Json(v).into_response(),
        Ok(Ok(None)) => StatusCode::ACCEPTED.into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("{e:#}") })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("task: {e}") })),
        )
            .into_response(),
    }
}

async fn ingest_dump(State(state): State<AppState>, Json(req): Json<IngestReq>) -> ApiResult {
    let v = (|| -> Result<Value> {
        let path = PathBuf::from(&req.path);
        if !path.exists() {
            return Err(anyhow::anyhow!("path not found: {}", path.display()));
        }
        let files = collect_files(&path)?;
        if files.is_empty() {
            return Err(anyhow::anyhow!("no ingestable files under {}", path.display()));
        }
        let mut store = lock(&state)?;
        let mut lines = 0usize;
        let mut written = 0usize;
        for f in &files {
            let st = ingest::ingest_path(&mut store, f, &req.source)?;
            lines += st.lines;
            written += st.written;
            let (name, format, sha, size) = ingest::file_meta(f)?;
            store.record_ingestion(
                &req.source,
                &name,
                &format,
                &sha,
                size,
                st.written as i64,
                &f.display().to_string(),
                &report::now_iso8601(),
            )?;
        }
        Ok(json!({
            "files": files.iter().map(|f| f.display().to_string()).collect::<Vec<_>>(),
            "lines": lines,
            "written": written,
            "total": store.total()?,
        }))
    })()?;
    Ok(Json(v))
}

/// Larger dumps are streamed to disk, then ingested in the blocking pool.
const MAX_UPLOAD: u64 = 512 * 1024 * 1024;

fn sanitize_name(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    let cleaned: String = base
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' })
        .collect();
    if cleaned.is_empty() || cleaned.starts_with('.') {
        "upload.bin".to_string()
    } else {
        cleaned.chars().take(120).collect()
    }
}

fn default_source(name: &str) -> String {
    let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or(name);
    let cleaned: String = stem
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c))
        .collect();
    if cleaned.is_empty() {
        "upload".to_string()
    } else {
        cleaned.chars().take(48).collect()
    }
}

/// Best-effort format detection for uploads that arrive without a filename.
fn sniff_ext(path: &Path) -> &'static str {
    use std::io::{BufRead, BufReader, Read};
    let Ok(mut f) = std::fs::File::open(path) else {
        return "txt";
    };
    let mut head = [0u8; 16];
    let n = f.read(&mut head).unwrap_or(0);
    if n == 16 && &head == b"SQLite format 3\0" {
        return "db";
    }
    let mut line = String::new();
    let mut reader = BufReader::new(f);
    let _ = reader.read_line(&mut line);
    if line.contains('\t') && !line.contains(',') {
        return "tsv";
    }
    if line.contains(',') {
        return "csv";
    }
    "txt"
}

async fn upload(
    State(state): State<AppState>,
    Query(q): Query<UploadQ>,
    body: Body,
) -> ApiResult {
    let given_name = q.name.as_deref().map(sanitize_name);
    let name = given_name.clone().unwrap_or_else(|| "upload.bin".to_string());
    let source = q
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_name(s).to_lowercase())
        .unwrap_or_else(|| default_source(&name));

    let dir = state
        .db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
        .join("uploads");
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| ApiError::bad(format!("create {}: {e}", dir.display())))?;

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let dest = dir.join(format!("{stamp}-{name}"));
    let mut file = tokio::fs::File::create(&dest)
        .await
        .map_err(|e| ApiError::bad(format!("create {}: {e}", dest.display())))?;

    let mut stream = body.into_data_stream();
    let mut total: u64 = 0;
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(c) => c,
            Err(e) => {
                let _ = tokio::fs::remove_file(&dest).await;
                return Err(ApiError::bad(format!("upload aborted: {e}")));
            }
        };
        total += chunk.len() as u64;
        if total > MAX_UPLOAD {
            drop(file);
            let _ = tokio::fs::remove_file(&dest).await;
            return Err(ApiError::bad("upload too large: max 512 MiB per file"));
        }
        if let Err(e) = file.write_all(&chunk).await {
            drop(file);
            let _ = tokio::fs::remove_file(&dest).await;
            return Err(ApiError::bad(format!("write {}: {e}", dest.display())));
        }
    }
    let _ = file.flush().await;
    drop(file);
    if total == 0 {
        let _ = tokio::fs::remove_file(&dest).await;
        return Err(ApiError::bad("empty upload"));
    }

    let mut dest = dest;
    let mut display_name = name.clone();
    if given_name.is_none() {
        let ext = sniff_ext(&dest);
        let renamed = dest.with_extension(ext);
        if renamed != dest {
            std::fs::rename(&dest, &renamed)
                .map_err(|e| ApiError::bad(format!("rename {}: {e}", dest.display())))?;
            dest = renamed;
        }
        display_name = format!("upload.{ext}");
    }

    let dest2 = dest.clone();
    let src2 = source.clone();
    let orig_name = display_name.clone();
    let db = state.db.clone();
    let task = tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut store = db.lock().map_err(|_| anyhow::anyhow!("db lock poisoned"))?;
        let stats = ingest::ingest_path(&mut store, &dest2, &src2)?;
        let (_stored, format, sha, size) = ingest::file_meta(&dest2)?;
        store.record_ingestion(
            &src2,
            &orig_name,
            &format,
            &sha,
            size,
            stats.written as i64,
            &dest2.display().to_string(),
            &report::now_iso8601(),
        )?;
        Ok(json!({
            "source": src2,
            "file": orig_name,
            "format": format,
            "sha256": sha,
            "size_bytes": size,
            "lines": stats.lines,
            "written": stats.written,
            "total": store.total()?,
            "saved_to": dest2.display().to_string(),
        }))
    })
    .await;

    match task {
        Ok(Ok(v)) => Ok(Json(v)),
        Ok(Err(e)) => {
            let _ = tokio::fs::remove_file(&dest).await;
            Err(e.into())
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&dest).await;
            Err(ApiError::bad(format!("ingest task failed: {e}")))
        }
    }
}

async fn uploads(State(state): State<AppState>) -> ApiResult {
    let v = (|| -> Result<Value> {
        let store = lock(&state)?;
        Ok(json!(store.ingestions()?))
    })()?;
    Ok(Json(v))
}

async fn drop_source(State(state): State<AppState>, Query(q): Query<SourceQ>) -> ApiResult {
    let mut store = lock(&state)?;
    let (recs, logs) = store.drop_source(&q.name)?;
    Ok(Json(json!({
        "source": q.name,
        "deleted_records": recs,
        "deleted_ingestions": logs,
        "total": store.total()?,
    })))
}

fn collect_files(path: &Path) -> Result<Vec<PathBuf>> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut out = Vec::new();
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_file() {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}

/// Look for a dropped filename in the usual user folders (shallow walk).
fn find_file(name: &str) -> Option<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)?;
    let mut roots = Vec::new();
    for sub in [
        "Downloads",
        "Desktop",
        "Pictures",
        "Documents",
        "Videos",
        "OneDrive\\Downloads",
        "OneDrive\\Desktop",
        "OneDrive\\Pictures",
    ] {
        let p = home.join(sub);
        if p.is_dir() {
            roots.push(p);
        }
    }
    for root in roots {
        if let Some(found) = walk(&root, name, 0) {
            return Some(found);
        }
    }
    None
}

fn walk(dir: &Path, name: &str, depth: usize) -> Option<PathBuf> {
    if depth > 3 {
        return None;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return None;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if let Some(f) = walk(&p, name, depth + 1) {
                return Some(f);
            }
        } else if p
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case(name))
            .unwrap_or(false)
        {
            return Some(p);
        }
    }
    None
}

async fn consent_status(State(state): State<AppState>, Query(q): Query<ConsentQ>) -> ApiResult {
    let guard = state
        .db
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "db lock poisoned".into()))?;
    Ok(Json(consent::status(&guard, &q.sel)?))
}

async fn subject_list(State(state): State<AppState>) -> ApiResult {
    let guard = state
        .db
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "db lock poisoned".into()))?;
    Ok(Json(consent::list_json(&guard)?))
}

async fn face_scan(Query(q): Query<FaceQ>) -> ApiResult {
    let v = tokio::task::spawn_blocking(move || -> Result<Value> {
        if let Some(model) = q.model.as_deref() {
            #[cfg(feature = "onnx")]
            {
                let nf = crate::neural::NeuralFace::load(Path::new(model))?;
                let emb = nf.embed(Path::new(&q.path))?;
                let mut v = crate::neural::result(Path::new(model), Path::new(&q.path), &emb);
                if let Some(dir) = q.match_dir.as_deref() {
                    let hits = nf.scan(
                        Path::new(dir),
                        &emb,
                        q.threshold.unwrap_or(0.5),
                        50,
                    )?;
                    v["matches"] = json!(hits);
                }
                return Ok(v);
            }
            #[cfg(not(feature = "onnx"))]
            {
                let _ = model;
                anyhow::bail!(
                    "нейро-эмбеддер не вкомпилирован; пересобери: cargo build --release --features onnx"
                );
            }
        }
        let mut v = face::describe(Path::new(&q.path))?;
        if let Some(dir) = q.match_dir.as_deref() {
            let sig = face::signature(Path::new(&q.path))?;
            let hits = face::scan(
                Path::new(dir),
                &sig,
                q.threshold.unwrap_or(0.88),
                50,
            );
            v["matches"] = json!(hits);
        }
        Ok(v)
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
    Ok(Json(v))
}

async fn evidence_pdf(Query(q): Query<EvidenceQ>) -> Result<impl IntoResponse, ApiError> {
    let theme = q.theme.unwrap_or_else(|| "dark".into());
    let data = tokio::task::spawn_blocking(move || {
        pdf::evidence_bytes(Path::new(&q.dir), &theme)
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
    Ok(([(header::CONTENT_TYPE, "application/pdf")], data))
}

async fn evidence_verify(Query(q): Query<EvidenceQ>) -> ApiResult {
    let v = tokio::task::spawn_blocking(move || evidence::verify(Path::new(&q.dir)))
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
    Ok(Json(v))
}
