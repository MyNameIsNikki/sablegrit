mod audit;
mod consent;
mod crawl;
mod engines;
mod evidence;
mod face;
mod ingest;
mod mcp;
mod connectors;
mod meta;
mod misp;
mod models;
mod namefind;
mod neteval;
mod netmatch;
mod netplan;
mod netrank;
mod netsearch;
mod pdf;
mod plugins;
mod report;
mod resolve;
mod search;
mod store;
mod telegram;
mod tui;
mod verify;
mod watch;
mod webindex;
mod wmn;

#[cfg(feature = "onnx")]
mod neural;


mod web;

use anyhow::Result;
use clap::{Parser, Subcommand};
use serde_json::json;
use std::path::PathBuf;

use crate::models::Kind;
use crate::store::Store;

#[derive(Parser)]
#[command(
    name = "sablegrit",
    version,
    about = "Sablegrit — local-first OSINT leak index and person-graph engine"
)]
struct Cli {
    /// Path to the local index database.
    #[arg(long, global = true, default_value = "sablegrit.db")]
    db: PathBuf,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Ingest one or more leaked dumps (csv/tsv/txt/sqlite).
    Ingest {
        /// File or directory of dumps.
        path: PathBuf,
        /// Logical source label recorded on every row.
        #[arg(long)]
        source: String,
    },

    /// Exact lookup by selector: email:, phone:, username:, hash:.
    Lookup {
        selector: String,
        #[arg(long)]
        json: bool,
    },

    /// Smart search across the local index: multi-token, prefix, key:value
    /// filters, translit, phone digits, typo fallback, relevance ranking.
    Search {
        query: String,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Restrict to one ingested source (database).
        #[arg(long)]
        source: Option<String>,
        /// Print raw JSON with scores and matched fields.
        #[arg(long)]
        json: bool,
    },

    /// Index statistics.
    Stats,

    /// List your ingested databases (file, size, rows, hash).
    Sources {
        #[arg(long)]
        json: bool,
    },

    /// Drop one of your databases from the local index.
    Drop {
        source: String,
        /// Skip the confirmation prompt.
        #[arg(long)]
        yes: bool,
    },

    /// Corroboration / contradiction report for a selector.
    Verify { selector: String },

    /// Render a dossier for a selector (Markdown, --html graph, or --pdf).
    Dossier {
        selector: String,
        /// Write to a file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Emit a self-contained HTML person-graph instead of Markdown.
        #[arg(long)]
        html: bool,
        /// Emit a PDF dossier (offline, embedded monospace font).
        #[arg(long)]
        pdf: bool,
        /// PDF palette: `dark` (default) or `light` for printing.
        #[arg(long, default_value = "dark")]
        theme: String,
        /// Refuse to render unless a legal basis is recorded for the subject.
        #[arg(long)]
        strict: bool,
    },

    /// Resolve identifier clusters, graph and timeline (JSON).
    Resolve {
        selector: String,
        /// How many identifier hops to expand (1..=3).
        #[arg(long, default_value_t = 2)]
        hops: usize,
        /// Refuse to resolve unless a legal basis is recorded for the subject.
        #[arg(long)]
        strict: bool,
    },

    /// Safely fetch a public page: deny-list, byte cap, no execution.
    Crawl {
        url: String,
        #[arg(long, default_value_t = 1)]
        depth: usize,
        #[arg(long, default_value_t = 8)]
        max_pages: usize,
        #[arg(long)]
        allow_private: bool,
        /// Optional HTTP proxy, e.g. socks5h://127.0.0.1:9050 for Tor.
        #[arg(long)]
        proxy: Option<String>,
        #[arg(long)]
        json: bool,
    },

    /// Public Wayback snapshots for a URL (CDX API).
    Wayback {
        url: String,
        #[arg(long, default_value_t = 40)]
        limit: usize,
    },

    /// Extract EXIF / media metadata from a local file.
    Meta { file: PathBuf },

    /// Perceptual hashes, local avatar matching and reverse-search entry points.
    Engines {
        image: PathBuf,
        /// URLs for reverse search of an already-public copy.
        #[arg(long)]
        public_url: Option<String>,
        /// Folder of candidate photos to rank by perceptual distance.
        #[arg(long)]
        match_dir: Option<PathBuf>,
        /// Upload to Yandex Images (leaves this machine — explicit opt-in).
        #[arg(long)]
        upload: bool,
    },

    /// Find photos and social profiles by full name (ФИО): local index + public profiles.
    Name {
        /// Full name, e.g. "Иван Петров" (tokens may be given separately).
        #[arg(required = true, num_args = 1..)]
        query: Vec<String>,
        /// Optional city: added to search links.
        #[arg(long)]
        city: Option<String>,
        /// Local index and search links only — do not touch the network.
        #[arg(long)]
        offline: bool,
        /// Weak-signal second pass in WMN.
        #[arg(long)]
        deep: bool,
        /// Sites checked per username (0 = all ~690).
        #[arg(long, default_value_t = 150)]
        limit_sites: usize,
        /// Max candidate usernames probed online.
        #[arg(long, default_value_t = 5)]
        max_usernames: usize,
        /// Per-request timeout in seconds.
        #[arg(long, default_value_t = 8)]
        timeout: u64,
        /// Outbound proxy for probes: http://host:port or socks5h://127.0.0.1:9050 (Tor).
        #[arg(long)]
        proxy: Option<String>,
        /// Print raw JSON.
        #[arg(long)]
        json: bool,
    },

    /// Open-web meta-search: query plan, keyless (and env-keyed) connectors,
    /// RRF fusion, page-text verification and optional local web.db snapshots.
    Web {
        /// Email, phone, @username, full name, hash, domain, URL or free text.
        #[arg(required = true, num_args = 1..)]
        query: Vec<String>,
        /// Search budget: fast, balanced or deep.
        #[arg(long, default_value = "balanced")]
        mode: String,
        /// Shorthand for --mode deep (more variants, dorks, pages).
        #[arg(long)]
        deep: bool,
        /// Comma-separated connector ids (duckduckgo,searxng,brave,google_cse,
        /// wikipedia,hackernews,github,bluesky,mastodon,wayback,crt).
        #[arg(long)]
        engines: Option<String>,
        /// Lower bound for publication dates (2020 or 2020-06-01).
        #[arg(long)]
        since: Option<String>,
        /// Language hint (ru, en, ...).
        #[arg(long)]
        lang: Option<String>,
        /// Region hint for DuckDuckGo (ru-ru, us-en, ...).
        #[arg(long)]
        region: Option<String>,
        /// Maximum hits returned (1..=100).
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Optional city added to name queries and match context.
        #[arg(long)]
        city: Option<String>,
        /// Top pages to fetch for selector verification (0..=20; default by mode).
        #[arg(long)]
        fetch: Option<usize>,
        /// Per-request timeout in seconds (3..=30).
        #[arg(long)]
        timeout: Option<u64>,
        /// Whole-search time budget in seconds (5..=180).
        #[arg(long)]
        max_seconds: Option<u64>,
        /// Optional HTTP/SOCKS proxy, e.g. socks5h://127.0.0.1:9050.
        #[arg(long)]
        proxy: Option<String>,
        /// Save queries, hits, snapshots and entities into web.db next to --db.
        #[arg(long)]
        save: bool,
        /// Print raw JSON.
        #[arg(long)]
        json: bool,
    },

    /// Public telegram profile / channel preview from t.me.
    Tg {
        target: String,
        #[arg(long, default_value_t = 12)]
        posts: usize,
    },

    /// Read-only enrichment plugins (crtsh, dns, github, hibp, dorks).
    Plugin {
        #[command(subcommand)]
        cmd: PluginCmd,
    },

    /// WhatsMyName: public profile presence across 600+ sites (read-only).
    Wmn {
        username: String,
        /// Cap the number of sites to check (0 = all).
        #[arg(long, default_value_t = 0)]
        limit: usize,
        /// In-flight requests.
        #[arg(long, default_value_t = 16)]
        concurrency: usize,
        /// Per-request timeout in seconds.
        #[arg(long, default_value_t = 12)]
        timeout: u64,
        /// Only these WhatsMyName categories (comma separated, e.g. social,forum).
        #[arg(long)]
        cats: Option<String>,
        /// Second pass for inconclusive sites: check the human-facing page.
        #[arg(long)]
        deep: bool,
        /// Ignore the 24h dataset cache and refetch WhatsMyName data.
        #[arg(long)]
        refresh: bool,
        /// Only sites whose name contains this text (comma list: github,reddit).
        #[arg(long)]
        site: Option<String>,
        /// Outbound proxy for probes: http://host:port or socks5h://127.0.0.1:9050 (Tor).
        #[arg(long)]
        proxy: Option<String>,
        /// Write found profiles to a CSV file.
        #[arg(long)]
        csv: Option<PathBuf>,
        /// Store found profiles as records so lookup/resolve/dossier see them.
        #[arg(long)]
        save: bool,
        /// Source label for saved records.
        #[arg(long, default_value = "wmn")]
        source: String,
        #[arg(long)]
        json: bool,
    },

    /// Export a STIX 2.1 bundle for a selector.
    Stix {
        selector: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Export a MISP 2.4 event (distribution 0, to_ids false).
    Misp {
        selector: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Self-audit: where did your own identifiers leak, and what to do.
    Audit {
        /// Selectors or bare values (email:, phone:, username:, hash:).
        #[arg(required = true)]
        targets: Vec<String>,
        /// Also run read-only public checks (hibp/github) when a key exists.
        #[arg(long)]
        online: bool,
        /// Print raw JSON instead of the human summary.
        #[arg(long)]
        json: bool,
        /// Write a markdown remediation report.
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Record the legal basis for working on a subject (consent, self, ...).
    Subject {
        #[command(subcommand)]
        cmd: SubjectCmd,
    },

    /// Local appearance descriptor + folder matching (consented subjects only).
    Face {
        image: PathBuf,
        /// Rank images in this folder against the descriptor.
        #[arg(long)]
        match_dir: Option<PathBuf>,
        /// Minimum cosine similarity (0..1) reported as a candidate.
        #[arg(long, default_value_t = 0.88)]
        threshold: f32,
        /// Optional ONNX face-embedding model (needs `--features onnx`).
        #[arg(long)]
        model: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },

    /// Evidence-grade case folder with a hash-chained custody log.
    Evidence {
        #[command(subcommand)]
        cmd: EvidenceCmd,
    },

    /// Launch the local dashboard (loopback only).
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 6767)]
        port: u16,
    },

    /// Serve MCP (Model Context Protocol) over stdio for agent clients.
    Mcp,

    /// Terminal dashboard with watchlist and alerts.
    Tui,

    /// Watchlist: alert when a selector's local picture changes.
    Watch {
        #[command(subcommand)]
        cmd: WatchCmd,
    },

    /// Show watchlist alerts (unread by default).
    Alerts {
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
        /// Mark every unread alert as seen.
        #[arg(long)]
        ack: bool,
    },
}

#[derive(Subcommand)]
enum PluginCmd {
    /// List discovered plugins and whether their key is present.
    List,
    /// Run one plugin against a target.
    Run { name: String, target: String },
    /// Run every plugin against a target (failures are reported, not fatal).
    All { target: String },
}

#[derive(Subcommand)]
enum WatchCmd {
    /// Watch a selector; alerts appear when its local picture changes.
    Add {
        selector: String,
        #[arg(long)]
        note: Option<String>,
    },
    /// List watched selectors and unread counts.
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// Stop watching a selector.
    Rm { selector: String },
    /// Re-check every watch locally and record alerts.
    Run {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum SubjectCmd {
    /// Record or update the legal basis.
    Set {
        entity: String,
        /// self | consent | contract | legal_obligation | public_interest | test
        #[arg(long, default_value = "consent")]
        basis: String,
        #[arg(long)]
        note: Option<String>,
        /// ISO date after which the basis no longer applies, e.g. 2027-01-31.
        #[arg(long)]
        expires: Option<String>,
    },
    /// Show the recorded basis for one subject.
    Get { entity: String },
    /// List every recorded subject.
    List,
    /// Forget a subject's basis.
    Rm { entity: String },
}

#[derive(Subcommand)]
enum EvidenceCmd {
    /// Create a case folder: manifest.json + empty chain.jsonl.
    Init {
        dir: PathBuf,
        #[arg(long)]
        case: String,
        #[arg(long)]
        subject: Option<String>,
        #[arg(long, default_value = "consent")]
        basis: String,
    },
    /// Hash a file and append it to the custody chain.
    Add {
        dir: PathBuf,
        file: PathBuf,
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        note: Option<String>,
    },
    /// Recompute the chain and re-hash every referenced file.
    Verify {
        dir: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Render the case as a PDF custody record.
    Seal {
        dir: PathBuf,
        /// Output path (default: <dir>/evidence.pdf).
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value = "dark")]
        theme: String,
    },
}

struct WebArgs {
    query: Vec<String>,
    mode: String,
    deep: bool,
    engines: Option<String>,
    since: Option<String>,
    lang: Option<String>,
    region: Option<String>,
    limit: usize,
    city: Option<String>,
    fetch: Option<usize>,
    timeout: Option<u64>,
    max_seconds: Option<u64>,
    proxy: Option<String>,
    save: bool,
    json: bool,
}

fn run_web_cmd(db: &std::path::Path, args: WebArgs) -> Result<()> {
    let WebArgs {
        query, mode, deep, engines, since, lang, region, limit, city, fetch, timeout,
        max_seconds, proxy, save, json,
    } = args;

            let q = query.join(" ");
            let opts = netplan::SearchOpts {
                mode,
                deep,
                engines: engines
                    .as_deref()
                    .map(|s| {
                        s.split(',')
                            .map(|e| e.trim().to_ascii_lowercase())
                            .filter(|e| !e.is_empty())
                            .collect()
                    })
                    .unwrap_or_default(),
                since,
                lang,
                region,
                limit,
                city,
                fetch,
                timeout,
                max_seconds,
                proxy,
            };
            let web_db = save.then(|| webindex::default_path(db));
            let v = netsearch::search(&q, &opts, web_db.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                let plan = &v["plan"];
                let st = &v["stats"];
                println!(
                    "[=] {} · тип: {} · режим: {} · {} ms",
                    v["query"].as_str().unwrap_or(&q),
                    plan["kind"].as_str().unwrap_or("?"),
                    plan["mode"].as_str().unwrap_or("?"),
                    st["elapsed_ms"]
                );
                let qs: Vec<String> = plan["queries"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|x| format!("{} ({})", x["q"].as_str().unwrap_or(""), x["purpose"].as_str().unwrap_or("")))
                    .collect();
                if !qs.is_empty() {
                    println!("[=] запросы: {}", qs.join(" · "));
                }
                if let Some(ds) = plan["dorks"].as_array().filter(|a| !a.is_empty()) {
                    let dq: Vec<&str> = ds.iter().filter_map(|x| x["q"].as_str()).collect();
                    println!("[=] дорки: {}", dq.join(" · "));
                }
                println!(
                    "[=] сырых хитов {} → после дедупликации {} → показано {} · проверено страниц {}/{} · T0/T1: {} · запросов {} · потрачено {} ms",
                    st["raw_hits"],
                    st["deduped"],
                    st["returned"],
                    st["verify_succeeded"],
                    st["verify_attempted"],
                    st["verified_strong"],
                    st["requests_made"],
                    st["elapsed_ms"]
                );
                for c in v["connectors"].as_array().cloned().unwrap_or_default() {
                    let status = c["status"].as_str().unwrap_or("");
                    if matches!(status, "unavailable" | "not_selected" | "not_applicable") && c["selected"].as_bool() != Some(true) {
                        continue;
                    }
                    println!(
                        "    {:<11} {:<16} запросов {} · хитов {} · ошибок {}{}",
                        c["id"].as_str().unwrap_or("?"),
                        status,
                        c["requests"],
                        c["hits"],
                        c["errors"],
                        c["last_error"]
                            .as_str()
                            .filter(|e| !e.is_empty())
                            .map(|e| format!(" — {e}"))
                            .unwrap_or_default()
                    );
                }
                for h in v["hits"].as_array().cloned().unwrap_or_default() {
                    let mi = &h["match_info"];
                    let eng: Vec<&str> = h["engines"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                        .unwrap_or_default();
                    println!(
                        "  #{} [{:.2}] [{}] {}",
                        h["rank"],
                        h["score"].as_f64().unwrap_or(0.0),
                        mi["tier"].as_str().unwrap_or("?"),
                        h["title"].as_str().unwrap_or("(no title)")
                    );
                    println!(
                        "        {} · {} · движки: {}{}",
                        h["url"].as_str().unwrap_or(""),
                        mi["label"].as_str().unwrap_or(""),
                        eng.join(", "),
                        if mi["verified"].as_bool() == Some(true) { " · подтверждено" } else { "" }
                    );
                    if let Some(sig) = mi["signals"].as_array().filter(|a| !a.is_empty()) {
                        let sigs: Vec<&str> = sig.iter().filter_map(|x| x.as_str()).collect();
                        println!("        сигналы: {}", sigs.join("; "));
                    }
                    if let Some(ctx) = mi["contexts"].as_array().filter(|a| !a.is_empty()) {
                        println!("        контекст: «{}»", ctx[0].as_str().unwrap_or(""));
                    }
                    if let Some(err) = mi["fetch_error"].as_str() {
                        println!("        проверка страницы: {err}");
                    }
                }
                if let Some(pivots) = v["pivots"].as_array().filter(|a| !a.is_empty()) {
                    println!("[+] зацепки для следующего шага:");
                    for p in pivots.iter().take(8) {
                        println!(
                            "    {:<8} {} — {} (источники: {})",
                            p["kind"].as_str().unwrap_or("?"),
                            p["value"].as_str().unwrap_or(""),
                            p["hint"].as_str().unwrap_or(""),
                            p["sources"]
                                .as_array()
                                .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", "))
                                .unwrap_or_default()
                        );
                    }
                }
                if let Some(saved) = v.get("saved") {
                    if let Some(err) = saved["error"].as_str() {
                        println!("[!] web.db: {err}");
                    } else {
                        println!(
                            "[+] сохранено в {}: хитов {}, страниц {}, сущностей {}",
                            saved["db"].as_str().unwrap_or("?"),
                            saved["hits"],
                            saved["fetched"],
                            saved["entities"]
                        );
                    }
                }
                if let Some(note) = v["notice"].as_str() {
                    println!("[i] {note}");
                }
            }
    Ok(())
}

fn main() -> Result<()> {
    // Debug builds put every match arm's temporaries in one frame and the
    // default Windows main-thread stack is small; give the CLI a roomy thread.
    let worker = std::thread::Builder::new()
        .name("sablegrit-main".into())
        .stack_size(32 * 1024 * 1024)
        .spawn(real_main)?;
    match worker.join() {
        Ok(res) => res,
        Err(_) => {
            eprintln!("[!] fatal: worker thread panicked");
            std::process::exit(101);
        }
    }
}

fn real_main() -> Result<()> {
    let cli = Cli::parse();
    let mut store = Store::open(&cli.db)?;

    match cli.cmd {
        Cmd::Ingest { path, source } => {
            let files = collect_files(&path)?;
            if files.is_empty() {
                eprintln!("[!] no ingestable files under {}", path.display());
                return Ok(());
            }
            for f in files {
                let stats = ingest::ingest_path(&mut store, &f, &source)?;
                let (name, format, sha, size) = ingest::file_meta(&f)?;
                store.record_ingestion(
                    &source,
                    &name,
                    &format,
                    &sha,
                    size,
                    stats.written as i64,
                    &f.display().to_string(),
                    &report::now_iso8601(),
                )?;
                println!(
                    "[+] {}: {} строк, {} записано · {} · sha256 {}…",
                    f.display(),
                    stats.lines,
                    stats.written,
                    format,
                    &sha[..16.min(sha.len())]
                );
            }
            println!("[=] всего в индексе: {}", store.total()?);
        }

        Cmd::Lookup { selector, json } => {
            let (kind, value) = Kind::parse(&selector);
            let col = kind.column().unwrap_or("raw");
            let recs = if kind == Kind::Unknown {
                store.search(&selector, 200)?
            } else {
                store.lookup(col, value)?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&recs)?);
            } else {
                println!("[=] найдено: {}", recs.len());
                for r in recs.iter().take(200) {
                    println!(
                        "  [{}:{}] {}",
                        r.source.clone().unwrap_or_default(),
                        r.line_no,
                        truncate(&r.raw, 160)
                    );
                }
            }
        }

        Cmd::Search {
            query,
            limit,
            source,
            json,
        } => {
            let res = store.smart_search(&query, limit, source.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "[=] найдено: {} · показано {} · {} ms{}",
                    res.total,
                    res.returned,
                    res.took_ms,
                    if res.fuzzy { " · нечёткий поиск" } else { "" }
                );
                for t in &res.terms {
                    let field = t.field.as_deref().unwrap_or("*");
                    println!("[=] термин '{}' ({}) варианты: {}", t.raw, field, t.variants.join(", "));
                }
                for h in &res.hits {
                    let r = &h.record;
                    let why: Vec<String> = h
                        .matches
                        .iter()
                        .map(|m| format!("{}={}({})", m.field, m.quality, m.via))
                        .collect();
                    println!(
                        "  [{:.1}] [{}:{}] {}",
                        h.score,
                        r.source.clone().unwrap_or_default(),
                        r.line_no,
                        truncate(&r.raw, 160)
                    );
                    println!("        {}", why.join(" · "));
                }
                if res.name_like {
                    println!("[i] похоже на ФИО — попробуй: sablegrit name \"{}\"", res.query);
                }
            }
        }

        Cmd::Sources { json } => {
            let list = store.ingestions()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                println!("[=] загруженных баз: {}", list.len());
                for u in &list {
                    let day = u["created"].as_str().unwrap_or("").get(0..10).unwrap_or("");
                    println!(
                        "  {:<20} {:<7} {:>9} записей  {:>7.1} MB  {}  {}",
                        u["source"].as_str().unwrap_or("?"),
                        u["format"].as_str().unwrap_or("?"),
                        u["live_records"].as_i64().unwrap_or(0),
                        u["size_bytes"].as_i64().unwrap_or(0) as f64 / 1_048_576.0,
                        day,
                        u["file_name"].as_str().unwrap_or(""),
                    );
                    println!("    sha256 {}", u["sha256"].as_str().unwrap_or("—"));
                }
            }
        }

        Cmd::Drop { source, yes } => {
            if !yes {
                eprintln!("[!] это удалит все записи источника «{source}» из индекса.");
                eprintln!("    повтори с --yes: sablegrit drop {source} --yes");
                return Ok(());
            }
            let (recs, logs) = store.drop_source(&source)?;
            println!("[+] источник {source}: удалено {recs} записей, {logs} записей журнала");
            println!("[=] всего в индексе: {}", store.total()?);
        }

        Cmd::Stats => {
            println!("[=] записей в индексе: {}", store.total()?);
            println!("[=] FTS5: {}", if store.has_fts() { "on" } else { "off (LIKE fallback)" });
            for (src, n) in store.sources()? {
                println!("  {src:<24} {n}");
            }
        }

        Cmd::Verify { selector } => {
            let v = verify::verify(&store, &selector)?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }

        Cmd::Dossier {
            selector,
            out,
            html,
            pdf,
            theme,
            strict,
        } => {
            let basis = consent::require(&store, &selector, strict)?;
            if basis.is_none() {
                eprintln!(
                    "[!] legal basis: НЕ ЗАФИКСИРОВАНО — sablegrit subject set {} --basis consent --note \"...\"",
                    selector
                );
            }
            if pdf {
                let path = out.unwrap_or_else(|| PathBuf::from("dossier.pdf"));
                let size = pdf::write(&store, &selector, &path, &theme)?;
                println!(
                    "[+] PDF-досье: {} ({:.1} KB, тема {theme})",
                    path.display(),
                    size as f64 / 1024.0
                );
                return Ok(());
            }
            let body = if html {
                report::html(&store, &selector)?
            } else {
                report::dossier(&store, &selector)?
            };
            match out {
                Some(p) => {
                    std::fs::write(&p, body)?;
                    println!("[+] досье записано: {}", p.display());
                }
                None => println!("{body}"),
            }
        }

        Cmd::Resolve {
            selector,
            hops,
            strict,
        } => {
            let basis = consent::require(&store, &selector, strict)?;
            let res = resolve::resolve(&store, &selector, hops)?;
            let mut v = resolve::as_json(&res);
            v["legal_basis"] = json!(consent::label(basis.as_ref()));
            println!("{}", serde_json::to_string_pretty(&v)?);
        }

        Cmd::Subject { cmd } => match cmd {
            SubjectCmd::Set {
                entity,
                basis,
                note,
                expires,
            } => {
                consent::set(&store, &entity, &basis, note.as_deref(), expires.as_deref())?;
                let s = store.subject_get(&entity)?;
                println!("[+] legal basis: {} → {}", entity, consent::label(s.as_ref()));
            }
            SubjectCmd::Get { entity } => {
                let v = consent::status(&store, &entity)?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
            SubjectCmd::List => {
                println!("{}", serde_json::to_string_pretty(&consent::list_json(&store)?)?);
            }
            SubjectCmd::Rm { entity } => {
                let n = store.subject_remove(&entity)?;
                println!("[=] удалено записей: {n}");
            }
        },

        Cmd::Face {
            image,
            match_dir,
            threshold,
            model,
            json,
        } => {
            if let Some(model) = model {
                neural_face(&model, &image, match_dir.as_deref(), threshold, json)?;
                return Ok(());
            }
            let mut v = face::describe(&image)?;
            if let Some(dir) = match_dir {
                let sig = face::signature(&image)?;
                v["matches"] = json!(face::scan(&dir, &sig, threshold, 50));
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                let sha = v["sha256"].as_str().unwrap_or("");
                println!(
                    "[=] {} · {}x{} · {} dims · sha256 {}",
                    v["file"].as_str().unwrap_or(""),
                    v["width"],
                    v["height"],
                    v["dims"],
                    &sha[..16.min(sha.len())]
                );
                if let Some(ms) = v["matches"].as_array() {
                    println!("[=] кандидатов выше {threshold:.2}: {}", ms.len());
                    for m in ms {
                        println!(
                            "  {:.3}  {}",
                            m["similarity"].as_f64().unwrap_or(0.0),
                            m["path"].as_str().unwrap_or("")
                        );
                    }
                }
                println!("[!] это сравнение внешнего вида, не распознавание лиц — сверяй глазами");
            }
        }

        Cmd::Evidence { cmd } => match cmd {
            EvidenceCmd::Init {
                dir,
                case,
                subject,
                basis,
            } => {
                let v = evidence::init(&dir, &case, subject.as_deref(), &basis)?;
                println!("[+] case: {}", serde_json::to_string_pretty(&v)?);
            }
            EvidenceCmd::Add {
                dir,
                file,
                source,
                note,
            } => {
                let v = evidence::add(&dir, &file, source.as_deref(), note.as_deref())?;
                println!(
                    "[+] {} → {}",
                    v["sha256"].as_str().unwrap_or(""),
                    v["path"].as_str().unwrap_or("")
                );
                println!("{}", serde_json::to_string_pretty(&v["event"])?);
            }
            EvidenceCmd::Verify { dir, json } => {
                let v = evidence::verify(&dir)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                } else {
                    let head = v["head"].as_str().unwrap_or("");
                    println!(
                        "[{}] chain: {} событий · {} файлов · head {}",
                        if v["ok"].as_bool().unwrap_or(false) { "+" } else { "!" },
                        v["entries"],
                        v["files"],
                        &head[..16.min(head.len())]
                    );
                    for issue in v["issues"].as_array().cloned().unwrap_or_default() {
                        println!(
                            "  [!] line {}: {}",
                            issue["line"],
                            issue["reason"].as_str().unwrap_or("")
                        );
                    }
                }
            }
            EvidenceCmd::Seal { dir, out, theme } => {
                let path = out.unwrap_or_else(|| dir.join("evidence.pdf"));
                let size = pdf::evidence_write(&dir, &path, &theme)?;
                println!(
                    "[{}] evidence PDF: {} ({:.1} KB, тема {theme})",
                    if size > 1024 { "+" } else { "!" },
                    path.display(),
                    size as f64 / 1024.0
                );
            }
        },

        Cmd::Crawl {
            url,
            depth,
            max_pages,
            allow_private,
            proxy,
            json,
        } => {
            let cfg = crawl::CrawlConfig {
                max_pages,
                max_depth: depth,
                allow_private,
                proxy,
                ..Default::default()
            };
            let v = crawl::crawl(&url, &cfg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                let pages = v["pages"].as_array().cloned().unwrap_or_default();
                let blocked = v["blocked"].as_array().cloned().unwrap_or_default();
                println!("[=] страниц: {} · заблокировано: {}", pages.len(), blocked.len());
                for p in &pages {
                    println!(
                        "  {} — {} [{}]",
                        p["title"].as_str().unwrap_or("(no title)"),
                        p["url"].as_str().unwrap_or(""),
                        p["status"]
                    );
                }
                for b in &blocked {
                    println!(
                        "  [!] {} — {}",
                        b["url"].as_str().unwrap_or(""),
                        b["reason"].as_str().unwrap_or("")
                    );
                }
            }
        }

        Cmd::Wayback { url, limit } => {
            let v = crawl::wayback(&url, limit)?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }

        Cmd::Meta { file } => {
            let v = meta::extract(&file)?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }

        Cmd::Engines {
            image,
            public_url,
            match_dir,
            upload,
        } => {
            let mut v = engines::analyze(&image, public_url.as_deref())?;
            if let Some(dir) = match_dir {
                let dh = engines::dhash(&image)?;
                v["local_match"] = engines::scan_dir(&dir, dh, 50)?;
            }
            if upload {
                eprintln!("[!] uploading {} to yandex.com — this is not passive", image.display());
                v["upload"] = engines::yandex_upload(&image)?;
            }
            println!("{}", serde_json::to_string_pretty(&v)?);
        }

        Cmd::Name {
            query,
            city,
            offline,
            deep,
            limit_sites,
            max_usernames,
            timeout,
            proxy,
            json,
        } => {
            let name = query.join(" ");
            let opts = namefind::NameOpts {
                city,
                online: !offline,
                deep,
                limit_sites,
                max_usernames,
                timeout,
                proxy,
                lang: None,
            };
            let v = namefind::find(&store, &name, &opts)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!(
                    "[=] имя: {} · translit: {}",
                    v["query"].as_str().unwrap_or(&name),
                    v["translit"].as_str().unwrap_or("")
                );
                let loc = &v["local"];
                println!(
                    "[=] локальный индекс: {} записей · источников {}",
                    loc["records_count"],
                    loc["sources"].as_object().map(|m| m.len()).unwrap_or(0)
                );
                for key in ["usernames", "emails", "phones", "hashes"] {
                    if let Some(arr) = loc[key].as_array().filter(|a| !a.is_empty()) {
                        let vals: Vec<String> = arr
                            .iter()
                            .take(8)
                            .map(|x| x.as_str().unwrap_or("").to_string())
                            .collect();
                        println!("[=] {:<9} {}", key, vals.join(", "));
                    }
                }
                if let Some(cs) = v["clusters"].as_array() {
                    for c in cs.iter().take(8) {
                        println!(
                            "[+] кластер {:<24} {} · score {:.2} · записей {} · источников {}",
                            c["key"].as_str().unwrap_or("?"),
                            c["confidence"].as_str().unwrap_or("?"),
                            c["score"].as_f64().unwrap_or(0.0),
                            c["records"],
                            c["sources"].as_array().map(|a| a.len()).unwrap_or(0)
                        );
                    }
                }
                for p in v["profiles"].as_array().cloned().unwrap_or_default() {
                    let user = p["username"].as_str().unwrap_or("?");
                    let via = p["via"].as_str().unwrap_or("");
                    let tg = &p["telegram"];
                    let tg_line = if tg.is_object() {
                        format!(
                            " · t.me: {} ({}){}",
                            tg["title"].as_str().unwrap_or("?"),
                            tg["extra"].as_str().unwrap_or("-"),
                            if tg["photo"].as_str().is_some_and(|x| !x.is_empty()) {
                                " · есть фото"
                            } else {
                                ""
                            }
                        )
                    } else {
                        String::new()
                    };
                    println!("[=] @{user} ({via}){tg_line}");
                    let w = &p["wmn"];
                    if let Some(err) = w["error"].as_str() {
                        println!("    wmn: ошибка — {err}");
                    } else {
                        println!(
                            "    wmn: найдено {} из {} (неясно {}, ошибок {})",
                            w["found_count"], w["checked"], w["inconclusive"], w["errors"]
                        );
                        for f in w["found"].as_array().cloned().unwrap_or_default().iter().take(20) {
                            println!(
                                "    [+] {:<20} {}",
                                f["name"].as_str().unwrap_or("?"),
                                f["url"].as_str().unwrap_or("")
                            );
                        }
                    }
                }
                if let Some(photos) = v["photos"].as_array() {
                    if !photos.is_empty() {
                        println!("[+] фото-кандидаты (проверять глазами):");
                        for ph in photos {
                            println!(
                                "    {} · {} · {}",
                                ph["source"].as_str().unwrap_or("?"),
                                ph["title"].as_str().unwrap_or(""),
                                ph["url"].as_str().unwrap_or("")
                            );
                        }
                    }
                }
                if let Some(links) = v["links"].as_array() {
                    println!("[=] ссылки для ручного поиска по ФИО:");
                    for l in links {
                        println!("    {:<32} {}", l["label"].as_str().unwrap_or(""), l["url"].as_str().unwrap_or(""));
                    }
                }
                for n in v["notes"].as_array().cloned().unwrap_or_default() {
                    println!("[!] {}", n.as_str().unwrap_or(""));
                }
            }
        }

        Cmd::Web { query, mode, deep, engines, since, lang, region, limit, city, fetch, timeout, max_seconds, proxy, save, json } => {
            run_web_cmd(&cli.db, WebArgs { query, mode, deep, engines, since, lang, region, limit, city, fetch, timeout, max_seconds, proxy, save, json })?;
        }

        Cmd::Tg { target, posts } => {
            let v = telegram::probe(&target, posts)?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }

        Cmd::Plugin { cmd } => match cmd {
            PluginCmd::List => println!("{}", serde_json::to_string_pretty(&plugins::list())?),
            PluginCmd::Run { name, target } => {
                let v = plugins::run(&name, &target)?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
            PluginCmd::All { target } => {
                let mut out = Vec::new();
                for name in ["dns", "crtsh", "github", "hibp", "dorks"] {
                    out.push(plugins::run(name, &target)?);
                }
                println!("{}", serde_json::to_string_pretty(&out)?);
            }
        },

        Cmd::Wmn {
            username,
            limit,
            concurrency,
            timeout,
            cats,
            deep,
            refresh,
            site,
            proxy,
            csv,
            save,
            source,
            json,
        } => {
            let opts = wmn::ScanOpts {
                limit,
                concurrency,
                timeout,
                refresh,
                deep,
                cats: cats
                    .as_deref()
                    .map(|s| {
                        s.split(',')
                            .map(|c| c.trim().to_string())
                            .filter(|c| !c.is_empty())
                            .collect()
                    })
                    .unwrap_or_default(),
                sites: site
                    .as_deref()
                    .map(|s| {
                        s.split(',')
                            .map(|c| c.trim().to_string())
                            .filter(|c| !c.is_empty())
                            .collect()
                    })
                    .unwrap_or_default(),
                proxy,
            };
            let v = wmn::scan_with(&username, &opts)?;
            if let Some(path) = csv.as_deref() {
                let n = wmn::write_csv(&v, path)?;
                if json {
                    eprintln!("[+] CSV: {} строк · {}", n, path.display());
                } else {
                    println!("[+] CSV: {} строк · {}", n, path.display());
                }
            }
            if save {
                let u = v["username"].as_str().unwrap_or(&username).to_string();
                let n = wmn::save(&mut store, &v, &u, &source)?;
                if json {
                    eprintln!("[+] сохранено {n} профилей · source={source}");
                } else {
                    println!("[+] сохранено {n} профилей · source={source}");
                }
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                let found = v["found"].as_array().cloned().unwrap_or_default();
                println!(
                    "[=] wmn {}: проверено {} · найдено {} · не найдено {} · неясно {} · ошибок {} · {} ms",
                    v["username"].as_str().unwrap_or(&username),
                    v["checked"],
                    found.len(),
                    v["not_found"],
                    v["inconclusive"],
                    v["errors"],
                    v["elapsed_ms"]
                );
                for f in &found {
                    println!(
                        "[+] {:<24} {:<14} {}",
                        f["name"].as_str().unwrap_or("?"),
                        f["category"].as_str().unwrap_or(""),
                        f["url"].as_str().unwrap_or("")
                    );
                }
                let weak = v["weak"].as_array().cloned().unwrap_or_default();
                if deep && !weak.is_empty() {
                    println!(
                        "[~] слабые сигналы (username есть на странице, проверь глазами): {}",
                        weak.len()
                    );
                    for f in &weak {
                        println!(
                            "[~] {:<24} {:<14} {}",
                            f["name"].as_str().unwrap_or("?"),
                            f["category"].as_str().unwrap_or(""),
                            f["url"].as_str().unwrap_or("")
                        );
                    }
                }
                if found.is_empty() {
                    println!("[=] публичных профилей не найдено");
                }
                if !save {
                    println!("[i] --save сложит найденное в локальный индекс (lookup/resolve/dossier)");
                }
                println!("[i] это проверка публичного присутствия, не вход и не обход CAPTCHA");
            }
        }

        Cmd::Stix { selector, out } => {
            let v = report::stix(&store, &selector)?;
            let body = serde_json::to_string_pretty(&v)?;
            match out {
                Some(p) => {
                    std::fs::write(&p, body)?;
                    println!("[+] STIX 2.1 bundle: {}", p.display());
                }
                None => println!("{body}"),
            }
        }

        Cmd::Misp { selector, out } => {
            let v = misp::event(&store, &selector)?;
            let body = serde_json::to_string_pretty(&v)?;
            match out {
                Some(p) => {
                    std::fs::write(&p, body)?;
                    println!("{}", misp::summary(&v));
                    println!("[+] MISP event: {}", p.display());
                }
                None => println!("{body}"),
            }
        }

        Cmd::Audit {
            targets,
            online,
            json,
            out,
        } => {
            let v = audit::audit(&store, &targets, online)?;
            if let Some(p) = &out {
                std::fs::write(p, audit::markdown(&v))?;
                println!("[+] self-audit отчёт: {}", p.display());
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else if out.is_none() {
                print_audit(&v);
            }
        }

        Cmd::Serve { host, port } => {
            web::run(store, cli.db.clone(), host, port)?;
        }

        Cmd::Mcp => {
            mcp::serve_stdio(&mut store, &cli.db)?;
        }

        Cmd::Tui => {
            tui::run(&mut store, &cli.db)?;
        }

        Cmd::Watch { cmd } => match cmd {
            WatchCmd::Add { selector, note } => {
                let (id, created) = watch::add(&store, &selector, note.as_deref())?;
                println!(
                    "[+] {} watch #{id}: {}",
                    if created { "добавлен" } else { "обновлён" },
                    selector
                );
            }
            WatchCmd::Ls { json } => {
                let v = watch::list(&store)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                } else {
                    let items = v["watch"].as_array().cloned().unwrap_or_default();
                    if items.is_empty() {
                        println!("[=] watchlist пуст · watch add <selector>");
                    }
                    for w in items {
                        println!(
                            "#{:<3} {:<28} rec={:<6} unread={} · {}",
                            w["id"],
                            w["selector"].as_str().unwrap_or("?"),
                            w["last_records"],
                            w["unread"],
                            w["last_run"].as_str().unwrap_or("ещё не запускался")
                        );
                    }
                }
            }
            WatchCmd::Rm { selector } => {
                if watch::remove(&store, &selector)? {
                    println!("[+] удалён watch: {selector}");
                } else {
                    println!("[!] нет такого watch: {selector}");
                }
            }
            WatchCmd::Run { json } => {
                let v = watch::run(&store)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                } else {
                    println!(
                        "[=] watch run: проверено {} · новых алертов {}",
                        v["checked"], v["new_alert_count"]
                    );
                    for a in v["new_alerts"].as_array().cloned().unwrap_or_default() {
                        println!(
                            "  [{}] {} — {}",
                            a["severity"].as_str().unwrap_or("info"),
                            a["selector"].as_str().unwrap_or("?"),
                            a["message"].as_str().unwrap_or("")
                        );
                    }
                    if v["new_alert_count"].as_u64().unwrap_or(0) == 0 {
                        println!("  изменений нет");
                    }
                }
            }
        },

        Cmd::Alerts { all, json, ack } => {
            if ack {
                let n = watch::ack(&store)?;
                println!("[+] отмечено прочитанными: {n}");
            } else {
                let v = watch::alerts(&store, all)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                } else if v["count"].as_u64().unwrap_or(0) == 0 {
                    println!("[=] алертов нет");
                } else {
                    for a in v["alerts"].as_array().cloned().unwrap_or_default() {
                        println!(
                            "[{}] {} · {} — {}",
                            a["severity"].as_str().unwrap_or("info"),
                            a["created"].as_str().unwrap_or(""),
                            a["selector"].as_str().unwrap_or("?"),
                            a["message"].as_str().unwrap_or("")
                        );
                    }
                }
            }
        }
    }

    Ok(())
}

fn collect_files(path: &PathBuf) -> Result<Vec<PathBuf>> {
    if path.is_file() {
        return Ok(vec![path.clone()]);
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

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

/// Terminal rendering of a self-audit report.
#[cfg(feature = "onnx")]
fn neural_face(
    model: &PathBuf,
    image: &PathBuf,
    match_dir: Option<&std::path::Path>,
    threshold: f32,
    json: bool,
) -> Result<()> {
    let nf = neural::NeuralFace::load(model)?;
    let emb = nf.embed(image)?;
    let mut v = neural::result(model, image, &emb);
    if let Some(dir) = match_dir {
        v["matches"] = json!(nf.scan(dir, &emb, threshold, 50)?);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&v)?);
    } else {
        println!(
            "[=] neural embedding · {} dims · model {}",
            emb.len(),
            model.display()
        );
        if let Some(ms) = v["matches"].as_array() {
            println!("[=] кандидатов выше {threshold:.2}: {}", ms.len());
            for m in ms {
                println!(
                    "  {:.3}  {}",
                    m["similarity"].as_f64().unwrap_or(0.0),
                    m["path"].as_str().unwrap_or("")
                );
            }
        }
        println!("[!] нейро-эмбеддинг — тоже пре-фильтр, не приговор: сверяй глазами");
    }
    Ok(())
}

#[cfg(not(feature = "onnx"))]
fn neural_face(
    _model: &PathBuf,
    _image: &PathBuf,
    _match_dir: Option<&std::path::Path>,
    _threshold: f32,
    _json: bool,
) -> Result<()> {
    anyhow::bail!(
        "нейро-эмбеддер не вкомпилирован; пересобери: cargo build --release --features onnx"
    )
}

fn print_audit(v: &serde_json::Value) {
    let sum = &v["summary"];
    println!(
        "\n[=] self-audit: {} целей, {} записей, максимальный риск {} ({}/100)",
        sum["targets"],
        sum["records_total"],
        sum["max_band"].as_str().unwrap_or("-"),
        sum["max_score"]
    );
    for t in v["targets"].as_array().into_iter().flatten() {
        println!(
            "\n  {}  [{}]  score {}/100 · записей {} · источников {}",
            t["target"].as_str().unwrap_or("-"),
            t["risk"]["band"].as_str().unwrap_or("-"),
            t["risk"]["score"],
            t["records"],
            t["sources"].as_array().map(|a| a.len()).unwrap_or(0)
        );
        let e = &t["exposed"];
        let mut flags = Vec::new();
        if e["credentials"].as_bool() == Some(true) {
            flags.push("пароль-хэш");
        }
        if e["plaintext_password"].as_bool() == Some(true) {
            flags.push("пароль открытым текстом");
        }
        if e["identity"].as_bool() == Some(true) {
            flags.push("имя/адрес");
        }
        if e["network"].as_bool() == Some(true) {
            flags.push("IP");
        }
        if !flags.is_empty() {
            println!("    засвечено: {}", flags.join(", "));
        }
        if let Some(src) = t["sources"].as_array() {
            if !src.is_empty() {
                let list: Vec<String> = src
                    .iter()
                    .map(|x| {
                        format!(
                            "{} ({})",
                            x["source"].as_str().unwrap_or("-"),
                            x["records"]
                        )
                    })
                    .collect();
                println!("    источники: {}", list.join(", "));
            }
        }
        for r in t["recommendations"].as_array().into_iter().flatten() {
            println!("    -> {}", r.as_str().unwrap_or("-"));
        }
        for o in t["online"].as_array().into_iter().flatten() {
            println!(
                "    online {}: {}",
                o["check"].as_str().unwrap_or("-"),
                if o["ok"].as_bool() == Some(true) {
                    "ok".to_string()
                } else {
                    o["error"]
                        .as_str()
                        .or_else(|| o["result"]["error"].as_str())
                        .unwrap_or("failed")
                        .to_string()
                }
            );
        }
    }
    println!();
}
