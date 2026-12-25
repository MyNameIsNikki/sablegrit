mod audit;
mod batch;
mod casefile;
mod playbook;
mod story;
mod identity;
mod llm;
mod consent;
mod crawl;
mod engines;
mod evidence;
mod extract;
mod face;
mod graphx;
mod redact;
mod hybrid;
mod ingest;
mod jobs;
mod mcp;
mod connectors;
mod cross;
mod meta;
mod misp;
mod models;
mod namefind;
mod neteval;
mod netmatch;
mod netplan;
mod netpivot;
mod netrank;
mod netsearch;
mod notify;
mod pdf;
mod photos;
mod plugins;
mod report;
mod rerank;
mod resolve;
mod search;
mod store;
mod telegram;
mod tui;
mod verify;
mod watch;
mod watchd;
mod webindex;
mod webwatch;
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
        /// File or directory of dumps. Supports txt/csv/tsv/sqlite, pdf, zip,
        /// tar, gz, docx/xlsx/pptx/odt, html, rtf and images (with --ocr).
        path: PathBuf,
        /// Logical source label recorded on every row.
        #[arg(long)]
        source: String,
        /// Run local OCR (tesseract) on images; never uploaded anywhere.
        #[arg(long)]
        ocr: bool,
    },

    /// Extract text and entities from one file (pdf/zip/docx/xlsx/tar/ocr...).
    Extract {
        path: PathBuf,
        /// Run local OCR on images or scanned PDFs when tesseract is present.
        #[arg(long)]
        ocr: bool,
        /// Print only extracted text.
        #[arg(long)]
        plain: bool,
        /// JSON output with kinds, parts, warnings, text length and preview.
        #[arg(long)]
        json: bool,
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
        /// Safe Export redaction profile: `full` (default), `client` or `public`.
        #[arg(long, default_value = "full")]
        redact: String,
    },

    /// Cross-resolve a selector between the local index and saved web.db:
    /// confirmed T1 links, web-only/local-only identifiers, conflicts, timeline.
    Cross {
        selector: String,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        json: bool,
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

    /// Graph analytics for a resolution: components, PageRank, betweenness,
    /// communities, modularity; export GraphML/GEXF/DOT.
    Graph {
        selector: String,
        /// How many identifier hops to expand (1..=3).
        #[arg(long, default_value_t = 2)]
        hops: usize,
        /// Export graph to .graphml/.gexf/.dot/.json (by extension).
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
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
        /// Save fetched pages into web.db (searchable documents + entities).
        #[arg(long)]
        save: bool,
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

    /// Archive public Telegram channel posts across multiple t.me/s pages
    /// (public GET only), optionally saving full texts into web.db.
    Tgcrawl {
        /// Channel handle, @handle or https://t.me/<channel>.
        target: String,
        /// Number of feed pages to fetch (1..20).
        #[arg(long, default_value_t = 3)]
        pages: usize,
        /// Max posts per page (1..100).
        #[arg(long, default_value_t = 50)]
        per_page: usize,
        /// Save posts into web.db as searchable documents with entities.
        #[arg(long)]
        save: bool,
        /// Print JSON.
        #[arg(long)]
        json: bool,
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

    /// Cluster local images by appearance descriptor similarity (local only,
    /// no network, no model required).
    FaceCluster {
        dir: PathBuf,
        /// Minimum cosine similarity (0..1) to join a cluster.
        #[arg(long, default_value_t = 0.9)]
        threshold: f32,
        /// Only show clusters with at least this many images.
        #[arg(long, default_value_t = 2)]
        min_size: usize,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },

    /// Photo/media intelligence: dHash, EXIF/GPS, face regions, near-duplicate
    /// clusters, optional local OCR; exports GeoJSON/KML/HTML.
    Photos {
        path: PathBuf,
        /// Do not descend into subdirectories.
        #[arg(long)]
        no_recursive: bool,
        /// Run local OCR (tesseract) over images when present.
        #[arg(long)]
        ocr: bool,
        /// Face-signature similarity threshold for near-duplicate clusters.
        #[arg(long, default_value_t = 0.88)]
        threshold: f32,
        /// Write JSON report to this file.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Write GeoJSON of geotagged photos.
        #[arg(long)]
        geojson: Option<PathBuf>,
        /// Write KML placemarks.
        #[arg(long)]
        kml: Option<PathBuf>,
        /// Write standalone HTML report.
        #[arg(long)]
        html: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },

    /// Evidence-grade case folder with a hash-chained custody log.
    Evidence {
        #[command(subcommand)]
        cmd: EvidenceCmd,
    },

    /// Case engine: evidence locker, items, custody report and bundle export.
    Case {
        #[command(subcommand)]
        cmd: CaseCmd,
    },

    /// Auto-pivot playbooks: declarative chains of web/plugin/tgcrawl/cross/graph/dossier/case.
    Playbook {
        #[command(subcommand)]
        cmd: PlaybookCmd,
    },

    /// Workspace health check: local index, FTS, web.db and custody chains.
    Doctor {
        #[arg(long)]
        json: bool,
    },

    /// Story engine: merged timeline, case comparison, periodic digest.
    Story {
        #[command(subcommand)]
        cmd: StoryCmd,
    },

    /// Identity Merge 2.0: persisted confirm/reject/unsure link decisions.
    #[command(alias = "merge")]
    Identity {
        #[command(subcommand)]
        cmd: IdentityCmd,
    },

    /// Local opt-in LLM narrative of a dossier (requires SABLEGRIT_LLM_CMD).
    Narrative {
        selector: String,
        #[arg(long, default_value_t = 12000)]
        max_chars: usize,
        #[arg(long)]
        json: bool,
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

    /// Deep pivot expansion: search the selector, then search its best pivots up to --depth hops.
    Investigate {
        /// Email, phone, @username, full name, hash, domain, URL or free text.
        #[arg(required = true, num_args = 1..)]
        query: Vec<String>,
        /// Search budget: fast, balanced or deep.
        #[arg(long, default_value = "balanced")]
        mode: String,
        /// Shorthand for --mode deep.
        #[arg(long)]
        deep: bool,
        /// Comma-separated connector ids (default: all available).
        #[arg(long)]
        engines: Option<String>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        lang: Option<String>,
        #[arg(long)]
        region: Option<String>,
        #[arg(long)]
        city: Option<String>,
        /// Maximum hits shown per node in the summary.
        #[arg(long, default_value_t = 6)]
        limit: usize,
        /// Top pages fetched for verification per node (default by mode).
        #[arg(long)]
        fetch: Option<usize>,
        #[arg(long)]
        timeout: Option<u64>,
        #[arg(long)]
        proxy: Option<String>,
        /// Pivot hops below the root selector (0..=3).
        #[arg(long, default_value_t = 2)]
        depth: usize,
        /// Maximum pivots expanded per node (1..=6).
        #[arg(long, default_value_t = 3)]
        pivots: usize,
        /// Maximum searches overall, root included (1..=20).
        #[arg(long, default_value_t = 6)]
        max_searches: usize,
        /// Wall-clock budget for the whole chain, seconds (5..=300).
        #[arg(long, default_value_t = 60)]
        max_seconds: u64,
        /// Save every search, hit, snapshot and entity into web.db.
        #[arg(long)]
        save: bool,
        /// Print raw JSON.
        #[arg(long)]
        json: bool,
    },

    /// Inspect the saved open-web store (`web.db` beside the local index).
    Webdb {
        #[command(subcommand)]
        cmd: WebdbCmd,
    },

    /// Web monitoring: watch open-web selectors on an interval, keep a seen-hits
    /// baseline in web.db, and alert on new hits or match-tier upgrades.
    Webwatch {
        #[command(subcommand)]
        cmd: WebwatchCmd,
    },

    /// Local watch daemon: run due web monitors on an interval, deliver alerts
    /// to configured channels (webhook/Telegram/exec), and drain the jobs queue.
    Watchd {
        /// Seconds between ticks (min 5).
        #[arg(long, default_value_t = 60)]
        interval: u64,
        /// Run a single tick and exit.
        #[arg(long)]
        once: bool,
        /// Stop after N ticks (0 = keep running unless --once).
        #[arg(long, default_value_t = 0)]
        max_ticks: usize,
        /// Max queued jobs per tick (0 = all queued).
        #[arg(long, default_value_t = 0)]
        jobs_max: usize,
        /// Do not run due web watches (jobs/delivery only).
        #[arg(long)]
        skip_watch: bool,
        /// Do not drain the jobs queue.
        #[arg(long)]
        skip_jobs: bool,
        /// Force all watches regardless of due time.
        #[arg(long)]
        force: bool,
        /// Print JSON summary at exit.
        #[arg(long)]
        json: bool,
    },

    /// Persistent job queue in web.db: enqueue web/investigate/hybrid/tgcrawl/
    /// sitecrawl work and run it with `jobs run` or `watchd`.
    Jobs {
        #[command(subcommand)]
        cmd: JobsCmd,
    },

    /// Hybrid local search: strong lexical search + RU/EN concept expansion +
    /// character-trigram cosine rerank (translit-aware, offline, model-free).
    Hybrid {
        /// Query in Russian or English, e.g. "почта иванова" or "ник vasya".
        #[arg(required = true, num_args = 1..)]
        query: Vec<String>,
        /// Maximum hits (1..=500).
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Optional sentence-embedding ONNX model for neural rerank (needs --features onnx).
        #[arg(long)]
        model: Option<PathBuf>,
        /// Print raw JSON.
        #[arg(long)]
        json: bool,
    },

    /// Batch-run a selector list (one per line, CSV first column accepted)
    /// through local hybrid search, open-web search, or deep pivot
    /// investigation. Appends to JSONL after every line; reruns resume and
    /// skip selectors already present.
    Batch {
        /// Input file with selectors (email:/phone:/username:/… or free text).
        input: PathBuf,
        /// hybrid (local), web (open web) or investigate (pivot chain).
        #[arg(long, default_value = "hybrid")]
        kind: String,
        /// Search budget for web kind: fast, balanced, deep.
        #[arg(long, default_value = "fast")]
        mode: String,
        /// Max hits/items per selector.
        #[arg(long, default_value_t = 10)]
        limit: usize,
        /// Pages to fetch for web/investigate kinds.
        #[arg(long)]
        fetch: Option<usize>,
        /// Per-request timeout, seconds.
        #[arg(long)]
        timeout: Option<u64>,
        /// Per-selector wall-clock budget, seconds.
        #[arg(long)]
        max_seconds: Option<u64>,
        /// Save web runs/hits/snapshots to web.db.
        #[arg(long)]
        save: bool,
        /// JSONL output file (created/appended).
        #[arg(long, default_value = "batch-results.jsonl")]
        out: PathBuf,
        /// Ignore existing output and process from scratch.
        #[arg(long)]
        no_resume: bool,
        /// Safety cap on number of input selectors.
        #[arg(long, default_value_t = 10000)]
        max_lines: usize,
        /// Print summary JSON at the end.
        #[arg(long)]
        json: bool,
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
enum WebdbCmd {
    /// Saved search runs, newest first.
    History {
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Full-text search over fetched page snapshots.
    Search {
        query: String,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Documents and entities tied to a selector (email:/phone:/username:/domain:/url:).
    Entity {
        selector: String,
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Stored documents, optionally filtered by domain or URL substring.
    Docs {
        #[arg(long)]
        domain: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Store totals and top domains.
    Stats {
        #[arg(long)]
        json: bool,
    },
    /// Delete documents older than N days (queries and connector runs remain).
    Prune {
        #[arg(long, default_value_t = 180)]
        days: u32,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum WebwatchCmd {
    /// Watch a selector on an interval (public GET searches, saved to web.db).
    Add {
        selector: String,
        #[arg(long)]
        note: Option<String>,
        /// Search budget: fast, balanced or deep.
        #[arg(long, default_value = "balanced")]
        mode: String,
        /// Comma-separated connector ids (default: all available).
        #[arg(long)]
        engines: Option<String>,
        /// Minimum seconds between due runs (60..2592000).
        #[arg(long, default_value_t = 3600)]
        interval: u64,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        lang: Option<String>,
        #[arg(long)]
        region: Option<String>,
        #[arg(long)]
        city: Option<String>,
        #[arg(long)]
        fetch: Option<usize>,
        #[arg(long)]
        timeout: Option<u64>,
        #[arg(long)]
        max_seconds: Option<u64>,
    },
    /// List watched selectors, due status and unread alert counts.
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// Stop watching by id or selector.
    Rm { target: String },
    /// Run due watches (or one id/selector; --force runs all regardless of due).
    Run {
        target: Option<String>,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// List web alerts (new hits and tier upgrades).
    Alerts {
        #[arg(long)]
        unread: bool,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Acknowledge one alert by id, or all unread with --all.
    Ack {
        id: Option<i64>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Deliver unacknowledged alerts to configured channels (SABLEGRIT_WEBHOOK_URL,
    /// SABLEGRIT_TG_BOT_TOKEN + SABLEGRIT_TG_CHAT_ID, SABLEGRIT_ALERT_EXEC).
    Deliver {
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Retry alerts that already exhausted their 5 attempts.
        #[arg(long)]
        retry: bool,
        #[arg(long)]
        json: bool,
    },
    /// Watch 2.0: list content diffs recorded between page snapshots.
    Diffs {
        /// Watch id or selector.
        target: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum JobsCmd {
    /// Enqueue a job: key=value params, e.g. `jobs add web query="neo" mode=fast`.
    Add {
        /// Job kind: web, investigate, hybrid, tgcrawl, sitecrawl.
        kind: String,
        /// key=value pairs (numbers and true/false are typed).
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        params: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// List recent jobs and queue counts.
    Ls {
        #[arg(long)]
        status: Option<String>,
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Show one job with its result/error.
    Show {
        id: i64,
        #[arg(long)]
        json: bool,
    },
    /// Cancel a queued job.
    Cancel { id: i64 },
    /// Drain queued jobs (up to --max, 0 = all queued).
    Run {
        #[arg(long, default_value_t = 0)]
        max: usize,
        #[arg(long)]
        json: bool,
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
    /// Validate a plugin JSON file, or every discovered plugin file.
    Check {
        file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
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
enum CaseCmd {
    /// Create a case: locker dir + hash-chained custody log.
    New {
        name: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        subject: Option<String>,
        #[arg(long, default_value = "consent")]
        basis: String,
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List cases.
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// Show one case with items and custody verification.
    Show {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Add a saved web.db document snapshot to a case.
    AddDoc {
        name: String,
        doc: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Add a local file to a case (hash + custody chain).
    AddFile {
        name: String,
        file: PathBuf,
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Append a note to the custody chain.
    Note {
        name: String,
        text: String,
        #[arg(long)]
        json: bool,
    },
    /// Sync saved web evidence for a selector into the case.
    Sync {
        name: String,
        selector: String,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Render the case report (Markdown).
    Report {
        name: String,
    },
    /// Export the case as a .tar.gz bundle.
    Export {
        name: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum PlaybookCmd {
    /// List builtin and file playbooks.
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// Show one playbook definition.
    Show {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Run a playbook against a selector.
    Run {
        name: String,
        selector: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        case: Option<String>,
        #[arg(long)]
        basis: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Validate a playbook JSON file, or every discovered playbook.
    Check {
        file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum StoryCmd {
    /// Merged chronological timeline for a case or selector.
    Timeline {
        target: String,
        #[arg(long, default_value_t = 500)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Compare two cases: added / removed / changed items.
    Compare {
        a: String,
        b: String,
        #[arg(long)]
        json: bool,
    },
    /// Digest of alerts, watch diffs and case activity in the last N hours.
    Digest {
        #[arg(long, default_value_t = 24)]
        hours: u32,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
        /// Render the digest as Markdown.
        #[arg(long)]
        md: bool,
        /// Deliver the digest through configured alert channels.
        #[arg(long)]
        deliver: bool,
    },
}

#[derive(Subcommand)]
enum IdentityCmd {
    /// Record confirm/reject/unsure for a link between two selectors.
    Set {
        subject: String,
        target: String,
        #[arg(long, default_value = "confirm")]
        decision: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        actor: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// List stored decisions (optionally for one selector).
    Ls {
        selector: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Remove a decision (by pair) or all decisions for a selector.
    Rm {
        #[arg(long)]
        subject: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Suggest identity merge candidates from local record co-occurrence.
    Suggest {
        selector: String,
        #[arg(long, default_value_t = 25)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Shortest path between two selectors in the resolved local graph.
    Path {
        from: String,
        to: String,
        #[arg(long, default_value_t = 6)]
        hops: usize,
        #[arg(long)]
        json: bool,
    },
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
        Cmd::Ingest {
            path,
            source,
            ocr,
        } => {
            let files = collect_files(&path)?;
            if files.is_empty() {
                eprintln!("[!] no ingestable files under {}", path.display());
                return Ok(());
            }
            for f in files {
                let stats = ingest::ingest_path_ocr(&mut store, &f, &source, ocr)?;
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
                    "[+] {}: строк {}, записано {} · {} · sha256 {}…",
                    f.display(),
                    stats.lines,
                    stats.written,
                    format,
                    &sha[..16.min(sha.len())]
                );
                for w in &stats.warnings {
                    eprintln!("    [!] {w}");
                }
            }
            println!("[=] всего в индексе: {}", store.total()?);
        }

        Cmd::Extract {
            path,
            ocr,
            plain,
            json,
        } => {
            let ex = extract::extract_file(&path, ocr);
            if json {
                let v = serde_json::json!({
                    "path": path.display().to_string(),
                    "kind": ex.kind,
                    "parts": ex.parts,
                    "chars": ex.text.chars().count(),
                    "warnings": ex.warnings,
                    "preview": ex.text.chars().take(2000).collect::<String>(),
                });
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else if plain {
                println!("{}", ex.text);
            } else {
                println!(
                    "[+] {}: kind {}, parts {}, chars {}",
                    path.display(),
                    ex.kind,
                    ex.parts,
                    ex.text.chars().count()
                );
                for w in &ex.warnings {
                    eprintln!("[!] {w}");
                }
                let preview: String = ex.text.chars().take(1500).collect();
                if !preview.is_empty() {
                    println!("--- preview ---\n{preview}");
                }
            }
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
            redact,
        } => {
            if !redact::valid(&redact) {
                return Err(anyhow::anyhow!(
                    "unknown redaction profile `{redact}` (use full, client or public)"
                ));
            }
            let profile = redact::normalized(&redact);
            let basis = consent::require(&store, &selector, strict)?;
            if basis.is_none() {
                eprintln!(
                    "[!] legal basis: не зафиксировано — sablegrit subject set {} --basis consent --note \"...\"",
                    selector
                );
            }
            let wdb = webindex::default_path(&cli.db);
            if pdf {
                let path = out.unwrap_or_else(|| PathBuf::from("dossier.pdf"));
                let size = pdf::write_with_profile(&store, &selector, &path, &theme, Some(&wdb), &profile)?;
                println!(
                    "[+] PDF-досье: {} ({:.1} KB, тема {theme}, redaction {profile})",
                    path.display(),
                    size as f64 / 1024.0
                );
                return Ok(());
            }
            let (mut body, masked) = if html {
                let h = report::html_with(&store, &selector, Some(&wdb))?;
                redact::redact_html(&h, &profile)
            } else {
                let mut md = report::dossier_with(&store, &selector, Some(&wdb))?;
                md.push_str(&identity::decisions_md(&wdb, &selector));
                redact::redact(&md, &profile)
            };
            let n = redact::notice(&profile, masked);
            if !n.is_empty() {
                if html {
                    body.push_str(&format!("<footer class=\"dim\"><hr>{}</footer>", n.replace('>', "").trim()));
                } else {
                    body.push('\n');
                    body.push_str(&n);
                }
            }
            if profile != "full" {
                eprintln!("[=] redaction profile {profile}: masked {masked} value(s)");
            }
            match out {
                Some(p) => {
                    std::fs::write(&p, body)?;
                    println!("[+] досье сохранено: {}", p.display());
                }
                None => println!("{body}"),
            }
        }

        Cmd::Cross { selector, limit, json } => {
            let wdb = webindex::default_path(&cli.db);
            let v = cross::cross(&store, &wdb, &selector, limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                let s = &v["stats"];
                println!(
                    "[=] cross {selector}: подтверждено {}, только локально {}, только веб {}, конфликтов {}, событий {}",
                    s["confirmed"], s["local_only"], s["web_only"], s["conflicts"], s["timeline"]
                );
                for c in v["confirmed"].as_array().into_iter().flatten() {
                    println!(
                        "  [T1] {}:{} · локальных записей {} · веб-документов {}",
                        c["kind"].as_str().unwrap_or(""),
                        c["value"].as_str().unwrap_or(""),
                        c["local_records"],
                        c["web_documents"]
                    );
                }
                for c in v["conflicts"].as_array().into_iter().flatten() {
                    println!(
                        "  [!] конфликт {}: локально {} vs веб {}",
                        c["kind"].as_str().unwrap_or(""),
                        c["local_values"],
                        c["web_values"]
                    );
                }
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

        Cmd::Graph {
            selector,
            hops,
            out,
            json,
            strict,
        } => {
            let basis = consent::require(&store, &selector, strict)?;
            let res = resolve::resolve(&store, &selector, hops)?;
            let a = graphx::analyze(&res);
            let mut exported = None;
            if let Some(p) = &out {
                exported = Some((p.display().to_string(), graphx::export(&res, p)?));
            }
            if json {
                let mut v = graphx::as_json(&res, &a);
                let wdb = webindex::default_path(&cli.db);
                v["legal_basis"] = json!(consent::label(basis.as_ref()));
                if let Some((p, k)) = &exported {
                    v["exported"] = json!({"path": p, "format": k});
                }
                identity::apply_graph(&wdb, &mut v);
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!(
                    "[graph] {} · nodes {} · edges {} · density {:.3} · clusters {} · communities {} · modularity {:.3}",
                    res.selector,
                    a.nodes,
                    a.edges,
                    a.density,
                    a.components.len(),
                    a.communities.len(),
                    a.modularity
                );
                println!("legal basis: {}", consent::label(basis.as_ref()));
                println!("--- top PageRank ---");
                for (l, s) in a.pagerank.iter().take(10) {
                    println!("  {s:.4}  {l}");
                }
                if a.betweenness.iter().any(|(_, s)| *s > 0.0) {
                    println!("--- top betweenness ---");
                    for (l, s) in a.betweenness.iter().take(10) {
                        if *s > 0.0 {
                            println!("  {s:.4}  {l}");
                        }
                    }
                }
                if !a.top_hubs.is_empty() {
                    println!("--- hubs ---\n  {}", a.top_hubs.join(", "));
                }
                for c in a.communities.iter().take(6) {
                    let kinds: Vec<String> = c
                        .top_kinds
                        .iter()
                        .map(|(k, n)| format!("{k}:{n}"))
                        .collect();
                    println!(
                        "  community #{} ({} nodes, {}): {}",
                        c.id,
                        c.size,
                        kinds.join(" "),
                        c.nodes.iter().take(8).cloned().collect::<Vec<_>>().join(", ")
                    );
                }
                if let Some((p, k)) = &exported {
                    println!("[+] exported {k} → {p}");
                }
            }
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

        Cmd::FaceCluster { dir, threshold, min_size, limit, json } => {
            let v = face::cluster(&dir, threshold, min_size, limit);
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!(
                    "[=] face-cluster {}: просканировано {}, кластеров {} (показано {})",
                    v["dir"].as_str().unwrap_or(""),
                    v["images_scanned"],
                    v["clusters_total"],
                    v["clusters"].as_array().map(|a| a.len()).unwrap_or(0)
                );
                for c in v["clusters"].as_array().into_iter().flatten() {
                    println!("  cluster #{} · {} файлов", c["cluster"], c["size"]);
                    for f in c["files"].as_array().into_iter().flatten().take(5) {
                        println!("      {}", f.as_str().unwrap_or(""));
                    }
                }
            }
        }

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

        Cmd::Photos {
            path,
            no_recursive,
            ocr,
            threshold,
            out,
            geojson,
            kml,
            html,
            json,
        } => {
            let opts = photos::ScanOpts {
                recursive: !no_recursive,
                ocr,
                threshold,
                ..Default::default()
            };
            let report = photos::run(
                &path,
                &opts,
                out.as_deref(),
                geojson.as_deref(),
                kml.as_deref(),
                html.as_deref(),
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let s = &report["stats"];
                println!(
                    "[photos] scanned {} · images {} · media {} · gps {} · faces {} · ocr {} · exact dupes {} · near dupes {} ({} clusters)",
                    report["scanned"],
                    s["images"],
                    s["media"],
                    s["with_gps"],
                    s["with_faces"],
                    s["with_ocr"],
                    s["exact_duplicates"],
                    s["near_duplicates"],
                    s["duplicate_clusters"]
                );
                if let Some(places) = report["places"].as_array() {
                    for p in places.iter().take(10) {
                        println!(
                            "  place {}, {}: {} photo(s)",
                            p["lat"],
                            p["lon"],
                            p["photos"].as_array().map(|a| a.len()).unwrap_or(0)
                        );
                    }
                }
                for (label, p) in [("json", &out), ("geojson", &geojson), ("kml", &kml), ("html", &html)] {
                    if let Some(p) = p {
                        println!("[+] wrote {label} → {}", p.display());
                    }
                }
            }
        }

        Cmd::Case { cmd } => {
            let wdb = webindex::default_path(&cli.db);
            match cmd {
                CaseCmd::New { name, title, subject, basis, dir, json } => {
                    let v = casefile::new(&wdb, &name, title.as_deref(), subject.as_deref(), &basis, dir.as_deref())?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        println!("[+] кейс {} → {}", v["name"].as_str().unwrap_or(""), v["dir"].as_str().unwrap_or(""));
                    }
                }
                CaseCmd::Ls { json } => {
                    let v = casefile::list(&wdb)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        for c in v["cases"].as_array().into_iter().flatten() {
                            println!("  {} · {} · items={} · {}", c["name"].as_str().unwrap_or(""), c["title"].as_str().unwrap_or(""), c["items"], c["dir"].as_str().unwrap_or(""));
                        }
                    }
                }
                CaseCmd::Show { name, json } => {
                    let v = casefile::show(&wdb, &name)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        println!("[=] кейс {} · {} · items={} · custody_ok={}", v["name"].as_str().unwrap_or(""), v["title"].as_str().unwrap_or(""), v["items"].as_array().map(|a| a.len()).unwrap_or(0), v["custody"]["ok"]);
                    }
                }
                CaseCmd::AddDoc { name, doc, note, json } => {
                    let v = casefile::add_doc(&wdb, &name, &doc, note.as_deref())?;
                    if json { println!("{}", serde_json::to_string_pretty(&v)?); } else { println!("[+] документ добавлен в {} · sha256 {}", name, v["sha256"].as_str().unwrap_or("")); }
                }
                CaseCmd::AddFile { name, file, source, note, json } => {
                    let v = casefile::add_file(&wdb, &name, &file, source.as_deref(), note.as_deref())?;
                    if json { println!("{}", serde_json::to_string_pretty(&v)?); } else { println!("[+] файл добавлен в {} · sha256 {}", name, v["sha256"].as_str().unwrap_or("")); }
                }
                CaseCmd::Note { name, text, json } => {
                    let v = casefile::add_note(&wdb, &name, &text)?;
                    if json { println!("{}", serde_json::to_string_pretty(&v)?); } else { println!("[+] заметка добавлена в {}", name); }
                }
                CaseCmd::Sync { name, selector, limit, json } => {
                    let v = casefile::sync(&wdb, &name, &selector, limit)?;
                    if json { println!("{}", serde_json::to_string_pretty(&v)?); } else { println!("[=] sync {}: добавлено {} · уже было {} · найдено {}", name, v["added"], v["duplicates"], v["documents_found"]); }
                }
                CaseCmd::Report { name } => {
                    let md = casefile::report_md(Some(&store), &wdb, &name)?;
                    println!("{md}");
                }
                CaseCmd::Export { name, out, json } => {
                    let v = casefile::export(Some(&store), &wdb, &name, out.as_deref())?;
                    if json { println!("{}", serde_json::to_string_pretty(&v)?); } else { println!("[+] экспорт {} → {} ({} байт)", name, v["path"].as_str().unwrap_or(""), v["bytes"]); }
                }
            }
        }

        Cmd::Playbook { cmd } => {
            let wdb = webindex::default_path(&cli.db);
            match cmd {
                PlaybookCmd::Ls { json } => {
                    let v = playbook::list();
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        for p in v["playbooks"].as_array().into_iter().flatten() {
                            println!("  {} · {} · steps={} · {}", p["name"].as_str().unwrap_or(""), p["about"].as_str().unwrap_or(""), p["steps"].as_array().map(|a| a.len()).unwrap_or(0), p["source"].as_str().unwrap_or(""));
                        }
                    }
                }
                PlaybookCmd::Show { name, json } => {
                    let p = playbook::get(&name)?;
                    let v = serde_json::to_value(&p)?;
                    if json { println!("{}", serde_json::to_string_pretty(&v)?); } else { println!("{}", serde_json::to_string_pretty(&v)?); }
                }
                PlaybookCmd::Check { file, json } => {
                    let v = playbook::check(file.as_deref())?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        println!("[{}] playbooks: {} · invalid {}", if v["ok"].as_bool().unwrap_or(false) { "+" } else { "!" }, v["count"], v["invalid"]);
                        for p in v["playbooks"].as_array().into_iter().flatten() {
                            println!("  [{}] {} {} steps={}{}", if p["valid"] == true { "+" } else { "!" }, p["name"].as_str().unwrap_or(p["file"].as_str().unwrap_or("?")), p["source"].as_str().unwrap_or(""), p["steps"], p["error"].as_str().map(|e| format!(" — {e}")).unwrap_or_default());
                        }
                    }
                }
                PlaybookCmd::Run { name, selector, out, case, basis, json } => {
                    let v = playbook::run(&store, &wdb, &name, &selector, out.as_deref(), case.as_deref(), basis.as_deref())?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        println!("[=] плейбук {} · {} · out {}", v["playbook"].as_str().unwrap_or(""), v["selector"].as_str().unwrap_or(""), v["out"].as_str().unwrap_or(""));
                        for s in v["steps"].as_array().into_iter().flatten() {
                            println!("  {} · {} · {} мс", s["op"].as_str().unwrap_or(""), if s["ok"].as_bool().unwrap_or(false) { "ok" } else { "error" }, s["ms"]);
                        }
                    }
                }
            }
        }

        Cmd::Doctor { json } => {
            let wdb = webindex::default_path(&cli.db);
            let v = story::doctor(&store, &wdb)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!(
                    "[{}] doctor: {} checks · db {} · web.db {}",
                    if v["ok"].as_bool().unwrap_or(false) { "+" } else { "!" },
                    v["checks"].as_array().map(|a| a.len()).unwrap_or(0),
                    cli.db.display(),
                    wdb.display()
                );
                for c in v["checks"].as_array().into_iter().flatten() {
                    println!("  [{}] {}", if c["ok"].as_bool().unwrap_or(false) { "+" } else { "!" }, c["check"].as_str().unwrap_or(""));
                }
            }
        }

        Cmd::Story { cmd } => {
            let wdb = webindex::default_path(&cli.db);
            match cmd {
                StoryCmd::Timeline { target, limit, json } => {
                    let v = story::timeline(Some(&store), &wdb, &target, limit)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        println!("[=] timeline {} · {} событий", target, v["count"]);
                        for e in v["events"].as_array().into_iter().flatten() {
                            println!("  {}  [{}] {}", e["ts"].as_str().unwrap_or("—"), e["kind"].as_str().unwrap_or(""), e["title"].as_str().unwrap_or(""));
                        }
                    }
                }
                StoryCmd::Compare { a, b, json } => {
                    let v = story::compare(&wdb, &a, &b)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        let s = &v["summary"];
                        println!("[=] {} vs {}: +{} / -{} / ~{} · общих {}", a, b, s["added"], s["removed"], s["changed"], s["common"]);
                    }
                }
                StoryCmd::Digest { hours, limit, json, md, deliver } => {
                    if deliver {
                        let r = notify::send_digest(&wdb, hours, limit)?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&r)?);
                        } else {
                            let dl = &r["delivery"];
                            if dl["configured"].as_array().map(|a| a.is_empty()).unwrap_or(true) {
                                println!("{}", r["markdown"].as_str().unwrap_or(""));
                                println!("[=] каналы доставки не настроены");
                            } else {
                                println!("[=] digest отправлен: ok {} · ошибок {}", dl["sent"], dl["failed"]);
                            }
                        }
                        return Ok(());
                    }
                    let v = story::digest(&wdb, hours, limit)?;
                    if md {
                        print!("{}", story::digest_md(&v));
                    } else if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        let c = &v["counts"];
                        println!("[=] digest {hours}ч: алертов {} (high {}) · диффов {} · кейсов {}", c["alerts"], c["high"], c["diffs"], c["cases"]);
                    }
                }
            }
        }

        Cmd::Identity { cmd } => {
            let wdb = webindex::default_path(&cli.db);
            match cmd {
                IdentityCmd::Set { subject, target, decision, note, actor, json } => {
                    let v = identity::set(&wdb, &subject, &target, &decision, note.as_deref(), actor.as_deref())?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        println!("[+] {} ↔ {}: {}", subject, target, decision);
                    }
                }
                IdentityCmd::Ls { selector, json } => {
                    let v = identity::list(&wdb, selector.as_deref())?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        for d in v["decisions"].as_array().into_iter().flatten() {
                            println!("  #{} {} ↔ {} · {}{}", d["id"], d["subject"].as_str().unwrap_or(""), d["target"].as_str().unwrap_or(""), d["decision"].as_str().unwrap_or(""), d["note"].as_str().filter(|s| !s.is_empty()).map(|s| format!(" — {s}")).unwrap_or_default());
                        }
                        if v["count"] == 0 {
                            println!("[=] решений пока нет");
                        }
                    }
                }
                IdentityCmd::Rm { subject, target, json } => {
                    let v = identity::clear(&wdb, subject.as_deref(), target.as_deref())?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        println!("[=] удалено решений: {}", v["removed"]);
                    }
                }
                IdentityCmd::Suggest { selector, limit, json } => {
                    let res = resolve::resolve(&store, &selector, 2)?;
                    let v = identity::suggest(&res, Some(&wdb), limit);
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        println!("[=] кандидатов на слияние: {} (всего {})", v["count"], v["total"]);
                        for c in v["candidates"].as_array().into_iter().flatten() {
                            println!(
                                "  {} <-> {} · score {} · общих записей {}",
                                c["a"]["key"].as_str().unwrap_or(""),
                                c["b"]["key"].as_str().unwrap_or(""),
                                c["score"],
                                c["shared_records"]
                            );
                        }
                    }
                }
                IdentityCmd::Path { from, to, hops, json } => {
                    let res = resolve::resolve(&store, &from, 3)?;
                    let v = identity::shortest_path(&res, &from, &to, hops);
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else if v["found"] == true {
                        println!("[=] путь: {} шагов", v["hops"]);
                        for n in v["nodes"].as_array().into_iter().flatten() {
                            println!("  {} ({})", n["label"].as_str().unwrap_or(""), n["kind"].as_str().unwrap_or(""));
                        }
                    } else {
                        println!("[=] путь не найден: {}", v["error"].as_str().unwrap_or("нет связи в пределах hops"));
                    }
                }
            }
        }

        Cmd::Narrative { selector, max_chars, json } => {
            let wdb = webindex::default_path(&cli.db);
            let v = llm::narrative(&store, &wdb, &selector, max_chars)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!("{}", v["narrative"].as_str().unwrap_or(""));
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
            save,
            json,
        } => {
            let cfg = crawl::CrawlConfig {
                max_pages,
                max_depth: depth,
                allow_private,
                proxy,
                ..Default::default()
            };
            let mut v = crawl::crawl(&url, &cfg)?;
            if save {
                let pages = v["pages"].as_array().cloned().unwrap_or_default();
                let wdb = webindex::default_path(&cli.db);
                let n = webindex::save_pages(&wdb, &pages)?;
                v["saved"] = serde_json::json!(n);
            }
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

        Cmd::Hybrid { query, limit, model, json } => {
            let q = query.join(" ");
            let v = hybrid::hybrid_search_model(&store, &q, limit, model.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!(
                    "[=] hybrid «{}» · {} хитов (из {}) · {} мс · concepts: {}",
                    q,
                    v["returned"],
                    v["total"],
                    v["took_ms"],
                    v["concepts"].as_array().map(|a| a.len()).unwrap_or(0)
                );
                for h in v["hits"].as_array().into_iter().flatten() {
                    let r = &h["record"];
                    let mut bits: Vec<String> = Vec::new();
                    for (k, lab) in [("email", "email"), ("phone", "phone"), ("username", "@"), ("name", "name")] {
                        if let Some(s) = r[k].as_str() {
                            bits.push(format!("{lab}{s}"));
                        }
                    }
                    println!(
                        "  {:>4}  lex {:.2} sem {:.2}  {}  [{}]",
                        h["score"].as_f64().unwrap_or(0.0) * 100.0,
                        h["lexical"].as_f64().unwrap_or(0.0),
                        h["semantic"].as_f64().unwrap_or(0.0),
                        bits.join(" · "),
                        h["matched_fields"]
                            .as_array()
                            .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","))
                            .unwrap_or_default()
                    );
                }
            }
        }

        Cmd::Batch { input, kind, mode, limit, fetch, timeout, max_seconds, save, out, no_resume, max_lines, json } => {
            let opts = batch::BatchOpts {
                kind,
                mode,
                limit: limit.clamp(1, 500),
                fetch,
                timeout,
                max_seconds,
                save,
                out,
                resume: !no_resume,
                max_lines: max_lines.clamp(1, 1_000_000),
            };
            let wdb = webindex::default_path(&cli.db);
            let v = batch::run(&store, &input, &opts, Some(&wdb))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!(
                    "[+] batch {}: {} всего, {} обработано, {} пропущено (resume), {} ошибок, {} хитов, T0/T1 {} · {} мс → {}",
                    v["kind"], v["total"], v["processed"], v["skipped"], v["failed"], v["hits"], v["strong"], v["elapsed_ms"], v["out"]
                );
            }
        }

        Cmd::Investigate { query, mode, deep, engines, since, lang, region, city, limit, fetch, timeout, proxy, depth, pivots, max_searches, max_seconds, save, json } => {
            let q = query.join(" ");
            let parse_eng = |s: &Option<String>| -> Vec<String> {
                s.as_deref()
                    .map(|x| x.split(',').map(|e| e.trim().to_ascii_lowercase()).filter(|e| !e.is_empty()).collect())
                    .unwrap_or_default()
            };
            let root_opts = netplan::SearchOpts {
                mode, deep, engines: parse_eng(&engines), since, lang, region,
                limit, city, fetch, timeout, max_seconds: Some(max_seconds), proxy,
            };
            let iopts = netpivot::InvestigateOpts {
                depth, max_pivots: pivots, max_searches, max_seconds,
                hits_per_node: limit, save,
            };
            let web_db = webindex::default_path(&cli.db);
            let save_path = if save { Some(web_db.as_path()) } else { None };
            let v = netpivot::investigate(&q, &root_opts, &iopts, save_path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                let st = &v["stats"];
                println!(
                    "[=] investigate «{}»: {} запросов, {} узлов, {} связей, глубина {}/{} · {} ms{}",
                    v["input"].as_str().unwrap_or(&q),
                    st["searches"], st["nodes"], st["edges"],
                    v["depth_reached"], v["depth_requested"], st["elapsed_ms"],
                    if st["truncated"].as_bool() == Some(true) { " · обрезано бюджетом" } else { "" }
                );
                for n in v["nodes"].as_array().cloned().unwrap_or_default() {
                    let lvl = n["level"].as_u64().unwrap_or(0);
                    let stt = &n["stats"];
                    println!(
                        "\n[{}] {} · {} · режим {} · хитов {} (T0 {} T1 {} T2 {} T3 {}) · проверено {}/{}",
                        lvl,
                        n["selector"].as_str().unwrap_or(""),
                        n["kind"].as_str().unwrap_or("?"),
                        n["mode"].as_str().unwrap_or("?"),
                        n["returned"],
                        n["tiers"]["T0"], n["tiers"]["T1"], n["tiers"]["T2"], n["tiers"]["T3"],
                        stt["verify_succeeded"], stt["verify_attempted"]
                    );
                    for h in n["top_hits"].as_array().cloned().unwrap_or_default() {
                        println!(
                            "    #{} [{}] {}{} — {}",
                            h["rank"], h["tier"], h["title"].as_str().unwrap_or("(no title)"),
                            if h["verified"].as_bool() == Some(true) { " ✓" } else { "" },
                            h["url"].as_str().unwrap_or("")
                        );
                    }
                    if let Some(saved) = n.get("saved").and_then(|s| s.get("db")).and_then(|s| s.as_str()) {
                        println!("    web.db: {saved}");
                    }
                }
                if let Some(edges) = v["edges"].as_array().filter(|a| !a.is_empty()) {
                    println!("\n[+] переходы:");
                    for e in edges {
                        println!(
                            "    {} --[{} {}]--> {}",
                            e["from"].as_str().unwrap_or(""),
                            e["via"]["kind"].as_str().unwrap_or("?"),
                            e["via"]["value"].as_str().unwrap_or(""),
                            e["to"].as_str().unwrap_or("")
                        );
                    }
                }
                if let Some(note) = v["notice"].as_str() {
                    println!("\n[i] {note}");
                }
            }
        }

        Cmd::Webdb { cmd } => {
            let path = webindex::default_path(&cli.db);
            match cmd {
                WebdbCmd::History { limit, json } => {
                    let rows = webindex::history(&path, limit)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rows)?);
                    } else if rows.is_empty() {
                        println!("[=] web.db: прогонов пока нет — `sablegrit --db {} web \"...\" --save`", cli.db.display());
                    } else {
                        println!("[=] web.db: {} прогонов ({})", rows.len(), path.display());
                        for r in &rows {
                            println!(
                                "  #{:<5} {:<20} {:<9} {:<8} {:<4} {} мс  {}",
                                r["id"],
                                r["ts"].as_str().unwrap_or(""),
                                r["kind"].as_str().unwrap_or(""),
                                r["mode"].as_str().unwrap_or(""),
                                r["result_count"],
                                r["elapsed_ms"],
                                r["input"].as_str().unwrap_or("")
                            );
                        }
                    }
                }
                WebdbCmd::Search { query, limit, json } => {
                    let rows = webindex::search_pages(&path, &query, limit)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rows)?);
                    } else {
                        println!("[=] webdb search «{}»: {} страниц", query, rows.len());
                        for r in &rows {
                            println!(
                                "  #{} {} — {}",
                                r["id"],
                                r["title"].as_str().unwrap_or("(no title)"),
                                r["url"].as_str().unwrap_or("")
                            );
                            if let Some(ex) = r["excerpt"].as_str() {
                                println!("      {}", ex.replace('\n', " "));
                            }
                        }
                    }
                }
                WebdbCmd::Entity { selector, limit, json } => {
                    let rows = webindex::find_entity(&path, &selector, limit)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rows)?);
                    } else {
                        println!("[=] webdb entity «{}»: {} записей", selector, rows.len());
                        for r in &rows {
                            println!(
                                "  {:<9} {:<28} {} — {}",
                                r["kind"].as_str().unwrap_or("doc"),
                                r["value"].as_str().unwrap_or(""),
                                r["title"].as_str().unwrap_or(""),
                                r["url"].as_str().unwrap_or("")
                            );
                        }
                    }
                }
                WebdbCmd::Docs { domain, limit, json } => {
                    let rows = webindex::list_documents(&path, domain.as_deref(), limit)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rows)?);
                    } else {
                        println!("[=] webdb docs: {} документов", rows.len());
                        for r in &rows {
                            println!(
                                "  #{:<5} {:<26} {} сним.{} — {}",
                                r["id"],
                                r["domain"].as_str().unwrap_or(""),
                                r["url"].as_str().unwrap_or(""),
                                if r["fetched"].as_i64().unwrap_or(0) == 1 { " ✓" } else { "" },
                                r["title"].as_str().unwrap_or("")
                            );
                        }
                    }
                }
                WebdbCmd::Stats { json } => {
                    let v = webindex::stats(&path)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        println!(
                            "[=] web.db {}: запросов {} · документов {} (снимков {}) · хитов {} · сущностей {}",
                            v["path"].as_str().unwrap_or(""),
                            v["queries"],
                            v["documents"],
                            v["fetched"],
                            v["hits"],
                            v["entities"]
                        );
                        if let Some(tops) = v["top_domains"].as_array() {
                            for t in tops {
                                println!("  {:<30} {}", t["domain"].as_str().unwrap_or(""), t["documents"]);
                            }
                        }
                    }
                }
                WebdbCmd::Prune { days, json } => {
                    let v = webindex::prune(&path, days)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        println!(
                            "[=] webdb prune: удалено документов {} старше {} (cutoff {})",
                            v["documents_deleted"],
                            days,
                            v["cutoff"].as_str().unwrap_or("")
                        );
                    }
                }
            }
        }

        Cmd::Webwatch { cmd } => {
            let path = webindex::default_path(&cli.db);
            match cmd {
                WebwatchCmd::Add { selector, note, mode, engines, interval, since, lang, region, city, fetch, timeout, max_seconds } => {
                    let opts = webwatch::WatchOpts {
                        note,
                        mode,
                        engines: engines
                            .unwrap_or_default()
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect(),
                        since,
                        lang,
                        region,
                        city,
                        interval_secs: interval,
                        fetch,
                        timeout,
                        max_seconds,
                    };
                    let v = webwatch::add(&path, &selector, &opts)?;
                    println!(
                        "[+] {} webwatch #{}: {} (interval {} s)",
                        if v["created"].as_bool() == Some(true) { "добавлен" } else { "обновлён" },
                        v["id"],
                        v["selector"].as_str().unwrap_or(""),
                        v["interval_secs"]
                    );
                }
                WebwatchCmd::Ls { json } => {
                    let v = webwatch::list(&path)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        let items = v["watches"].as_array().cloned().unwrap_or_default();
                        if items.is_empty() {
                            println!("[=] webwatch пуст — webwatch add <selector>");
                        }
                        for w in items {
                            println!(
                                "  #{:<3} {:<34} {} · due={} · unread={} · seen={} · last={}",
                                w["id"], w["selector"].as_str().unwrap_or(""), w["mode"].as_str().unwrap_or(""),
                                w["due"], w["unread"], w["seen"], w["last_status"].as_str().unwrap_or("never")
                            );
                        }
                        println!("[=] watched: {}, due: {}, unread alerts: {}", v["count"], v["due"], v["unread"]);
                    }
                }
                WebwatchCmd::Rm { target } => {
                    let v = webwatch::remove(&path, &target)?;
                    println!(
                        "[{}] webwatch remove {} -> removed={}",
                        if v["removed"].as_bool() == Some(true) { "+" } else { "=" },
                        target,
                        v["removed"]
                    );
                }
                WebwatchCmd::Run { target, force, json } => {
                    let v = webwatch::run(&path, target.as_deref(), force)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        println!(
                            "[=] webwatch run: проверено {}, новых алертов {}, ошибок {}, {} мс",
                            v["checked"], v["alerts_created"], v["errors"].as_array().map(|a| a.len()).unwrap_or(0), v["elapsed_ms"]
                        );
                        for w in v["watches"].as_array().into_iter().flatten() {
                            println!(
                                "  #{} {} · {} · hits={} new={} tier_up={} gone={} {} мс",
                                w["id"], w["selector"].as_str().unwrap_or(""), w["status"].as_str().unwrap_or("?"),
                                w["hits"], w["new"], w["tier_up"], w["gone"], w["elapsed_ms"]
                            );
                            if let Some(err) = w["error"].as_str() {
                                println!("    ошибка: {err}");
                            }
                            for a in w["alerts"].as_array().into_iter().flatten() {
                                println!(
                                    "    ! {} [{}] {} {} {}",
                                    a["kind"].as_str().unwrap_or(""),
                                    a["severity"].as_str().unwrap_or(""),
                                    a["tier"].as_str().unwrap_or(""),
                                    a["title"].as_str().unwrap_or(""),
                                    a["url"].as_str().unwrap_or("")
                                );
                            }
                        }
                    }
                }
                WebwatchCmd::Alerts { unread, limit, json } => {
                    let v = webwatch::alerts(&path, unread, limit)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        let items = v["alerts"].as_array().cloned().unwrap_or_default();
                        if items.is_empty() {
                            println!("[=] веб-алертов нет");
                        }
                        for a in items {
                            println!(
                                "  #{} {} {} [{}] {} · {} · {}",
                                a["id"], if a["ack"].as_bool() == Some(true) { " " } else { "*" },
                                a["kind"].as_str().unwrap_or(""), a["tier"].as_str().unwrap_or(""),
                                a["selector"].as_str().unwrap_or(""), a["title"].as_str().unwrap_or(""), a["url"].as_str().unwrap_or("")
                            );
                        }
                        println!("[=] alerts: {}, unread: {}", v["count"], v["unread"]);
                    }
                }
                WebwatchCmd::Ack { id, all, json } => {
                    let v = webwatch::ack(&path, id, all)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        println!("[=] подтверждено: {}, осталось непрочитанных: {}", v["acked"], v["unread"]);
                    }
                }
                WebwatchCmd::Deliver { limit, retry, json } => {
                    let v = notify::deliver_pending(&path, limit, retry)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        let ch = v["configured"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
                        if ch.is_empty() {
                            println!("[=] каналы доставки не настроены (SABLEGRIT_WEBHOOK_URL / SABLEGRIT_TG_BOT_TOKEN+SABLEGRIT_TG_CHAT_ID / SABLEGRIT_ALERT_EXEC)");
                        } else {
                            println!(
                                "[=] доставка [{}]: проверено {}, отправлено {}, ошибок {}, в очереди {}",
                                ch, v["checked"], v["sent"], v["failed"], v["pending"]
                            );
                            for r in v["results"].as_array().into_iter().flatten() {
                                if r["ok"].as_bool() != Some(true) {
                                    println!("    ! alert #{} {}: {}", r["alert_id"], r["channel"].as_str().unwrap_or(""), r["error"].as_str().unwrap_or(""));
                                }
                            }
                        }
                    }
                }
                WebwatchCmd::Diffs { target, limit, json } => {
                    let v = webwatch::diffs(&path, target.as_deref(), limit)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        println!("[=] диффов: {}", v["count"]);
                        for d in v["diffs"].as_array().into_iter().flatten() {
                            println!(
                                "  #{} {} {} · +{} -{} строк · +{} -{} сущностей",
                                d["id"], d["selector"].as_str().unwrap_or(""), d["url"].as_str().unwrap_or(""),
                                d["added_lines"], d["removed_lines"],
                                d["added_entities"].as_array().map(|a| a.len()).unwrap_or(0),
                                d["removed_entities"].as_array().map(|a| a.len()).unwrap_or(0)
                            );
                        }
                    }
                }
            }
        }

        Cmd::Tg { target, posts } => {
            let v = telegram::probe(&target, posts)?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }

        Cmd::Tgcrawl { target, pages, per_page, save, json } => {
            let wdb = webindex::default_path(&cli.db);
            let v = telegram::archive(&target, pages, per_page, if save { Some(&wdb) } else { None })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!(
                    "[=] @{}: страниц {}, постов {}, сохранено в web.db {}",
                    v["channel"].as_str().unwrap_or(""),
                    v["pages_fetched"], v["count"], v["saved"]
                );
                for w in v["warnings"].as_array().into_iter().flatten() {
                    println!("    [!] {}", w.as_str().unwrap_or(""));
                }
                for p in v["posts"].as_array().into_iter().flatten().rev().take(8).collect::<Vec<_>>().into_iter().rev() {
                    let text = p["text"].as_str().unwrap_or("").replace('\n', " ");
                    let short: String = text.chars().take(140).collect();
                    println!("  {} {} · {}", p["date"].as_str().unwrap_or(""), p["url"].as_str().unwrap_or(""), short);
                }
            }
        }

        Cmd::Jobs { cmd } => {
            let wdb = webindex::default_path(&cli.db);
            match cmd {
                JobsCmd::Add { kind, params, json } => {
                    let mut map = serde_json::Map::new();
                    for p in &params {
                        let Some((k, v)) = p.split_once('=') else {
                            anyhow::bail!("bad param `{p}` (expected key=value)");
                        };
                        let val = if v == "true" { serde_json::json!(true) }
                            else if v == "false" { serde_json::json!(false) }
                            else if let Ok(n) = v.parse::<i64>() { serde_json::json!(n) }
                            else { serde_json::json!(v) };
                        map.insert(k.to_string(), val);
                    }
                    let v = jobs::enqueue(&wdb, &kind, serde_json::Value::Object(map))?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        println!("[+] job #{} {} → queued (web.db: {})", v["id"], v["kind"].as_str().unwrap_or(""), v["db"].as_str().unwrap_or(""));
                    }
                }
                JobsCmd::Ls { status, limit, json } => {
                    let v = jobs::list(&wdb, limit, status.as_deref())?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        let items = v["jobs"].as_array().cloned().unwrap_or_default();
                        if items.is_empty() {
                            println!("[=] очередь пуста — jobs add <kind> key=value ...");
                        }
                        for j in items {
                            let params = serde_json::to_string(&j["params"]).unwrap_or_default();
                            let short: String = params.chars().take(60).collect();
                            println!("  #{:<3} {:<11} {:<9} created={} {}", j["id"], j["kind"].as_str().unwrap_or(""), j["status"].as_str().unwrap_or(""), j["created_ts"], short);
                            if let Some(e) = j["error"].as_str() {
                                println!("      ошибка: {e}");
                            }
                        }
                        println!("[=] всего {}, queued {}, running {}, done {}, error {}, cancelled {}", v["total"], v["queued"], v["running"], v["done"], v["error"], v["cancelled"]);
                    }
                }
                JobsCmd::Show { id, json } => {
                    let v = jobs::get(&wdb, id)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        println!("job #{}: {} [{}]", v["id"], v["kind"].as_str().unwrap_or(""), v["status"].as_str().unwrap_or(""));
                        if let Some(e) = v["error"].as_str() {
                            println!("ошибка: {e}");
                        }
                        if !v["result"].is_null() {
                            let s = serde_json::to_string_pretty(&v["result"])?;
                            let cut: String = s.chars().take(6000).collect();
                            println!("{cut}");
                        }
                    }
                }
                JobsCmd::Cancel { id } => {
                    let v = jobs::cancel(&wdb, id)?;
                    println!("[{}] job #{} cancelled={}", if v["cancelled"].as_bool() == Some(true) { "+" } else { "=" }, id, v["cancelled"]);
                }
                JobsCmd::Run { max, json } => {
                    let mut store = store;
                    let v = jobs::run_queue(&mut store, &wdb, max)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        println!("[=] jobs run: обработано {}, успешно {}, ошибок {}, {} мс", v["processed"], v["ok"], v["failed"], v["elapsed_ms"]);
                        for j in v["jobs"].as_array().into_iter().flatten() {
                            let line = format!("  #{} {} [{}] {} мс", j["id"], j["kind"].as_str().unwrap_or(""), j["status"].as_str().unwrap_or(""), j["elapsed_ms"]);
                            println!("{line}");
                            if let Some(e) = j["error"].as_str() {
                                println!("      ошибка: {e}");
                            }
                        }
                    }
                }
            }
        }

        Cmd::Watchd { interval, once, max_ticks, jobs_max, skip_watch, skip_jobs, force, json } => {
            let wdb = webindex::default_path(&cli.db);
            let opts = watchd::WatchdOpts { interval_secs: interval, once, max_ticks, jobs_max, skip_watch, skip_jobs, force };
            let mut store = store;
            let v = watchd::daemon(&mut store, &wdb, &opts)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!(
                    "[=] watchd: тиков {}, алертов {}, доставлено {}, задач {}, {} мс; каналы: {}",
                    v["ticks"], v["alerts_created"], v["alerts_delivered"], v["jobs_processed"], v["elapsed_ms"],
                    v["channels"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).filter(|s| !s.is_empty()).unwrap_or_else(|| "нет".into())
                );
            }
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
            PluginCmd::Check { file, json } => {
                let v = plugins::check(file.as_deref())?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                } else {
                    println!("[{}] plugins: {} · invalid {}", if v["ok"].as_bool().unwrap_or(false) { "+" } else { "!" }, v["count"], v["invalid"]);
                    for p in v["plugins"].as_array().into_iter().flatten() {
                        println!("  [{}] {} {}{}", if p["valid"] == true { "+" } else { "!" }, p["name"].as_str().unwrap_or(p["file"].as_str().unwrap_or("?")), p["source"].as_str().unwrap_or(""), p["error"].as_str().map(|e| format!(" — {e}")).unwrap_or_default());
                    }
                }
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
