# Sablegrit

**English** · [Русский](docs/README.ru.md)

[![ci](https://github.com/MyNameIsNikki/sablegrit/actions/workflows/ci.yml/badge.svg)](https://github.com/MyNameIsNikki/sablegrit/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/MyNameIsNikki/sablegrit)](https://github.com/MyNameIsNikki/sablegrit/releases/latest)
[![license](https://img.shields.io/badge/license-AGPL--3.0--only-33ff66)](LICENSE)
[![rust](https://img.shields.io/badge/rust-1.82%2B-orange)](https://www.rust-lang.org)

``sablegrit // local-first person-graph engine``

**Local-first OSINT workstation in one Rust binary.** Index your own leaked
dumps, resolve identity clusters from a single username, email, phone or hash,
pull metadata out of photos and video, and export a dossier you can defend —
Markdown, PDF, HTML graph, STIX 2.1 or MISP. Your index never leaves the disk:
no cloud, no accounts, no telemetry, and no API keys are needed for web search.
Network features are explicit, passive and public-GET only.

- **Ingest** CSV / TSV / TXT (`user:pass`, `email:hash`) / SQLite dumps into
  SQLite + FTS5 with normalized identifiers and index on email, phone,
  username and password hash.
- **Resolve** records into identity clusters with weighted scores, Admiralty
  grades, a node/edge graph and a timeline.
- **Smart search** — multi-token AND across every field, prefix and substring
  matching, Cyrillic↔Latin transliteration, phone digits regardless of
  `+7`/`8`/spaces, hash prefixes, `email:`/`phone:`/`username:`/`name:`/
  `hash:`/`address:`/`ip:`/`source:`/`raw:` filters, single-typo fallback,
  relevance scores with match explanations and facets (`search "…" --json`,
  `GET /api/search`); the dashboard has a full results view with highlighting,
  source filters and JSON export, plus a RU/EN language switch.
- **Verify** every claim against independent sources: provenance, confidence,
  explicit contradictions (conflicting names, phones, emails) instead of a
  silent merge.
- **Dossier** as Markdown, self-contained HTML with a live force graph, or an
  A4 PDF with embedded JetBrains Mono (Cyrillic included, searchable text).
- **Faces & media** — aHash/dHash matching against a local folder, EXIF/GPS,
  ffprobe streams, ready-made reverse-image search links.
- **Passive network** — safe same-origin crawl (deny-list, robots.txt, no
  execution, no downloads), Wayback CDX, public `t.me` profiles, read-only
  plugins (crt.sh, DNS, GitHub, HIBP, dorks), WhatsMyName presence checks.
- **Find by full name (ФИО)** — matches the local index in Cyrillic and Latin
  transliteration, links identifiers into clusters, then probes public
  profiles (WhatsMyName, `t.me` previews, GitHub people search) for avatar
  photo candidates, `og:image` photos and ready-made search links (Yandex,
  Google, VK, OK.ru, etc.); `--offline` for index-only.
- **Open-web discovery (`web`)** — federated meta-search across keyless public
  sources (DuckDuckGo HTML, Wikipedia, Hacker News, GitHub users, Bluesky,
  Mastodon, Wayback CDX, crt.sh; optional SearXNG, Brave or Google CSE via env
  keys). Typed query planner (`email:`, `phone:`, `username:`, `name:`, hash,
  domain, URL, free text), RRF fusion and dedupe, match tiers T0–T3, robots-aware
  verification of top pages in fetched text, facets and next-hop pivots. Never
  uploads local dump contents; `--save` keeps runs, hits, snapshots and extracted
  entities in a separate `web.db` next to the index. Same engine in the dashboard
  WEB tab, `GET /api/web`, and the `sablegrit_web` MCP tool.
- **Documents, archives & OCR (`extract`, `ingest --ocr`)** - pull text out of
  PDF, ZIP, DOCX/XLSX/PPTX, ODT/ODS, TAR/GZ, HTML, RTF and EML; index extracted
  lines as records (emails, phones, handles, hashes) and OCR images locally
  through tesseract when installed. Nothing leaves the machine.
- **Pivot chains & web archive (`investigate`, `webdb`)** - bounded breadth-first
  pivot expansion (selector -> profile -> next selector) with shared deadline,
  per-node tiers and edges, saved to `web.db`; query the archive with FTS5
  full-text search, entity/URL lookup, history, stats and retention pruning.
- **Local hybrid search (`hybrid`)** - model-free search combining SQLite FTS5
  lexical ranking, RU/EN concept expansion, Cyrillic-Latin transliteration and
  character-trigram cosine reranking. Works offline; wired into `/api/hybrid`
  and `sablegrit_hybrid`. With the `onnx` feature and a sentence-embedding
  model (`--model` or `SABLEGRIT_EMBED_MODEL` + vocab), the top 60 candidates
  are reranked by neural cosine (0.5 base + 0.5 cosine); without a model it
  stays model-free.
- **Web monitoring (`webwatch`)** - watched selectors stored in `web.db` with
  per-connector/mode options and an interval; `webwatch run` re-runs due
  watches, saves runs, diffs hits and emits `new_hit` / `tier_up` alerts with
  severity, `alerts`, `ack`, `ls`, `rm`; `--force` re-checks now. Monitors
  card in the dashboard WEB tab, `/api/webwatch` and `sablegrit_webwatch`.
- **Alert delivery & `watchd`** - `webwatch deliver` / `sablegrit_notify` push
  unacknowledged alerts to opt-in channels: `SABLEGRIT_WEBHOOK_URL`,
  `SABLEGRIT_TG_BOT_TOKEN` + `SABLEGRIT_TG_CHAT_ID`, or `SABLEGRIT_ALERT_EXEC`
  (alert JSON in `$SABLEGRIT_ALERT` and stdin). A per-alert delivery ledger in
  `web.db` retries failures up to 5 attempts; secrets stay in env. `watchd`
  loops due watches + delivery + job queue every `--interval` seconds
  (`--once` for cron / Task Scheduler, `--skip-watch`, `--skip-jobs`).
- **Job queue (`jobs`)** - persistent queue in `web.db` for `web`,
  `investigate`, `hybrid`, `tgcrawl` and `sitecrawl` jobs (`jobs add/ls/show/
  cancel/run`, `watchd` drains it too), API `/api/jobs`, MCP `sablegrit_jobs`.
- **Telegram channel archive (`tgcrawl`)** - paginate public `t.me/s/<channel>`
  pages (`?before=`), parse posts with dates/views, save full texts into
  `web.db` with entities via `--save`; API `/api/tgcrawl`, MCP
  `sablegrit_tgcrawl`.
- **Site crawl to web.db** - `crawl <url> --depth N --max-pages M --save`
  stores fetched pages as searchable `web.db` documents with extracted
  entities, alongside the safe same-origin policy.
- **Composite recon** - MCP `sablegrit_recon` chains open-web search (saved to
  `web.db`) + web-db evidence + local identity-resolution graph analytics in
  one call.
- **Guided dashboard (0.8.1)** - the console opens with a Quick start card, a one-line hint under the tab bar for every tab, clearer tab names, a `?` help cheat sheet and a `/` focus shortcut for the top search field; EN/RU.
- **Safe Export redaction (0.9.0)** - `dossier <selector> --redact client|public` (Markdown, `--html` and `--pdf`), API `redact=` on `/api/dossier` and `/api/dossier.pdf`, MCP `sablegrit_dossier` `redact` parameter. `full` (default) exports everything; `client` masks emails, phones, IPs, password hashes and contact sections; `public` also hides names/usernames and whole raw dump rows. Masked documents end with a redaction notice, and the dashboard wizard applies the chosen profile to Markdown, HTML and PDF exports.
- **Identity suggestions & shortest path (0.9.0)** - `identity suggest <selector> [--limit N] [--json]` proposes merge candidates from local record co-occurrence with scores and shared record ids, skipping pairs that already have a decision; `identity path <from> <to> [--hops N] [--json]` finds the shortest chain between two selectors in the resolved graph. API `/api/identity?action=suggest|path`, MCP `sablegrit_identity` actions `suggest` and `path`. Suggestions are hints, not proof - confirm or reject them with `identity set`.
- **Graph Cypher export (0.9.0)** - `graph <selector> --out graph.cypher` (also `.graphml`, `.gexf`, `.dot`, `.json`), API `format=cypher` and MCP `sablegrit_graph` `format: "cypher"` emit a Neo4j-compatible `MERGE` script.
- **Command palette, investigation wizard & node actions (0.9.0)** - `Ctrl+K` (or the header button) opens a filterable action palette: tabs, build graph for the current selector, suggest merges, find path, Markdown/PDF dossier, help and language; the New Investigation wizard walks selector, local import, open-web search and dossier export with a Safe Export profile; clicking a graph node shows Graph / Path / Merges / Dossier actions; the GRAPH tab gains an Identity & path panel with one-click Confirm/Reject on suggestions; operations report via toast notifications.
- **Story engine (`story`)** - `story timeline <selector|case>` merges cross-resolve events, local sources, watch diffs, case items and custody chain steps into one chronological stream; `story compare <caseA> <caseB>` diffs two cases (added/removed/changed items + custody check); `story digest [--hours 24] [--md] [--deliver]` summarizes unacknowledged alerts, watch diffs and case activity, and `--deliver` pushes the Markdown digest through the env-configured alert channels. API `/api/story`, MCP `sablegrit_story`.
- **Identity Merge 2.0 (`identity`, alias `merge`)** - record analyst confirm/reject/unsure decisions between identifiers in `identity_decisions`; `identity set <subject> <target> --decision reject|confirm|unsure [--note]`, `identity ls [--selector]`, `identity rm <subject> <target>`. Rejected edges are removed from `graph` output and dossier Markdown, confirmed edges are tagged. API `/api/identity`, MCP `sablegrit_identity`.
- **Local LLM narrative (`narrative`)** - fully opt-in and local-only: set `SABLEGRIT_LLM_CMD` to any local CLI that reads a prompt on stdin and prints text (timeout `SABLEGRIT_LLM_TIMEOUT`, default 120s) and `narrative <selector>` feeds it the evidence dossier and returns an analyst narrative. Nothing is sent anywhere; API `/api/narrative`, MCP `sablegrit_narrative`.
- **Doctor + validation** - `doctor` checks local/web.db integrity, FTS index and every case custody chain. `plugin check [file]` and `playbook check [file]` validate declarative JSON configs. API `/api/doctor`, MCP `sablegrit_doctor`, MCP `sablegrit_face_cluster`.
- **Mail & contact imports** - `ingest` now parses `.mbox`, `.eml`, `.vcf`/`.vcard` (plus existing CSV/JSON/XML/PDF/archives) and maps vCard `FN/N/EMAIL/TEL/NICKNAME` into fields.
- **Dashboard STORY card & guided UI** - CASE tab adds timeline, case compare, digest preview and digest delivery buttons. The console opens with a Quick start card, a one-line hint under the tab bar for every tab, clearer tab names, a `?` help cheat sheet and `/` focus shortcut; localized EN/RU.
- **Packaging** - `install.ps1` / `install.sh` verify `SHA256SUMS.txt` and accept `SABLEGRIT_VERSION` / `SABLEGRIT_HOME`; `docker-compose.yml` runs MCP + `watchd`; `deploy/` ships a systemd unit and a Windows Task Scheduler XML.
- **Case engine + evidence locker (`case`)** - cases live in `web.db` (`cases`, `case_items`) and own a hash-chained custody folder (`cases/<name>/`). CLI `case new <name> [--title] [--subject] [--basis] [--dir]`, `ls`, `show`, `add-doc <name> <doc-id|url>` (snapshots the saved page into the chain), `add-file`, `note`, `sync <name> <selector>`, `report` (Markdown with custody status and subject dossier), `export [--out]` (`.tar.gz` bundle; refuses a broken chain). API `/api/case?action=...`, MCP `sablegrit_case`.
- **Auto-pivot playbooks (`playbook`)** - declarative JSON recipes (`SABLEGRIT_PLAYBOOKS_DIR`, `./playbooks`, `%APPDATA%/sablegrit/playbooks`) merged with builtins: `local` (cross → graph → Markdown dossier → case, fully offline), `quick` and `deep` (open-web search → cross → graph → dossier md/pdf → case). Ops: `web`, `plugin`, `tgcrawl`, `cross`, `graph`, `dossier`, `case`; templates `{selector}`, `{kind}`, `{value}`, `{name}`, `{out}`, `{case}`; artifacts go to `pivot-<name>-<slug>/` (graph.json, dossier.*, playbook-result.json). CLI `playbook ls|show|run <name> <selector> [--out] [--case] [--basis]`, API `/api/playbook`, MCP `sablegrit_playbook`, job kind `playbook`.
- **Watch 2.0 content diffs** - each run stores saved page-text snapshots (`web_watch_snapshots`); when a page changes it records a line-level diff and entity delta (`web_watch_diffs`) and raises a `content_changed` alert (high severity on entity changes or T0/T1 pages). CLI `webwatch diffs [target] [--limit]`, API `/api/webwatch?action=diffs`, `changed` count in run output.
- **Dashboard CASE tab** - create cases, sync saved web.db evidence for a selector, inspect items/custody and export a bundle; localized EN/RU.
- **Cross-resolution & dossier v3 (`cross`)** - `cross <selector>` matches the
  local index against saved `web.db` evidence: exact identifier links present
  on both sides (T1), local-only / web-only values, attribute mismatches
  (conflicts) and a merged timeline. Markdown/HTML dossiers and PDF dossiers
  (`dossier --pdf`) now include web evidence, cross-resolution, timeline and
  conflict sections. API `/api/cross`, MCP `sablegrit_cross`.
- **Graph explorer & live dashboard** - the dashboard GRAPH tab has a Graph
  explorer card (`/api/graph` → canvas: nodes, edges, hubs, PageRank,
  betweenness, modularity). The WEB tab adds a DELIVER button for alert
  delivery and a Jobs card to enqueue/list/run/cancel `jobs` right from the
  browser; all localized EN/RU.
- **Face clustering (`face-cluster`)** - greedy clustering of local image
  descriptors (similarity threshold, min cluster size) without a model or
  network; complements `face --model` ONNX embeddings.
- **Semantic bootstrap in `hybrid`** - deterministic offline 256-dim hashed
  word/char-trigram embedding blended 35/65 with trigram cosine
  (`semantic_bootstrap`, `semantic_backend` in JSON) — no model files needed;
  the optional ONNX reranker still blends on top when present.
- **Declarative plugins** - drop `*.json` files into `./plugins/`,
  `SABLEGRIT_PLUGINS_DIR`, or `%APPDATA%/sablegrit/plugins` (`name`, `about`,
  `target`, HTTPS `url` with `{target}`, safe `headers`, `key_env` +
  `key_header`/`key_prefix`, `extract` dot-path). HTTPS GET only, target is
  percent-encoded; `plugin list` shows `source: file`.
- **Graph analytics (`graph`)** - weighted PageRank, betweenness, components,
  label-propagation communities, modularity and hubs over the identity graph;
  export GraphML, GEXF, DOT or JSON. Included in dossier v2.
- **Photo intelligence (`photos`)** - recursive photo/video scan with SHA-256
  exact duplicates, perceptual dHash near-duplicates, face-signature groups,
  EXIF/GPS places, optional OCR text, GeoJSON/KML/HTML map reports.
- **Batch & resume (`batch`)** - run `hybrid`, `web` or `investigate` over a
  selector list (TXT/CSV) into JSONL with resume, progress and per-selector
  summary; mirrors `GET /api/investigate`, `/api/graph`, `/api/webdb`.
- **Dossier v2** - dossiers now append open-web evidence from `web.db` and the
  graph analytics section (Markdown and HTML).
- **Accountability built in** - legal-basis registry with `--strict` gate,
  evidence chain with hashes (`evidence init/add/verify`), self-exposure
  audit, STIX 2.1 and MISP 2.4 export.
- **MCP server** - 36 tools (read-only reconnaissance plus local case/playbook/identity writes), 4 resources + 5 templates, 3 review prompts;
  stdio or `POST /mcp`, plus a phosphor-green local dashboard on
  `127.0.0.1:6767` and a TUI with watchlist alerts.

## Install

Windows, one line:

```powershell
irm https://raw.githubusercontent.com/MyNameIsNikki/sablegrit/main/install.ps1 | iex
```

Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/MyNameIsNikki/sablegrit/main/install.sh | sh
```

From source: `cargo build --release --features onnx` (Rust 1.82+); the binary
lands in `target/release/sablegrit`. Docker, including the prebuilt GHCR image:

```sh
docker build -t sablegrit .
docker run -i --rm -v "$HOME/sablegrit:/data" ghcr.io/mynameisnikki/sablegrit:0.9.0 mcp
```

Connect the MCP server in one command (Claude Code):

```sh
claude mcp add sablegrit -- sablegrit mcp --db "$HOME/sablegrit.db"
```

It is also in the [official MCP registry](https://registry.modelcontextprotocol.io/v0/servers?search=sablegrit)
as `io.github.MyNameIsNikki/sablegrit` — no local binary needed, Docker only:

```sh
claude mcp add sablegrit -- docker run -i --rm -v "$HOME/sablegrit:/data" ghcr.io/mynameisnikki/sablegrit:0.9.0 mcp
```

Claude Desktop, VS Code and Cursor configs: [docs/MCP.md](docs/MCP.md).

## Quick start

```sh
sablegrit --db leaks.db ingest ./dumps --source coleak2024
sablegrit --db leaks.db lookup email:alice@example.com
sablegrit --db leaks.db search "Боб Иванов" --json
sablegrit --db leaks.db resolve username:bobby --hops 2
sablegrit --db leaks.db dossier username:bobby --pdf --out bobby.pdf
sablegrit --db leaks.db name "Иван Петров" --city Москва
sablegrit --db leaks.db web "Иван Петров" --city Москва --fetch 3 --json
sablegrit --db leaks.db web torvalds --engines github,bluesky --save
sablegrit --db leaks.db investigate username:bobby --depth 2 --max-searches 6 --save
sablegrit --db leaks.db webdb history --limit 20
sablegrit --db leaks.db hybrid "password leak" --json
sablegrit --db leaks.db graph username:bobby --out bobby.graphml
sablegrit --db leaks.db ingest ./docs --source archive --ocr
sablegrit --db leaks.db extract report.pdf --json
sablegrit --db leaks.db photos ./pictures --geojson places.geojson --html report.html
sablegrit --db leaks.db batch selectors.txt --kind investigate --out results.jsonl
sablegrit --db leaks.db webwatch add username:bobby --engines github,bluesky --interval 3600
sablegrit --db leaks.db webwatch run --json
sablegrit --db leaks.db webwatch alerts --unread
sablegrit --db leaks.db webwatch deliver --json
sablegrit --db leaks.db watchd --once --json
sablegrit --db leaks.db tgcrawl durov --pages 2 --save
sablegrit --db leaks.db crawl https://example.com --depth 1 --max-pages 10 --save
sablegrit --db leaks.db jobs add web query="torvalds" engines=github mode=fast
sablegrit --db leaks.db jobs add hybrid query="утечка email"
sablegrit --db leaks.db jobs run --json
sablegrit --db leaks.db cross username:neo --json
sablegrit --db leaks.db case new op-neo --subject username:neo --title "Operation Neo"
sablegrit --db leaks.db case sync op-neo username:neo --json
sablegrit --db leaks.db case export op-neo --out op-neo.tar.gz
sablegrit --db leaks.db playbook run deep username:neo --case op-neo --json
sablegrit --db leaks.db webwatch diffs username:neo --json
sablegrit --db leaks.db story timeline username:neo --json
sablegrit --db leaks.db story compare op-neo op-neo-v2 --json
sablegrit --db leaks.db identity set username:neo email:neo@example.org --decision confirm
sablegrit --db leaks.db doctor --json
sablegrit --db leaks.db plugin check --json
sablegrit --db leaks.db face-cluster ./pictures --threshold 0.9 --json
sablegrit --db leaks.db hybrid "password leak" --model models/minilm.onnx --json
sablegrit --db leaks.db serve --port 6767
```

## Safety

The tool is built for lawful research on your own data and public sources:
crawling never executes anything, network plugins are read-only and passive,
private ranges are refused by default, and `--strict` blocks a dossier when no
legal basis is recorded. Web search sends only the selector you typed to public
sources over GET, respects robots.txt for page checks, rate-limits per host,
detects CAPTCHA/bot checks and disables that connector instead of bypassing
them, and never uploads local dump records. You are responsible for what you
collect and why.

## Русский

Подробная документация на русском — [docs/README.ru.md](docs/README.ru.md).

## License

AGPL-3.0-only. Commercial use is allowed under the AGPL; a closed fork or a SaaS
that publishes no source is not. JetBrains Mono is embedded under SIL OFL 1.1
(`assets/OFL.txt`).

## Credits

Built by [MyNameIsNikki](https://github.com/MyNameIsNikki). No analytics, no
telemetry, no phone-home.


