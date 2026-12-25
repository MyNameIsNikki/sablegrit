# MCP: using Sablegrit from an agent

Sablegrit is an MCP server over stdio (and `POST /mcp` on the dashboard).
Transport: `2025-06-18`. Tools: 36. Resources: 4 + 5 templates. Prompts: 3.

## Claude Desktop / Claude Code

Windows config lives at `%APPDATA%\Claude\claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "sablegrit": {
      "command": "sablegrit",
      "args": ["mcp", "--db", "%USERPROFILE%\\sablegrit.db"]
    }
  }
}
```

Claude Code, one line:

```bash
claude mcp add sablegrit -- sablegrit mcp --db "$HOME/sablegrit.db"
```

## VS Code

`.vscode/mcp.json`:

```json
{
  "servers": {
    "sablegrit": { "type": "stdio", "command": "sablegrit", "args": ["mcp"] }
  }
}
```

## Cursor / Windsurf

`~/.cursor/mcp.json` (or the Windsurf equivalent) uses the same `mcpServers`
shape as Claude Desktop.

## What the agent gets

| Surface | Names |
|---|---|
| Tools | `sablegrit_stats`, `sablegrit_search`, `sablegrit_lookup`, `sablegrit_resolve`, `sablegrit_verify`, `sablegrit_dossier`, `sablegrit_name`, `sablegrit_web`, `sablegrit_wmn`, `sablegrit_telegram`, `sablegrit_meta`, `sablegrit_crawl`, `sablegrit_wayback`, `sablegrit_plugin`, `sablegrit_watch_list`, `sablegrit_alerts`, `sablegrit_hybrid`, `sablegrit_investigate`, `sablegrit_graph`, `sablegrit_extract`, `sablegrit_photos`, `sablegrit_batch`, `sablegrit_webwatch`, `sablegrit_webdb`, `sablegrit_tgcrawl`, `sablegrit_jobs`, `sablegrit_notify`, `sablegrit_recon`, `sablegrit_cross`, `sablegrit_case`, `sablegrit_playbook`, `sablegrit_story`, `sablegrit_identity`, `sablegrit_narrative`, `sablegrit_doctor`, `sablegrit_face_cluster` |
| Resources | `sablegrit://stats`, `/sources`, `/watchlist`, `/alerts` |
| Templates | `sablegrit://dossier/{selector}`, `/graph/`, `/verify/`, `/stix/`, `/misp/` |
| Prompts | `contradiction_review`, `dossier_sanity`, `identity_hypothesis` |
| Subscriptions | `resources/subscribe` → `notifications/resources/updated` (stdio only) |

Selectors need a prefix: `email:`, `phone:`, `username:`, `hash:`.
Percent-encode the selector inside a template URI: `username%3Abobby`.

`sablegrit_search` accepts a smart query (`query`, optional `limit`, `source`):
multi-word AND, prefixes, RU↔EN transliteration, phone digits, typos and
`field:value` filters; it returns ranked `records` with `score`, `complete`,
`matched_fields`, `matches`, plus `total`, `fuzzy`, `name_like` and `facets`.

`sablegrit_web` runs the federated open-web search (`query` + optional `mode`
fast/balanced/deep, `deep`, `engines` array of connector ids, `since`, `lang`,
`region`, `city`, `limit` 1–100, `fetch` 0–20, `timeout` 3–30,
`max_seconds` 5–180, `save` bool). It returns the query `plan`, ranked `hits`
with `match_info` (tier T0–T3, signals, contexts, page-fetch errors), `facets`,
`pivots` for the next hop, and per-connector statuses. Only the selector you
pass is sent to public sources (public GET, no login, no CAPTCHA bypass, robots
respected for page verification); local dump records are never uploaded. With
`save: true` the run, hits, snapshots and extracted entities are appended to
`web.db` next to the local index (`webindex::default_path`). T0/T1 means the
selector was confirmed in fetched page text or matched a strong profile; names
need a second signal and remain leads, not proof.

`sablegrit_hybrid` (`query`, optional `limit` 1-500, `model` ONNX path) runs
the hybrid local search: FTS5 lexical rank + RU/EN concept expansion +
Cyrillic-Latin transliteration + trigram cosine rerank; with a built `onnx`
feature and a sentence-embedding model (`model` or env `SABLEGRIT_EMBED_MODEL`,
vocab from `SABLEGRIT_EMBED_VOCAB` or sibling `vocab.txt`) the top 60
candidates are additionally reranked by neural cosine (0.5 base + 0.5 cosine),
adding `neural`, `base_score` and `rerank{enabled,model,candidates,note}`.
Without a model it gracefully stays model-free. Response: `hits` with `score`,
`lexical`, `semantic`, `concepts` and the matched `record`.

`sablegrit_investigate` (`query` + optional `mode`, `engines`, `since`, `lang`,
`region`, `city`, `limit`, `fetch`, `timeout`, `depth` 1-3, `pivots`,
`max_searches`, `max_seconds`, `save`) expands pivots breadth-first up to
`depth` under one shared deadline, returning `nodes` (per-selector hits/tiers/
stats), `edges` (which selector produced which pivot) and truncation stats.
Network rules are the same as `sablegrit_web`; `save` writes nodes to `web.db`.

`sablegrit_graph` (`selector`, optional `hops` 1-3, `format` json/graphml/
gexf/dot/cypher) resolves the identity graph and returns nodes/edges, density,
components, communities, modularity, PageRank, betweenness, top hubs, and an
optional exported document when a text format is requested (`cypher` emits a
Neo4j-compatible MERGE script).

`sablegrit_identity` accepts `action=suggest` (`selector`, optional `hops` 1-3,
`limit`) for co-occurrence merge candidates with scores and shared record ids,
and `action=path` (`a`, `b`, optional `hops` 1-8) for the shortest path between
two selectors; `set`, `ls` and `rm` persist analyst decisions in `web.db`.
`sablegrit_dossier` accepts `redact=full|client|public` (Safe Export): `client`
masks emails, phones, IPs, password hashes and contact sections, `public` also
hides names/usernames and raw dump rows.

`sablegrit_extract` (`path`, optional `ocr`) extracts local text from PDF, ZIP,
DOCX/XLSX/PPTX, ODT/ODS, TAR/GZ, HTML, RTF, EML and images (tesseract local
OCR); text is capped at 40 000 chars in the response. `sablegrit_photos` (`path`,
optional `recursive`, `ocr`, `threshold` dHash/face similarity 0-1, `limit`)
scans a local folder for exact/near duplicates, face groups, EXIF/GPS places
and optional OCR. `sablegrit_batch` (`input` selector list, optional `kind`
hybrid/web/investigate, `mode`, `limit`, `fetch`, `timeout`, `max_seconds`,
`save`, `out` JSONL path, `no_resume`, `max_lines`) processes many selectors
with resume and returns counts + output path.

`sablegrit_webwatch` (`action`: ls/add/rm/run/alerts/ack/deliver/delivery,
default ls) manages open-web monitors stored in `web.db`: `add` takes
`selector` plus optional `note`, `mode`, `engines` (array), `interval` seconds
60-2592000 (default 3600), `since`, `lang`, `region`, `city`, `fetch`,
`timeout`, `max_seconds`; `ls` lists watches with `due`, `next_due_ts`, `seen`,
`unread`; `rm` removes by `target` id or selector; `run` re-runs due watches
(or one `target`) and delivers new alerts if channels are configured; `alerts`
lists `new_hit` / `tier_up` alerts (`unread`, `limit`), `ack` marks one `id` or
`all`; `deliver` pushes unacknowledged alerts to configured channels (`limit`,
`retry`); `delivery` lists the delivery ledger. Runs are saved to `web.db` and
obey the same public-GET, rate-limit, robots and CAPTCHA rules as
`sablegrit_web`.

Alert delivery channels are opt-in environment variables: `SABLEGRIT_WEBHOOK_URL`
(JSON POST), `SABLEGRIT_TG_BOT_TOKEN` + `SABLEGRIT_TG_CHAT_ID` (Telegram
`sendMessage`), `SABLEGRIT_ALERT_EXEC` (local shell command; alert JSON in
`$SABLEGRIT_ALERT` and on stdin). Each `(alert, channel)` pair is tracked in
`web_deliveries` with attempts/last error and retried up to 5 times; no
channel configured means nothing leaves the machine.

`sablegrit_webdb` (`action`: history/search/entity/docs/stats/prune, default
history) inspects the saved open-web store: `search` runs FTS5 over fetched
pages (`q`, `limit`), `entity` finds documents for a selector, `docs` lists
documents (optional `domain`), `stats` returns counts, `prune` deletes fetched
documents older than `days` days (keeps query history).

`sablegrit_tgcrawl` (`target`, `pages` 1-20 default 3, `per_page` 1-100
default 50, `save` default true) archives public `t.me/s/<channel>` posts with
`?before=` pagination and saves full texts into `web.db` as searchable
documents with extracted entities. Public GET only; private channels are out
of scope.

`sablegrit_jobs` (`action`: ls/add/show/cancel/run/summary, default ls) is a
persistent queue in `web.db` for kinds `web`, `investigate`, `hybrid`,
`tgcrawl` and `sitecrawl`. `add` accepts `kind` plus kind-specific args
(`query`, `target`, `url`, `mode`, `engines`, `limit`, `fetch`, `timeout`,
`max_seconds`, `pages`, `per_page`, `max_pages`, `depth`, `save`); `show`/`cancel`
take `id`; `run` drains queued jobs (`max`, 0 = all queued) and returns each
job's result/error. The `watchd` CLI loop runs due watches, delivers alerts
and drains this queue on an interval.

`sablegrit_notify` (`action`: status/deliver, default status) exposes the
delivery ledger (`limit`) and pushes unacknowledged alerts (`retry` re-arms
alerts that exhausted 5 attempts).

`sablegrit_recon` (`selector`, optional `mode`, `engines`, `limit`, `fetch`,
`timeout`, `max_seconds`, `hops`, `save` default true) is a composite read-only
call: runs `sablegrit_web`-equivalent search and saves it to `web.db`, pulls
saved web-db evidence for the selector, and builds a local identity-resolution
graph with analytics. T0/T1 results are confirmed; verify T2/T3 manually.

`sablegrit_case` (`action` = `new|ls|show|add-doc|add-file|note|sync|report|export`, `name`, optional `title`, `subject`, `basis`, `dir`, `doc`, `file`, `source`, `note`, `text`, `selector`, `limit`, `out`) manages cases in `web.db` and their hash-chained evidence folder: `new` creates the case and custody chain, `add-doc` snapshots a saved web.db document into the locker, `add-file` hashes a local file into the chain, `note` appends an investigator note, `sync` pulls saved web evidence for a selector, `report` returns Markdown with custody verification and the subject dossier, and `export` writes a `.tar.gz` bundle (refusing if the chain fails). `sablegrit_playbook` (`action` = `list|show|run`, `name`, `selector`, optional `out`, `case`, `basis`) runs declarative playbooks (builtins `local`, `quick`, `deep` plus JSON files from `SABLEGRIT_PLAYBOOKS_DIR`, `./playbooks`, `%APPDATA%/sablegrit/playbooks`): steps `web`, `plugin`, `tgcrawl`, `cross`, `graph`, `dossier`, `case`, with `{selector}`, `{kind}`, `{value}`, `{name}`, `{out}`, `{case}` templates; artifacts land in the output dir (`graph.json`, `dossier.*`, `playbook-result.json`). Watch 2.0: web-watch runs store page-text snapshots and record line/entity diffs in `web_watch_diffs` with `content_changed` alerts; `sablegrit_webwatch` and `/api/webwatch?action=diffs` list them. The `playbook` job kind runs playbooks through the queue.

`sablegrit_story` (`action` = `timeline|compare|digest`, `target` or `selector`, `a`, `b`, `hours`, `limit`) merges cross-resolve events, local sources, watch diffs, case items and custody chain steps into a chronological timeline, compares two cases (added/removed/changed items + custody check) or builds an unacknowledged-alert/diff/case digest. `sablegrit_identity` (`action` = `set|ls|rm`, `subject`, `target`, `decision` = `confirm|reject|unsure`, optional `note`, `actor`, `selector`) records analyst merge decisions; rejected edges are dropped from graph output and dossiers. `sablegrit_narrative` (`selector`, optional `max_chars`) runs only an explicitly configured local command (`SABLEGRIT_LLM_CMD`) over the evidence dossier and returns its narrative — nothing leaves the machine. `sablegrit_doctor` checks local/web.db integrity, FTS and every case custody chain. `sablegrit_face_cluster` clusters local images by appearance descriptor similarity (`dir`, `threshold`, `min_size`, `limit`). Digest delivery is also available via `/api/story?action=digest&deliver=1` and `story digest --deliver`.

`sablegrit_cross` (`selector`, optional `limit` 1-500 default 100) cross-resolves
one selector between the local index and `web.db`: `confirmed` T1 exact
identifier links with local record counts and web URLs, `local_only`,
`web_only`, `conflicts` (identifier sets that differ between the two sides) and
`timeline` (dated web publications plus local sources). Read-only, no network.

Dossier v3 (Markdown/HTML/PDF via `sablegrit_dossier`, CLI `dossier`, API
`/api/dossier` with optional `redact=full|client|public`) now includes the
web-evidence section, cross-resolution (T1 links, conflicts, timeline), graph
analytics and Safe Export redaction with a trailing redaction notice. `hybrid` adds an offline
deterministic `semantic_bootstrap` embedding (256-dim hashed words + character
trigrams) blended with the trigram cosine; the optional ONNX reranker still
applies on top when a model is present.

## Safety

The MCP surface is read-only over the local index. Network tools are passive:
no login, no CAPTCHA bypass, no execution. The server refuses to start against a
missing database rather than creating an empty one silently.
