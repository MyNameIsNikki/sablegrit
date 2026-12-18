# MCP: using Sablegrit from an agent

Sablegrit is an MCP server over stdio (and `POST /mcp` on the dashboard).
Transport: `2025-06-18`. Tools: 24. Resources: 4 + 5 templates. Prompts: 3.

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
| Tools | `sablegrit_stats`, `sablegrit_search`, `sablegrit_lookup`, `sablegrit_resolve`, `sablegrit_verify`, `sablegrit_dossier`, `sablegrit_name`, `sablegrit_web`, `sablegrit_wmn`, `sablegrit_telegram`, `sablegrit_meta`, `sablegrit_crawl`, `sablegrit_wayback`, `sablegrit_plugin`, `sablegrit_watch_list`, `sablegrit_alerts`, `sablegrit_hybrid`, `sablegrit_investigate`, `sablegrit_graph`, `sablegrit_extract`, `sablegrit_photos`, `sablegrit_batch`, `sablegrit_webwatch` |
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
gexf/dot) resolves the identity graph and returns nodes/edges, density,
components, communities, modularity, PageRank, betweenness, top hubs, and an
optional exported document when a text format is requested.

`sablegrit_extract` (`path`, optional `ocr`) extracts local text from PDF, ZIP,
DOCX/XLSX/PPTX, ODT/ODS, TAR/GZ, HTML, RTF, EML and images (tesseract local
OCR); text is capped at 40 000 chars in the response. `sablegrit_photos` (`path`,
optional `recursive`, `ocr`, `threshold` dHash/face similarity 0-1, `limit`)
scans a local folder for exact/near duplicates, face groups, EXIF/GPS places
and optional OCR. `sablegrit_batch` (`input` selector list, optional `kind`
hybrid/web/investigate, `mode`, `limit`, `fetch`, `timeout`, `max_seconds`,
`save`, `out` JSONL path, `no_resume`, `max_lines`) processes many selectors
with resume and returns counts + output path.

`sablegrit_webwatch` (`action`: ls/add/rm/run/alerts/ack, default ls) manages
open-web monitors stored in `web.db`: `add` takes `selector` plus optional
`note`, `mode`, `engines` (array), `interval` seconds 60-2592000 (default
3600), `since`, `lang`, `region`, `city`, `fetch`, `timeout`, `max_seconds`;
`ls` lists watches with `due`, `next_due_ts`, `seen`, `unread`; `rm` removes by
`target` id or selector; `run` re-runs due watches (or one `target`);
`alerts` lists `new_hit` / `tier_up` alerts (`unread`, `limit`), `ack` marks
one `id` or `all`. Runs are saved to `web.db` and obey the same public-GET,
rate-limit, robots and CAPTCHA rules as `sablegrit_web`.

## Safety

The MCP surface is read-only over the local index. Network tools are passive:
no login, no CAPTCHA bypass, no execution. The server refuses to start against a
missing database rather than creating an empty one silently.
