# MCP: using Sablegrit from an agent

Sablegrit is an MCP server over stdio (and `POST /mcp` on the dashboard).
Transport: `2025-06-18`. Tools: 16. Resources: 4 + 5 templates. Prompts: 3.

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
| Tools | `sablegrit_stats`, `sablegrit_search`, `sablegrit_lookup`, `sablegrit_resolve`, `sablegrit_verify`, `sablegrit_dossier`, `sablegrit_name`, `sablegrit_web`, `sablegrit_wmn`, `sablegrit_telegram`, `sablegrit_meta`, `sablegrit_crawl`, `sablegrit_wayback`, `sablegrit_plugin`, `sablegrit_watch_list`, `sablegrit_alerts` |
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

## Safety

The MCP surface is read-only over the local index. Network tools are passive:
no login, no CAPTCHA bypass, no execution. The server refuses to start against a
missing database rather than creating an empty one silently.
