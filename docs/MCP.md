# MCP: using Sablegrit from an agent

Sablegrit is an MCP server over stdio (and `POST /mcp` on the dashboard).
Transport: `2025-06-18`. Tools: 14. Resources: 4 + 5 templates. Prompts: 3.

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
| Tools | `sablegrit_stats`, `sablegrit_search`, `sablegrit_lookup`, `sablegrit_resolve`, `sablegrit_verify`, `sablegrit_dossier`, `sablegrit_name`, `sablegrit_wmn`, `sablegrit_telegram`, `sablegrit_meta`, `sablegrit_crawl`, `sablegrit_wayback`, `sablegrit_plugin`, `sablegrit_watch_list`, `sablegrit_alerts` |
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

## Safety

The MCP surface is read-only over the local index. Network tools are passive:
no login, no CAPTCHA bypass, no execution. The server refuses to start against a
missing database rather than creating an empty one silently.
