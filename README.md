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
Markdown, PDF, HTML graph, STIX 2.1 or MISP. Nothing leaves the disk: no cloud,
no accounts, no API keys, no telemetry.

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
- **Accountability built in** — legal-basis registry with `--strict` gate,
  evidence chain with hashes (`evidence init/add/verify`), self-exposure
  audit, STIX 2.1 and MISP 2.4 export.
- **MCP server** — 15 read-only tools, 5 resource templates, 3 review prompts;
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
docker run -i --rm -v "$HOME/sablegrit:/data" ghcr.io/mynameisnikki/sablegrit:0.1.2 mcp
```

Connect the MCP server in one command (Claude Code):

```sh
claude mcp add sablegrit -- sablegrit mcp --db "$HOME/sablegrit.db"
```

It is also in the [official MCP registry](https://registry.modelcontextprotocol.io/v0/servers?search=sablegrit)
as `io.github.MyNameIsNikki/sablegrit` — no local binary needed, Docker only:

```sh
claude mcp add sablegrit -- docker run -i --rm -v "$HOME/sablegrit:/data" ghcr.io/mynameisnikki/sablegrit:0.1.2 mcp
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
sablegrit --db leaks.db serve --port 6767
```

## Safety

The tool is built for lawful research on your own data and public sources:
crawling never executes anything, network plugins are read-only and passive,
private ranges are refused by default, and `--strict` blocks a dossier when no
legal basis is recorded. You are responsible for what you collect and why.

## Русский

Подробная документация на русском — [docs/README.ru.md](docs/README.ru.md).

## License

AGPL-3.0-only. Commercial use is allowed under the AGPL; a closed fork or a SaaS
that publishes no source is not. JetBrains Mono is embedded under SIL OFL 1.1
(`assets/OFL.txt`).

## Credits

Built by [MyNameIsNikki](https://github.com/MyNameIsNikki). No analytics, no
telemetry, no phone-home.


