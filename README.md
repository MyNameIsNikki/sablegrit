# Sablegrit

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
- **Accountability built in** — legal-basis registry with `--strict` gate,
  evidence chain with hashes (`evidence init/add/verify`), self-exposure
  audit, STIX 2.1 and MISP 2.4 export.
- **MCP server** — 14 read-only tools, 5 resource templates, 3 review prompts;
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
docker run -i --rm -v "$HOME/sablegrit:/data" ghcr.io/mynameisnikki/sablegrit:0.1.1 mcp
```

Connect the MCP server in one command (Claude Code):

```sh
claude mcp add sablegrit -- sablegrit mcp --db "$HOME/sablegrit.db"
```

It is also in the [official MCP registry](https://registry.modelcontextprotocol.io/v0/servers?search=sablegrit)
as `io.github.MyNameIsNikki/sablegrit` — no local binary needed, Docker only:

```sh
claude mcp add sablegrit -- docker run -i --rm -v "$HOME/sablegrit:/data" ghcr.io/mynameisnikki/sablegrit:0.1.1 mcp
```

Claude Desktop, VS Code and Cursor configs: [docs/MCP.md](docs/MCP.md).

## Quick start

```sh
sablegrit --db leaks.db ingest ./dumps --source coleak2024
sablegrit --db leaks.db lookup email:alice@example.com
sablegrit --db leaks.db resolve username:bobby --hops 2
sablegrit --db leaks.db dossier username:bobby --pdf --out bobby.pdf
sablegrit --db leaks.db serve --port 6767
```

## Safety

The tool is built for lawful research on your own data and public sources:
crawling never executes anything, network plugins are read-only and passive,
private ranges are refused by default, and `--strict` blocks a dossier when no
legal basis is recorded. You are responsible for what you collect and why.

## Русская документация

Подробное описание всех волн, сборка, полный список команд и API — ниже.

## Возможности

**Волна 1 — индекс**
- **Ingest** собственных дампов: CSV / TSV / TXT (`user:pass`, `email:hash`) /
  SQLite (`.db`, `.sqlite`). Автодетект колонок по заголовкам.
- **Нормализация**: email → lower/trim, телефон → E.164-ish, username →
  casefold, автоопределение хэшей (md5/sha1/sha256/bcrypt).
- **Хранилище**: SQLite (WAL) + FTS5 полнотекст + индексы по
  `email/phone/username/hash`.
- **Точный lookup** по селектору и **полнотекстовый поиск**.
- **Verify**: перепроверка по числу независимых источников + список
  противоречий (не сливает молча).
- **Dossier**: Markdown-досье с оценкой достоверности по шкале Admiralty.
- **Meta**: SHA-256 файла, EXIF (включая GPS-блок), `ffprobe` для медиа.

**Волна 2 — граф и сеть**
- **Resolve**: слияние записей в кластеры по общим идентификаторам,
  взвешенный score, Admiralty-метка, граф узлов/рёбер и таймлайн.
- **Dossier --html**: автономный HTML с живым canvas-графом (без CDN,
  без внешних шрифтов, работает офлайн).
- **Crawl**: пассивный обход публичных страниц — deny-list, robots.txt,
  лимит байт, снайфер магии (PE/ELF/ZIP/PDF отбрасываются), никакого
  исполнения. Приватные IP и нестандартные порты закрыты по умолчанию;
  Tor через `--proxy socks5h://127.0.0.1:9050`.
- **Wayback**: снимки из публичного CDX API.
- **Serve**: локальный фосфорный dashboard на `127.0.0.1:6767`.

**Волна 3 — движки, Telegram, плагины, STIX**
- **Engines**: aHash + dHash (64-бит), размеры, EXIF/GPS, локальный
  матчинг аватарок по Hamming-расстоянию (`--match-dir`), готовые ссылки
  на Yandex/Google Lens/Bing Visual/TinEye/SauceNAO/PimEyes/Lenso.
  Загрузка на Yandex — только явным `--upload`, с предупреждением: это уже
  не пассивная разведка.
- **Tg**: публичный профиль/канал через `t.me` — имя, bio, фото, счётчик
  подписчиков, последние посты с датами и просмотрами. Без логина, без
  userbot, без приватных групп.
- **Plugins** (read-only): `crtsh` (CT-поддомены, с фолбэком на
  certspotter), `dns`, `github` (профиль), `hibp` (нужен
  `SABLEGRIT_HIBP_KEY`), `dorks` (готовые поисковые URL). `plugin all`
  прогоняет всё разом, ошибки не фатальны.
- **STIX 2.1**: `sablegrit stix` собирает bundle (identity + indicators
  по email/phone/username/hash + notes с провенансом) — кладётся в
  MISP/OpenCTI как есть.

**Волна 4 — PDF-досье**
- **Dossier --pdf**: автономный PDF (A4, постранично, шапка/футер/номера
  страниц) с полноценной кириллицей — шрифт JetBrains Mono вшит в бинарь,
  ToUnicode собран вручную, поэтому текст ищется и копируется. Внешних
  утилит и сети не требует.
- Темы: `--theme dark` (фосфор, по умолчанию) и `--theme light` (печать).
- Содержимое: шапка с селектором, метаданные, kv-блок, источники,
  кластеры с Admiralty-меткой и score, противоречия (красным), таймлайн,
  записи, дисклеймер.
- Кнопка PDF в dashboard и `GET /api/dossier.pdf?sel=&theme=`.
- Лицензия шрифта: `assets/OFL.txt` (SIL OFL 1.1), файл `assets/JetBrainsMono-Regular.ttf`.

**Волна 5 — self-audit экспозиции**
- **Audit**: `sablegrit audit email:me@x.ru phone:+7... username:me` — карта
  собственной утечки по локальному индексу: сколько записей, какие
  источники, какие поля засвечены (пароль-хэш / открытый пароль / имя-адрес /
  IP), score 0–100 и вердикт (низкая/умеренная/высокая/критическая).
- **План зачистки** генерируется из флагов: смена пароля и 2FA, требование
  удаления у источника, Роскомнадзор/DPA, проверка публичных профилей.
- `--online` добавляет read-only проверки (`hibp` для email, `github` для
  username); без ключа возвращает понятную причину, а не тишину.
- `--out audit.md` — markdown-отчёт для себя/юриста; `--json` — машинный.
- Только собственные идентификаторы: модуль не агрегирует данные третьих лиц.
- Таб SELF в dashboard и `GET /api/audit?ids=&online=`.

**Волна 6 — legal basis, внешность, цепочка custody**
- **Subject**: у каждого объекта можно зафиксировать основание обработки —
  `self`, `consent`, `contract`, `legal_obligation`, `public_interest`,
  `test` — с заметкой и сроком (`--expires 2027-01-31`). Запись хранится в
  самой базе рядом с данными.
- **--strict**: `resolve` / `dossier` / `dossier --pdf` отказываются работать
  без действующего основания; без флага выводятся, но помечаются
  «НЕ ЗАФИКСИРОВАНО». Строка LEGAL BASIS попадает в markdown- и PDF-досье,
  поле `legal_basis` — в JSON резолва.
- **Face**: `sablegrit face photo.jpg --match-dir ./photos` — локальный
  мультимасштабный descriptor (DCT 8×8 по полному кадру и кропам 70%/45 %,
  косинусное сходство). Это не нейросетевое распознавание лиц: быстрый
  pre-filter для отбора кандидатов, каждый хит подтверждается глазами.
  Ни один пиксель не покидает машину.
- **Evidence**: `evidence init/add/verify` — папка дела с `manifest.json` и
  append-only `chain.jsonl`. Каждая строка цепи хэшируется как
  `sha256(prev | payload)`, `verify` пересчитывает цепь и заново хэширует все
  приложенные файлы: подмена строки и подмена файла ловятся с номером строки.
- API: `/api/consent?sel=`, `/api/subjects`, `/api/face?path=&match_dir=`,
  `/api/evidence?dir=`. В dashboard — строка legal basis при резолве и
  кнопка FACE рядом с HASH.

**Волна 7 — нейро-эмбеддинг, MISP, PDF дела**
- **ONNX-эмбеддинг**: `face photo.jpg --model models/sface.onnx --match-dir ./photos`
  — модель (SFace/ArcFace/MobileFaceNet, вход 112×112) исполняется локально
  через `tract`, без Python и без сети. Включено фичей `onnx`:
  `cargo build --release --features onnx`. Центр-кроп кадра, косинус
  128-мерных эмбеддингов; по-прежнему pre-filter, не вердикт.
- **MISP**: `misp username:bobby --out bobby.misp.json` — событие MISP 2.4
  с атрибутами email/phone-number/text/ip-src, `distribution: 0` (только своя
  организация), `to_ids: false`. Пароли и хэши в атрибуты **не попадают** —
  в `x_sablegrit.password_material_redacted` только счётчик.
- **PDF дела**: `evidence seal ./case --out case/evidence.pdf [--theme light]`
  — читаемый custody record: CASE, SUBJECT, LEGAL BASIS, цепь событий с
  хэшами, статус проверки. Оригиналом остаётся `chain.jsonl`.
- API: `/api/misp?sel=`, `/api/evidence.pdf?dir=&theme=`, `/api/face?...&model=`.
  В EXPORT — кнопка MISP рядом со STIX; в META — поле ONNX-модели.

**Волна 8 — свои базы**
- **Upload из браузера**: INGEST → файл (csv/tsv/txt/sqlite) + метка источника →
  файл стримится на диск (до 512 MiB), индексируется локально, оригинал лежит
  в `uploads/` рядом с БД. Имя источника по умолчанию — имя файла.
- **Реестр баз**: таблица `ingestions` — источник, файл, формат, sha256, размер,
  число записей, дата. `sablegrit sources [--json]`, `GET /api/uploads`.
- **Поиск по своим базам**: `search "..." --source mydb` и `?source=` в API;
  без фильтра ищет по всему индексу. В dashboard список Indexed с DROP.
- **Удаление из индекса**: `drop mydb --yes` / `DELETE /api/source?name=` —
  сносит записи и запись реестра; файл в `uploads/` остаётся (решаешь сам).
- **Потоковый ingest**: буфер по 5000 записей, одна транзакция на пачку —
  гигабайтные дампы не упираются в RAM.
- **Снайфер формата**: upload без имени определяет sqlite по магии,
  csv/tsv по первой строке, иначе txt.
- Всё остаётся на машине: ни одного запроса наружу, кроме твоих же поисков.

**Волна 9 — WhatsMyName (600+ площадок)**
- **`wmn <username>`**: массовая проверка публичного присутствия по датасету
  WhatsMyName (691 площадка, кэш 24 ч в temp): один read-only запрос на
  площадку, конкурентность 16, таймаут 12 с, без логинов и обхода CAPTCHA.
- **Сохранение в свой индекс**: `--save` пишет найденные профили записями
  `source=wmn` — после этого `lookup`, `search`, `resolve` и досье видят их
  наравне с дампами.
- **`plugin wmn`** — то же из dashboard/`plugin run` (по умолчанию 120
  площадок; `SABLEGRIT_WMN_LIMIT=N` — первые N, `0` — все).
- Неясные ответы (403/429/451, несовпадение маркеров) идут в `inconclusive`,
  а не в находки; в JSON есть `samples` с причинами по каждой площадке.
- CLI: `wmn torvalds`, `wmn torvalds --save --source wmn`,
  `wmn torvalds --limit 50 --json`
wmn torvalds --cats tech --deep          # только tech + слабые сигналы, `--refresh` — сбросить кэш датасета.
- API: `GET /api/wmn?u=&limit=&save=1`.

**Волна 10 — WMN: категории и второй проход**
- `wmn <user> --cats social,tech` — проверять только выбранные категории
  WhatsMyName (пусто = все; неизвестная категория возвращает список доступных).
- `--deep` — для неоднозначных ответов второй запрос на человеческую страницу
  `uri_pretty`: если username встречается в теле, это **слабый сигнал** (`weak`),
  а не найденный аккаунт; в индекс такие записи не попадают.
- Dashboard: блок WHATSMYNAME в VECTORS — username, категории, deep, save,
  RUN WMN; найденные и слабые ссылки разделены, видны счётчики и время.
- API: `GET /api/wmn?u=&limit=&cats=&deep=1&save=1`.

**Волна 11 — WMN: точечный поиск, CSV и Tor**
- `wmn <user> --site github,reddit` — проверять только сайты, в названии которых
  есть подстрока (без учёта регистра). Работает вместе с `--cats` и `--limit`;
  если не совпало ничего, ошибка перечисляет активные фильтры, а не «тишина».
- `--csv out.csv` — выгрузка найденного (`site,category,url`) для Excel и
  отчётов; `--json` по-прежнему отдаёт полный результат со `samples`/`weak`.
- `--proxy socks5h://127.0.0.1:9050` — все проверки через Tor (reqwest собран с
  фичей `socks`), поддерживаются `http://`, `https://`, `socks5h://`. Домашний
  IP сайты не видят; неработающий прокси не роняет скан, а уходит в `errors`.
- Dashboard: поле site filter в блоке WHATSMYNAME.
- API: `GET /api/wmn?u=&site=&cats=&deep=1&save=1`.

**Волна 12 — MCP-сервер для агентов**
- `sablegrit mcp` — JSON-RPC 2.0 over stdio, протокол `2025-06-18`, 14
  read-only инструментов: `stats`, `search`, `lookup`, `resolve`, `verify`,
  `dossier`, `wmn`, `telegram`, `meta`, `crawl`, `wayback`, `plugin`,
  `watch_list`, `alerts`.
- `POST /mcp` на дашборде — тот же диспетчер без сессий (уведомления получают
  202). Хватает клиентам, которые умеют streamable HTTP без SSE.
- Подключение в Claude Desktop / любом MCP-клиенте: команда
  `sablegrit mcp --db <file>`; индекс и все ответы остаются на машине.
- Инструменты не мутируют индекс; сетевые — те же пассивные проверки, что в
  CLI: без логина, CAPTCHA и исполнения файлов.

**Волна 13 — watchlist, алерты и TUI**
- `watch add <selector> [--note]`, `watch ls`, `watch rm`, `watch run`.
- Алерты приходят только при изменении локальной картины: новые записи,
  исчезнувшие записи, другой набор противоречий между источниками
  (severity `info`/`warn`/`high`). Первый прогон — baseline, без шума.
- `alerts [--all] [--json] [--ack]`.
- Dashboard: вкладка WATCH — добавить, прогнать, подтвердить; API
  `GET /api/watch`, `POST /api/watch`, `POST /api/watch/run`,
  `GET /api/alerts`, `POST /api/alerts/ack`.
- `sablegrit tui` — ratatui-дашборд: статистика, watchlist, алерты;
  `r` — прогон, `a` — ack, `q` — выход, сеть не трогает.

**Волна 14 — MCP-ресурсы и поиск в TUI**
- Ресурсы MCP: `sablegrit://stats`, `/sources`, `/watchlist`, `/alerts`;
  шаблоны `sablegrit://dossier/{selector}`, `/graph/`, `/verify/`, `/stix/`,
  `/misp/`. `resources/read` отдаёт `text/markdown` или `application/json`,
  селектор percent-encoded (`username%3Abobby`); неизвестный URI — `-32602`.
- TUI: `/` — поиск по локальному индексу, Enter — выполнить, `j`/`k` — по
  результатам (в логе полная строка записи), Esc — очистить. Watchlist и
  алерты по-прежнему на `r` / `a`.

**Волна 15 — подписки на ресурсы и prompts-плейбуки**
- `resources/subscribe` / `resources/unsubscribe`: stdio-сервер следит за
  `*.db`, `*.db-wal`, `*.db-shm` и при изменении индекса другим процессом
  шлёт `notifications/resources/updated` для каждой подписки (проверено:
  ingest в отдельном процессе → нотификация за ~1 с).
- `prompts/list` + `prompts/get`: `contradiction_review`, `dossier_sanity`,
  `identity_hypothesis` — короткие плейбуки с аргументом `selector`, чтобы
  клиент не импровизировал, а шёл по шагам (verify → досье → Admiralty).
- Нотификации живут только на stdio-транспорте (там есть watcher); HTTP
  `POST /mcp` принимает подписку, но push-канала у него нет — это ограничение
  протокола, а не баг.

## Сборка

```bash
cargo build --release                    # стандартный бинарь
cargo build --release --features onnx    # + нейро-эмбеддинг (tract)
```

Бинарь: `target/release/sablegrit`. Модель скачивается отдельно в `models/`
(папка в .gitignore), например SFace:
`curl -L -o models/sface.onnx https://huggingface.co/opencv/face_recognition_sface/resolve/main/face_recognition_sface_2021dec.onnx`.

## Использование

```bash
# залить свои базы
sablegrit --db leaks.db ingest ./dumps --source coleak2024

# точный поиск
sablegrit --db leaks.db lookup email:alice@example.com
sablegrit --db leaks.db lookup phone:+79990001122 --json

# полнотекст
sablegrit --db leaks.db search "bobby"

# свои базы: что загружено / поиск только по одной / удалить из индекса
sablegrit --db leaks.db sources
sablegrit --db leaks.db search "user00042" --source coleak2024
sablegrit --db leaks.db drop coleak2024 --yes

# статистика индекса
sablegrit --db leaks.db stats

# перепроверка: сколько источников + противоречия
sablegrit --db leaks.db verify email:alice@example.com

# досье в файл (markdown / html-граф / pdf)
sablegrit --db leaks.db dossier email:alice@example.com --out alice.md
sablegrit --db leaks.db dossier username:bobby --html --out bobby.html
sablegrit --db leaks.db dossier username:bobby --pdf --out bobby.pdf
sablegrit --db leaks.db dossier username:bobby --pdf --theme light --out bobby-light.pdf

# граф + кластеры + таймлайн в JSON
sablegrit --db leaks.db resolve username:bobby --hops 2

# основание обработки: зафиксировать, проверить, включить жёсткий гейт
sablegrit --db leaks.db subject set username:bobby --basis consent --note "свой аккаунт" --expires 2027-12-31
sablegrit --db leaks.db subject list
sablegrit --db leaks.db dossier username:bobby --pdf --strict --out bobby.pdf

# локальное сравнение внешности по папке (кандидаты, не приговор)
sablegrit face photo.jpg --match-dir ./photos --threshold 0.88

# дело с цепочкой custody: init → add → verify
sablegrit evidence init ./case-001 --case CASE-2026-001 --subject username:bobby --basis consent
sablegrit evidence add ./case-001 photo.jpg --source "t.me/s/bobby" --note "avatar 2024-06"
sablegrit evidence verify ./case-001

# безопасный обход публичной страницы
sablegrit crawl https://example.com --depth 1 --max-pages 8
sablegrit crawl https://example.com --proxy socks5h://127.0.0.1:9050 --json

# архивные снимки
sablegrit wayback https://example.com --limit 40

# метаданные фото/видео
sablegrit meta photo.jpg

# аудит собственной экспозиции + план зачистки
sablegrit --db leaks.db audit email:me@example.com phone:+79995556677 username:me
sablegrit --db leaks.db audit email:me@example.com --online --out selfaudit.md

# перцептивный хэш + локальный матчинг по папке + ссылки на reverse search
sablegrit engines photo.jpg --match-dir ./avatars
sablegrit engines photo.jpg --public-url https://example.com/photo.jpg
sablegrit engines photo.jpg --upload        # ОПТ-ИН: отправляет фото на yandex.com

# публичный telegram-профиль/канал
sablegrit tg durov --posts 10
sablegrit tg https://t.me/s/somechannel

# плагины
sablegrit plugin list
sablegrit plugin run crtsh example.com
sablegrit plugin run github torvalds
sablegrit plugin run dorks "@bobby"
sablegrit plugin all example.com

# STIX 2.1 bundle для SOC/CTI
sablegrit stix username:bobby --out bobby.stix.json

# локальный dashboard
sablegrit --db leaks.db serve --port 6767
```

## Dashboard

`http://127.0.0.1:6767` — только loopback. Панели: граф, кластеры,
таймлайн, SELF (аудит собственной экспозиции + рекомендации), VECTORS
(telegram + плагины), метаданные (path или drag&drop,
кнопки HASH / FACE), ingest. API:
`/api/stats`, `/api/search?q=`, `/api/lookup?sel=`, `/api/resolve?sel=`,
`/api/verify?sel=`, `/api/dossier?sel=`, `/api/dossier.pdf?sel=&theme=`,
`/api/report?sel=`,
`/api/meta?path=`, `/api/crawl?url=`, `/api/tg?t=`, `/api/plugins`,
`/api/plugin?name=&target=`, `/api/engines?path=`, `/api/stix?sel=`,
`/api/audit?ids=&online=`, `/api/consent?sel=`, `/api/subjects`,
`/api/face?path=&match_dir=&model=`, `/api/evidence?dir=`,
`/api/evidence.pdf?dir=&theme=`, `/api/misp?sel=`, `POST /api/ingest`,
`POST /api/upload?name=&source=`, `GET /api/uploads`, `DELETE /api/source?name=`,
`/api/search?q=&source=`.

## Селекторы

`email:`, `phone:`, `username:`, `hash:` — префикс определяет колонку.
Без префикса `lookup` уходит в полнотекст.

## Раскладка

```
src/
  main.rs      CLI (clap)
  models.rs    Record, Kind, summarize
  store.rs     SQLite + FTS5 + реестр загрузок (ingestions)
  ingest.rs    csv/txt/sqlite + нормализация
  verify.rs    corroboration + confidence
  resolve.rs   кластеры, граф, таймлайн, scoring
  crawl.rs     безопасный fetch + robots + wayback
  engines.rs   aHash/dHash, локальный матчинг, reverse-search ссылки
  wmn.rs       WhatsMyName: массовая проверка присутствия + save в индекс
  mcp.rs       MCP-сервер: stdio + POST /mcp, 14 read-only tools
  watch.rs     watchlist и алерты по изменениям индекса
  tui.rs       терминальный дашборд (ratatui)
  telegram.rs  публичный t.me профиль/канал
  plugins.rs   trait Plugin + crtsh/dns/github/hibp/dorks
  report.rs    markdown + офлайн html-граф + STIX 2.1
  misp.rs      MISP 2.4 event (distribution 0, to_ids false, пароли скрыты)
  pdf.rs       PDF-досье (вшитый шрифт, ToUnicode, темы)
  meta.rs      exif + ffprobe + sha256
  audit.rs     self-audit: экспозиция своих идентификаторов + план зачистки
  consent.rs   legal basis: запись, срок, строгий гейт, метки
  face.rs      мультимасштабный appearance-descriptor + локальный матчинг
  evidence.rs  дело + hash-chained custody + верификация файлов
  neural.rs    ONNX-эмбеддинг через tract (feature `onnx`)
  web.rs       axum API
  web/index.html  dashboard
  assets/       JetBrainsMono-Regular.ttf + OFL.txt
```

## Безопасность

- Crawl никогда не скачивает и не запускает бинарь: контент-тайп проверяется,
  магия PE/ELF/Mach-O/архивов/PDF отбрасывается, тело режется на 2 МБ.
- Приватные/локальные адреса и нестандартные порты запрещены, если явно не
  включено `--allow-private`.
- Engines по умолчанию ничего не отправляет наружу: считает хэши локально.
  `--upload` — единственный путь, где изображение покидает машину, и он
  требует явного флага.
- Плагины только читают (GET), не логинятся и не перебирают пароли.
  Отсутствующий ключ возвращает понятную ошибку, а не тихий пропуск.
- Dashboard слушает только `127.0.0.1`.
- Legal basis — не декорация: `--strict` не даст собрать досье на человека без
  записанного согласия/основания, а срок действия проверяется автоматически.
- Face — сравнение внешнего вида, не биометрическая идентификация: выдача
  всегда требует визуальной сверки, порог настраивается.
- Evidence-цепь append-only и хэширует каждую строку через предыдущую:
  правка, удаление или вставка ломает проверку на конкретном индексе.

## Дальше

- `plugins/` ещё: subdomain takeover чекер, gitleaks по публичным репам,
  paste-monitor.
- WMN: произвольный список сайтов из своего JSON (сейчас — подстроки имён WMN),
  и собственный proxy-пул вместо одного прокси.
- Детектор лиц (YuNet) перед эмбеддингом: сейчас берётся центр-кроп кадра.
- Экспорт: MISP push в живой инстанс, OpenCTI, PDF-отчёт по делу с вложениями.

## Лицензия

AGPL-3.0-only. Коммерческое использование разрешено на условиях AGPL; закрытый
форк или SaaS без публикации изменений — нет. Шрифт JetBrains Mono вшит под
SIL OFL 1.1 (`assets/OFL.txt`).
