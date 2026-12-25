# Sablegrit

[English](../README.md) · **Русский**

``sablegrit // local-first person-graph engine``

Локальный OSINT-движок: индексируешь собственные слитые дампы и документы
(PDF/ZIP/DOCX/OCR), ищешь по ним за миллисекунды, тянешь метаданные из медиа,
сводишь найденное в досье. В 0.6.0 добавлены кросс-резолв web ↔ локальный индекс и досье v3, обозреватель
графа и панель задач в dashboard, кластеризация лиц `face-cluster`, офлайн
semantic bootstrap в `hybrid` и декларативные JSON-плагины. До этого в 0.5.0
добавлены доставка алертов (webhook/Telegram/exec), локальный демон `watchd`,
очередь задач `jobs` в `web.db`, архиватор публичных Telegram-каналов
`tgcrawl`, сохранение обхода сайтов в `web.db`, MCP `webdb`, `cross` и
композитный `recon`; ранее — федеративный веб-поиск с
проверкой страниц и архивом `web.db`, обход пивотов, открытый веб-мониторинг
с алертами, гибридный поиск с опциональным ONNX-реранкером, графовая
аналитика, фото-пайплайн и батч-прогоны. Индекс и всё собранное живут
на твоём диске; сетевые модули — только явный пассивный публичный GET,
содержимое дампов наружу не уходит.

Установка, MCP, dashboard и безопасность — в [английском README](../README.md).
Ниже — подробное описание волн, сборка, полный список команд и API.

## Установка

Windows, одной строкой:

```powershell
irm https://raw.githubusercontent.com/MyNameIsNikki/sablegrit/main/install.ps1 | iex
```

Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/MyNameIsNikki/sablegrit/main/install.sh | sh
```

Из исходников: `cargo build --release --features onnx` (Rust 1.82+), бинарь в
`target/release/sablegrit.exe`. Docker (или готовый образ из GHCR):

```sh
docker build -t sablegrit .
docker run -i --rm -v "$HOME/sablegrit:/data" ghcr.io/mynameisnikki/sablegrit:0.9.0 mcp
```

MCP-сервер подключается одной командой (Claude Code):

```sh
claude mcp add sablegrit -- sablegrit mcp --db "$HOME/sablegrit.db"
```

Он же есть в [официальном реестре MCP](https://registry.modelcontextprotocol.io/v0/servers?search=sablegrit)
как `io.github.MyNameIsNikki/sablegrit` — без своего бинаря, только Docker:

```sh
claude mcp add sablegrit -- docker run -i --rm -v "$HOME/sablegrit:/data" ghcr.io/mynameisnikki/sablegrit:0.9.0 mcp
```

Подробности для Claude Desktop, VS Code и Cursor — в [docs/MCP.md](MCP.md).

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

**Волна 16 — поиск фото и соцсетей по ФИО**
- `name "<ФИО>" [--city <город>] [--offline] [--deep] [--limit-sites N]
  [--max-usernames N] [--timeout S] [--proxy <url>] [--json]`: ФИО (кириллица
  или латиница, токены можно писать раздельно) → локальный индекс (варианты
  транслитерации в обе стороны, поля `name` и `raw`) → кластеры `resolve`
  по найденным идентификаторам (email/phone/username/hash).
- Online (по умолчанию): GitHub people search с проверкой отображаемого имени
  (все токены ФИО, чтобы не тащить шум), публичный t.me-превью (аватар, имя,
  bio), WhatsMyName по найденным username (лимит сайтов), `og:image` /
  `twitter:image` с найденных страниц → фото-кандидаты с источником и
  пометкой «сверять глазами». Плюс готовые ссылки ручного поиска: Yandex
  картинки/люди, Google, Bing, VK, OK.ru, GitHub, tgstat, LinkedIn, X,
  Instagram/TikTok через Bing.
- `--offline` — только локальный индекс и ссылки, без сети. `--json` — сырой
  JSON; `sablegrit_name` в MCP (всего 16 tools); `GET /api/name?q=&city=&offline=1&
  deep=1&limit_sites=&max_usernames=&timeout=`; вкладка **ФИО** в дашборде
  (карточки: индекс, идентификаторы, кластеры, фото-кандидаты с миниатюрами,
  профили WMN/t.me, ссылки). В командной строке дашборда `name:` или `фио:`
  переключает на вкладку ФИО.
- Ограничения: имена и аватары из открытых превью — эвристика, не
  идентификация; в `--json` и UI это видно в поле `signal`/пометках.

**Волна 17 — сильный поиск и двуязычный дашборд**
- Поиск переписан (`src/search.rs`): несколько слов = И, но каждое слово может
  совпасть в любом поле; префиксы и подстроки (`bobb` → `bobby`), транслит
  RU↔EN в обе стороны (`Боб Иванов` находит `Bob Ivanov`), телефон по цифрам
  независимо от `+7`/`8`/пробелов/дефисов (`+7 999 555-66-77` ↔
  `89995556677`), хэш по префиксу (`9f86d081`), фильтры `email:`, `phone:`,
  `username:`, `name:`, `hash:`, `address:`, `ip:`, `source:`, `raw:` (значение
  с пробелами — в кавычках), нечёткий проход при опечатке в один символ
  (`boby` → `bobby`).
- FTS5-таблица перестроена на все поля (`raw, email, username, name, phone,
  password_hash, address, ip, source`); старые 4-колоночные базы
  пересобираются автоматически при открытии. LIKE-проход добирает подстроки и
  телефоны, работает и на больших индексах (FTS-кандидаты + LIKE до 60k строк).
- Релевантность: точное > слово > префикс > подстрока, вес поля, бонусы за
  фразу и совпадение по нескольким полям; в ответе — `score`, `matched_fields`,
  `matches` (термин, поле, качество, вариант), `facets` (по источникам, полям,
  типам), `fuzzy`, `name_like`. Если запрос похож на ФИО, CLI/UI предлагают
  перейти в поиск по ФИО.
- CLI: `sablegrit search "<запрос>" [--limit N] [--source S] [--json]` —
  человекочитаемый вывод показывает термин, варианты, счёт и объяснение
  совпадений. API: `GET /api/search?q=&limit=&source=` теперь отдаёт
  структурированный JSON (`query, terms, hits[{record,score,coverage,complete,
  matched_fields,matches}], total, returned, took_ms, fts, fuzzy, name_like,
  facets, notes`). MCP `sablegrit_search` возвращает то же с `score`,
  `matched_fields`, `matches`, `total`, `fuzzy`, `name_like`, `facets`.
- Dashboard: выбор языка **RU / EN** в шапке (сохраняется в `localStorage`,
  переведены все строки, подсказки, кнопки, логи и ссылки ручного поиска по
  ФИО — `/api/name?...&lang=en`). Новая вкладка **ПОИСК / SEARCH**: карточки
  результатов со score, полосой релевантности, подсветкой совпадений, тегами
  идентификаторов, объяснением `поле: качество`, источником и номером строки,
  кнопками «Разобрать» (строит граф) и «Копия», фильтрами по источникам,
  «только полные совпадения», экспортом JSON, копированием селекторов и
  чипами примеров. Enter в строке запроса запускает поиск; `name:`/`фио:` в
  строке — сразу вкладку ФИО. Те же результаты подсвечиваются на графе и в
  таймлайне.

**Волна 18 — открытый веб-поиск (0.2.0)**
- **`web`** — федеративный метапоиск по публичным источникам (не «свой индекс
  всего интернета»): планировщик типизированных запросов (`email:`, `phone:`,
  `username:`, `name:`/`фио:`, `hash:`, `domain:`/`site:`, `url:`, `web:` или
  автоопределение по виду строки; `@ник` → username), варианты написания
  (транслит, форматы телефона, разбивка ФИО), дорки в deep, RRF-слияние и
  дедупликация по каноническому URL, прозрачные объяснения каждого хита.
- **Коннекторы без ключей**: DuckDuckGo HTML, Wikipedia, Hacker News (Algolia),
  GitHub users, Bluesky, Mastodon, Wayback CDX, crt.sh. Опционально по env:
  SearXNG (`SEARXNG_URL`), Brave (`BRAVE_API_KEY`), Google CSE
  (`GOOGLE_CSE_KEY` + `GOOGLE_CSE_CX`), GitHub token (`GITHUB_TOKEN`) для
  повышенной квоты. `GET /api/web/engines` отдаёт каталог, доступность и
  заметки по настройке.
- **Уровни совпадений**: T0 — селектор дословно подтверждён в скачанном тексте
  страницы; T1 — сильный профиль/имя/ник (точный handle в URL, имя в
  заголовке/сниппете + второе поле); T2 — вероятно; T3 — слабо. Имени нужен
  второй сигнал; свободный текст никогда не T0/T1.
- **Проверка страниц**: верхние результаты скачиваются через безопасный
  `Fetcher` (robots.txt, пауза на хост, лимит байт, только публичные GET, без
  исполнения и без обхода капчи). Бюджет времени соблюдается: таймауты режутся
  по остатку, проверка не стартует, если времени не хватает. Капча/бот-чек
  детектируется честно, и коннектор отключается на этот прогон.
- **Бюджеты**: fast (2 запроса, 6 req, 2 страницы, 15 с), balanced (6, 18, 5,
  30 с), deep (8, 40, 4 дорка, 12 страниц, 65 с); `--fetch 0..20`,
  `--max-seconds 5..180`, `--timeout 3..30`, `--limit 1..100`.
- **Результат**: `plan` (`kind`, `mode`, `queries`, `dorks`, `selector`,
  `budget`, `engines`), `hits` (`rank`, `score`, `url`, `canonical_url`,
  `domain`, `title`, `snippet`, `engines`, `match_info{tier,label,score,
  verified,in_title,in_snippet,in_text,signals,contexts,fetch_error}`,
  `also_at`, `published`), `facets`, `pivots` (`kind/value/hint/weight/count/
  sources`), `connectors` (`status`, `requests`, `hits`, `errors`, `ms`,
  `note`), `stats` (`raw_hits`, `deduped`, `returned`, `fetched`,
  `verify_succeeded`, `verify_failed`, `verified_strong`, `elapsed_ms`,
  `budget_hit`, `deadline_hit`, …), `notice`; при `--save` — `saved`.
- **`web.db` и `--save`**: отдельная SQLite-база рядом с `--db`:
  `web_queries`, `connector_runs`, `web_documents`, `web_hits`, `web_entities`
  и FTS5 `web_fts(title,text,snippet)`. В локальные дампы ничего не пишется,
  из дампов наружу ничего не отправляется — только введённый селектор.
- **Поверхности**: CLI `sablegrit web "<запрос>" [--mode fast|balanced|deep]
  [--deep] [--engines …] [--since …] [--lang …] [--region …] [--limit N]
  [--city <город>] [--fetch N] [--timeout S] [--max-seconds S] [--proxy <url>]
  [--save] [--json]`; API `GET /api/web?q=&mode=&deep=&engines=&since=&lang=&
  region=&limit=&city=&fetch=&timeout=&max_seconds=&proxy=&save=` и
  `GET /api/web/engines`; MCP `sablegrit_web` (всего 16 tools); вкладка
  **WEB** в дашборде — чипы коннекторов, примеры, статистика, план запросов,
  дорки, хиты с tier-бейджем, сигналами, сниппетом и контекстом, ошибки
  скачивания, пивоты, кнопки LOCAL / ФИО / копировать URL и сохранение в
  `web.db`; `web:<запрос>` в строке шапки сразу открывает веб-поиск.
- **Этика и закон**: только публичные GET, без логина, капчи и брутфорса,
  честный User-Agent, robots.txt и rate limit при проверке страниц; T2/T3 —
  зацепки для ручной сверки, а не доказательство; основание обработки и
  соблюдение закона — на пользователе (см. `consent`, `audit`, `evidence`).

**Волна 19 — монстр-апдейт (0.3.0)**

- **Коннекторы (18)**: к ключевым добавлены GitLab, Reddit (JSON), Keybase
  (профиль + proofs), Steam, Gravatar (SHA-256), RDAP и DNS-over-HTTPS
  (MX/TXT, SPF); `handle_from_url` понимает keybase.io и steamcommunity.com.
  Без ключей — 15 коннекторов, по-прежнему только публичные GET.
- **`webdb`**: читаем `web.db` — `history`, `search` (FTS5 + сниппеты),
  `entity` (сущности/URL/рыхлый LIKE), `docs`, `stats`, `prune --days N`
  (retention: удаляет устаревшие документы/хиты/сущности, чистит FTS).
  Хелперы `webindex::{history,search_pages,find_entity,list_documents,stats,prune}`;
  `extract_entities` теперь достаёт и username из URL-токенов.
- **`investigate`**: BFS-обход пивотов (`--depth` 1–3, `--pivots`, `--max-searches`,
  `--max-seconds`, `--save`): общий дедлайн, дочерние запросы в fast-режиме,
  посещённые селекторы не повторяются; результат — `nodes` (селектор, tier'ы,
  top hits, статистика), `edges` (какой пивот откуда), `stats.truncated/budget_hit`.
- **`extract` и `ingest --ocr`**: свой потоковый экстрактор текста — PDF
  (FlateDecode, Tj/TJ literal/hex, UTF-16BE), ZIP (свой central-directory ридер,
  stored/deflate, лимиты 512 файлов/4 МБ файл/24 МБ всего), DOCX/XLSX/PPTX,
  ODT/ODS, TAR, GZ/TGZ, HTML, RTF, EML, текст; картинки — локальный tesseract
  (`--ocr`, `SABLEGRIT_OCR_LANG`, по умолчанию eng+rus, fallback eng, таймаут
  90 с). `ingest` раскладывает извлечённые строки в записи (email, phone,
  username/hash-эвристики), пишет `warnings`. Всё локально.
- **`graph`**: взвешенный PageRank, betweenness (Brandes), компоненты,
  label-propagation сообщества, modularity, хабы; экспорт `.graphml`, `.gexf`,
  `.dot`/`.gv`, `.json`; `--strict`/consent как у `resolve`.
- **Досье v2**: `dossier`/`dossier --html` подмешивают секцию «Открытый веб»
  из `web.db` (по сущности/URL/тексту) и «Графовая аналитика»; те же данные в
  `/api/dossier`, `/api/report.html` и MCP-ресурсе.
- **`photos`**: рекурсивный скан фото/видео: sha256-дубли, dHash near-dup
  (Hamming ≤ 10) и face-сигнатуры (union-find, порог `--threshold`), EXIF/GPS
  кластеры мест (~100 м), опциональный OCR, отчёты `--geojson` (GeoJSON),
  `--kml` (KML), `--html` (автономная карта-отчёт), `--json`, `--out`.
- **`hybrid`**: офлайн-поиск без моделей — FTS5-лексика + RU/EN расширение
  концептов (email/phone/username/name/password/address/ip/social/leak/person),
  транслит, косинус по символьным триграммам; скор 0.62·lex + 0.30·sem + бонус
  концептов; `GET /api/hybrid?q=&limit=`, MCP `sablegrit_hybrid`.
- **`batch`**: прогон списка селекторов (TXT/CSV, `#`-комментарии, resume по
  JSONL, `--no-resume`, `--max-lines`) в `hybrid|web|investigate` с JSONL-
  результатом и итогом; MCP `sablegrit_batch`.
- **API**: `GET /api/hybrid`, `/api/investigate`, `/api/graph?sel=&hops=&format=`,
  `/api/webdb?action=history|search|entity|docs|stats|prune&…`, `/api/webwatch?action=ls|add|rm|run|alerts|ack|deliver|delivery&…`,
  `/api/jobs?action=ls|add|show|cancel|run|summary&…`, `/api/tgcrawl?target=&pages=&per_page=&save=`,
  `/api/cross?sel=&limit=`, `/api/case?action=new|ls|show|add-doc|add-file|note|sync|report|export&…`,
  `/api/playbook?action=list|show|run&name=&sel=&…`, `/api/story?action=timeline|compare|digest&…`,
  `/api/identity?action=set|ls|rm&…`, `/api/narrative?sel=&max_chars=`, `/api/doctor`.
- **MCP**: 36 tools — `sablegrit_webwatch` (веб-мониторы),
  `sablegrit_webdb`, `sablegrit_tgcrawl`, `sablegrit_jobs`, `sablegrit_notify`,
  `sablegrit_recon`, `sablegrit_cross`, `sablegrit_case`, `sablegrit_playbook`,
  `sablegrit_story`, `sablegrit_identity`, `sablegrit_narrative`,
  `sablegrit_doctor`, `sablegrit_face_cluster` и `model` у `sablegrit_hybrid`.

**Волна 20 — веб-мониторинг и ONNX-реранкер (0.4.0)**

- **`webwatch`** (таблицы в `web.db`: `web_watches`, `web_watch_seen`,
  `web_watch_alerts`):
  - `add <selector>` с `--note`, `--mode`, `--engines`, `--interval` (60–2592000 с,
    по умолчанию 3600), `--since/--lang/--region/--city`, `--fetch/--timeout/--max-seconds`;
    upsert по селектору.
  - `ls [--json]` — мониторы, `due`, `next_due_ts`, `seen`, `unread`;
    `rm <id|selector>`; `run [target] [--force] [--json]` — прогон due-мониторов
    (или указанного/всех с `--force`): результат сохраняется в `web.db`,
    диффы по каноническим URL дают алерты `new_hit` (severity high для T0/T1,
    medium для T2, info для T3) и `tier_up` (повышение уровня совпадения);
    `alerts [--unread] [--limit]`, `ack <id>|--all`.
  - Мониторы видны в дашборде (WEB-вкладка, карточка «Мониторы»: добавить,
    запустить, алерты, «прочитано», удалить), API `GET/POST /api/webwatch`
    (`action=ls|add|rm|run|alerts|ack`), MCP `sablegrit_webwatch`.
  - Те же правила, что у `web`: публичные GET, robots.txt, лимиты и дедлайн,
    капча не обходится, наружу уходит только селектор.
- **ONNX-реранкер `hybrid`**: при сборке с `--features onnx` и модели
  sentence-embeddings (`--model` или `SABLEGRIT_EMBED_MODEL`, словарь
  `SABLEGRIT_EMBED_VOCAB` или `vocab.txt` рядом) top-60 кандидатов
  переранжируются по косинусу нейро-эмбеддингов (0.5·base + 0.5·cosine);
  в ответе появляются `neural`, `base_score`, `rerank{enabled,model,candidates,note}`.
  Без фичи/модели поиск остаётся полностью офлайн и без моделей (graceful note).
  MCP `sablegrit_hybrid` получил аргумент `model`.
- **MCP**: 36 read-only tools (в волне 20 добавлен `sablegrit_webwatch`).

**Волна 21 — алерты наружу, watchd, очередь задач, Telegram-архив и recon (0.5.0)**

- **Доставка алертов (`webwatch deliver` / `sablegrit_notify`)**: каналы
  включаются только через окружение — `SABLEGRIT_WEBHOOK_URL` (JSON POST),
  `SABLEGRIT_TG_BOT_TOKEN` + `SABLEGRIT_TG_CHAT_ID` (Telegram sendMessage),
  `SABLEGRIT_ALERT_EXEC` (локальная команда; JSON алерта в `$SABLEGRIT_ALERT`
  и на stdin). Учёт доставок — таблица `web_deliveries` в `web.db` (по паре
  alert+channel, попытки, последняя ошибка, до 5 ретраев; `--retry` сбрасывает
  счётчик). `webwatch run` автоматически доставляет новые алерты, если каналы
  настроены; без настроенных каналов наружу ничего не уходит.
- **`watchd`** — локальный цикл планировщика: `--interval` (≥5 с), `--once`
  (один тик для cron / Планировщика задач Windows), `--max-ticks`, `--jobs-max`,
  `--skip-watch`, `--skip-jobs`, `--force`. За тик: due-мониторы + доставка,
  затем разбор очереди `jobs`.
- **Очередь задач `jobs`** (таблица `jobs` в `web.db`): виды `web`,
  `investigate`, `hybrid`, `tgcrawl`, `sitecrawl`; `jobs add <kind> key=value…`,
  `jobs ls [--status]`, `jobs show <id>`, `jobs cancel <id>`, `jobs run [--max]`
  (0 = все queued). Статусы queued/running/done/error/cancelled, результаты и
  ошибки сохраняются; API `/api/jobs`, MCP `sablegrit_jobs`.
- **Архив публичных Telegram-каналов `tgcrawl <channel>`**: пагинация
  `t.me/s/<channel>?before=<id>` (`--pages` 1..20, `--per-page` 1..100), посты с
  датами/просмотрами, `--save` пишет полные тексты в `web.db` как документы с
  сущностями (FTS). API `/api/tgcrawl`, MCP `sablegrit_tgcrawl`. Только
  публичные страницы без логина; приватные каналы и инвайты вне области.
- **Сохранение обхода сайтов**: `crawl <url> --depth N --max-pages M --save`
  складывает страницы в `web.db` (документы + сущности + FTS) с той же
  same-origin/robots-политикой; `--save` также умеет `sitecrawl`-задача.
- **Композитный `sablegrit_recon`** (MCP): веб-поиск с сохранением в `web.db`
  → сохранённые веб-доказательства по селектору → локальный граф резолва с
  аналитикой; один вызов вместо трёх.
- **`webdb` и MCP `sablegrit_webdb`**: история, FTS-поиск по скачанным
  страницам, сущности, документы, статистика, чистка (`days`).
- **Прочее**: `webindex::save_pages` (прямая запись страниц/постов в `web.db`
  с извлечением сущностей и обновлением FTS), 28 MCP-тулов, 77+ тестов.

**Волна 24 — Story Engine, Identity Merge 2.0, локальный LLM, дайджесты, doctor, импорт почты (0.8.0)**

- **Dashboard 0.8.1**: карточка «С чего начать», подсказка под меню для каждой вкладки, понятные названия вкладок, кнопка `?` со шпаргалкой и `/` для фокуса на строке поиска.
**Волна 25 — Safe Export, Identity suggest/path, Cypher, мастер и палитра команд (0.9.0)**

- **Safe Export (`--redact`)**: `dossier <selector> --redact client|public` для Markdown, `--html` и `--pdf`; API `redact=` в `/api/dossier` и `/api/dossier.pdf`; MCP-параметр `redact` у `sablegrit_dossier`. `full` (по умолчанию) экспортирует всё; `client` маскирует email, телефоны, IP, хеши паролей и контактные разделы; `public` дополнительно скрывает имена/ники и целые строки сырых дампов. В конце документа — уведомление о маскировании, а мастер в dashboard применяет профиль к Markdown, HTML и PDF.
- **Identity suggest и path**: `identity suggest <selector> [--limit N] [--json]` предлагает кандидатов на слияние по совместной встречаемости в локальных записях (score, общие записи) и пропускает пары с уже принятым решением; `identity path <from> <to> [--hops N] [--json]` ищет кратчайшую цепочку между селекторами. API `/api/identity?action=suggest|path`, MCP `sablegrit_identity` с действиями `suggest` и `path`. Подсказки — не доказательство: подтверждайте через `identity set`.
- **Экспорт графа в Cypher**: `graph <selector> --out graph.cypher` (а также `.graphml`, `.gexf`, `.dot`, `.json`), API `format=cypher`, MCP `sablegrit_graph` `format: "cypher"` — Neo4j-совместимый скрипт `MERGE`.
- **Палитра команд, мастер расследования и действия по узлу (0.9.0)**: `Ctrl+K` (или кнопка в шапке) открывает фильтруемую палитру действий (вкладки, граф, слияния, путь, досье, справка, язык); мастер «Новое расследование» ведёт по шагам селектор → импорт → веб → досье с профилем Safe Export; клик по узлу графа даёт действия Граф / Путь / Слияния / Досье; на вкладке GRAPH появилась панель Identity и путь с кнопками Подтвердить/Отклонить; операции сообщают о себе тостами.


- **Story Engine `story`** (`src/story.rs`): `story timeline <selector|case>` сливает события кроса, локальные источники, watch-диффы, элементы кейса и шаги custody-цепочки в одну хронологию; `story compare <caseA> <caseB>` — добавленные/удалённые/изменённые элементы + проверка цепочек; `story digest [--hours 24] [--md] [--deliver]` — непрочитанные алерты, диффы и активность кейсов, `--deliver` отправляет Markdown в настроенные каналы. API `/api/story`, MCP `sablegrit_story`.
- **Identity Merge 2.0 `identity`** (алиас `merge`, `src/identity.rs`): решения аналитика confirm/reject/unsure между идентификаторами в `identity_decisions`; CLI `identity set|ls|rm`, rejected-рёбра убираются из `graph` и досье, confirmed помечаются. API `/api/identity`, MCP `sablegrit_identity`.
- **Локальный LLM `narrative`** (`src/llm.rs`): только opt-in `SABLEGRIT_LLM_CMD` (команда читает промпт из stdin и печатает текст; таймаут `SABLEGRIT_LLM_TIMEOUT`, по умолчанию 120с); `narrative <selector>` скармливает досье и возвращает нарратив, ничего не уходит в сеть. API `/api/narrative`, MCP `sablegrit_narrative`.
- **Doctor и проверки**: `doctor` — integrity local/web.db, FTS и все custody-цепочки кейсов; `plugin check [file]` и `playbook check [file]` — валидация декларативных JSON. API `/api/doctor`, MCP `sablegrit_doctor`, MCP `sablegrit_face_cluster`.
- **Импорт**: `ingest` понимает `.mbox`, `.eml`, `.vcf`/`.vcard` (vCard `FN/N/EMAIL/TEL/NICKNAME` мапятся в поля).
- **Dashboard**: вкладка CASE получила карточку STORY (timeline, сравнение кейсов, превью и отправка дайджеста). Консоль стала понятнее: карточка «С чего начать», подсказка под меню для каждой вкладки, кнопка `?` со шпаргалкой и клавиша `/` для фокуса на строке поиска; i18n EN/RU.
- **Упаковка**: `install.ps1`/`install.sh` проверяют `SHA256SUMS.txt`, поддерживают `SABLEGRIT_VERSION`/`SABLEGRIT_HOME`; `docker-compose.yml` (MCP + `watchd`); `deploy/` — systemd unit и Windows Task Scheduler XML.
- **Тесты/сборки**: 86 тестов; чистые `cargo check` с `--features onnx` и без.

**Волна 23 — кейс-движок, хранилище доказательств, плейбуки, Watch 2.0 (0.7.0)**

- **Кейс-движок `case`** (`src/casefile.rs`): кейсы в `web.db` (`cases`, `case_items`) + hash-chained папка custody (`cases/<name>/`). CLI `case new <name> [--title] [--subject] [--basis] [--dir]`, `ls`, `show`, `add-doc <name> <id|url>` (снимок сохранённой страницы в цепочку), `add-file`, `note`, `sync <name> <selector>`, `report` (Markdown с проверкой цепочки и досье), `export [--out]` (`.tar.gz`; отказ при битой цепочке). API `/api/case`, MCP `sablegrit_case`.
- **Плейбуки `playbook`** (`src/playbook.rs`): декларативные JSON-рецепты (`SABLEGRIT_PLAYBOOKS_DIR`, `./playbooks`, `%APPDATA%/sablegrit/playbooks`) + встроенные `local` (cross → graph → md-досье → case, офлайн), `quick` и `deep` (веб-поиск → cross → graph → досье md/pdf → case). Операции `web`, `plugin`, `tgcrawl`, `cross`, `graph`, `dossier`, `case`; шаблоны `{selector}`, `{kind}`, `{value}`, `{name}`, `{out}`, `{case}`; артефакты в `pivot-<name>-<slug>/`. CLI `playbook ls|show|run`, API `/api/playbook`, MCP `sablegrit_playbook`, job kind `playbook`.
- **Watch 2.0**: снимки текста страниц (`web_watch_snapshots`), при изменении — построчный diff и дельта сущностей (`web_watch_diffs`) + алерт `content_changed` (high при изменении сущностей или T0/T1). CLI `webwatch diffs`, API `/api/webwatch?action=diffs`, поле `changed` в run.
- **Dashboard**: вкладка CASE (создать кейс, sync веб-доказательств, показать items/custody, экспорт) с i18n EN/RU.
- **Тесты/сборки**: 83 теста; чистые `cargo check` с `--features onnx` и без.

**Волна 22 — cross-resolve, досье v3, граф-обозреватель, semantic bootstrap, плагины-данные (0.6.0)**

- **Кросс-резолв `cross <selector>`** (`src/cross.rs`, API `/api/cross`,
  MCP `sablegrit_cross`): точные совпадения идентификаторов (email/phone/
  username) локального индекса и `web.db` → `confirmed` T1 с числом локальных
  записей и веб-URL; `local_only`, `web_only`; `conflicts` — множества
  идентификаторов одного типа различаются; `timeline` — датированные
  публикации из web.db + локальные источники. В `webindex` добавлены
  `entities_for_selector` (сущности всех документов, где встречается селектор).
- **Досье v3**: Markdown/HTML (`dossier`, `--html`) и PDF (`dossier --pdf`)
  включают секции веб-доказательств, кросс-резолва, таймлайна и конфликтов
  (`pdf::bytes_with`/`write_with`).
- **Dashboard**: карточка Graph explorer на вкладке GRAPH (`/api/graph` →
  canvas-граф + hubs/PageRank/betweenness/modularity), кнопка DELIVER в
  монитор-карточке и карточка очереди Jobs (add/run/ref/cancel) на вкладке WEB;
  i18n EN/RU.
- **`face-cluster <dir>`**: жадная кластеризация локальных дескрипторов
  (порог, min-size), без модели и сети; дополняет `face --model` (ONNX).
- **Semantic bootstrap в `hybrid`**: детерминированный офлайн 256-мерный
  hashed-эмбеддинг (слова + символьные триграммы), смесь 0.65·trigram +
  0.35·bootstrap; поля `semantic_bootstrap`, `semantic_trigram`,
  `semantic_backend: bootstrap-hash-256`.
- **Плагины как данные**: `plugins/*.json` (или `SABLEGRIT_PLUGINS_DIR`,
  `%APPDATA%/sablegrit/plugins`): `name`, `about`, `target`, HTTPS `url` с
  `{target}`, безопасные `headers`, `key_env`/`key_header`/`key_prefix`,
  `extract` (dot-path). Только GET, target percent-encoding, Host/Cookie и
  т.п. заголовки отбрасываются; `plugin list` показывает `source`.
- **Тесты/сборки**: 78 тестов; чистые `cargo check` с `--features onnx` и без.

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

# сильный поиск: слова по И, префиксы, транслит, телефоны, фильтры key:value
sablegrit --db leaks.db search "bobby"
sablegrit --db leaks.db search "Боб Иванов" --json
sablegrit --db leaks.db search "email:bob@test.ru" --source demo

# свои базы: что загружено / поиск только по одной / удалить из индекса
sablegrit --db leaks.db sources
sablegrit --db leaks.db search "user00042" --source coleak2024
sablegrit --db leaks.db drop coleak2024 --yes
sablegrit --db leaks.db cross username:neo --json
sablegrit --db leaks.db case new op-neo --subject username:neo --title "Operation Neo"
sablegrit --db leaks.db case sync op-neo username:neo --json
sablegrit --db leaks.db case export op-neo --out op-neo.tar.gz
sablegrit --db leaks.db playbook run deep username:neo --case op-neo --json
sablegrit --db leaks.db webwatch diffs username:neo --json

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

# фото и соцсети по ФИО: локальный индекс + публичные профили + ссылки
sablegrit --db leaks.db name "Иван Петров"
sablegrit --db leaks.db name "Ivan Petrov" --city Москва --offline
sablegrit --db leaks.db name "Иван Петров" --json

# открытый веб-поиск: публичные источники + проверка страниц + web.db
sablegrit --db leaks.db web torvalds
sablegrit --db leaks.db web "bobby@test.ru" --mode fast --fetch 2 --json
sablegrit --db leaks.db web "Иван Петров" --city Москва --mode deep --save
sablegrit --db leaks.db web example.com --engines crtsh,wayback,wikipedia --json

# плагины
sablegrit plugin list
sablegrit plugin run crtsh example.com
sablegrit plugin run github torvalds
sablegrit plugin run dorks "@bobby"
sablegrit plugin all example.com

# STIX 2.1 bundle для SOC/CTI
sablegrit stix username:bobby --out bobby.stix.json

# волна 19: веб-архив, пивоты, гибрид, граф, фото, извлечение, батч
sablegrit --db leaks.db investigate username:bobby --depth 2 --max-searches 6 --save
sablegrit --db leaks.db webdb history --limit 20
sablegrit --db leaks.db webdb search alice --json
sablegrit --db leaks.db hybrid "утечка пароль" --json
sablegrit --db leaks.db graph username:bobby --out bobby.graphml
sablegrit --db leaks.db ingest ./документы --source docs --ocr
sablegrit --db leaks.db extract report.pdf --json
sablegrit --db leaks.db photos ./фото --geojson places.geojson --html map.html
sablegrit --db leaks.db batch selectors.txt --kind investigate --out results.jsonl
sablegrit --db leaks.db webwatch add username:bobby --engines github,bluesky --interval 3600
sablegrit --db leaks.db webwatch run --json
sablegrit --db leaks.db webwatch alerts --unread
sablegrit --db leaks.db webwatch deliver --json
sablegrit --db leaks.db watchd --once --json
sablegrit --db leaks.db tgcrawl durov --pages 2 --save
sablegrit --db leaks.db crawl https://example.com --depth 1 --max-pages 10 --save
sablegrit --db leaks.db jobs add web query="torvalds" engines=github mode=fast
sablegrit --db leaks.db jobs run --json
sablegrit --db leaks.db hybrid "утечка пароль" --model models/minilm.onnx --json

# локальный dashboard
sablegrit --db leaks.db serve --port 6767
```

## Dashboard

`http://127.0.0.1:6767` — только loopback. В шапке переключатель языка
**RU / EN** (запоминается в браузере). Панели: граф, поиск (результаты с
релевантностью и подсветкой, фильтры, экспорт), кластеры, таймлайн, ФИО (поиск
фото и соцсетей по имени), WEB (открытый веб-поиск: коннекторы, режим бюджета,
план запросов, хиты с уровнями T0–T3, пивоты, сохранение в web.db),
SELF (аудит собственной экспозиции + рекомендации),
VECTORS (telegram + WMN + плагины), WATCH, метаданные (path или drag&drop,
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
`/api/search?q=&source=`, `/api/name?q=&city=&offline=1`,
`/api/web?q=&mode=&deep=&engines=&since=&lang=&region=&limit=&city=&fetch=&
timeout=&max_seconds=&proxy=&save=`, `/api/web/engines`,
`/api/hybrid?q=&limit=`, `/api/investigate?q=&depth=&pivots=&max_searches=&
max_seconds=&…`, `/api/graph?sel=&hops=&format=`, `/api/webdb?action=&…`.

## Селекторы

`email:`, `phone:`, `username:`, `hash:` — префикс определяет колонку.
Без префикса `lookup` уходит в полнотекст.

## Раскладка

```
src/
  main.rs      CLI (clap)
  models.rs    Record, Kind, summarize
  store.rs     SQLite + FTS5 + реестр загрузок (ingestions)
  ingest.rs    csv/txt/sqlite/документы/архивы/OCR + нормализация
  extract.rs   локальное извлечение текста: PDF/ZIP/Office/TAR/GZ/HTML/RTF/EML/OCR
  hybrid.rs    гибридный поиск: FTS5 + концепты RU/EN + транслит + триграммы
  netpivot.rs  investigate: BFS-обход пивотов с общим дедлайном
  batch.rs     батч-прогоны селекторов с resume (JSONL)
  graphx.rs    графовая аналитика + экспорт GraphML/GEXF/DOT/JSON
  photos.rs    фото-пайплайн: dHash, EXIF/GPS, лица, GeoJSON/KML/HTML
  verify.rs    corroboration + confidence
  resolve.rs   кластеры, граф, таймлайн, scoring
  crawl.rs     безопасный fetch + robots + wayback
  engines.rs   aHash/dHash, локальный матчинг, reverse-search ссылки
  wmn.rs       WhatsMyName: массовая проверка присутствия + save в индекс
  namefind.rs  поиск по ФИО: индекс, транслит, профили, фото-кандидаты
  search.rs    сильный поиск: токены, префиксы, транслит, телефоны, fuzzy, facets
  netplan.rs   план веб-поиска: типы селекторов, варианты, бюджеты
  connectors.rs 18 коннекторов публичного веб-поиска (15 без ключей + SearXNG/Brave/Google CSE)
  netmatch.rs  нормализация и матчинг селектора в тексте
  neteval.rs   уровни совпадений T0–T3 и объяснения
  netrank.rs   RRF-слияние, дедупликация, доверие источников
  netsearch.rs оркестрация веб-поиска, проверка страниц, фасеты, пивоты
  webindex.rs  web.db: прогоны, хиты, снимки, сущности, FTS5
  webwatch.rs  веб-мониторы: расписание, диффы хитов, алерты new_hit/tier_up
  rerank.rs    опциональный ONNX-реранкер (эмбеддинги + WordPiece) для hybrid
  notify.rs    доставка алертов: webhook / Telegram / exec, журнал в web.db
  jobs.rs      очередь задач в web.db (web/investigate/hybrid/tgcrawl/sitecrawl)
  watchd.rs    локальный цикл: due-мониторы + доставка + jobs
  cross.rs     кросс-резолв локального индекса и web.db, конфликты, таймлайн
  casefile.rs  кейс-движок: кейсы в web.db, evidence locker, отчёт, экспорт .tar.gz
  playbook.rs  декларативные плейбуки: web/plugin/tgcrawl/cross/graph/dossier/case
  story.rs     Story Engine: timeline, compare кейсов, digest, doctor
  identity.rs  решения слияния идентификаторов, фильтрация графа и досье
  llm.rs       локальный LLM-нарратив через SABLEGRIT_LLM_CMD (stdin/stdout)
  mcp.rs       MCP-сервер: stdio + POST /mcp, 36 tools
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
- Веб-поиск отправляет наружу только введённый селектор (публичные GET, без
  логина, капчи и обхода защит); содержимое локальных дампов не загружается.
  Проверка страниц уважает robots.txt, лимит байт и паузу на хост; капча или
  бот-чек отключает коннектор, а не обходится. `web.db` — отдельный файл со
  снимками страниц: чисти его по retention-политике.

## Дальше

- `plugins/` ещё: subdomain takeover чекер, gitleaks по публичным репам,
  paste-monitor.
- WMN: произвольный список сайтов из своего JSON (сейчас — подстроки имён WMN),
  и собственный proxy-пул вместо одного прокси.
- Детектор лиц (YuNet) перед эмбеддингом: сейчас берётся центр-кроп кадра.
- Экспорт: MISP push в живой инстанс, OpenCTI, PDF-отчёт по делу с вложениями.
- Досье: интерактивная GPS-карта в HTML и экспорт в OpenCTI.
- ONNX-эмбеддинги: детектор лиц YuNet перед эмбеддингом, кластеризация лиц по
  эмбеддингам и готовые модели в поставке — сейчас модель реранкера
  подключается отдельно.
- Семантические эмбеддинги для гибридного поиска без ONNX-модели
  (встроенный bootstrap-вектор / многоязычный индекс).

## Лицензия

AGPL-3.0-only. Коммерческое использование разрешено на условиях AGPL; закрытый
форк или SaaS без публикации изменений — нет. Шрифт JetBrains Mono вшит под
SIL OFL 1.1 (`assets/OFL.txt`).

