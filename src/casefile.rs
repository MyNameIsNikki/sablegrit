//! Case workbench + evidence locker on top of `web.db` and `evidence.rs`.
//!
//! A case lives in a folder (`manifest.json` + hash-chained `chain.jsonl`) and
//! is registered in `web.db` (`cases`, `case_items`). Web documents pulled from
//! `web.db` are written as text snapshots into `<case>/evidence/`, hashed into
//! the custody chain, and listed as case items. A case can be rendered as a
//! Markdown report and exported as a self-contained `.tar.gz` bundle.
//!
//! Nothing here touches the network or uploads local dump contents.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use flate2::write::GzEncoder;
use flate2::Compression;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::evidence;
use crate::report::{self, now_iso8601};
use crate::store::Store;
use crate::webindex;

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            title TEXT,
            subject TEXT,
            basis TEXT NOT NULL DEFAULT 'consent',
            dir TEXT NOT NULL,
            created TEXT NOT NULL,
            updated TEXT
        );
        CREATE TABLE IF NOT EXISTS case_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            kind TEXT NOT NULL,
            ref TEXT NOT NULL,
            title TEXT,
            url TEXT,
            sha256 TEXT,
            path TEXT,
            size_bytes INTEGER DEFAULT 0,
            note TEXT,
            added TEXT NOT NULL,
            UNIQUE(case_id, kind, ref)
        );
        CREATE INDEX IF NOT EXISTS idx_case_items_case ON case_items(case_id, id);
        "#,
    )?;
    Ok(())
}

fn open(web_db: &Path) -> Result<Connection> {
    let conn = webindex::open(web_db)?;
    init_schema(&conn)?;
    Ok(conn)
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 40
        && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

fn normalize_name(raw: &str) -> Result<String> {
    let n = raw.trim().to_ascii_lowercase();
    if !valid_name(&n) {
        bail!("invalid case name `{raw}` (allowed: a-z 0-9 _ -, max 40)");
    }
    Ok(n)
}

fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 32 {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

fn case_row(conn: &Connection, target: &str) -> Result<Value> {
    let t = target.trim();
    if t.is_empty() {
        bail!("case name or id is required");
    }
    let row = if let Ok(id) = t.parse::<i64>() {
        conn.query_row(
            "SELECT id, name, COALESCE(title,''), COALESCE(subject,''), basis, dir, created, COALESCE(updated,'')
             FROM cases WHERE id = ?1",
            params![id],
            case_from_row,
        )
        .optional()?
    } else {
        conn.query_row(
            "SELECT id, name, COALESCE(title,''), COALESCE(subject,''), basis, dir, created, COALESCE(updated,'')
             FROM cases WHERE name = ?1",
            params![t.to_ascii_lowercase()],
            case_from_row,
        )
        .optional()?
    };
    row.ok_or_else(|| anyhow!("case `{target}` not found (try `case ls`)"))
}

fn case_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?,
        "name": r.get::<_, String>(1)?,
        "title": r.get::<_, String>(2)?,
        "subject": r.get::<_, String>(3)?,
        "basis": r.get::<_, String>(4)?,
        "dir": r.get::<_, String>(5)?,
        "created": r.get::<_, String>(6)?,
        "updated": r.get::<_, String>(7)?,
    }))
}

fn item_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?,
        "kind": r.get::<_, String>(1)?,
        "ref": r.get::<_, String>(2)?,
        "title": r.get::<_, String>(3)?,
        "url": r.get::<_, Option<String>>(4)?,
        "sha256": r.get::<_, Option<String>>(5)?,
        "path": r.get::<_, Option<String>>(6)?,
        "size_bytes": r.get::<_, i64>(7)?,
        "note": r.get::<_, Option<String>>(8)?,
        "added": r.get::<_, String>(9)?,
    }))
}

fn items(conn: &Connection, case_id: i64) -> Result<Vec<Value>> {
    let mut st = conn.prepare(
        "SELECT id, kind, ref, COALESCE(title,''), url, sha256, path, COALESCE(size_bytes,0), note, added
         FROM case_items WHERE case_id = ?1 ORDER BY id",
    )?;
    let rows = st.query_map(params![case_id], item_from_row)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// True if a case with this name is registered.
pub fn exists(web_db: &Path, name: &str) -> bool {
    let Ok(conn) = open(web_db) else { return false };
    conn.query_row(
        "SELECT 1 FROM cases WHERE name = ?1",
        params![name.trim().to_ascii_lowercase()],
        |_| Ok(()),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

/// Create a new case folder and register it. `dir` defaults to
/// `<web.db parent>/cases/<name>`.
pub fn new(
    web_db: &Path,
    name: &str,
    title: Option<&str>,
    subject: Option<&str>,
    basis: &str,
    dir: Option<&Path>,
) -> Result<Value> {
    let name = normalize_name(name)?;
    let basis = basis.trim();
    if !crate::consent::valid(basis) {
        bail!("unknown legal basis `{basis}` (expected consent, contract, legitimate_interest, legal_obligation, public_task or vital_interest)");
    }
    let mut conn = open(web_db)?;
    if conn
        .query_row("SELECT 1 FROM cases WHERE name = ?1", params![name], |_| Ok(()))
        .optional()?
        .is_some()
    {
        bail!("case `{name}` already exists");
    }
    let dir = match dir {
        Some(d) => d.to_path_buf(),
        None => web_db
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join("cases")
            .join(&name),
    };
    let ev = evidence::init(&dir, &name, subject, basis)?;
    let title = title.map(str::trim).filter(|t| !t.is_empty()).unwrap_or(&name);
    let now = now_iso8601();
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO cases (name, title, subject, basis, dir, created, updated) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
        params![name, title, subject, basis, dir.display().to_string(), now],
    )?;
    let id = tx.last_insert_rowid();
    tx.commit()?;
    Ok(json!({
        "id": id,
        "name": name,
        "title": title,
        "subject": subject,
        "basis": basis,
        "dir": dir.display().to_string(),
        "created": now,
        "manifest": ev["manifest"],
        "chain": ev["chain"],
    }))
}

/// List all cases with item counts.
pub fn list(web_db: &Path) -> Result<Value> {
    if !web_db.exists() {
        return Ok(json!({"cases": [], "count": 0}));
    }
    let conn = open(web_db)?;
    let mut st = conn.prepare(
        "SELECT c.id, c.name, COALESCE(c.title,''), COALESCE(c.subject,''), c.basis, c.dir,
                c.created, COALESCE(c.updated,''),
                (SELECT COUNT(*) FROM case_items i WHERE i.case_id = c.id),
                (SELECT COALESCE(SUM(i.size_bytes),0) FROM case_items i WHERE i.case_id = c.id)
         FROM cases c ORDER BY c.id DESC",
    )?;
    let rows = st.query_map([], |r| {
        let mut v = case_from_row(r)?;
        v["items"] = json!(r.get::<_, i64>(8)?);
        v["size_bytes"] = json!(r.get::<_, i64>(9)?);
        Ok(v)
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(json!({"count": out.len(), "cases": out}))
}

/// Show a case with its items and live custody-chain verification.
pub fn show(web_db: &Path, target: &str) -> Result<Value> {
    let conn = open(web_db)?;
    let mut c = case_row(&conn, target)?;
    let its = items(&conn, c["id"].as_i64().unwrap_or(0))?;
    c["items"] = json!(its);
    c["item_count"] = json!(its.len());
    c["total_bytes"] = json!(its.iter().filter_map(|i| i["size_bytes"].as_i64()).sum::<i64>());
    let dir = PathBuf::from(c["dir"].as_str().unwrap_or(""));
    match evidence::verify(&dir) {
        Ok(v) => {
            c["custody"] = json!({
                "ok": v["ok"], "entries": v["entries"], "files": v["files"],
                "head": v["head"], "issues": v["issues"],
            });
        }
        Err(e) => {
            c["custody"] = json!({"ok": false, "error": format!("{e:#}")});
        }
    }
    Ok(c)
}

#[allow(dead_code)]
fn touch(conn: &Connection, case_id: i64) -> Result<()> {
    conn.execute("UPDATE cases SET updated = ?1 WHERE id = ?2", params![now_iso8601(), case_id])?;
    Ok(())
}

/// Pull one fetched web document (by `web.db` id or canonical URL) into the
/// case locker as a hashed text snapshot in the custody chain.
pub fn add_doc(web_db: &Path, target: &str, doc_ref: &str, note: Option<&str>) -> Result<Value> {
    let mut conn = open(web_db)?;
    let c = case_row(&conn, target)?;
    let case_id = c["id"].as_i64().unwrap_or(0);
    let case_name = c["name"].as_str().unwrap_or("").to_string();
    let case_dir = PathBuf::from(c["dir"].as_str().unwrap_or(""));
    let r = doc_ref.trim();
    if r.is_empty() {
        bail!("document id or url is required");
    }
    let doc: Option<(i64, String, String, String, String, String, Option<String>, Option<String>, Option<String>)> =
        if let Ok(id) = r.parse::<i64>() {
            conn.query_row(
                "SELECT id, canonical_url, COALESCE(url,''), COALESCE(domain,''), COALESCE(title,''),
                        COALESCE(content_sha256,''), text, snippet, published
                 FROM web_documents WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?,
                        row.get(5)?, row.get(6)?, row.get(7)?, row.get(8)?,
                    ))
                },
            )
            .optional()?
        } else {
            conn.query_row(
                "SELECT id, canonical_url, COALESCE(url,''), COALESCE(domain,''), COALESCE(title,''),
                        COALESCE(content_sha256,''), text, snippet, published
                 FROM web_documents WHERE canonical_url = ?1 OR url = ?1 ORDER BY id DESC LIMIT 1",
                params![r],
                |row| {
                    Ok((
                        row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?,
                        row.get(5)?, row.get(6)?, row.get(7)?, row.get(8)?,
                    ))
                },
            )
            .optional()?
        };
    let (doc_id, canonical, _url, domain, title, page_sha, text, snippet, published) =
        doc.ok_or_else(|| anyhow!("document `{doc_ref}` not found in web.db (run `web ... --save` or `crawl ... --save` first)"))?;
    let body = text
        .filter(|t| !t.trim().is_empty())
        .or_else(|| snippet.filter(|s| !s.trim().is_empty()))
        .ok_or_else(|| anyhow!("document `{doc_ref}` has no saved text (fetch it with `web`/`crawl --save` first)"))?;
    let existing: Option<Value> = conn
        .query_row(
            "SELECT id, kind, ref, COALESCE(title,''), url, sha256, path, COALESCE(size_bytes,0), note, added
             FROM case_items WHERE case_id = ?1 AND kind = 'webdoc' AND ref = ?2",
            params![case_id, canonical],
            item_from_row,
        )
        .optional()?;
    if let Some(item) = existing {
        return Ok(json!({"case": case_name, "duplicate": true, "item": item}));
    }
    let page_sha = if page_sha.trim().is_empty() {
        hex::encode(Sha256::digest(body.as_bytes()))
    } else {
        page_sha
    };
    let ev_dir = case_dir.join("evidence");
    fs::create_dir_all(&ev_dir)?;
    let short = &page_sha[..8.min(page_sha.len())];
    let file_path = ev_dir.join(format!("doc-{doc_id}-{short}.txt"));
    let header = format!(
        "url: {canonical}\ndomain: {domain}\ntitle: {title}\npublished: {}\ncaptured: {}\npage_sha256: {page_sha}\n---\n",
        published.as_deref().unwrap_or(""),
        now_iso8601()
    );
    let snapshot = format!("{header}{body}\n");
    fs::write(&file_path, &snapshot)?;
    let ev_note = match note.map(str::trim).filter(|s| !s.is_empty()) {
        Some(n) => format!("{n}; page_sha256={page_sha}"),
        None => format!("page_sha256={page_sha}"),
    };
    let added = evidence::add(&case_dir, &file_path, Some("web.db"), Some(&ev_note))?;
    let file_sha = added["sha256"].as_str().unwrap_or("").to_string();
    let size = added["size_bytes"].as_i64().unwrap_or(snapshot.len() as i64);
    let now = now_iso8601();
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO case_items (case_id, kind, ref, title, url, sha256, path, size_bytes, note, added)
         VALUES (?1, 'webdoc', ?2, ?3, ?2, ?4, ?5, ?6, ?7, ?8)",
        params![
            case_id,
            canonical,
            if title.is_empty() { &canonical } else { &title },
            file_sha,
            file_path.display().to_string(),
            size,
            ev_note,
            now
        ],
    )?;
    let item_id = tx.last_insert_rowid();
    tx.execute("UPDATE cases SET updated = ?1 WHERE id = ?2", params![now, case_id])?;
    tx.commit()?;
    Ok(json!({
        "case": case_name,
        "duplicate": false,
        "item": {
            "id": item_id, "kind": "webdoc", "ref": canonical, "title": title, "url": canonical,
            "sha256": file_sha, "path": file_path.display().to_string(), "size_bytes": size,
            "note": ev_note, "added": now,
        },
        "chain_hash": added["event"]["hash"],
    }))
}

/// Hash an arbitrary file into the case custody chain and list it as an item.
pub fn add_file(
    web_db: &Path,
    target: &str,
    file: &Path,
    source: Option<&str>,
    note: Option<&str>,
) -> Result<Value> {
    let mut conn = open(web_db)?;
    let c = case_row(&conn, target)?;
    let case_id = c["id"].as_i64().unwrap_or(0);
    let case_dir = PathBuf::from(c["dir"].as_str().unwrap_or(""));
    let added = evidence::add(&case_dir, file, source, note)?;
    let shown = added["path"].as_str().unwrap_or("").to_string();
    let sha = added["sha256"].as_str().unwrap_or("").to_string();
    let size = added["size_bytes"].as_i64().unwrap_or(0);
    let now = now_iso8601();
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT OR IGNORE INTO case_items (case_id, kind, ref, title, sha256, path, size_bytes, note, added)
         VALUES (?1, 'file', ?2, ?3, ?4, ?2, ?5, ?6, ?7)",
        params![
            case_id,
            shown,
            file.file_name().and_then(|n| n.to_str()).unwrap_or(&shown),
            sha,
            size,
            note,
            now
        ],
    )?;
    tx.execute("UPDATE cases SET updated = ?1 WHERE id = ?2", params![now, case_id])?;
    tx.commit()?;
    Ok(json!({
        "case": c["name"], "file": shown, "sha256": sha, "size_bytes": size,
        "chain_hash": added["event"]["hash"],
    }))
}

/// Add a note to the case custody chain and item log.
pub fn add_note(web_db: &Path, target: &str, text: &str) -> Result<Value> {
    let mut conn = open(web_db)?;
    let c = case_row(&conn, target)?;
    let case_id = c["id"].as_i64().unwrap_or(0);
    let case_dir = PathBuf::from(c["dir"].as_str().unwrap_or(""));
    let text = text.trim();
    let ev = evidence::note(&case_dir, text, "sablegrit")?;
    let hash = ev["hash"].as_str().unwrap_or("").to_string();
    let now = now_iso8601();
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT OR IGNORE INTO case_items (case_id, kind, ref, note, added) VALUES (?1, 'note', ?2, ?3, ?4)",
        params![case_id, hash, text, now],
    )?;
    let id = tx.last_insert_rowid();
    tx.execute("UPDATE cases SET updated = ?1 WHERE id = ?2", params![now, case_id])?;
    tx.commit()?;
    Ok(json!({"case": c["name"], "kind": "note", "id": id, "note": text, "chain_hash": hash}))
}

/// Copy every saved web document mentioning `selector` into the case locker.
pub fn sync(web_db: &Path, target: &str, selector: &str, limit: usize) -> Result<Value> {
    if !web_db.exists() {
        bail!("web.db not found at {} - run a web search/crawl with --save first", web_db.display());
    }
    let case = show(web_db, target)?;
    let case_name = case["name"].as_str().unwrap_or("").to_string();
    let rows = webindex::find_entity(web_db, selector, limit.clamp(1, 200))?;
    let mut seen = std::collections::BTreeSet::new();
    let mut added = 0usize;
    let mut duplicates = 0usize;
    let mut errors: Vec<Value> = Vec::new();
    for r in &rows {
        let url = r["url"]
            .as_str()
            .or_else(|| r["canonical_url"].as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if url.is_empty() || !seen.insert(url.clone()) {
            continue;
        }
        match add_doc(web_db, &case_name, &url, Some(&format!("synced from selector {selector}"))) {
            Ok(v) => {
                if v["duplicate"].as_bool().unwrap_or(false) {
                    duplicates += 1;
                } else {
                    added += 1;
                }
            }
            Err(e) => errors.push(json!({"url": url, "error": format!("{e:#}")})),
        }
    }
    Ok(json!({
        "case": case_name,
        "selector": selector,
        "documents_found": rows.len(),
        "added": added,
        "duplicates": duplicates,
        "errors": errors,
    }))
}

/// Render a Markdown report for a case (metadata, custody, items, and the
/// subject dossier when a subject selector is set).
pub fn report_md(store: Option<&Store>, web_db: &Path, target: &str) -> Result<String> {
    let c = show(web_db, target)?;
    let name = c["name"].as_str().unwrap_or("");
    let mut md = String::new();
    md.push_str(&format!("# Sablegrit case — `{name}`\n\n"));
    if let Some(t) = c["title"].as_str().filter(|t| !t.is_empty()) {
        md.push_str(&format!("**{t}**\n\n"));
    }
    let custody = &c["custody"];
    md.push_str(&format!(
        "- **Subject:** `{}`\n- **Legal basis:** {}\n- **Created:** {}\n- **Updated:** {}\n- **Case folder:** `{}`\n- **Custody:** {} · {} entries · {} files · head `{}`\n\n",
        c["subject"].as_str().unwrap_or("(not set)"),
        c["basis"].as_str().unwrap_or(""),
        c["created"].as_str().unwrap_or(""),
        c["updated"].as_str().unwrap_or(""),
        c["dir"].as_str().unwrap_or(""),
        if custody["ok"].as_bool().unwrap_or(false) { "OK" } else { "ISSUES" },
        custody["entries"],
        custody["files"],
        custody["head"].as_str().unwrap_or("").chars().take(16).collect::<String>(),
    ));
    md.push_str("## Evidence locker\n\n");
    let its = c["items"].as_array().cloned().unwrap_or_default();
    if its.is_empty() {
        md.push_str("_No items yet. Add web documents with `case sync` / `case add-doc`, files with `case add-file`, or notes with `case note`._\n\n");
    }
    for it in &its {
        let kind = it["kind"].as_str().unwrap_or("");
        match kind {
            "webdoc" => md.push_str(&format!(
                "- **web** [{title}]({url}) · sha256 `{sha}` · {size} B · {added}\n",
                title = it["title"].as_str().unwrap_or(""),
                url = it["url"].as_str().unwrap_or(""),
                sha = it["sha256"].as_str().unwrap_or("").chars().take(16).collect::<String>(),
                size = it["size_bytes"],
                added = it["added"].as_str().unwrap_or(""),
            )),
            "file" => md.push_str(&format!(
                "- **file** `{path}` · sha256 `{sha}` · {size} B · {added}\n",
                path = it["path"].as_str().unwrap_or(""),
                sha = it["sha256"].as_str().unwrap_or("").chars().take(16).collect::<String>(),
                size = it["size_bytes"],
                added = it["added"].as_str().unwrap_or(""),
            )),
            "note" => md.push_str(&format!(
                "- **note** {note} · {added}\n",
                note = it["note"].as_str().unwrap_or(""),
                added = it["added"].as_str().unwrap_or(""),
            )),
            _ => md.push_str(&format!("- **{kind}** {}\n", it["ref"].as_str().unwrap_or(""))),
        }
    }
    md.push_str("\n");
    if let (Some(store), Some(subject)) = (store, c["subject"].as_str().filter(|s| !s.trim().is_empty())) {
        md.push_str("## Subject dossier\n\n");
        match report::dossier_with(store, subject, Some(web_db)) {
            Ok(d) => md.push_str(&d),
            Err(e) => md.push_str(&format!("_dossier failed: {e:#}_\n")),
        }
    }
    Ok(md)
}

fn octal_field(v: u64, width: usize) -> Vec<u8> {
    // width includes the trailing NUL
    let s = format!("{:0width$o}", v, width = width - 1);
    let mut b = s.into_bytes();
    b.truncate(width - 1);
    b.push(0);
    b
}

fn tar_header(name: &str, size: usize) -> Result<[u8; 512]> {
    if name.len() > 100 {
        bail!("tar entry name too long: {name}");
    }
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..108].copy_from_slice(&octal_field(0o644, 8));
    h[108..116].copy_from_slice(&octal_field(0, 8));
    h[116..124].copy_from_slice(&octal_field(0, 8));
    h[124..136].copy_from_slice(&octal_field(size as u64, 12));
    h[136..148].copy_from_slice(&octal_field(0, 12));
    for b in &mut h[148..156] {
        *b = b' ';
    }
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[265..274].copy_from_slice(b"sablegrit");
    h[329..337].copy_from_slice(&octal_field(0, 8));
    h[337..345].copy_from_slice(&octal_field(0, 8));
    let sum: u32 = h.iter().map(|b| *b as u32).sum();
    let chk = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(chk.as_bytes());
    Ok(h)
}

fn tar_append(out: &mut Vec<u8>, name: &str, data: &[u8]) -> Result<()> {
    let header = tar_header(name, data.len())?;
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    let pad = (512 - (data.len() % 512)) % 512;
    out.extend(std::iter::repeat_n(0u8, pad));
    Ok(())
}

/// Export a self-contained `.tar.gz` bundle: manifest, chain, items, dossier
/// and copies of every referenced evidence file. Refuses if custody fails.
pub fn export(
    store: Option<&Store>,
    web_db: &Path,
    target: &str,
    out: Option<&Path>,
) -> Result<Value> {
    let c = show(web_db, target)?;
    let name = c["name"].as_str().unwrap_or("").to_string();
    let dir = PathBuf::from(c["dir"].as_str().unwrap_or(""));
    if !c["custody"]["ok"].as_bool().unwrap_or(false) {
        bail!(
            "refusing to export case `{name}`: custody chain has issues (run `case show {name}`)"
        );
    }
    let md = report_md(store, web_db, &name)?;
    let manifest = fs::read(dir.join("manifest.json")).with_context(|| "read manifest.json")?;
    let chain = fs::read(dir.join("chain.jsonl")).with_context(|| "read chain.jsonl")?;
    let items_json = serde_json::to_string_pretty(&json!({
        "case": {
            "name": name, "title": c["title"], "subject": c["subject"], "basis": c["basis"],
            "created": c["created"], "updated": c["updated"],
        },
        "items": c["items"],
        "custody": c["custody"],
    }))?;

    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    entries.insert("manifest.json".into(), manifest.clone());
    entries.insert("chain.jsonl".into(), chain);
    entries.insert("items.json".into(), items_json.into_bytes());
    entries.insert("dossier.md".into(), md.into_bytes());

    // Include every file referenced by the custody chain' add events.
    let mut used_names: BTreeMap<String, usize> = BTreeMap::new();
    for line in String::from_utf8_lossy(&manifest).lines() {
        let _ = line;
    }
    let sheet: Value = serde_json::from_slice(&manifest).unwrap_or(Value::Null);
    let case_canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
    for f in sheet["files"].as_array().into_iter().flatten() {
        let p = PathBuf::from(f["path"].as_str().unwrap_or(""));
        let sha = f["sha256"].as_str().unwrap_or("");
        let bytes = match fs::read(&p) {
            Ok(b) => b,
            Err(_) => {
                // File may already be missing; custody verify passed above, so skip only if absent from bundle
                // (linked file outside the case folder vanished after verify - keep exporting the chain).
                continue;
            }
        };
        let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        let rel = canon
            .strip_prefix(&case_canon)
            .ok()
            .map(|r| format!("case/{}", r.to_string_lossy().replace('\\', "/")))
            .unwrap_or_else(|| {
                let base = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("file")
                    .replace(['/', '\\'], "_");
                format!("linked/{}-{}", &sha[..8.min(sha.len())], base)
            });
        let mut entry_name = rel.clone();
        if let Some(n) = used_names.get(&entry_name) {
            entry_name = format!("{}-{n}", rel);
        }
        used_names.insert(entry_name.clone(), 1);
        entries.insert(entry_name, bytes);
    }

    let mut tar: Vec<u8> = Vec::new();
    for (n, data) in &entries {
        tar_append(&mut tar, n, data)?;
    }
    tar.extend(std::iter::repeat_n(0u8, 1024)); // end-of-archive marker

    let out_path = match out {
        Some(p) => p.to_path_buf(),
        None => dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join(format!("{name}-bundle.tar.gz")),
    };
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let file = fs::File::create(&out_path)
        .with_context(|| format!("create {}", out_path.display()))?;
    let mut gz = GzEncoder::new(file, Compression::default());
    gz.write_all(&tar)?;
    gz.finish()?;
    let archive = fs::read(&out_path)?;
    let sha = hex::encode(Sha256::digest(&archive));
    Ok(json!({
        "case": name,
        "path": out_path.display().to_string(),
        "bytes": archive.len(),
        "sha256": sha,
        "entries": entries.keys().cloned().collect::<Vec<_>>(),
        "custody_ok": true,
    }))
}

/// Deterministic auto case name used by playbooks.
pub fn auto_name(playbook: &str, selector: &str) -> String {
    let h = hex::encode(Sha256::digest(selector.as_bytes()));
    let kind = selector
        .split_once(':')
        .map(|(k, _)| slug(k))
        .unwrap_or_default();
    let value = selector.split_once(':').map(|(_, v)| v).unwrap_or(selector);
    let s = slug(value);
    let mut n = format!("pb-{}-", slug(playbook));
    if !kind.is_empty() && kind.len() <= 8 {
        n.push_str(&kind);
        n.push('-');
    }
    if !s.is_empty() {
        n.push_str(&s);
        n.push('-');
    }
    let short = &h[..8];
    let prefix_len = 40usize.saturating_sub(short.len() + 1);
    if n.len() > prefix_len {
        n.truncate(prefix_len);
    }
    n.push_str(short);
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Record;
    use crate::store::Store;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "sablegrit-case-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|x| x.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn case_workbench_lockers_report_and_exports() {
        let dir = temp_dir("e2e");
        let web_db = dir.join("web.db");
        webindex::save_pages(
            &web_db,
            &[json!({
                "url": "https://example.org/neo",
                "canonical_url": "https://example.org/neo",
                "title": "Neo profile",
                "text": "Neo uses neo@example.com and @neo. Updated: loves phones.",
                "http_status": 200
            })],
        )
        .unwrap();
        let main_db = dir.join("main.db");
        let mut store = Store::open(&main_db).unwrap();
        store
            .insert_many(
                vec![Record {
                    email: Some("neo@example.com".into()),
                    username: Some("neo".into()),
                    name: Some("Neo".into()),
                    source: Some("demo".into()),
                    ..Default::default()
                }]
                .into_iter(),
            )
            .unwrap();
        assert!(new(&web_db, "Bad Name", None, None, "consent", None).is_err());
        assert!(new(&web_db, "alpha", None, None, "nonsense", None).is_err());
        let c = new(
            &web_db,
            "alpha",
            Some("Alpha case"),
            Some("username:neo"),
            "consent",
            Some(&dir.join("case-alpha")),
        )
        .unwrap();
        assert_eq!(c["name"], "alpha");
        assert!(exists(&web_db, "alpha"));
        assert!(new(&web_db, "alpha", None, None, "consent", Some(&dir.join("case-alpha2"))).is_err());

        let s = sync(&web_db, "alpha", "username:neo", 10).unwrap();
        assert_eq!(s["added"], 1, "sync: {s}");
        let s2 = sync(&web_db, "alpha", "username:neo", 10).unwrap();
        assert_eq!(s2["duplicates"], 1);
        let n = add_note(&web_db, "alpha", "checked public profile").unwrap();
        assert!(n["chain_hash"].as_str().unwrap().len() == 64);
        let f = dir.join("extra.txt");
        fs::write(&f, "external evidence").unwrap();
        let a = add_file(&web_db, "alpha", &f, Some("manual"), Some("test file")).unwrap();
        assert_eq!(a["sha256"].as_str().unwrap().len(), 64);

        let sh = show(&web_db, "alpha").unwrap();
        assert_eq!(sh["custody"]["ok"], true, "show: {sh}");
        assert_eq!(sh["items"].as_array().unwrap().len(), 3);
        let md = report_md(Some(&store), &web_db, "alpha").unwrap();
        assert!(md.contains("alpha") && md.contains("Evidence locker") && md.contains("Subject dossier"));
        assert!(md.contains("neo@example.com"));

        let out = dir.join("alpha.tar.gz");
        let ex = export(Some(&store), &web_db, "alpha", Some(&out)).unwrap();
        assert!(out.exists());
        assert_eq!(ex["custody_ok"], true);
        let names: Vec<&str> = ex["entries"].as_array().unwrap().iter().filter_map(|x| x.as_str()).collect();
        assert!(names.contains(&"manifest.json"));
        assert!(names.contains(&"chain.jsonl"));
        assert!(names.contains(&"dossier.md"));
        assert!(names.iter().any(|n| n.starts_with("case/evidence/")));
        assert!(names.iter().any(|n| n.starts_with("linked/")));
        // gzip + tar contain dossier text
        let gz = fs::read(&out).unwrap();
        let mut dec = flate2::read::GzDecoder::new(&gz[..]);
        let mut tar = Vec::new();
        std::io::Read::read_to_end(&mut dec, &mut tar).unwrap();
        let text = String::from_utf8_lossy(&tar);
        assert!(text.contains("dossier.md") && text.contains("Alpha case") && text.contains("checked public profile"));
        let l = list(&web_db).unwrap();
        assert_eq!(l["count"], 1);

        // Tampering with the chain breaks custody and blocks export.
        let chain_path = dir.join("case-alpha").join("chain.jsonl");
        let mut chain = fs::read_to_string(&chain_path).unwrap();
        chain = chain.replacen("checked public profile", "checked public PROFILE", 1);
        fs::write(&chain_path, chain).unwrap();
        assert_eq!(show(&web_db, "alpha").unwrap()["custody"]["ok"], false);
        assert!(export(Some(&store), &web_db, "alpha", Some(&out)).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_names_are_stable_and_valid() {
        let n = auto_name("deep", "email:neo@example.com");
        assert_eq!(n, auto_name("deep", "email:neo@example.com"));
        assert!(n.starts_with("pb-deep-email-neo-example-com-"));
        assert!(valid_name(&n), "{n}");
        let n2 = auto_name("local", "username:neo");
        assert!(n2.starts_with("pb-local-username-neo-"));
        assert!(valid_name(&n2), "{n2}");
        assert!(valid_name(&auto_name("local", "neo")), "plain selector");
    }
}
