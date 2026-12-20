use anyhow::{Context, Result};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use crate::models::Record;
use crate::store::Store;

/// Rows are flushed to SQLite in batches so multi-GB dumps do not sit in RAM.
const BATCH: usize = 5000;

fn flush(store: &mut Store, buf: &mut Vec<Record>, written: &mut usize) -> Result<()> {
    if buf.len() >= BATCH {
        *written += store.insert_many(buf.drain(..))?;
    }
    Ok(())
}

/// (file name, normalised format, sha256 hex, size in bytes) for an ingested dump.
pub fn file_meta(path: &Path) -> Result<(String, String, String, i64)> {
    use sha2::{Digest, Sha256};
    let mut f = std::fs::File::open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size: i64 = 0;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as i64;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("dump")
        .to_string();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    let format = match ext.as_str() {
        "csv" => "csv",
        "tsv" => "tsv",
        "db" | "sqlite" | "sqlite3" => "sqlite",
        "pdf" => "pdf",
        "zip" => "zip",
        "docx" => "docx",
        "xlsx" => "xlsx",
        "pptx" => "pptx",
        "odt" | "ods" => "odt",
        "tar" => "tar",
        "gz" | "tgz" => "gzip",
        "html" | "htm" | "xhtml" => "html",
        "rtf" => "rtf",
        e if crate::extract::is_image_ext(e) => "image",
        _ => "txt",
    };
    Ok((name, format.to_string(), hex::encode(hasher.finalize()), size))
}

#[derive(Debug, Default)]
pub struct Stats {
    pub lines: usize,
    pub written: usize,
    pub warnings: Vec<String>,
}

/// Extract emails from free text (lowercased, de-duplicated per line).
pub fn find_emails(line: &str) -> Vec<String> {
    use std::sync::OnceLock;
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")
            .expect("email regex")
    });
    let mut out: Vec<String> = Vec::new();
    for m in re.find_iter(line) {
        let v = m.as_str().trim_matches(|c: char| c == '.' || c == '-').to_lowercase();
        if v.len() <= 320 && !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

pub fn norm_email(s: &str) -> Option<String> {
    let t = s.trim().trim_matches('"').to_lowercase();
    if t.contains('@') && t.len() <= 320 {
        Some(t)
    } else {
        None
    }
}

pub fn norm_phone(s: &str) -> Option<String> {
    let t = s.trim();
    let plus = t.starts_with('+');
    let digits: String = t.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 7 && digits.len() <= 15 {
        Some(if plus { format!("+{digits}") } else { digits })
    } else {
        None
    }
}

pub fn norm_username(s: &str) -> Option<String> {
    let t = s.trim().trim_start_matches('@').to_lowercase();
    if (2..=64).contains(&t.len()) && t.chars().all(|c| c.is_alphanumeric() || "._-".contains(c)) {
        Some(t)
    } else {
        None
    }
}

/// Best-effort hash classification by length and shape.
pub fn classify_hash(s: &str) -> Option<String> {
    let t = s.trim();
    if t.starts_with("$2") && t.len() >= 59 {
        return Some(t.to_string()); // bcrypt
    }
    if t.len() == 32 && t.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(t.to_lowercase()); // md5
    }
    if t.len() == 40 && t.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(t.to_lowercase()); // sha1
    }
    if t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(t.to_lowercase()); // sha256
    }
    None
}

fn set_field(r: &mut Record, key: &str, val: &str) {
    let val = val.trim();
    if val.is_empty() {
        return;
    }
    match key {
        "email" => {
            if let Some(v) = norm_email(val) {
                r.email = Some(v);
            }
        }
        "phone" => {
            if let Some(v) = norm_phone(val) {
                r.phone = Some(v);
            }
        }
        "username" => {
            if let Some(v) = norm_username(val) {
                r.username = Some(v);
            }
        }
        "password_hash" | "hash" | "password" => {
            if let Some(v) = classify_hash(val) {
                r.password_hash = Some(v);
            } else if r.password_hash.is_none() && !val.is_empty() {
                // store plaintext too if it looks like a password (no whitespace)
                if !val.contains(' ') && val.len() <= 128 {
                    r.password_hash = Some(format!("plain:{val}"));
                }
            }
        }
        "name" => r.name = Some(val.to_string()),
        "address" => r.address = Some(val.to_string()),
        "ip" => r.ip = Some(val.to_string()),
        _ => {}
    }
}

fn detect_col(name: &str) -> Option<&'static str> {
    let n = name.trim().to_lowercase();
    let n = n.trim_start_matches(|c: char| !c.is_alphanumeric());
    if n.contains("email") || n == "mail" || n == "e-mail" {
        Some("email")
    } else if n.contains("phone") || n.contains("mobile") || n.contains("tel") {
        Some("phone")
    } else if n.contains("user") || n == "login" || n == "nick" {
        Some("username")
    } else if n.contains("pass") || n.contains("hash") {
        Some("password_hash")
    } else if n == "name" || n.contains("fullname") || n.contains("fio") {
        Some("name")
    } else if n.contains("addr") || n.contains("city") {
        Some("address")
    } else if n == "ip" || n.contains("ip_address") {
        Some("ip")
    } else {
        None
    }
}

pub fn ingest_path(store: &mut Store, path: &Path, source: &str) -> Result<Stats> {
    ingest_path_ocr(store, path, source, false)
}

/// Like `ingest_path`, but runs local OCR on images when `ocr` is true.
pub fn ingest_path_ocr(store: &mut Store, path: &Path, source: &str, ocr: bool) -> Result<Stats> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    match ext.as_str() {
        "csv" | "tsv" => ingest_csv(store, path, source, ext == "tsv"),
        "db" | "sqlite" | "sqlite3" => ingest_sqlite(store, path, source),
        "pdf" | "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "tar" | "gz" | "tgz"
        | "html" | "htm" | "xhtml" | "rtf" | "json" | "jsonl" | "ndjson" | "xml"
        | "md" | "log" | "sql" | "eml" | "mbox" | "vcf" | "vcard"
        | "txt" => ingest_document(store, path, source, ocr),
        e if crate::extract::is_image_ext(e) => ingest_document(store, path, source, ocr),
        _ => ingest_txt(store, path, source),
    }
}

fn ingest_document(store: &mut Store, path: &Path, source: &str, ocr: bool) -> Result<Stats> {
    let ex = crate::extract::extract_file(path, ocr);
    let mut stats = Stats {
        warnings: ex.warnings.clone(),
        ..Default::default()
    };
    let text = ex.text;
    if text.trim().is_empty() {
        return Ok(stats);
    }
    let mut recs: Vec<Record> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        stats.lines += 1;
        // keep records bounded while preserving the searchable text
        let stored: String = line.chars().take(6000).collect();
        let emails = find_emails(&stored);
        let phones = crate::netmatch::phone_runs(&stored);
        let mut r = Record {
            source: Some(source.to_string()),
            line_no: i as i64,
            raw: stored.clone(),
            email: emails.first().cloned(),
            phone: phones.first().map(|x| x.2.clone()),
            ..Default::default()
        };
        let upper = stored.trim().to_ascii_uppercase();
        for (prefix, field) in [
            ("FN:", "name"),
            ("N:", "name"),
            ("EMAIL", "email"),
            ("TEL", "phone"),
            ("NICKNAME", "username"),
        ] {
            if upper.starts_with(prefix) {
                let val = stored
                    .split_once(':')
                    .map(|(_, v)| v)
                    .unwrap_or("")
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim();
                if !val.is_empty() {
                    set_field(&mut r, field, val);
                }
            }
        }
        // extract hashes / usernames from obvious key=value or key: value pairs
        for piece in stored.split_whitespace() {
            if let Some((k, v)) = piece.split_once('=') {
                let k2 = k.trim_matches(|c: char| !c.is_ascii_alphabetic());
                if ["username", "user", "login", "nick", "hash", "password", "sha256", "md5", "sha1"]
                    .contains(&k2.to_lowercase().as_str())
                {
                    set_field(&mut r, if k2.eq_ignore_ascii_case("nick") { "username" } else { k2 }, v.trim_matches(|c: char| c == '"' || c == '\'' || c == ',' || c == ';'));
                }
            }
        }
        recs.push(r);
        if recs.len() >= BATCH {
            flush(store, &mut recs, &mut stats.written)?;
        }
    }
    stats.written += store.insert_many(recs.into_iter())?;
    Ok(stats)
}

fn ingest_csv(store: &mut Store, path: &Path, source: &str, tsv: bool) -> Result<Stats> {
    let mut rdr = csv::ReaderBuilder::new()
        .delimiter(if tsv { b'\t' } else { b',' })
        .flexible(true)
        .from_path(path)
        .context("opening csv")?;

    let headers: Vec<String> = rdr.headers()?.iter().map(|s| s.to_string()).collect();
    let mapped: Vec<Option<&'static str>> = headers.iter().map(|h| detect_col(h)).collect();
    let has_header = mapped.iter().any(|m| m.is_some());

    let mut stats = Stats::default();
    let mut recs: Vec<Record> = Vec::new();
    let line_offset: i64 = if has_header { 1 } else { 0 };

    for (i, res) in rdr.records().enumerate() {
        let rec = match res {
            Ok(r) => r,
            Err(_) => continue,
        };
        stats.lines += 1;
        let mut r = Record {
            source: Some(source.to_string()),
            line_no: i as i64 + line_offset,
            ..Default::default()
        };
        let fields: Vec<&str> = rec.iter().collect();
        r.raw = fields.join(",");

        if has_header {
            for (idx, val) in fields.iter().enumerate() {
                if let Some(Some(key)) = mapped.get(idx) {
                    set_field(&mut r, key, val);
                }
            }
        } else {
            // positional fallback: email,password / email:hash / user:pass
            if let Some(v) = fields.first() {
                set_field(&mut r, "email", v);
            }
            if let Some(v) = fields.get(1) {
                set_field(&mut r, "password_hash", v);
            }
        }
        recs.push(r);
        flush(store, &mut recs, &mut stats.written)?;
    }
    stats.written += store.insert_many(recs.into_iter())?;
    Ok(stats)
}

fn ingest_txt(store: &mut Store, path: &Path, source: &str) -> Result<Stats> {
    let file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let reader = BufReader::new(file);
    let mut stats = Stats::default();
    let mut recs: Vec<Record> = Vec::new();

    for (i, line) in reader.lines().enumerate() {
        let line = match line {
            Ok(l) => l,
            Err(_) => continue,
        };
        if line.trim().is_empty() {
            continue;
        }
        stats.lines += 1;
        let mut r = Record {
            source: Some(source.to_string()),
            line_no: i as i64,
            raw: line.clone(),
            ..Default::default()
        };
        // split on the first ':' or ';'
        let sep = line.find(|c| c == ':' || c == ';');
        if let Some(pos) = sep {
            let (left, right) = line.split_at(pos);
            let right = &right[1..];
            set_field(&mut r, "email", left);
            set_field(&mut r, "username", left);
            set_field(&mut r, "password_hash", right);
        }
        recs.push(r);
        flush(store, &mut recs, &mut stats.written)?;
    }
    stats.written += store.insert_many(recs.into_iter())?;
    Ok(stats)
}

fn ingest_sqlite(store: &mut Store, path: &Path, source: &str) -> Result<Stats> {
    let conn = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .with_context(|| format!("opening dump db {}", path.display()))?;

    let tables: Vec<String> = {
        let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type='table'")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.filter_map(|r| r.ok()).collect()
    };

    let mut stats = Stats::default();
    let mut recs: Vec<Record> = Vec::new();

    for table in tables {
        let cols: Vec<String> = {
            let pragma = format!("PRAGMA table_info(\"{table}\")");
            let mut stmt = conn.prepare(&pragma)?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
            rows.filter_map(|r| r.ok()).collect()
        };
        let mapping: Vec<(&str, Option<&'static str>)> = cols
            .iter()
            .map(|c| (c.as_str(), detect_col(c)))
            .collect();
        let select = format!("SELECT * FROM \"{table}\"");
        let mut stmt = match conn.prepare(&select) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let ncols = stmt.column_count();
        let mut rows = stmt.query([])?;
        let mut line = 0i64;
        while let Some(row) = rows.next()? {
            line += 1;
            stats.lines += 1;
            let mut r = Record {
                source: Some(source.to_string()),
                line_no: line,
                ..Default::default()
            };
            let mut raw_parts = Vec::new();
            for (idx, (cname, mapped)) in mapping.iter().enumerate() {
                if idx >= ncols {
                    break;
                }
                let val: Option<String> = row.get::<_, Option<String>>(idx).unwrap_or(None);
                let val = val.unwrap_or_default();
                if idx < 40 {
                    raw_parts.push(format!("{cname}={val}"));
                }
                if let Some(key) = mapped {
                    set_field(&mut r, key, &val);
                }
            }
            r.raw = raw_parts.join(" ");
            recs.push(r);
            flush(store, &mut recs, &mut stats.written)?;
        }
    }
    stats.written += store.insert_many(recs.into_iter())?;
    Ok(stats)
}
