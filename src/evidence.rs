//! Evidence-grade case folder with a hash-chained custody log.
//!
//! Layout:
//!   <dir>/manifest.json   human-readable case sheet (case, subject, basis, files)
//!   <dir>/chain.jsonl     append-only events; every line carries
//!                         hash = sha256(prev + "|" + canonical(payload))
//!
//! Any edit, reorder or deletion breaks the chain at that line, and `verify`
//! reports the exact index. Files are referenced in place and re-hashed on
//! every verification, so a swapped source file is caught too.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::report::now_iso8601;

pub fn init(dir: &Path, case: &str, subject: Option<&str>, basis: &str) -> Result<Value> {
    let manifest = dir.join("manifest.json");
    if manifest.exists() {
        bail!(
            "{} already contains a case; pick another directory",
            dir.display()
        );
    }
    fs::create_dir_all(dir)?;
    let sheet = json!({
        "case": case,
        "subject": subject,
        "basis": basis,
        "created": now_iso8601(),
        "tool": "sablegrit",
        "files": [],
    });
    fs::write(&manifest, serde_json::to_string_pretty(&sheet)? + "\n")?;
    append(dir, json!({
        "action": "init",
        "case": case,
        "subject": subject,
        "basis": basis,
        "actor": "sablegrit",
    }))?;
    Ok(json!({
        "case": case,
        "dir": dir.display().to_string(),
        "basis": basis,
        "manifest": manifest.display().to_string(),
        "chain": dir.join("chain.jsonl").display().to_string(),
    }))
}

/// Hash a file, append it to the custody chain and to the manifest sheet.
pub fn add(dir: &Path, file: &Path, source: Option<&str>, note: Option<&str>) -> Result<Value> {
    let manifest = dir.join("manifest.json");
    if !manifest.exists() {
        bail!(
            "{} is not a case folder; run `sablegrit evidence init` first",
            dir.display()
        );
    }
    let path = fs::canonicalize(file)
        .with_context(|| format!("cannot resolve {}", file.display()))?;
    let shown = path.display().to_string();
    // Windows canonicalize prefixes verbatim paths with \\?\ — store the plain form.
    let shown = shown.strip_prefix(r"\\?\").unwrap_or(&shown).to_string();
    let bytes = fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
    let sha = hex::encode(Sha256::digest(&bytes));
    let size = bytes.len();

    let event = append(dir, json!({
        "action": "add",
        "path": shown,
        "sha256": sha,
        "size_bytes": size,
        "source": source,
        "note": note,
        "actor": "sablegrit",
    }))?;

    let mut sheet: Value = serde_json::from_slice(&fs::read(&manifest)?)?;
    if let Some(files) = sheet.get_mut("files").and_then(|f| f.as_array_mut()) {
        files.push(json!({
            "path": shown,
            "sha256": sha,
            "size_bytes": size,
            "added": now_iso8601(),
            "source": source,
            "note": note,
            "chain_hash": event["hash"],
        }));
    }
    fs::write(&manifest, serde_json::to_string_pretty(&sheet)? + "\n")?;

    Ok(json!({
        "path": shown,
        "sha256": sha,
        "size_bytes": size,
        "event": event,
    }))
}

/// Append a free-form note event to the custody chain (nothing is hashed).
pub fn note(dir: &Path, text: &str, actor: &str) -> Result<Value> {
    let manifest = dir.join("manifest.json");
    if !manifest.exists() {
        bail!(
            "{} is not a case folder; run `sablegrit evidence init` first",
            dir.display()
        );
    }
    let text = text.trim();
    if text.is_empty() {
        bail!("empty note");
    }
    append(
        dir,
        json!({
            "action": "note",
            "note": text,
            "actor": if actor.trim().is_empty() { "sablegrit" } else { actor.trim() },
        }),
    )
}

/// Recompute the chain and every referenced file hash.
pub fn verify(dir: &Path) -> Result<Value> {
    let chain = dir.join("chain.jsonl");
    if !chain.exists() {
        bail!("no chain.jsonl in {}", dir.display());
    }
    let text = fs::read_to_string(&chain)?;
    let mut prev = String::new();
    let mut entries = 0usize;
    let mut adds = 0usize;
    let mut issues: Vec<Value> = Vec::new();
    let mut case = Value::Null;

    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        if raw.trim().is_empty() {
            continue;
        }
        let mut v: Value = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(e) => {
                issues.push(json!({"line": line_no, "reason": format!("invalid JSON: {e}")}));
                continue;
            }
        };
        let stored = v
            .get("hash")
            .and_then(|h| h.as_str())
            .unwrap_or("")
            .to_string();
        let line_prev = v
            .get("prev")
            .and_then(|p| p.as_str())
            .unwrap_or("")
            .to_string();
        if line_prev != prev {
            issues.push(json!({
                "line": line_no,
                "reason": "chain break: prev does not match the previous line hash",
            }));
        }
        if let Some(obj) = v.as_object_mut() {
            obj.remove("hash");
        }
        let canon = serde_json::to_string(&v)?;
        let expect = hex::encode(Sha256::digest(format!("{prev}|{canon}").as_bytes()));
        if stored != expect {
            issues.push(json!({
                "line": line_no,
                "reason": "hash mismatch: this line was edited or inserted",
            }));
        }
        prev = stored;

        let action = v.get("action").and_then(|a| a.as_str()).unwrap_or("");
        if action == "init" {
            case = v.get("case").cloned().unwrap_or(Value::Null);
        }
        if action == "add" {
            adds += 1;
            let path = v.get("path").and_then(|p| p.as_str()).unwrap_or("");
            let sha = v.get("sha256").and_then(|s| s.as_str()).unwrap_or("");
            match fs::read(path) {
                Ok(bytes) => {
                    let got = hex::encode(Sha256::digest(&bytes));
                    if got != sha {
                        issues.push(json!({
                            "line": line_no,
                            "path": path,
                            "reason": "file changed: sha256 no longer matches the custody record",
                        }));
                    }
                }
                Err(_) => issues.push(json!({
                    "line": line_no,
                    "path": path,
                    "reason": "file missing",
                })),
            }
        }
        entries += 1;
    }

    Ok(json!({
        "dir": dir.display().to_string(),
        "case": case,
        "entries": entries,
        "files": adds,
        "head": prev,
        "ok": issues.is_empty(),
        "issues": issues,
    }))
}

/// Append one event, returns it with `prev`, `ts` and `hash` filled in.
fn append(dir: &Path, mut event: Value) -> Result<Value> {
    let chain = dir.join("chain.jsonl");
    let prev = head(&chain)?;
    {
        let obj = event
            .as_object_mut()
            .context("chain event must be an object")?;
        obj.insert("prev".into(), Value::String(prev.clone()));
        obj.insert("ts".into(), Value::String(now_iso8601()));
    }
    let canon = serde_json::to_string(&event)?;
    let hash = hex::encode(Sha256::digest(format!("{prev}|{canon}").as_bytes()));
    event
        .as_object_mut()
        .unwrap()
        .insert("hash".into(), Value::String(hash.clone()));
    let mut f = OpenOptions::new().create(true).append(true).open(&chain)?;
    writeln!(f, "{}", serde_json::to_string(&event)?)?;
    Ok(event)
}

fn head(chain: &PathBuf) -> Result<String> {
    if !chain.exists() {
        return Ok(String::new());
    }
    let text = fs::read_to_string(chain)?;
    for line in text.lines().rev() {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(line) {
            if let Some(h) = v.get("hash").and_then(|h| h.as_str()) {
                return Ok(h.to_string());
            }
        }
        break;
    }
    Ok(String::new())
}
