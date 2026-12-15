//! Legal-basis layer.
//!
//! Sablegrit only assembles dossiers about people for a recorded, reviewable
//! reason: the subject's consent, a self-audit, a contract, a legal obligation,
//! or documented public interest. The basis lives next to the data so every
//! export can carry it. `--strict` turns the record into a hard gate.

use anyhow::{bail, Result};
use serde_json::{json, Value};

use crate::report::now_iso8601;
use crate::store::{Store, Subject};

pub const BASES: [&str; 6] = [
    "self",
    "consent",
    "contract",
    "legal_obligation",
    "public_interest",
    "test",
];

pub fn valid(basis: &str) -> bool {
    BASES.contains(&basis)
}

/// Record a basis. Rejects unknown values so typos do not silently pass.
pub fn set(
    store: &Store,
    entity: &str,
    basis: &str,
    note: Option<&str>,
    expires: Option<&str>,
) -> Result<()> {
    if !valid(basis) {
        bail!(
            "unknown basis `{basis}`; use one of: {}",
            BASES.join(", ")
        );
    }
    if expires.iter().any(|d| d.len() != 10) {
        bail!("--expires must be an ISO date like 2027-01-31");
    }
    store.subject_set(entity, basis, note, expires, &now_iso8601())
}

/// Fetch the basis; with `strict`, refuse when it is missing or expired.
pub fn require(store: &Store, entity: &str, strict: bool) -> Result<Option<Subject>> {
    let found = store.subject_get(entity)?;
    if strict {
        match &found {
            None => bail!(
                "no legal basis recorded for `{entity}`.\n\
                 Record one first: sablegrit subject set {entity} --basis consent --note \"...\"\n\
                 Or drop --strict for an unsealed working copy."
            ),
            Some(s) if s.expired(&today()) => bail!(
                "legal basis for `{entity}` expired on {} ({}); renew it or drop --strict",
                s.expires.clone().unwrap_or_default(),
                s.basis
            ),
            _ => {}
        }
    }
    Ok(found)
}

/// One-line human label used by CLI and dossiers.
pub fn label(s: Option<&Subject>) -> String {
    match s {
        None => "НЕ ЗАФИКСИРОВАНО".to_string(),
        Some(s) => {
            let mut out = s.basis.clone();
            if let Some(n) = &s.note {
                if !n.is_empty() {
                    out.push_str(" · ");
                    out.push_str(n);
                }
            }
            if let Some(e) = &s.expires {
                out.push_str(" · до ");
                out.push_str(e);
                if s.expired(&today()) {
                    out.push_str(" (истёк)");
                }
            }
            out
        }
    }
}

pub fn status(store: &Store, entity: &str) -> Result<Value> {
    let s = store.subject_get(entity)?;
    Ok(match s {
        None => json!({
            "entity": entity,
            "recorded": false,
            "label": label(None),
            "allowed_bases": BASES,
        }),
        Some(s) => json!({
            "entity": s.entity,
            "recorded": true,
            "basis": s.basis,
            "note": s.note,
            "created": s.created,
            "expires": s.expires,
            "expired": s.expired(&today()),
            "label": label(Some(&s)),
            "allowed_bases": BASES,
        }),
    })
}

pub fn list_json(store: &Store) -> Result<Value> {
    let rows: Vec<Value> = store
        .subject_list()?
        .iter()
        .map(|s| {
            json!({
                "entity": s.entity,
                "basis": s.basis,
                "note": s.note,
                "created": s.created,
                "expires": s.expires,
                "expired": s.expired(&today()),
            })
        })
        .collect();
    let count = rows.len();
    Ok(json!({"subjects": rows, "count": count, "allowed_bases": BASES}))
}

fn today() -> String {
    now_iso8601().chars().take(10).collect()
}
