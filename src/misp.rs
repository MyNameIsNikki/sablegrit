//! MISP event export (MISP 2.4 JSON format, importable via `POST /events`).
//!
//! Attributes are derived from the identity clusters and the raw records, are
//! non-sharable by default (`distribution: "0"`, your organisation only) and
//! never carry `to_ids` — this is an intelligence dossier, not an IDS feed.

use anyhow::Result;
use serde_json::{json, Value};

use crate::report::{now_iso8601, uuid_like};
use crate::{resolve, verify};

/// Build one MISP Event for a selector. Deterministic UUID per selector so a
/// re-export updates the same event instead of creating duplicates.
pub fn event(store: &crate::store::Store, selector: &str) -> Result<Value> {
    let res = resolve::resolve(store, selector, 2)?;
    let v = verify::verify(store, selector)?;
    let basis = crate::consent::label(store.subject_get(selector)?.as_ref());
    let basis_tag = store
        .subject_get(selector)?
        .map(|s| s.basis)
        .unwrap_or_else(|| "unrecorded".to_string());

    let mut attrs: Vec<Value> = Vec::new();
    let mut seen: std::collections::BTreeSet<(String, String)> = std::collections::BTreeSet::new();
    let mut redacted: usize = 0;

    for c in &res.clusters {
        let comment = format!(
            "cluster {} · score {:.2} · {} · {} records / {} sources",
            c.key,
            c.score,
            c.confidence,
            c.records,
            c.sources.len()
        );
        for id in &c.identifiers {
            let (kind, value) = id.split_once(':').unwrap_or(("", id.as_str()));
            if value.is_empty() {
                continue;
            }
            if kind == "hash" {
                // Never export password material — not even as an attribute value.
                redacted += 1;
                continue;
            }
            let (a_type, category, note) = match kind {
                "email" => ("email", "Person", format!("email · {comment}")),
                "phone" => ("phone-number", "Person", format!("phone · {comment}")),
                "username" => ("text", "Person", format!("username: {value} · {comment}")),
                _ => ("text", "Other", format!("{kind} · {comment}")),
            };
            if seen.insert((a_type.to_string(), value.to_string())) {
                attrs.push(attribute(a_type, category, value, &note, selector));
            }
        }
    }

    // Network identifiers live on the records, not in the identity clusters.
    for r in &res.records {
        if let Some(ip) = r.ip.as_deref() {
            let value = ip.trim();
            if value.is_empty() {
                continue;
            }
            if seen.insert(("ip-src".to_string(), value.to_string())) {
                let note = format!(
                    "seen in {}:{}",
                    r.source.as_deref().unwrap_or("?"),
                    r.line_no
                );
                attrs.push(attribute("ip-src", "Network activity", value, &note, selector));
            }
        }
    }

    let date = now_iso8601();
    let day = date.get(..10).unwrap_or(&date).to_string();
    let event_uuid = uuid_like(&format!("misp:{selector}"));

    Ok(json!({
        "Event": {
            "uuid": event_uuid,
            "info": format!("Sablegrit dossier — {selector}"),
            "date": day,
            "distribution": "0",
            "threat_level_id": "4",
            "analysis": "2",
            "published": false,
            "Attribute": attrs,
            "Tag": [
                {"name": "sablegrit:osint"},
                {"name": "osint:person"},
                {"name": format!("sablegrit:basis={basis_tag}")},
            ],
            "Orgc": {"name": "sablegrit"},
            "Org": {"name": "sablegrit"},
        },
        "x_sablegrit": {
            "tool": "sablegrit",
            "generated": date,
            "selector": selector,
            "legal_basis": basis,
            "password_material_redacted": redacted,
            "records": res.records.len(),
            "clusters": res.clusters.len(),
            "confidence": v["confidence"],
            "distinct_sources": v["distinct_sources"],
            "note": "distribution 0 (org only), to_ids false: verify before sharing",
        }
    }))
}

fn attribute(a_type: &str, category: &str, value: &str, comment: &str, selector: &str) -> Value {
    json!({
        "uuid": uuid_like(&format!("attr:{selector}:{a_type}:{value}")),
        "type": a_type,
        "category": category,
        "to_ids": false,
        "value": value,
        "comment": comment,
        "distribution": "0",
        "deleted": false,
    })
}

/// Human summary of the export.
pub fn summary(ev: &Value) -> String {
    let attrs = ev["Event"]["Attribute"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0);
    let sel = ev["x_sablegrit"]["selector"].as_str().unwrap_or("?");
    let uuid = ev["Event"]["uuid"].as_str().unwrap_or("");
    format!(
        "[+] MISP event {uuid} · {attrs} attributes · selector {sel} · distribution 0"
    )
}
