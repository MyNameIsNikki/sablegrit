//! Self-audit: how exposed are *your own* identifiers.
//!
//! This module deliberately answers one question only — "where did my data
//! leak and what should I do about it". It works on the identifiers the
//! operator owns (or is authorised to audit), scores the exposure from the
//! local index, optionally corroborates with read-only public plugins, and
//! emits a remediation plan. No identifier aggregation for third parties.

use std::collections::BTreeMap;

use anyhow::Result;
use serde_json::{json, Value};

use crate::models::{self, Kind};
use crate::plugins;
use crate::report;
use crate::store::Store;

/// One audited identifier.
struct Finding {
    target: String,
    kind: &'static str,
    value: String,
    records: Vec<models::Record>,
    sources: BTreeMap<String, usize>,
    credentials: bool,
    plain: bool,
    identity: bool,
    network: bool,
}

/// Run the audit over a list of `email:`, `phone:`, `username:`, `hash:`
/// selectors — or bare values, which are sniffed by shape.
pub fn audit(store: &Store, targets: &[String], online: bool) -> Result<Value> {
    let mut findings = Vec::new();
    for raw in targets {
        let (kind, value) = split(raw);
        if value.trim().is_empty() {
            continue;
        }
        let records = match kind.column() {
            Some(col) => store.lookup(col, &value)?,
            None => store.search(&value, 2000)?,
        };
        findings.push(analyse(raw.clone(), kind, value, records));
    }

    let mut out = Vec::new();
    let mut total_records = 0usize;
    let mut max_score = 0i64;
    for f in &findings {
        total_records += f.records.len();
        let (score, band) = risk(f);
        max_score = max_score.max(score);
        let mut online_checks = Vec::new();
        if online {
            online_checks = corroborate(f);
        }
        out.push(json!({
            "target": f.target,
            "kind": f.kind,
            "value": f.value,
            "records": f.records.len(),
            "sources": f.sources.iter().map(|(s, n)| json!({"source": s, "records": n})).collect::<Vec<_>>(),
            "exposed": {
                "credentials": f.credentials,
                "plaintext_password": f.plain,
                "identity": f.identity,
                "network": f.network,
            },
            "risk": {"score": score, "band": band},
            "recommendations": recommend(f),
            "sample": f.records.iter().take(10).map(models::summarize).collect::<Vec<_>>(),
            "online": online_checks,
        }));
    }

    Ok(json!({
        "tool": "sablegrit",
        "mode": "self-audit",
        "generated": report::now_iso8601(),
        "targets": out,
        "summary": {
            "targets": findings.len(),
            "records_total": total_records,
            "max_score": max_score,
            "max_band": band_of(max_score),
            "note": "Аудит собственных идентификаторов. Совпадения в локальном индексе — это факт утечки, а не доказательство того, кто стоит за записью.",
        },
    }))
}

fn split(raw: &str) -> (Kind, String) {
    let trimmed = raw.trim();
    let (kind, value) = Kind::parse(trimmed);
    if kind != Kind::Unknown {
        return (kind, value.trim().to_string());
    }
    if value.contains('@') && value.contains('.') {
        (Kind::Email, value.to_lowercase())
    } else if value.chars().all(|c| c.is_ascii_digit() || c == '+' || c == '-' || c == ' ')
        && value.chars().filter(|c| c.is_ascii_digit()).count() >= 7
    {
        (
            Kind::Phone,
            value.chars().filter(|c| c.is_ascii_digit() || *c == '+').collect(),
        )
    } else {
        (Kind::Username, value.trim_start_matches('@').to_lowercase())
    }
}

fn analyse(target: String, kind: Kind, value: String, records: Vec<models::Record>) -> Finding {
    let mut sources = BTreeMap::new();
    let mut credentials = false;
    let mut plain = false;
    let mut identity = false;
    let mut network = false;
    for r in &records {
        let src = r.source.clone().unwrap_or_else(|| "unknown".to_string());
        *sources.entry(src).or_insert(0) += 1;
        if r.password_hash.is_some() {
            credentials = true;
        }
        if r.raw.contains("plain:") {
            plain = true;
        }
        if r.name.is_some() || r.address.is_some() {
            identity = true;
        }
        if r.ip.is_some() {
            network = true;
        }
    }
    Finding {
        target,
        kind: match kind {
            Kind::Email => "email",
            Kind::Phone => "phone",
            Kind::Username => "username",
            Kind::Hash => "hash",
            Kind::Unknown => "unknown",
        },
        value,
        records,
        sources,
        credentials,
        plain,
        identity,
        network,
    }
}

fn risk(f: &Finding) -> (i64, &'static str) {
    let mut score = (f.records.len().min(20) * 2) as i64;
    score += match f.sources.len() {
        0 => 0,
        1 => 5,
        2 => 15,
        3..=4 => 25,
        _ => 35,
    };
    if f.credentials {
        score += 20;
    }
    if f.plain {
        score += 10;
    }
    if f.identity {
        score += 10;
    }
    if f.network {
        score += 5;
    }
    let score = score.min(100);
    (score, band_of(score))
}

fn band_of(score: i64) -> &'static str {
    match score {
        ..25 => "низкая",
        25..50 => "умеренная",
        50..75 => "высокая",
        _ => "критическая",
    }
}

fn recommend(f: &Finding) -> Vec<String> {
    let mut out = Vec::new();
    if f.records.is_empty() {
        out.push(
            "Локальных совпадений нет — это не значит, что вас нет в сети: догрузите свои дампы или включите онлайн-проверки (`--online`)."
                .to_string(),
        );
        return out;
    }
    if f.plain {
        out.push(
            "В индексе есть пароль в открытом виде — считайте его скомпрометированным навсегда и меняйте везде, где он повторялся."
                .to_string(),
        );
    }
    if f.credentials {
        out.push(
            "Смените пароль на всех аккаунтах, привязанных к этому идентификатору, включите 2FA и проверьте haveibeenpwned.".to_string(),
        );
    }
    if f.identity {
        out.push(
            "В записях есть имя/адрес: сохраните доказательства (скриншот + URL + дата) и направьте требование об удалении источнику; при отказе — в Роскомнадзор / DPA."
                .to_string(),
        );
    }
    if f.network {
        out.push(
            "Светится IP — проверьте, не привязан ли он к вашему домашнему/рабочему подключению, и не публикуйте его в конфигах и тикетах."
                .to_string(),
        );
    }
    if f.sources.len() >= 2 {
        out.push(format!(
            "Данные разошлись по {} источникам — начинайте с самых крупных, остальные часто переиндексируют их же.",
            f.sources.len()
        ));
    }
    out.push(
        "Проверьте публичные профили (соцсети, форумы, объявления, WHOIS) на этот идентификатор и скройте лишнее."
            .to_string(),
    );
    out
}

fn corroborate(f: &Finding) -> Vec<Value> {
    let checks: Vec<(&str, &str)> = match f.kind {
        "email" => vec![("hibp", &f.value)],
        "username" => vec![("github", &f.value)],
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for (name, target) in checks {
        match plugins::run(name, target) {
            Ok(v) => {
                let ok = v["ok"].as_bool().unwrap_or(true);
                out.push(json!({"check": name, "ok": ok, "result": v}));
            }
            Err(e) => out.push(json!({"check": name, "ok": false, "error": e.to_string()})),
        }
    }
    out
}

/// Human-readable markdown version of an audit report.
pub fn markdown(v: &Value) -> String {
    let mut s = String::new();
    s.push_str("# Sablegrit — self-audit экспозиции\n\n");
    s.push_str(&format!(
        "Сгенерировано: {}\n\n",
        v["generated"].as_str().unwrap_or("-")
    ));
    let sum = &v["summary"];
    s.push_str(&format!(
        "Целей: {} · записей: {} · максимальный риск: {} ({})\n\n",
        sum["targets"], sum["records_total"], sum["max_score"], sum["max_band"]
    ));
    for t in v["targets"].as_array().into_iter().flatten() {
        s.push_str(&format!(
            "## {} — {}\n\n",
            t["target"].as_str().unwrap_or("-"),
            t["risk"]["band"].as_str().unwrap_or("-")
        ));
        s.push_str(&format!(
            "- записей: {} · источников: {} · score: {}/100\n",
            t["records"],
            t["sources"].as_array().map(|a| a.len()).unwrap_or(0),
            t["risk"]["score"]
        ));
        let e = &t["exposed"];
        s.push_str(&format!(
            "- пароли: {} · открытый пароль: {} · имя/адрес: {} · IP: {}\n",
            yes_no(e["credentials"].as_bool()),
            yes_no(e["plaintext_password"].as_bool()),
            yes_no(e["identity"].as_bool()),
            yes_no(e["network"].as_bool())
        ));
        if let Some(src) = t["sources"].as_array() {
            if !src.is_empty() {
                let list: Vec<String> = src
                    .iter()
                    .map(|x| {
                        format!(
                            "{} ({})",
                            x["source"].as_str().unwrap_or("-"),
                            x["records"]
                        )
                    })
                    .collect();
                s.push_str(&format!("- источники: {}\n", list.join(", ")));
            }
        }
        s.push_str("\n**Что делать**\n\n");
        for r in t["recommendations"].as_array().into_iter().flatten() {
            s.push_str(&format!("- {}\n", r.as_str().unwrap_or("-")));
        }
        s.push('\n');
    }
    s.push_str("---\n");
    s.push_str(v["summary"]["note"].as_str().unwrap_or(""));
    s.push('\n');
    s
}

fn yes_no(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "да",
        _ => "нет",
    }
}
