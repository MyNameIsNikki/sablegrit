//! Alert delivery: push unacknowledged web-watch alerts to configured channels.
//!
//! Channels are opt-in via environment variables (nothing leaves the machine
//! unless the analyst configures a channel):
//!   SABLEGRIT_WEBHOOK_URL         generic JSON POST endpoint
//!   SABLEGRIT_TG_BOT_TOKEN        Telegram bot token
//!   SABLEGRIT_TG_CHAT_ID          Telegram chat id
//!   SABLEGRIT_ALERT_EXEC          local command; alert JSON is passed in
//!                                 $SABLEGRIT_ALERT and via stdin
//!
//! Delivery state lives in `web.db` (`web_deliveries`), so repeated runs only
//! retry what failed (up to 5 attempts).

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS web_deliveries (
            alert_id INTEGER NOT NULL,
            channel TEXT NOT NULL,
            status TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            last_error TEXT,
            updated_ts INTEGER NOT NULL,
            PRIMARY KEY (alert_id, channel)
        );",
    )?;
    Ok(())
}

fn open_db(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    init_schema(&conn)?;
    Ok(conn)
}

/// Configured delivery channels (names only, never secrets).
pub fn channels() -> Vec<&'static str> {
    let mut out = Vec::new();
    if env("SABLEGRIT_WEBHOOK_URL").is_some() {
        out.push("webhook");
    }
    if env("SABLEGRIT_TG_BOT_TOKEN").is_some() && env("SABLEGRIT_TG_CHAT_ID").is_some() {
        out.push("telegram");
    }
    if env("SABLEGRIT_ALERT_EXEC").is_some() {
        out.push("exec");
    }
    out
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn format_text(a: &Value) -> String {
    let sel = a["selector"].as_str().unwrap_or("?");
    let kind = a["kind"].as_str().unwrap_or("alert");
    let sev = a["severity"].as_str().unwrap_or("info");
    let tier = a["tier"].as_str().unwrap_or("T?");
    let prev = a["prev_tier"].as_str().filter(|s| !s.is_empty());
    let url = a["url"].as_str().unwrap_or("");
    let title = a["title"].as_str().unwrap_or("");
    let tier_s = match prev {
        Some(p) => format!("{p}→{tier}"),
        None => tier.to_string(),
    };
    format!(
        "[{sev}] {kind} {tier_s} · {sel}\n{title}\n{url}\nid={} ts={}",
        a["id"], a["ts"]
    )
}

fn send_webhook(url: &str, alert: &Value) -> Result<()> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(12))
        .build()?;
    let body = serde_json::to_string(&json!({
        "source": "sablegrit",
        "type": "webwatch_alert",
        "selector": alert["selector"],
        "kind": alert["kind"],
        "severity": alert["severity"],
        "tier": alert["tier"],
        "prev_tier": alert["prev_tier"],
        "title": alert["title"],
        "url": alert["url"],
        "engines": alert["engines"],
        "text": format_text(alert),
        "alert": alert,
    }))?;
    let resp = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::USER_AGENT, "Sablegrit/0.8 alert-webhook")
        .body(body)
        .send()?;
    if !resp.status().is_success() {
        return Err(anyhow!("webhook HTTP {}", resp.status()));
    }
    Ok(())
}

fn send_telegram(token: &str, chat_id: &str, alert: &Value) -> Result<()> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(12))
        .build()?;
    let mut text = format_text(alert);
    if text.chars().count() > 3500 {
        text = text.chars().take(3500).collect::<String>() + "…";
    }
    let body = serde_json::to_string(&json!({
        "chat_id": chat_id,
        "text": text,
        "disable_web_page_preview": true,
    }))?;
    let url = format!("https://api.telegram.org/bot{token}/sendMessage");
    let resp = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()?;
    if !resp.status().is_success() {
        return Err(anyhow!("telegram HTTP {}", resp.status()));
    }
    Ok(())
}

fn send_exec(cmd: &str, alert: &Value) -> Result<()> {
    let payload = serde_json::to_string(alert)?;
    #[cfg(windows)]
    let mut c = {
        use std::os::windows::process::CommandExt;
        let mut c = Command::new("cmd");
        c.raw_arg("/C").raw_arg(cmd);
        c
    };
    #[cfg(not(windows))]
    let mut c = {
        let mut c = Command::new("sh");
        c.args(["-c", cmd]);
        c
    };
    let mut child = c
        .env("SABLEGRIT_ALERT", &payload)
        .env("SABLEGRIT_ALERT_SELECTOR", alert["selector"].as_str().unwrap_or(""))
        .env("SABLEGRIT_ALERT_URL", alert["url"].as_str().unwrap_or(""))
        .env("SABLEGRIT_ALERT_KIND", alert["kind"].as_str().unwrap_or(""))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload.as_bytes());
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!("exec exited {}: {}", out.status, err.chars().take(200).collect::<String>()));
    }
    Ok(())
}

/// Deliver unacknowledged alerts that have not been sent on every configured
/// channel. Failed sends stay queued and are retried up to 5 attempts
/// (`retry=true` re-arms failed alerts immediately).
/// Send one custom alert payload through every configured channel (used for
/// periodic digests). Nothing is sent when no channel is configured.
pub fn send_alert(alert: &Value) -> Result<Value> {
    let channels = channels();
    let mut results = Vec::new();
    let mut sent = 0usize;
    let mut failed = 0usize;
    for ch in &channels {
        let res = match *ch {
            "webhook" => send_webhook(&env("SABLEGRIT_WEBHOOK_URL").unwrap(), alert),
            "telegram" => send_telegram(
                &env("SABLEGRIT_TG_BOT_TOKEN").unwrap(),
                &env("SABLEGRIT_TG_CHAT_ID").unwrap(),
                alert,
            ),
            "exec" => send_exec(&env("SABLEGRIT_ALERT_EXEC").unwrap(), alert),
            other => Err(anyhow::anyhow!("unknown channel {other}")),
        };
        match res {
            Ok(()) => {
                sent += 1;
                results.push(json!({"channel": ch, "ok": true}));
            }
            Err(e) => {
                failed += 1;
                results.push(json!({"channel": ch, "ok": false, "error": format!("{e:#}")}));
            }
        }
    }
    Ok(json!({
        "configured": channels,
        "sent": sent,
        "failed": failed,
        "results": results,
        "note": if channels.is_empty() { "no delivery channels configured" } else { "custom alert sent" },
    }))
}

/// Build the periodic digest and deliver it through configured channels.
pub fn send_digest(web_db: &Path, hours: u32, limit: usize) -> Result<Value> {
    let d = crate::story::digest(web_db, hours, limit)?;
    let md = crate::story::digest_md(&d);
    let c = &d["counts"];
    let alert = json!({
        "selector": "digest",
        "kind": "digest",
        "severity": if c["high"].as_u64().unwrap_or(0) > 0 { "high" } else { "info" },
        "title": format!("Sablegrit digest {}h: {} alerts, {} diffs, {} cases", d["hours"], c["alerts"], c["diffs"], c["cases"]),
        "url": "",
        "tier": "",
        "markdown": md,
        "digest": d,
    });
    let delivery = send_alert(&alert)?;
    Ok(json!({"digest": d, "markdown": md, "delivery": delivery}))
}

pub fn deliver_pending(web_db: &Path, limit: usize, retry: bool) -> Result<Value> {
    let channels = channels();
    if channels.is_empty() {
        return Ok(json!({
            "configured": [], "checked": 0, "sent": 0, "failed": 0,
            "pending": 0, "note": "no delivery channels configured"
        }));
    }
    if !web_db.exists() {
        return Ok(json!({
            "configured": channels, "checked": 0, "sent": 0, "failed": 0,
            "pending": 0, "note": "web.db does not exist yet"
        }));
    }
    let conn = open_db(web_db)?;
    let has_alerts: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='web_watch_alerts'",
            [],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if !has_alerts {
        return Ok(json!({
            "configured": channels, "checked": 0, "sent": 0, "failed": 0,
            "pending": 0, "note": "no alerts table"
        }));
    }
    let mut stmt = conn.prepare(
        "SELECT a.id, a.watch_id, a.ts, a.kind, a.severity, a.url, a.title, a.tier,
                a.prev_tier, a.engines, a.ack, w.selector
         FROM web_watch_alerts a
         LEFT JOIN web_watches w ON w.id = a.watch_id
         WHERE a.ack = 0
         ORDER BY a.id DESC LIMIT ?1",
    )?;
    let alerts: Vec<Value> = stmt
        .query_map(params![limit.clamp(1, 500) as i64], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "watch_id": r.get::<_, i64>(1)?,
                "ts": r.get::<_, Option<String>>(2)?,
                "kind": r.get::<_, Option<String>>(3)?,
                "severity": r.get::<_, Option<String>>(4)?,
                "url": r.get::<_, Option<String>>(5)?,
                "title": r.get::<_, Option<String>>(6)?,
                "tier": r.get::<_, Option<String>>(7)?,
                "prev_tier": r.get::<_, Option<String>>(8)?,
                "engines": r.get::<_, Option<String>>(9)?,
                "ack": r.get::<_, i64>(10)? != 0,
                "selector": r.get::<_, Option<String>>(11)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let now = unix_now();
    let mut sent = 0usize;
    let mut failed = 0usize;
    let mut checked = 0usize;
    let mut results: Vec<Value> = Vec::new();
    for a in &alerts {
        let aid = a["id"].as_i64().unwrap_or(0);
        for ch in &channels {
            let prev: Option<(String, i64)> = conn
                .query_row(
                    "SELECT status, attempts FROM web_deliveries WHERE alert_id = ?1 AND channel = ?2",
                    params![aid, ch],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let (status, attempts) = prev.clone().unwrap_or(("pending".into(), 0));
            if status == "sent" {
                continue;
            }
            if attempts >= 5 && !retry {
                continue;
            }
            checked += 1;
            let res = match *ch {
                "webhook" => send_webhook(&env("SABLEGRIT_WEBHOOK_URL").unwrap(), a),
                "telegram" => send_telegram(
                    &env("SABLEGRIT_TG_BOT_TOKEN").unwrap(),
                    &env("SABLEGRIT_TG_CHAT_ID").unwrap(),
                    a,
                ),
                "exec" => send_exec(&env("SABLEGRIT_ALERT_EXEC").unwrap(), a),
                other => Err(anyhow!("unknown channel {other}")),
            };
            let attempts = attempts + 1;
            match res {
                Ok(()) => {
                    sent += 1;
                    conn.execute(
                        "INSERT INTO web_deliveries (alert_id, channel, status, attempts, last_error, updated_ts)
                         VALUES (?1, ?2, 'sent', ?3, NULL, ?4)
                         ON CONFLICT(alert_id, channel) DO UPDATE SET status='sent', attempts=excluded.attempts, last_error=NULL, updated_ts=excluded.updated_ts",
                        params![aid, ch, attempts, now],
                    )?;
                    results.push(json!({"alert_id": aid, "channel": ch, "ok": true}));
                }
                Err(e) => {
                    failed += 1;
                    let err = format!("{e:#}");
                    conn.execute(
                        "INSERT INTO web_deliveries (alert_id, channel, status, attempts, last_error, updated_ts)
                         VALUES (?1, ?2, 'failed', ?3, ?4, ?5)
                         ON CONFLICT(alert_id, channel) DO UPDATE SET status='failed', attempts=excluded.attempts, last_error=excluded.last_error, updated_ts=excluded.updated_ts",
                        params![aid, ch, attempts, err, now],
                    )?;
                    results.push(json!({"alert_id": aid, "channel": ch, "ok": false, "error": err}));
                }
            }
        }
    }
    let pending: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM web_watch_alerts a WHERE a.ack = 0 AND NOT EXISTS (
                SELECT 1 FROM web_deliveries d
                WHERE d.alert_id = a.id AND d.channel = ?1 AND d.status = 'sent'
             )",
            params![channels[0]],
            |r| r.get(0),
        )
        .unwrap_or(0);
    Ok(json!({
        "configured": channels,
        "checked": checked,
        "sent": sent,
        "failed": failed,
        "pending": pending,
        "results": results,
    }))
}

/// Delivery ledger for a specific alert or the recent ones.
pub fn status(web_db: &Path, limit: usize) -> Result<Value> {
    let channels = channels();
    if !web_db.exists() {
        return Ok(json!({"configured": channels, "deliveries": [], "count": 0}));
    }
    let conn = open_db(web_db)?;
    let mut stmt = conn.prepare(
        "SELECT d.alert_id, d.channel, d.status, d.attempts, d.last_error, d.updated_ts
         FROM web_deliveries d ORDER BY d.updated_ts DESC LIMIT ?1",
    )?;
    let rows: Vec<Value> = stmt
        .query_map(params![limit.clamp(1, 500) as i64], |r| {
            Ok(json!({
                "alert_id": r.get::<_, i64>(0)?,
                "channel": r.get::<_, String>(1)?,
                "status": r.get::<_, String>(2)?,
                "attempts": r.get::<_, i64>(3)?,
                "last_error": r.get::<_, Option<String>>(4)?,
                "updated_ts": r.get::<_, i64>(5)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({"configured": channels, "deliveries": rows, "count": rows.len()}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_and_schema_smoke() {
        let a = json!({
            "id": 7, "watch_id": 1, "ts": "2026-01-01T00:00:00Z", "kind": "tier_up",
            "severity": "high", "tier": "T1", "prev_tier": "T2", "selector": "username:neo",
            "title": "Neo profile", "url": "https://example.com/neo"
        });
        let txt = format_text(&a);
        assert!(txt.contains("tier_up"), "kind");
        assert!(txt.contains("T2→T1"), "tier change");
        assert!(txt.contains("https://example.com/neo"));
        let p = std::env::temp_dir().join(format!("sablegrit-notify-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let c = open_db(&p).unwrap();
        assert!(channels().len() <= 3);
        let has: i64 = c
            .query_row("SELECT COUNT(*) FROM sqlite_master WHERE name='web_deliveries'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(has, 1);
        let _ = std::fs::remove_file(&p);
    }
}
