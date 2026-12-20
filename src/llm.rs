//! Strictly opt-in local LLM layer. Nothing is sent anywhere by Sablegrit:
//! when `SABLEGRIT_LLM_CMD` is set, the command runs locally with the prompt on
//! stdin and returns stdout as the narrative. Without the variable the feature
//! stays disabled.
//!
//! Example: `SABLEGRIT_LLM_CMD="ollama run llama3"`.

use crate::report;
use crate::store::Store;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::time::{Duration, Instant};

pub fn command() -> Option<String> {
    std::env::var("SABLEGRIT_LLM_CMD")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn available() -> bool {
    command().is_some()
}

fn shell_command(cmd: &str) -> Command {
    #[cfg(windows)]
    {
        let mut c = Command::new("cmd");
        c.raw_arg(format!("/C {cmd}"));
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = Command::new("sh");
        c.arg("-c").arg(cmd);
        c
    }
}

/// Run the configured local command with `prompt` on stdin. Hard-capped by
/// `SABLEGRIT_LLM_TIMEOUT` seconds (default 120).
pub fn complete(prompt: &str) -> Result<String> {
    let cmd = command().context("SABLEGRIT_LLM_CMD is not configured (local LLM layer disabled)")?;
    let timeout = std::env::var("SABLEGRIT_LLM_TIMEOUT")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(120)
        .clamp(1, 900);
    let mut child = shell_command(&cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to start local LLM command `{cmd}`"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(prompt.as_bytes());
    }
    let started = Instant::now();
    loop {
        match child.try_wait()? {
            Some(_) => break,
            None => {
                if started.elapsed() > Duration::from_secs(timeout) {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("local LLM command timed out after {timeout}s");
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    let mut out = String::new();
    let mut err = String::new();
    if let Some(mut so) = child.stdout.take() {
        let mut buf = Vec::new();
        so.read_to_end(&mut buf)?;
        out = String::from_utf8_lossy(&buf).to_string();
    }
    if let Some(mut se) = child.stderr.take() {
        let mut buf = Vec::new();
        se.read_to_end(&mut buf)?;
        err = String::from_utf8_lossy(&buf).to_string();
    }
    let status = child.wait()?;
    if !status.success() {
        bail!("local LLM command failed ({}): {}", status, err.chars().take(400).collect::<String>());
    }
    let text = out.trim().to_string();
    if text.is_empty() {
        bail!("local LLM command returned empty output");
    }
    Ok(text)
}

fn evidence_pack(store: &Store, web_db: &Path, selector: &str, max_chars: usize) -> Result<String> {
    let md = report::dossier_with(store, selector, Some(web_db))?;
    Ok(md.chars().take(max_chars).collect())
}

fn build_prompt(selector: &str, pack: &str) -> String {
    format!(
        "Ты — OSINT-аналитик. Ниже локальное досье по селектору `{selector}`. \
Составь связную аналитическую сводку на русском: ключевые идентификаторы, совпадения, \
конфликты и пробелы. Ссылайся на источники из досье в квадратных скобках. \
Не выдумывай факты, которых нет в тексте; если данных мало — так и скажи.\n\n\
--- ДОСЬЕ ---\n{pack}\n--- КОНЕЦ ДОСЬЕ ---\n"
    )
}

/// Generate a narrative summary of a dossier using the local LLM command.
/// The evidence pack is built locally and never leaves the machine via Sablegrit.
pub fn narrative(store: &Store, web_db: &Path, selector: &str, max_chars: usize) -> Result<Value> {
    if !available() {
        bail!("local LLM layer disabled: set SABLEGRIT_LLM_CMD to a local command (e.g. `ollama run llama3`)");
    }
    let sel = selector.trim();
    if sel.is_empty() {
        bail!("selector is required");
    }
    let cap = max_chars.clamp(1000, 60_000);
    let pack = evidence_pack(store, web_db, sel, cap)?;
    let prompt = build_prompt(sel, &pack);
    let started = Instant::now();
    let text = complete(&prompt)?;
    Ok(json!({
        "selector": sel,
        "engine": "local-env-command",
        "sent_anywhere": false,
        "evidence_chars": pack.chars().count(),
        "narrative": text,
        "elapsed_ms": started.elapsed().as_millis() as u64,
        "note": "generated locally via SABLEGRIT_LLM_CMD; verify every claim against the dossier",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Record;

    #[test]
    fn local_llm_command_roundtrip() {
        let old = std::env::var("SABLEGRIT_LLM_CMD").ok();
        let stub = if cfg!(windows) { "cmd /C echo stub narrative" } else { "echo stub narrative" };
        std::env::set_var("SABLEGRIT_LLM_CMD", stub);
        let out = complete("hello").unwrap();
        assert!(out.contains("stub narrative"), "out={out}");
        std::env::set_var("SABLEGRIT_LLM_CMD", if cfg!(windows) { "cmd /C exit 3" } else { "exit 3" });
        assert!(complete("x").is_err());

        let dir = std::env::temp_dir().join(format!("sablegrit-llm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let web_db = dir.join("web.db");
        let store = {
            let mut s = Store::open(&dir.join("local.db")).unwrap();
            let rec = Record {
                email: Some("neo@example.com".into()),
                username: Some("neo".into()),
                name: Some("Neo".into()),
                source: Some("demo".into()),
                raw: "neo@example.com,neo,Neo".into(),
                ..Default::default()
            };
            s.insert_many(vec![rec].into_iter()).unwrap();
            s
        };
        std::env::set_var("SABLEGRIT_LLM_CMD", stub);
        let n = narrative(&store, &web_db, "username:neo", 4000).unwrap();
        assert_eq!(n["engine"], "local-env-command");
        assert!(n["narrative"].as_str().unwrap().contains("stub"));
        match old {
            Some(v) => std::env::set_var("SABLEGRIT_LLM_CMD", v),
            None => std::env::remove_var("SABLEGRIT_LLM_CMD"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
