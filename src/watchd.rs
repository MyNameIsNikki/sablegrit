//! `watchd`: a tiny local scheduler loop that runs due web monitors, delivers
//! alerts to configured channels and drains the `web.db` job queue. No daemon
//! privileges or external scheduler: run it in a terminal, under systemd,
//! Windows Task Scheduler, or with `--once` from cron.

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::{json, Value};

use crate::store::Store;

#[derive(Debug, Clone)]
pub struct WatchdOpts {
    /// Seconds between ticks (min 5).
    pub interval_secs: u64,
    /// Process one tick and exit.
    pub once: bool,
    /// Stop after N ticks (0 = run forever unless --once).
    pub max_ticks: usize,
    /// Max queued jobs per tick (0 = all queued).
    pub jobs_max: usize,
    /// Skip running due web watches (jobs/delivery only).
    pub skip_watch: bool,
    /// Skip draining jobs.
    pub skip_jobs: bool,
    /// Force all watches regardless of due time.
    pub force: bool,
}

impl Default for WatchdOpts {
    fn default() -> Self {
        Self {
            interval_secs: 60,
            once: false,
            max_ticks: 0,
            jobs_max: 0,
            skip_watch: false,
            skip_jobs: false,
            force: false,
        }
    }
}

/// Run one scheduler tick: due watches (and delivery), then queued jobs.
pub fn tick(store: &mut Store, web_db: &Path, opts: &WatchdOpts) -> Value {
    let started = Instant::now();
    let mut out = json!({"ts": crate::report::now_iso8601()});
    if !opts.skip_watch {
        match crate::webwatch::run(web_db, None, opts.force) {
            Ok(v) => {
                out["watch"] = json!({
                    "checked": v["checked"],
                    "alerts_created": v["alerts_created"],
                    "errors": v["errors"].as_array().map(|a| a.len()).unwrap_or(0),
                    "delivery": v["delivery"],
                });
            }
            Err(e) => out["watch"] = json!({"error": format!("{e:#}")}),
        }
    }
    if !opts.skip_jobs {
        match crate::jobs::run_queue(store, web_db, opts.jobs_max) {
            Ok(v) => {
                out["jobs"] = json!({
                    "processed": v["processed"], "ok": v["ok"], "failed": v["failed"],
                });
            }
            Err(e) => out["jobs"] = json!({"error": format!("{e:#}")}),
        }
    }
    out["elapsed_ms"] = json!(started.elapsed().as_millis() as u64);
    out
}

/// Scheduler loop. With `once` or a positive `max_ticks`, exits after the
/// requested number of ticks; otherwise loops until the process is stopped.
pub fn daemon(store: &mut Store, web_db: &Path, opts: &WatchdOpts) -> Result<Value> {
    let started = Instant::now();
    let interval = opts.interval_secs.max(5);
    let ticks_target = if opts.once {
        1
    } else if opts.max_ticks > 0 {
        opts.max_ticks
    } else {
        usize::MAX
    };
    let mut results: Vec<Value> = Vec::new();
    let mut done = 0usize;
    let mut total_alerts = 0usize;
    let mut total_sent = 0usize;
    let mut total_jobs = 0usize;
    while done < ticks_target {
        let t = tick(store, web_db, opts);
        total_alerts += t["watch"]["alerts_created"].as_u64().unwrap_or(0) as usize;
        total_sent += t["watch"]["delivery"]["sent"].as_u64().unwrap_or(0) as usize;
        total_jobs += t["jobs"]["processed"].as_u64().unwrap_or(0) as usize;
        eprintln!(
            "[watchd] tick {} · alerts +{} · delivered {} · jobs {} · {} ms",
            done + 1,
            t["watch"]["alerts_created"].as_u64().unwrap_or(0),
            t["watch"]["delivery"]["sent"].as_u64().unwrap_or(0),
            t["jobs"]["processed"].as_u64().unwrap_or(0),
            t["elapsed_ms"].as_u64().unwrap_or(0),
        );
        results.push(t);
        done += 1;
        if done < ticks_target {
            std::thread::sleep(Duration::from_secs(interval));
        }
    }
    Ok(json!({
        "db": web_db.display().to_string(),
        "ticks": done,
        "alerts_created": total_alerts,
        "alerts_delivered": total_sent,
        "jobs_processed": total_jobs,
        "elapsed_ms": started.elapsed().as_millis() as u64,
        "channels": crate::notify::channels(),
        "history": if results.len() <= 50 { results } else { results.split_off(results.len() - 50) },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_tick_runs_clean_on_empty_db() {
        let tag = format!("sablegrit-watchd-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
        let main = std::env::temp_dir().join(format!("{tag}-main.db"));
        let web = std::env::temp_dir().join(format!("{tag}-web.db"));
        let _ = std::fs::remove_file(&main);
        let _ = std::fs::remove_file(&web);
        let mut store = Store::open(&main).unwrap();
        let opts = WatchdOpts { once: true, ..Default::default() };
        let v = daemon(&mut store, &web, &opts).unwrap();
        assert_eq!(v["ticks"], 1);
        assert_eq!(v["jobs_processed"], 0);
        assert_eq!(v["alerts_created"], 0);
        let _ = std::fs::remove_file(&main);
        let _ = std::fs::remove_file(&web);
    }
}
