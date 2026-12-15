//! Terminal dashboard: live stats, watchlist, alerts and local search.
//!
//! This is a thin local view over the same tables the web console uses. It
//! never touches the network: `r` re-runs the local watchlist check, `/` only
//! searches the index on disk.

use anyhow::{Context, Result};
use crossterm::cursor;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph};
use ratatui::{Frame, Terminal};
use serde_json::{json, Value};
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::models::summarize;
use crate::store::Store;
use crate::watch;

const BG: Color = Color::Rgb(7, 10, 7);
const PH: Color = Color::Rgb(51, 255, 102);
const DIM: Color = Color::Rgb(93, 154, 108);
const AMBER: Color = Color::Rgb(255, 176, 0);
const RED: Color = Color::Rgb(255, 59, 59);
const INK: Color = Color::Rgb(214, 255, 217);

struct Data {
    records: i64,
    sources: usize,
    fts: bool,
    watch: Vec<Value>,
    alerts: Vec<Value>,
    unread: i64,
}

struct Ui {
    selected: usize,
    rsel: usize,
    input: Option<String>,
    query: String,
    results: Vec<Value>,
    log: String,
}

fn load(store: &Store) -> Data {
    let w = watch::list(store).unwrap_or(Value::Null);
    let a = watch::alerts(store, false).unwrap_or(Value::Null);
    Data {
        records: store.total().unwrap_or(0),
        sources: store.sources().map(|s| s.len()).unwrap_or(0),
        fts: store.has_fts(),
        watch: w["watch"].as_array().cloned().unwrap_or_default(),
        alerts: a["alerts"].as_array().cloned().unwrap_or_default(),
        unread: a["unread"].as_u64().unwrap_or(0) as i64,
    }
}

fn search(store: &Store, query: &str) -> Vec<Value> {
    store
        .search(query, 40)
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            json!({
                "source": r.source,
                "line_no": r.line_no,
                "summary": summarize(&r),
                "raw": r.raw.chars().take(160).collect::<String>(),
            })
        })
        .collect()
}

fn watch_line(v: &Value) -> String {
    let selector = v["selector"].as_str().unwrap_or("?");
    let records = v["last_records"].as_i64().unwrap_or(-1);
    let unread = v["unread"].as_i64().unwrap_or(0);
    let recs = if records < 0 {
        "—".to_string()
    } else {
        format!("{records} rec")
    };
    if unread > 0 {
        format!("{selector:<28} {recs:>8}  !{unread}")
    } else {
        format!("{selector:<28} {recs:>8}")
    }
}

fn alert_line(v: &Value) -> (String, Color) {
    let severity = v["severity"].as_str().unwrap_or("info");
    let color = match severity {
        "high" => RED,
        "warn" => AMBER,
        _ => PH,
    };
    let created = v["created"].as_str().unwrap_or("");
    let stamp = created.get(11..16).unwrap_or(created);
    let selector = v["selector"].as_str().unwrap_or("?");
    let message = v["message"].as_str().unwrap_or("");
    (format!("{stamp} {selector} · {message}"), color)
}

fn result_line(v: &Value) -> String {
    format!(
        "{:<12}:{:<5} {}",
        v["source"].as_str().unwrap_or("?"),
        v["line_no"],
        v["summary"].as_str().unwrap_or("")
    )
}

fn draw(f: &mut Frame, data: &Data, ui: &mut Ui, db: &Path) {
    let area = f.area();
    f.render_widget(Block::default().style(Style::default().bg(BG)), area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(3),
        ])
        .split(area);

    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " SABLEGRIT ",
            Style::default().fg(BG).bg(PH).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                " {} records · {} sources · FTS5 {} · db {}",
                data.records,
                data.sources,
                if data.fts { "on" } else { "off" },
                db.display()
            ),
            Style::default().fg(DIM),
        ),
        Span::styled(
            format!("  alerts {}", data.unread),
            Style::default().fg(if data.unread > 0 { AMBER } else { DIM }),
        ),
    ]))
    .style(Style::default().bg(BG))
    .block(
        Block::default()
            .borders(Borders::BOTTOM)
            .border_style(Style::default().fg(Color::Rgb(29, 92, 51))),
    );
    f.render_widget(header, rows[0]);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(38), Constraint::Percentage(62)])
        .split(rows[1]);

    let watch_items: Vec<ListItem> = data
        .watch
        .iter()
        .map(|v| ListItem::new(watch_line(v)).style(Style::default().fg(INK)))
        .collect();
    let mut state = ListState::default();
    if !watch_items.is_empty() {
        state.select(Some(ui.selected.min(watch_items.len() - 1)));
    }
    f.render_stateful_widget(
        List::new(watch_items)
            .block(
                Block::default()
                    .title(Span::styled(" WATCHLIST ", Style::default().fg(PH)))
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Rgb(29, 92, 51))),
            )
            .style(Style::default().bg(BG))
            .highlight_style(Style::default().fg(BG).bg(PH)),
        cols[0],
        &mut state,
    );

    if ui.results.is_empty() {
        let alert_items: Vec<ListItem> = if data.alerts.is_empty() {
            vec![ListItem::new(Line::from(Span::styled(
                "тихо. watch run покажет изменения · / поиск по индексу",
                Style::default().fg(DIM),
            )))]
        } else {
            data.alerts
                .iter()
                .map(|v| {
                    let (line, color) = alert_line(v);
                    ListItem::new(line).style(Style::default().fg(color))
                })
                .collect()
        };
        f.render_widget(
            List::new(alert_items)
                .block(
                    Block::default()
                        .title(Span::styled(
                            format!(" ALERTS ({}) ", data.unread),
                            Style::default().fg(AMBER),
                        ))
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(Color::Rgb(29, 92, 51))),
                )
                .style(Style::default().bg(BG)),
            cols[1],
        );
    } else {
        let items: Vec<ListItem> = ui
            .results
            .iter()
            .map(|v| ListItem::new(result_line(v)).style(Style::default().fg(INK)))
            .collect();
        let mut rstate = ListState::default();
        rstate.select(Some(ui.rsel.min(items.len() - 1)));
        f.render_stateful_widget(
            List::new(items)
                .block(
                    Block::default()
                        .title(Span::styled(
                            format!(" SEARCH · {} ({}) ", ui.query, ui.results.len()),
                            Style::default().fg(PH),
                        ))
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(Color::Rgb(29, 92, 51))),
                )
                .style(Style::default().bg(BG))
                .highlight_style(Style::default().fg(BG).bg(PH)),
            cols[1],
            &mut rstate,
        );
    }

    let hint = match &ui.input {
        Some(buf) => format!(" /{buf}█"),
        None => " q quit · r run watch · a ack · / search · ↑↓ select · network: off".to_string(),
    };
    let footer = Paragraph::new(vec![
        Line::from(Span::styled(hint, Style::default().fg(PH))),
        Line::from(Span::styled(format!(" {}", ui.log), Style::default().fg(DIM))),
    ])
    .style(Style::default().bg(BG))
    .block(
        Block::default()
            .borders(Borders::TOP)
            .border_style(Style::default().fg(Color::Rgb(29, 92, 51))),
    );
    f.render_widget(footer, rows[2]);
}

fn event_loop(
    term: &mut Terminal<CrosstermBackend<io::Stdout>>,
    store: &mut Store,
    db: &Path,
) -> Result<()> {
    let mut ui = Ui {
        selected: 0,
        rsel: 0,
        input: None,
        query: String::new(),
        results: Vec::new(),
        log: "готов".to_string(),
    };
    let mut data = load(store);
    let mut last_refresh = Instant::now();

    loop {
        term.draw(|f| draw(f, &data, &mut ui, db))?;
        if event::poll(Duration::from_millis(250))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }

                // Search prompt owns the keyboard while it is open.
                if ui.input.is_some() {
                    let mut submit: Option<String> = None;
                    let mut cancel = false;
                    if let Some(buf) = ui.input.as_mut() {
                        match key.code {
                            KeyCode::Esc => cancel = true,
                            KeyCode::Enter => submit = Some(buf.clone()),
                            KeyCode::Backspace => {
                                buf.pop();
                            }
                            KeyCode::Char('u') if key.modifiers.contains(crossterm::event::KeyModifiers::CONTROL) => {
                                buf.clear();
                            }
                            KeyCode::Char(c) => buf.push(c),
                            _ => {}
                        }
                    }
                    if cancel {
                        ui.input = None;
                    } else if let Some(q) = submit {
                        ui.input = None;
                        let q = q.trim().to_string();
                        if !q.is_empty() {
                            let hits = search(store, &q);
                            ui.log = format!("search '{q}': {} hits", hits.len());
                            ui.query = q;
                            ui.results = hits;
                            ui.rsel = 0;
                        }
                    }
                    continue;
                }

                match key.code {
                    KeyCode::Char('q') => return Ok(()),
                    KeyCode::Esc => {
                        if ui.results.is_empty() {
                            return Ok(());
                        }
                        ui.results.clear();
                        ui.query.clear();
                        ui.log = "поиск очищен".to_string();
                    }
                    KeyCode::Char('/') => {
                        ui.input = Some(String::new());
                    }
                    KeyCode::Char('r') => {
                        match watch::run(store) {
                            Ok(v) => {
                                let n = v["new_alert_count"].as_u64().unwrap_or(0);
                                ui.log = format!(
                                    "watch run: проверено {} · новых алертов {}",
                                    v["checked"], n
                                );
                            }
                            Err(e) => ui.log = format!("watch run упал: {e:#}"),
                        }
                        data = load(store);
                        last_refresh = Instant::now();
                    }
                    KeyCode::Char('a') => {
                        match watch::ack(store) {
                            Ok(n) => ui.log = format!("отмечено прочитанными: {n}"),
                            Err(e) => ui.log = format!("ack упал: {e:#}"),
                        }
                        data = load(store);
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        if !ui.results.is_empty() {
                            ui.rsel = (ui.rsel + 1) % ui.results.len();
                            if let Some(v) = ui.results.get(ui.rsel) {
                                ui.log = format!(
                                    "{}:{} · {}",
                                    v["source"].as_str().unwrap_or("?"),
                                    v["line_no"],
                                    v["raw"].as_str().unwrap_or("")
                                );
                            }
                        } else if !data.watch.is_empty() {
                            ui.selected = (ui.selected + 1) % data.watch.len();
                        }
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        if !ui.results.is_empty() {
                            ui.rsel = (ui.rsel + ui.results.len() - 1) % ui.results.len();
                            if let Some(v) = ui.results.get(ui.rsel) {
                                ui.log = format!(
                                    "{}:{} · {}",
                                    v["source"].as_str().unwrap_or("?"),
                                    v["line_no"],
                                    v["raw"].as_str().unwrap_or("")
                                );
                            }
                        } else if !data.watch.is_empty() {
                            ui.selected = (ui.selected + data.watch.len() - 1) % data.watch.len();
                        }
                    }
                    _ => {}
                }
            }
        }
        if last_refresh.elapsed() > Duration::from_secs(2) {
            data = load(store);
            last_refresh = Instant::now();
        }
    }
}

/// Run the TUI. Restores the terminal even when the loop fails.
pub fn run(store: &mut Store, db: &Path) -> Result<()> {
    enable_raw_mode().context("TUI needs a real terminal (run it in Windows Terminal / a console)")?;
    let mut out = io::stdout();
    execute!(out, EnterAlternateScreen, cursor::Hide)?;
    let mut term = Terminal::new(CrosstermBackend::new(out))?;
    term.clear()?;

    let result = event_loop(&mut term, store, db);
    let _ = disable_raw_mode();
    let _ = execute!(term.backend_mut(), LeaveAlternateScreen, cursor::Show);
    let _ = term.show_cursor();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use std::path::Path;

    fn render(data: &Data, ui: &mut Ui) -> String {
        let backend = TestBackend::new(90, 24);
        let mut term = Terminal::new(backend).expect("test backend");
        term.draw(|f| draw(f, data, ui, Path::new("sablegrit.db")))
            .expect("draw");
        let buf = term.backend().buffer();
        let mut out = String::new();
        for y in 0..24 {
            for x in 0..90 {
                if let Some(c) = buf.cell((x, y)) {
                    out.push_str(c.symbol());
                }
            }
            out.push('\n');
        }
        out
    }

    fn data() -> Data {
        Data {
            records: 6,
            sources: 2,
            fts: true,
            watch: vec![json!({"selector": "username:bobby", "last_records": 2, "unread": 1})],
            alerts: vec![json!({"selector": "username:bobby", "severity": "high", "created": "2026-12-16T10:00:00Z", "message": "противоречия"})],
            unread: 1,
        }
    }

    #[test]
    fn draws_header_watchlist_and_alerts() {
        let d = data();
        let mut ui = Ui {
            selected: 0,
            rsel: 0,
            input: None,
            query: String::new(),
            results: Vec::new(),
            log: "готов".to_string(),
        };
        let screen = render(&d, &mut ui);
        assert!(screen.contains("SABLEGRIT"));
        assert!(screen.contains("username:bobby"));
        assert!(screen.contains("ALERTS (1)"));
        assert!(screen.contains("network: off"));
    }

    #[test]
    fn search_prompt_and_results_replace_alerts() {
        let d = data();
        let mut ui = Ui {
            selected: 0,
            rsel: 0,
            input: Some("bobby".to_string()),
            query: "bobby".to_string(),
            results: vec![json!({"source": "demo", "line_no": 2, "summary": "@bobby", "raw": "bobby@test.ru"})],
            log: "search".to_string(),
        };
        let screen = render(&d, &mut ui);
        assert!(screen.contains("/bobby"));
        assert!(screen.contains("SEARCH"));
        assert!(screen.contains("demo"));
    }
}
