use crate::device::{AppCategory, ConnectedDevice, InstalledApp};
use crate::model::ScanProfileChoice;
use crate::orchestrator::LiveDashboardState;
use crate::preflight::PreflightReport;
use crate::security::{CombinedError, Result};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, List, ListItem, Paragraph, Row, Table, Wrap};
use ratatui::Terminal;
use std::collections::BTreeSet;
use std::io::{self, IsTerminal};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainMenuAction {
    CompletePhone,
    SelectedApp,
    Refresh,
    Quit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedAppSource {
    FromPhone,
    FromLocalPath,
    Back,
}

/// Full-screen `ratatui` main menu showing preflight status, ONLY ADB-connected
/// devices (no offline AVDs), and the 2 core workflows.
pub fn run_main_menu_tui(
    preflight: &PreflightReport,
    devices: &[ConnectedDevice],
    last_status: Option<&str>,
) -> Result<MainMenuAction> {
    if !io::stdout().is_terminal() {
        return Ok(MainMenuAction::Quit);
    }

    let items = [
        "1. Complete Phone Mode    (scan all user apps -> hints -> optional dynamic -> phone report)",
        "2. Selected Application   (static from phone or local path -> prompt dynamic [y/N])",
    ];
    let mut selected_idx: usize = 0;

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let outcome = (|| -> Result<MainMenuAction> {
        loop {
            terminal.draw(|f| {
                let has_status = last_status.is_some();
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints(if has_status {
                        vec![
                            Constraint::Length(6),
                            Constraint::Min(5),
                            Constraint::Length(5),
                            Constraint::Length(3),
                            Constraint::Length(3),
                        ]
                    } else {
                        vec![
                            Constraint::Length(6),
                            Constraint::Min(5),
                            Constraint::Length(5),
                            Constraint::Length(3),
                        ]
                    })
                    .split(f.area());

                // Panel 1: Preflight health
                let pre_lines = vec![
                    Line::from(vec![
                        status_span(preflight.adb_ok),
                        Span::raw(format!(" adb: {}", preflight.adb_detail)),
                    ]),
                    Line::from(vec![
                        status_span(preflight.android_home.is_some()),
                        Span::raw(format!(
                            " ANDROID_HOME: {}",
                            preflight
                                .android_home
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| "not set".to_string())
                        )),
                    ]),
                    Line::from(vec![
                        status_span(preflight.starcy.ok),
                        Span::raw(format!(" starcy: {}", preflight.starcy.detail)),
                    ]),
                    Line::from(vec![
                        status_span(preflight.dimic.ok),
                        Span::raw(format!(" dimic:  {}", preflight.dimic.detail)),
                    ]),
                ];
                let pre_box = Paragraph::new(pre_lines).block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(format!(" Combined Android Security Analyzer v{} ", env!("CARGO_PKG_VERSION"))),
                );
                f.render_widget(pre_box, chunks[0]);

                // Panel 2: Connected ADB devices ONLY
                let dev_rows: Vec<Row> = if devices.is_empty() {
                    vec![Row::new(vec![Cell::from(
                        "No ADB-connected devices or running emulators detected. (Press 'r' to refresh)",
                    )])]
                } else {
                    devices
                        .iter()
                        .map(|d| {
                            let root_txt = if d.root_available {
                                format!("yes ({})", d.root_method)
                            } else {
                                "no".to_string()
                            };
                            Row::new(vec![
                                Cell::from(d.kind_label()),
                                Cell::from(d.serial.as_str()),
                                Cell::from(d.model.as_str()),
                                Cell::from(format!("Android {} (API {})", d.android_release, d.sdk_int)),
                                Cell::from(d.abi.as_str()),
                                Cell::from(root_txt),
                            ])
                        })
                        .collect()
                };
                let dev_table = Table::new(
                    dev_rows,
                    if devices.is_empty() {
                        vec![Constraint::Percentage(100)]
                    } else {
                        vec![
                            Constraint::Length(15),
                            Constraint::Length(18),
                            Constraint::Min(20),
                            Constraint::Length(20),
                            Constraint::Length(12),
                            Constraint::Length(14),
                        ]
                    },
                )
                .header(if devices.is_empty() {
                    Row::new(vec![""])
                } else {
                    Row::new(vec!["Type", "Serial", "Model", "OS", "ABI", "Root"])
                        .style(Style::default().add_modifier(Modifier::BOLD))
                })
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(format!(" Connected ADB Devices ({}) ", devices.len())),
                );
                f.render_widget(dev_table, chunks[1]);

                // Panel 3: 2-Mode Menu
                let list_items: Vec<ListItem> = items
                    .iter()
                    .enumerate()
                    .map(|(i, text)| {
                        let style = if i == selected_idx {
                            Style::default()
                                .bg(Color::Blue)
                                .fg(Color::White)
                                .add_modifier(Modifier::BOLD)
                        } else {
                            Style::default()
                        };
                        ListItem::new(*text).style(style)
                    })
                    .collect();
                let menu = List::new(list_items).block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Select Mode "),
                );
                f.render_widget(menu, chunks[2]);

                if let Some(msg) = last_status {
                    let st = Paragraph::new(msg)
                        .style(Style::default().fg(Color::Green))
                        .block(Block::default().borders(Borders::ALL).title(" Last Result "));
                    f.render_widget(st, chunks[3]);
                    let help = Paragraph::new(
                        "Keys: Up/Down=move | 1/2=jump | Enter=start | r=refresh ADB devices | q/Ctrl+C=quit",
                    )
                    .block(Block::default().borders(Borders::ALL));
                    f.render_widget(help, chunks[4]);
                } else {
                    let help = Paragraph::new(
                        "Keys: Up/Down=move | 1/2=jump | Enter=start | r=refresh ADB devices | q/Ctrl+C=quit",
                    )
                    .block(Block::default().borders(Borders::ALL));
                    f.render_widget(help, chunks[3]);
                }
            })?;

            if event::poll(Duration::from_millis(120))? {
                if let Event::Key(key) = event::read()? {
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    if key.modifiers.contains(KeyModifiers::CONTROL)
                        && key.code == KeyCode::Char('c')
                    {
                        return Ok(MainMenuAction::Quit);
                    }
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => return Ok(MainMenuAction::Quit),
                        KeyCode::Char('r') => return Ok(MainMenuAction::Refresh),
                        KeyCode::Char('1') => return Ok(MainMenuAction::CompletePhone),
                        KeyCode::Char('2') => return Ok(MainMenuAction::SelectedApp),
                        KeyCode::Up | KeyCode::Char('k') => {
                            selected_idx = selected_idx.saturating_sub(1);
                        }
                        KeyCode::Down | KeyCode::Char('j') => {
                            if selected_idx + 1 < items.len() {
                                selected_idx += 1;
                            }
                        }
                        KeyCode::Enter => {
                            return Ok(if selected_idx == 0 {
                                MainMenuAction::CompletePhone
                            } else {
                                MainMenuAction::SelectedApp
                            });
                        }
                        _ => {}
                    }
                }
            }
        }
    })();

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    outcome
}

/// Source selector inside Selected Application Mode.
pub fn pick_selected_source_tui() -> Result<SelectedAppSource> {
    if !io::stdout().is_terminal() {
        return Ok(SelectedAppSource::Back);
    }

    let items = [
        "1. Select app from connected ADB device (pull all splits + static scan -> prompt dynamic [y/N])",
        "2. Provide local APK / XAPK / APKS / split folder path (static scan -> optional dynamic [y/N])",
    ];
    let mut idx: usize = 0;

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let outcome = (|| -> Result<SelectedAppSource> {
        loop {
            terminal.draw(|f| {
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Length(5), Constraint::Length(3)])
                    .split(f.area());
                let list_items: Vec<ListItem> = items
                    .iter()
                    .enumerate()
                    .map(|(i, t)| {
                        let style = if i == idx {
                            Style::default()
                                .bg(Color::Blue)
                                .fg(Color::White)
                                .add_modifier(Modifier::BOLD)
                        } else {
                            Style::default()
                        };
                        ListItem::new(*t).style(style)
                    })
                    .collect();
                let list = List::new(list_items).block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Selected Application -- Static Analysis Source "),
                );
                f.render_widget(list, chunks[0]);
                let footer =
                    Paragraph::new("Keys: Up/Down=move | 1/2=select | Enter=continue | Esc/b=back")
                        .block(Block::default().borders(Borders::ALL));
                f.render_widget(footer, chunks[1]);
            })?;

            if event::poll(Duration::from_millis(120))? {
                if let Event::Key(key) = event::read()? {
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    if key.modifiers.contains(KeyModifiers::CONTROL)
                        && key.code == KeyCode::Char('c')
                    {
                        return Ok(SelectedAppSource::Back);
                    }
                    match key.code {
                        KeyCode::Esc | KeyCode::Char('b') | KeyCode::Char('q') => {
                            return Ok(SelectedAppSource::Back);
                        }
                        KeyCode::Char('1') => return Ok(SelectedAppSource::FromPhone),
                        KeyCode::Char('2') => return Ok(SelectedAppSource::FromLocalPath),
                        KeyCode::Up | KeyCode::Char('k') => idx = idx.saturating_sub(1),
                        KeyCode::Down | KeyCode::Char('j') => {
                            if idx + 1 < items.len() {
                                idx += 1;
                            }
                        }
                        KeyCode::Enter => {
                            return Ok(if idx == 0 {
                                SelectedAppSource::FromPhone
                            } else {
                                SelectedAppSource::FromLocalPath
                            });
                        }
                        _ => {}
                    }
                }
            }
        }
    })();

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    outcome
}

fn status_span(ok: bool) -> Span<'static> {
    if ok {
        Span::styled(
            "[OK]  ",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            "[WARN]",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    }
}

/// Interactive static analysis profile picker showing estimated run times.
pub fn pick_profile_tui() -> Result<Option<ScanProfileChoice>> {
    if !io::stdout().is_terminal() {
        return Ok(Some(ScanProfileChoice::Fast));
    }

    let options = [
        (
            ScanProfileChoice::Fast,
            "1. Fast     (~30s-2m)  Native manifest/signing/secrets + fast JADX + Semgrep (recommended)",
        ),
        (
            ScanProfileChoice::Quick,
            "2. Quick    (~5-20s)   Manifest + DEX metadata + ELF checksec + secrets (no decompiler)",
        ),
        (
            ScanProfileChoice::Standard,
            "3. Standard (~2-6m)    Full pipeline: JADX, Apktool, Androguard, Quark, Semgrep, Syft, Intel",
        ),
        (
            ScanProfileChoice::Deep,
            "4. Deep     (~5-15m)   Standard + FlowDroid taint analysis + Ghidra/Rizin native decompilation",
        ),
    ];
    let mut idx: usize = 0;

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let outcome = (|| -> Result<Option<ScanProfileChoice>> {
        loop {
            terminal.draw(|f| {
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Length(7), Constraint::Length(3)])
                    .split(f.area());
                let list_items: Vec<ListItem> = options
                    .iter()
                    .enumerate()
                    .map(|(i, (_, label))| {
                        let style = if i == idx {
                            Style::default()
                                .bg(Color::Blue)
                                .fg(Color::White)
                                .add_modifier(Modifier::BOLD)
                        } else {
                            Style::default()
                        };
                        ListItem::new(*label).style(style)
                    })
                    .collect();
                let list = List::new(list_items).block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Select Static Analysis Profile "),
                );
                f.render_widget(list, chunks[0]);
                let footer = Paragraph::new(
                    "Keys: Up/Down=move | 1-4=select | Enter=start scan | Esc/b=back",
                )
                .block(Block::default().borders(Borders::ALL));
                f.render_widget(footer, chunks[1]);
            })?;

            if event::poll(Duration::from_millis(120))? {
                if let Event::Key(key) = event::read()? {
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    if key.modifiers.contains(KeyModifiers::CONTROL)
                        && key.code == KeyCode::Char('c')
                    {
                        return Ok(None);
                    }
                    match key.code {
                        KeyCode::Esc | KeyCode::Char('b') | KeyCode::Char('q') => return Ok(None),
                        KeyCode::Char('1') => return Ok(Some(ScanProfileChoice::Fast)),
                        KeyCode::Char('2') => return Ok(Some(ScanProfileChoice::Quick)),
                        KeyCode::Char('3') => return Ok(Some(ScanProfileChoice::Standard)),
                        KeyCode::Char('4') => return Ok(Some(ScanProfileChoice::Deep)),
                        KeyCode::Up | KeyCode::Char('k') => idx = idx.saturating_sub(1),
                        KeyCode::Down | KeyCode::Char('j') => {
                            if idx + 1 < options.len() {
                                idx += 1;
                            }
                        }
                        KeyCode::Enter => return Ok(Some(options[idx].0)),
                        _ => {}
                    }
                }
            }
        }
    })();

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    outcome
}

fn format_mmss(d: Duration) -> String {
    let secs = d.as_secs();
    format!("{:02}:{:02}", secs / 60, secs % 60)
}

fn typical_eta_secs(profile: &str) -> u64 {
    match profile.to_ascii_lowercase().as_str() {
        "quick" => 20,
        "fast" => 90,
        "standard" => 240,
        "deep" => 600,
        _ => 120,
    }
}

/// Runs a blocking scan closure on a background thread while rendering a live
/// `ratatui` progress dashboard showing active tools (`jadx`, `semgrep`, `apkid`,
/// `ghidra`, ...), completed stages, elapsed time, and estimated ETA.
pub fn run_with_live_tui<T, F>(dash: Arc<Mutex<LiveDashboardState>>, work: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    if !io::stdout().is_terminal() {
        return work();
    }

    let handle = thread::spawn(work);
    let start = Instant::now();

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    while !handle.is_finished() {
        let snap = dash.lock().ok().map(|d| d.clone());
        let elapsed = start.elapsed();

        let _ = terminal.draw(|f| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(4),
                    Constraint::Length(6),
                    Constraint::Min(8),
                    Constraint::Length(6),
                ])
                .split(f.area());

            if let Some(ref d) = snap {
                let est_total =
                    typical_eta_secs(&d.profile).saturating_mul(d.total_apps.max(1) as u64);
                let eta_str = if elapsed.as_secs() < est_total {
                    format!(
                        "~{}",
                        format_mmss(Duration::from_secs(est_total - elapsed.as_secs()))
                    )
                } else {
                    "finishing...".to_string()
                };
                let hdr_lines = vec![
                    Line::from(vec![
                        Span::styled(
                            format!(" {} ", d.title),
                            Style::default()
                                .fg(Color::Cyan)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::raw(format!(
                            "| Profile: {} | Apps: {}/{} done ({} failed)",
                            d.profile.to_ascii_uppercase(),
                            d.completed,
                            d.total_apps,
                            d.failed
                        )),
                    ]),
                    Line::from(format!(
                        " Elapsed: {} | Est. remaining: {} | Live status updating...",
                        format_mmss(elapsed),
                        eta_str
                    )),
                ];
                let hdr = Paragraph::new(hdr_lines).block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Static Analysis Monitor "),
                );
                f.render_widget(hdr, chunks[0]);

                // Active workers / currently running tools
                let w_rows: Vec<Row> = d
                    .workers
                    .iter()
                    .map(|w| {
                        let pkg = w.package.as_deref().unwrap_or("-");
                        let tools = if w.active_tools.is_empty() {
                            w.stage.clone()
                        } else {
                            w.active_tools.join(", ")
                        };
                        let w_elapsed = w
                            .started_at
                            .map(|t| format_mmss(t.elapsed()))
                            .unwrap_or_else(|| "00:00".to_string());
                        Row::new(vec![
                            Cell::from(format!("W{}", w.worker_id)),
                            Cell::from(pkg.to_string()),
                            Cell::from(tools),
                            Cell::from(w_elapsed),
                        ])
                    })
                    .collect();
                let w_table = Table::new(
                    w_rows,
                    [
                        Constraint::Length(5),
                        Constraint::Length(28),
                        Constraint::Min(24),
                        Constraint::Length(8),
                    ],
                )
                .header(
                    Row::new(vec!["W#", "Target", "Running Tool(s) / Stage", "Time"])
                        .style(Style::default().add_modifier(Modifier::BOLD)),
                )
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Active Workers & Running Tools "),
                );
                f.render_widget(w_table, chunks[1]);

                // Completed stages table
                let s_rows: Vec<Row> = d
                    .completed_stages
                    .iter()
                    .rev()
                    .take(16)
                    .map(|s| {
                        let st_color = match s.status.as_str() {
                            "ok" => Color::Green,
                            "degraded" => Color::Yellow,
                            "failed" => Color::Red,
                            _ => Color::DarkGray,
                        };
                        Row::new(vec![
                            Cell::from(s.status.to_ascii_uppercase())
                                .style(Style::default().fg(st_color).add_modifier(Modifier::BOLD)),
                            Cell::from(s.stage.as_str()),
                            Cell::from(format!("{:.1}s", s.duration_ms as f64 / 1000.0)),
                            Cell::from(s.message.as_str()),
                        ])
                    })
                    .collect();
                let s_table = Table::new(
                    s_rows,
                    [
                        Constraint::Length(10),
                        Constraint::Length(18),
                        Constraint::Length(8),
                        Constraint::Min(24),
                    ],
                )
                .header(
                    Row::new(vec!["Status", "Tool / Stage", "Time", "Detail"])
                        .style(Style::default().add_modifier(Modifier::BOLD)),
                )
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(format!(" Completed Stages ({}) ", d.completed_stages.len())),
                );
                f.render_widget(s_table, chunks[2]);

                // Recent log tail
                let log_items: Vec<ListItem> = d
                    .logs
                    .iter()
                    .rev()
                    .take(4)
                    .rev()
                    .map(|l| ListItem::new(l.as_str()))
                    .collect();
                let log_box = List::new(log_items).block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Recent Activity "),
                );
                f.render_widget(log_box, chunks[3]);
            }
        });

        let _ = event::poll(Duration::from_millis(200));
    }

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();

    match handle.join() {
        Ok(res) => res,
        Err(_) => Err(crate::security::CombinedError::Tool(
            "background scan worker thread panicked".to_string(),
        )),
    }
}

/// Interactive searchable multi-select app picker powered by `ratatui`.
/// Falls back cleanly to `None` when stdout is not a TTY.
pub fn pick_apps_tui(
    apps: &[InstalledApp],
    initial_include_oem: bool,
) -> Result<Option<Vec<String>>> {
    if !io::stdout().is_terminal() {
        return Ok(None);
    }

    let mut include_oem = initial_include_oem;
    let mut query = String::new();
    let mut searching = false;
    let mut cursor: usize = 0;
    let mut selected: BTreeSet<String> = BTreeSet::new();

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let outcome = (|| -> Result<Option<Vec<String>>> {
        loop {
            let visible: Vec<&InstalledApp> = apps
                .iter()
                .filter(|a| include_oem || a.category != AppCategory::OemPreload)
                .filter(|a| {
                    query.is_empty()
                        || a.package_name
                            .to_ascii_lowercase()
                            .contains(&query.to_ascii_lowercase())
                })
                .collect();
            if cursor >= visible.len() && !visible.is_empty() {
                cursor = visible.len() - 1;
            } else if visible.is_empty() {
                cursor = 0;
            }

            terminal.draw(|f| {
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([
                        Constraint::Length(3),
                        Constraint::Min(8),
                        Constraint::Length(3),
                    ])
                    .split(f.area());

                let hdr_text = format!(
                    "App Picker | Visible: {} | Selected: {} | OEM: {} | Filter: {}",
                    visible.len(),
                    selected.len(),
                    if include_oem { "SHOWN" } else { "HIDDEN" },
                    if query.is_empty() { "<none>" } else { &query }
                );
                let hdr = Paragraph::new(hdr_text).block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title("Select Applications"),
                );
                f.render_widget(hdr, chunks[0]);

                let rows: Vec<Row> = visible
                    .iter()
                    .enumerate()
                    .skip(cursor.saturating_sub(15))
                    .take(30)
                    .map(|(idx, a)| {
                        let mark = if selected.contains(&a.package_name) {
                            "[x]"
                        } else {
                            "[ ]"
                        };
                        let style = if idx == cursor {
                            Style::default()
                                .bg(Color::Blue)
                                .fg(Color::White)
                                .add_modifier(Modifier::BOLD)
                        } else {
                            Style::default()
                        };
                        Row::new(vec![
                            Cell::from(mark),
                            Cell::from(a.category.label()),
                            Cell::from(a.package_name.as_str()),
                            Cell::from(
                                a.version_code
                                    .map(|v| v.to_string())
                                    .unwrap_or_else(|| "?".to_string()),
                            ),
                            Cell::from(a.installer.as_deref().unwrap_or("unknown")),
                        ])
                        .style(style)
                    })
                    .collect();

                let table = Table::new(
                    rows,
                    [
                        Constraint::Length(5),
                        Constraint::Length(8),
                        Constraint::Min(32),
                        Constraint::Length(12),
                        Constraint::Length(16),
                    ],
                )
                .header(
                    Row::new(vec!["Sel", "Type", "Package", "VersionCode", "Installer"])
                        .style(Style::default().add_modifier(Modifier::BOLD)),
                )
                .block(Block::default().borders(Borders::ALL));
                f.render_widget(table, chunks[1]);

                let help = if searching {
                    Line::from(vec![
                        Span::styled("SEARCH: ", Style::default().fg(Color::Yellow)),
                        Span::raw(&query),
                        Span::raw("  (Enter=done, Esc=clear)"),
                    ])
                } else {
                    Line::from(
                        "Keys: Up/Down=move | Space=toggle | a=all | o=toggle OEM | /=search | Enter=start | q=back",
                    )
                };
                let footer = Paragraph::new(help).block(Block::default().borders(Borders::ALL));
                f.render_widget(footer, chunks[2]);
            })?;

            if event::poll(Duration::from_millis(120))? {
                if let Event::Key(key) = event::read()? {
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    if searching {
                        match key.code {
                            KeyCode::Enter => searching = false,
                            KeyCode::Esc => {
                                query.clear();
                                searching = false;
                            }
                            KeyCode::Backspace => {
                                query.pop();
                            }
                            KeyCode::Char(c) => query.push(c),
                            _ => {}
                        }
                        continue;
                    }
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => return Ok(None),
                        KeyCode::Char('/') => searching = true,
                        KeyCode::Char('o') => include_oem = !include_oem,
                        KeyCode::Down | KeyCode::Char('j') => {
                            if cursor + 1 < visible.len() {
                                cursor += 1;
                            }
                        }
                        KeyCode::Up | KeyCode::Char('k') => {
                            cursor = cursor.saturating_sub(1);
                        }
                        KeyCode::Char(' ') => {
                            if let Some(app) = visible.get(cursor) {
                                if selected.contains(&app.package_name) {
                                    selected.remove(&app.package_name);
                                } else {
                                    selected.insert(app.package_name.clone());
                                }
                            }
                        }
                        KeyCode::Char('a') => {
                            if visible.iter().all(|a| selected.contains(&a.package_name)) {
                                for a in &visible {
                                    selected.remove(&a.package_name);
                                }
                            } else {
                                for a in &visible {
                                    selected.insert(a.package_name.clone());
                                }
                            }
                        }
                        KeyCode::Enter => {
                            if selected.is_empty() {
                                if let Some(app) = visible.get(cursor) {
                                    return Ok(Some(vec![app.package_name.clone()]));
                                }
                            } else {
                                return Ok(Some(selected.into_iter().collect()));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    })();

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    outcome
}

/// Displays a live `ratatui` loading/build splash screen while running `cargo build --release`
/// for a missing sibling component (`starcy` or `dimic`). Falls back to plain stdout when non-TTY.
pub fn run_build_splash_tui(component: &str, workspace_dir: &Path, locked: bool) -> Result<bool> {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let mut cmd = Command::new("cargo");
    cmd.arg("build")
        .arg("--release")
        .current_dir(workspace_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if locked && workspace_dir.join("Cargo.lock").is_file() {
        cmd.arg("--locked");
    }

    if !io::stdout().is_terminal() {
        println!(
            "[STEP] Building missing component '{component}' in {}...",
            workspace_dir.display()
        );
        let status = cmd
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|e| {
                CombinedError::Tool(format!("failed launching cargo for {component}: {e}"))
            })?;
        return Ok(status.success());
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| CombinedError::Tool(format!("failed launching cargo for {component}: {e}")))?;
    let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let push_line = |buf: &Arc<Mutex<Vec<String>>>, line: String| {
        if let Ok(mut g) = buf.lock() {
            g.push(line);
            if g.len() > 20 {
                let drop_n = g.len() - 20;
                g.drain(0..drop_n);
            }
        }
    };

    let stderr_handle = child.stderr.take().map(|err| {
        let buf = Arc::clone(&logs);
        thread::spawn(move || {
            for line in BufReader::new(err).lines().map_while(|l| l.ok()) {
                push_line(&buf, line);
            }
        })
    });
    let stdout_handle = child.stdout.take().map(|out| {
        let buf = Arc::clone(&logs);
        thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(|l| l.ok()) {
                push_line(&buf, line);
            }
        })
    });

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    let start = Instant::now();
    let frames = ['|', '/', '-', '\\'];
    let mut tick = 0usize;

    let result = (|| -> Result<bool> {
        loop {
            let spinner = frames[tick % frames.len()];
            tick = tick.wrapping_add(1);
            let elapsed = format_mmss(start.elapsed());
            let recent: Vec<Line<'static>> = logs
                .lock()
                .map(|g| {
                    g.iter()
                        .rev()
                        .take(12)
                        .rev()
                        .map(|s| Line::from(format!("  {s}")))
                        .collect()
                })
                .unwrap_or_default();

            terminal.draw(|f| {
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .margin(2)
                    .constraints([
                        Constraint::Length(5),
                        Constraint::Min(8),
                        Constraint::Length(3),
                    ])
                    .split(f.area());

                let header = Paragraph::new(vec![
                    Line::from(vec![
                        Span::styled(
                            format!(" {spinner} Building '{component}' (Release)..."),
                            Style::default()
                                .fg(Color::Cyan)
                                .add_modifier(Modifier::BOLD),
                        ),
                    ]),
                    Line::from(format!(" Workspace: {}", workspace_dir.display())),
                    Line::from(format!(" Elapsed:   {elapsed}")),
                ])
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Combined Android Security Analyzer — First-Time Build "),
                );
                f.render_widget(header, chunks[0]);

                let log_widget = Paragraph::new(recent)
                    .block(
                        Block::default()
                            .borders(Borders::ALL)
                            .title(" Cargo Build Output "),
                    )
                    .wrap(Wrap { trim: false });
                f.render_widget(log_widget, chunks[1]);

                let footer = Paragraph::new(
                    " First run builds missing sibling binaries automatically. Future launches start instantly.",
                )
                .style(Style::default().fg(Color::DarkGray))
                .block(Block::default().borders(Borders::ALL));
                f.render_widget(footer, chunks[2]);
            })?;

            if let Some(status) = child
                .try_wait()
                .map_err(|e| CombinedError::Tool(format!("cargo wait failed: {e}")))?
            {
                return Ok(status.success());
            }
            thread::sleep(Duration::from_millis(120));
        }
    })();

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    if let Some(h) = stderr_handle {
        let _ = h.join();
    }
    if let Some(h) = stdout_handle {
        let _ = h.join();
    }
    result
}
