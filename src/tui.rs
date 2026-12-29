mod backup;
mod worker;

use crate::{
    auth_plan::{build_auth_plan, AuthSetupPlan},
    cache::{inspect_cache, CacheReport},
    config::{AppConfig, AuthMode, ConfigError, PartitionMode},
    ops::{DoctorReport, OpsEngine, PartitionStatus},
    runner::{CommandRunner, SystemRunner},
};
use crossterm::{
    cursor::{Hide, Show},
    event::{
        self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind,
        KeyModifiers,
    },
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Row, Table, TableState, Tabs, Wrap},
    Frame, Terminal,
};
use std::{
    cell::Cell,
    io::{self, IsTerminal},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Cache,
    Backup,
    AuthPlan,
    Doctor,
    Settings,
}

impl Tab {
    const ALL: [Tab; 6] = [
        Tab::Overview,
        Tab::Cache,
        Tab::Backup,
        Tab::AuthPlan,
        Tab::Doctor,
        Tab::Settings,
    ];

    fn index(self) -> usize {
        match self {
            Tab::Overview => 0,
            Tab::Cache => 1,
            Tab::Backup => 2,
            Tab::AuthPlan => 3,
            Tab::Doctor => 4,
            Tab::Settings => 5,
        }
    }

    fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }

    fn title(self) -> &'static str {
        match self {
            Tab::Overview => "Overview",
            Tab::Cache => "Cache",
            Tab::Backup => "Backup",
            Tab::AuthPlan => "Auth",
            Tab::Doctor => "Doctor",
            Tab::Settings => "Settings",
        }
    }
}

fn configured_secrets(cfg: &AppConfig) -> impl Iterator<Item = &str> {
    cfg.auth
        .client_secret
        .iter()
        .chain(cfg.partitions.iter().flat_map(|partition| {
            partition
                .crypt_password
                .iter()
                .chain(partition.crypt_salt.iter())
        }))
        .map(String::as_str)
        .filter(|secret| !secret.is_empty())
}

fn redact_text(cfg: &AppConfig, value: &str) -> String {
    let mut value = value.to_owned();
    for secret in configured_secrets(cfg) {
        if value.contains(secret) {
            value = value.replace(secret, "[redacted]");
        }
    }
    value
}

fn redact_path(cfg: &AppConfig, path: &Path) -> PathBuf {
    PathBuf::from(redact_text(cfg, &path.to_string_lossy()))
}

fn display_config(cfg: &AppConfig) -> AppConfig {
    let mut display = cfg.redacted();
    display.auth.remote_name = redact_text(cfg, &display.auth.remote_name);
    display.cache.dir = redact_path(cfg, &display.cache.dir);
    display.backup.repo_folder = redact_text(cfg, &display.backup.repo_folder);
    display.backup.password_file = redact_path(cfg, &display.backup.password_file);
    for path in &mut display.backup.sources {
        *path = redact_path(cfg, path);
    }
    for exclude in &mut display.backup.excludes {
        *exclude = redact_text(cfg, exclude);
    }
    display.backup.schedule = redact_text(cfg, &display.backup.schedule);
    display
}

fn display_auth_plan(cfg: &AppConfig, config_path: &Path) -> AuthSetupPlan {
    // Readiness must use the actual credentials, not redacted placeholders.
    let mut plan = build_auth_plan(&cfg.auth, config_path);
    for step in &mut plan.steps {
        if step.command.as_deref().is_some_and(|command| {
            configured_secrets(cfg).any(|secret| {
                command.contains(secret) || config_path.to_string_lossy().contains(secret)
            })
        }) {
            step.command = None;
            step.action = "Authorization command omitted: use a configuration path that does not contain credentials.".into();
        }
    }
    plan
}

pub struct TuiApp {
    pub active_tab: Tab,
    pub selected_partition: usize,
    pub status_message: String,
    config: AppConfig,
    partitions: Vec<PartitionStatus>,
    mounts_available: bool,
    cache: Option<CacheReport>,
    cache_error: Option<String>,
    doctor: DoctorReport,
    doctor_stale: bool,
    auth_plan: AuthSetupPlan,
    auth_scroll: u16,
    auth_at_end: Cell<bool>,
    config_path: PathBuf,
    systemd_dir: PathBuf,
    display_paths: [String; 2],
    backup: backup::Desk,
}

impl TuiApp {
    pub fn new(
        cfg: &AppConfig,
        config_path: PathBuf,
        systemd_dir: PathBuf,
        runner: Arc<dyn CommandRunner>,
    ) -> Self {
        Self::new_with_mounts(
            cfg,
            config_path,
            systemd_dir,
            runner,
            std::fs::read_to_string("/proc/mounts"),
        )
    }

    fn new_with_mounts(
        cfg: &AppConfig,
        config_path: PathBuf,
        systemd_dir: PathBuf,
        runner: Arc<dyn CommandRunner>,
        mounts: io::Result<String>,
    ) -> Self {
        let engine = OpsEngine::new(runner);
        let mounts = mounts.ok();
        let mounts_available = mounts.is_some();
        let mut partitions = engine.partition_statuses(cfg, Some(mounts.as_deref().unwrap_or("")));
        for partition in &mut partitions {
            partition.name = redact_text(cfg, &partition.name);
            partition.drive_folder = redact_text(cfg, &partition.drive_folder);
            partition.mount_point = redact_path(cfg, &partition.mount_point);
        }
        let (cache, cache_error) = match inspect_cache(&cfg.cache.dir, cfg.cache.max_size_gib) {
            Ok(mut report) => {
                report.dir = redact_path(cfg, &report.dir);
                (Some(report), None)
            }
            Err(_) => (None, Some("Cache information is unavailable".into())),
        };
        // Collect diagnostics against the real config, then retain only safe details.
        let mut doctor = engine.doctor_with_cache(cfg, &config_path, cache.as_ref());
        for check in &mut doctor.checks {
            check.name = redact_text(cfg, &check.name);
            check.detail = redact_text(cfg, &check.detail);
            if let Some(hint) = &mut check.fix_hint {
                *hint = redact_text(cfg, hint);
            }
        }
        let auth_plan = display_auth_plan(cfg, &config_path);
        let display_paths = [
            redact_text(cfg, &config_path.to_string_lossy()),
            redact_text(cfg, &systemd_dir.to_string_lossy()),
        ];
        Self {
            active_tab: Tab::Overview,
            selected_partition: 0,
            status_message: if mounts_available {
                "Ready"
            } else {
                "Mount information unavailable"
            }
            .into(),
            config: display_config(cfg),
            partitions,
            mounts_available,
            cache,
            cache_error,
            doctor,
            doctor_stale: false,
            auth_plan,
            auth_scroll: 0,
            auth_at_end: Cell::new(false),
            backup: backup::Desk::load(&config_path, cfg),
            config_path,
            systemd_dir,
            display_paths,
        }
    }

    pub fn refresh(&mut self, runner: Arc<dyn CommandRunner>) {
        let refreshed = AppConfig::load(&self.config_path).map(|cfg| {
            Self::new(
                &cfg,
                self.config_path.clone(),
                self.systemd_dir.clone(),
                runner,
            )
        });
        self.apply_refresh(refreshed);
    }

    fn apply_refresh(&mut self, result: Result<Self, ConfigError>) {
        self.backup.busy = false;
        match result {
            Ok(mut refreshed) => {
                refreshed.active_tab = self.active_tab;
                refreshed.selected_partition = self
                    .selected_partition
                    .min(refreshed.partitions.len().saturating_sub(1));
                refreshed.status_message = if refreshed.mounts_available {
                    "Refreshed"
                } else {
                    "Refreshed; mount information unavailable"
                }
                .into();
                *self = refreshed;
            }
            Err(err) => {
                // Without the original configuration, old mount observations cannot be refreshed safely.
                self.mounts_available = false;
                self.doctor_stale = true;
                self.backup.unavailable = true;
                self.status_message = match err {
                    ConfigError::Io(_) => "Config reload failed (I/O error); keeping previous configuration",
                    ConfigError::Parse(_) => "Config reload failed (invalid TOML); keeping previous configuration",
                    ConfigError::Legacy => "Config reload failed (legacy configuration); keeping previous configuration",
                    ConfigError::Validation(_) => "Config reload failed (validation error); keeping previous configuration",
                    ConfigError::Serialize(_) => "Config reload failed; keeping previous configuration",
                }.into();
                self.selected_partition = self
                    .selected_partition
                    .min(self.partitions.len().saturating_sub(1));
            }
        }
    }
}

pub fn handle_key(app: &mut TuiApp, code: KeyCode) -> bool {
    if matches!(app.active_tab, Tab::Backup | Tab::Settings)
        && app.backup.key(
            code,
            app.active_tab,
            &app.display_paths[0],
            &app.config.backup.repo_folder,
        )
    {
        return false;
    }
    let previous = app.active_tab;
    match code {
        KeyCode::Char('1') => app.active_tab = Tab::Overview,
        KeyCode::Char('2') => app.active_tab = Tab::Cache,
        KeyCode::Char('3') => app.active_tab = Tab::Backup,
        KeyCode::Char('4') => app.active_tab = Tab::AuthPlan,
        KeyCode::Char('5') => app.active_tab = Tab::Doctor,
        KeyCode::Char('6' | 's') => app.active_tab = Tab::Settings,
        KeyCode::Tab | KeyCode::Right => app.active_tab = app.active_tab.next(),
        KeyCode::BackTab | KeyCode::Left => app.active_tab = app.active_tab.prev(),
        KeyCode::Char('j') | KeyCode::Down if app.active_tab == Tab::AuthPlan => {
            if !app.auth_at_end.get() {
                app.auth_scroll = app.auth_scroll.saturating_add(1);
            }
        }
        KeyCode::Char('k') | KeyCode::Up if app.active_tab == Tab::AuthPlan => {
            app.auth_scroll = app.auth_scroll.saturating_sub(1);
            app.auth_at_end.set(false);
        }
        KeyCode::Char('j') | KeyCode::Down => {
            let max_idx = app.partitions.len().saturating_sub(1);
            app.selected_partition = app.selected_partition.saturating_add(1).min(max_idx);
        }
        KeyCode::Char('k') | KeyCode::Up => {
            app.selected_partition = app.selected_partition.saturating_sub(1);
        }
        KeyCode::Char('q') | KeyCode::Esc => return !app.backup.busy,
        _ => {}
    }
    if previous != app.active_tab {
        app.backup.scroll.set(0);
    }
    false
}

pub fn draw(frame: &mut Frame, app: &TuiApp) {
    let area = frame.area();
    if area.width < 74 || area.height < 16 {
        let [top, body, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .areas(area);
        frame.render_widget(
            Paragraph::new(format!(
                "{} {}  Tab: next  3 Backup  6 Settings",
                app.active_tab.index() + 1,
                app.active_tab.title()
            ))
            .style(Style::default().fg(Color::Cyan)),
            top,
        );
        draw_body(frame, body, app);
        frame.render_widget(
            Paragraph::new(app.footer()).style(Style::default().fg(Color::Yellow)),
            footer,
        );
        return;
    }
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(3),
            Constraint::Min(0),
            Constraint::Length(2),
        ])
        .split(area);

    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            "Cairndrive",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "  {}  remote: {}  partitions: {}",
            app.backup.label(),
            app.config.auth.remote_name,
            app.partitions.len()
        )),
    ]));
    frame.render_widget(header, chunks[0]);

    let tab_titles: Vec<Line> = Tab::ALL
        .iter()
        .enumerate()
        .map(|(idx, tab)| Line::from(format!("{} {}", idx + 1, tab.title())))
        .collect();
    let tabs = Tabs::new(tab_titles)
        .block(Block::default().borders(Borders::ALL).title("Tabs"))
        .select(app.active_tab.index())
        .highlight_style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, chunks[1]);

    draw_body(frame, chunks[2], app);
    let footer = Paragraph::new(vec![
        Line::from(app.footer()),
        Line::from(format!("Status: {}", app.status_message)),
    ]);
    frame.render_widget(footer, chunks[3]);
}

impl TuiApp {
    fn footer(&self) -> &str {
        if self.backup.busy {
            return &self.status_message;
        }
        if matches!(self.active_tab, Tab::Backup | Tab::Settings) {
            return self.backup.hint();
        }
        "1-6/Tab: switch  j/k: move  s: settings  r: refresh  q: quit"
    }
}

fn draw_body(frame: &mut Frame, area: Rect, app: &TuiApp) {
    match app.active_tab {
        Tab::Overview => draw_overview(frame, area, app),
        Tab::Cache => draw_cache(frame, area, app),
        Tab::Backup | Tab::Settings => app.backup.draw(frame, area, app),
        Tab::AuthPlan => draw_auth_plan(frame, area, app),
        Tab::Doctor => draw_doctor(frame, area, app),
    }
}

fn draw_overview(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(6)])
        .split(area);

    if app.partitions.is_empty() {
        let empty = Paragraph::new("No partitions configured.")
            .block(Block::default().borders(Borders::ALL).title("Partitions"))
            .wrap(Wrap { trim: true });
        frame.render_widget(empty, chunks[0]);
    } else {
        let header = Row::new([
            "Name",
            "Mode",
            "Mounted",
            "Auto",
            "Drive Folder",
            "Mount Point",
        ])
        .style(Style::default().add_modifier(Modifier::BOLD));
        let rows: Vec<Row> = app
            .partitions
            .iter()
            .map(|p| {
                let mode = match p.mode {
                    PartitionMode::Crypt => "crypt",
                    PartitionMode::Plain => "plain",
                };
                Row::new([
                    p.name.clone(),
                    mode.to_owned(),
                    if !app.mounts_available {
                        "unknown"
                    } else if p.mounted {
                        "yes"
                    } else {
                        "no"
                    }
                    .to_owned(),
                    if p.auto_mount { "yes" } else { "no" }.to_owned(),
                    p.drive_folder.clone(),
                    p.mount_point.display().to_string(),
                ])
            })
            .collect();
        let widths = [
            Constraint::Length(12),
            Constraint::Length(7),
            Constraint::Length(8),
            Constraint::Length(6),
            Constraint::Length(16),
            Constraint::Min(12),
        ];
        let table = Table::new(rows, widths)
            .header(header)
            .block(Block::default().borders(Borders::ALL).title("Partitions"))
            .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED))
            .highlight_symbol("> ");
        let mut state = TableState::default().with_selected(Some(
            app.selected_partition
                .min(app.partitions.len().saturating_sub(1)),
        ));
        frame.render_stateful_widget(table, chunks[0], &mut state);
    }

    let mut detail_lines = Vec::new();
    if let Some(p) = app.partitions.get(app.selected_partition) {
        let mode = match p.mode {
            PartitionMode::Crypt => "crypt",
            PartitionMode::Plain => "plain",
        };
        detail_lines.push(Line::from(format!(
            "Selected: {} ({mode}) [mounted: {}, auto: {}] -> {}",
            p.name,
            if app.mounts_available {
                p.mounted.to_string()
            } else {
                "unknown".into()
            },
            p.auto_mount,
            p.mount_point.display()
        )));
    } else {
        detail_lines.push(Line::from("Selected: none"));
    }
    detail_lines.push(Line::from(format!("Config: {}", app.display_paths[0])));
    detail_lines.push(Line::from(format!("Systemd dir: {}", app.display_paths[1])));
    let details = Paragraph::new(detail_lines)
        .block(Block::default().borders(Borders::ALL).title("Details"))
        .wrap(Wrap { trim: true });
    frame.render_widget(details, chunks[1]);
}

fn draw_cache(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let mut lines = vec![
        Line::from(format!(
            "Cache directory: {}",
            app.config.cache.dir.display()
        )),
        Line::from(format!(
            "Budget: {} GiB  Max age: {}h  Dir cache: {}h  Poll: {}s",
            app.config.cache.max_size_gib,
            app.config.cache.max_age_hours,
            app.config.cache.dir_cache_hours,
            app.config.cache.poll_interval_secs
        )),
    ];
    if let Some(report) = &app.cache {
        lines.push(Line::from(format!(
            "Exists: {}  Files: {}  Total bytes: {}",
            report.exists, report.file_count, report.total_bytes
        )));
        lines.push(Line::from(format!(
            "Usage: {:.1}% of {} bytes  Over budget: {}",
            report.usage_percent, report.budget_bytes, report.over_budget
        )));
    } else if let Some(err) = &app.cache_error {
        lines.push(Line::from(format!("Cache inspection error: {err}")));
    } else {
        lines.push(Line::from("Cache report unavailable."));
    }
    let widget = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title("Cache"))
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

fn draw_auth_plan(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let mode = match app.auth_plan.mode {
        AuthMode::PersonalOAuth => "personal_oauth",
        AuthMode::WorkspaceServiceAccount => "workspace_service_account",
    };
    let missing = if app.auth_plan.readiness.missing_items.is_empty() {
        "none".to_owned()
    } else {
        app.auth_plan.readiness.missing_items.join(", ")
    };
    let mut lines = vec![
        Line::from(app.auth_plan.summary.clone()),
        Line::from(format!(
            "Mode: {mode}  Credentials ready: {}  Missing: {missing}",
            app.auth_plan.readiness.has_credentials
        )),
        Line::from(app.auth_plan.ssh_remote_command.clone()),
    ];
    if let Some(warning) = &app.auth_plan.readiness.published_warning {
        lines.push(Line::from(Span::styled(
            format!("Warning: {warning}"),
            Style::default().fg(Color::Yellow),
        )));
    }
    lines.push(Line::from("Steps:"));
    for step in &app.auth_plan.steps {
        lines.push(Line::from(format!(
            "{}. {}: {}",
            step.number, step.title, step.action
        )));
        if let Some(url) = &step.url {
            lines.push(Line::from(format!("URL: {url}")));
        }
        if let Some(command) = &step.command {
            lines.push(Line::from(format!("Command: {command}")));
        }
    }
    // A one-cell marker lets us detect the real wrapped end without guessing text width.
    lines.push(Line::styled(
        "-",
        Style::default().add_modifier(Modifier::DIM),
    ));
    let block = Block::default().borders(Borders::ALL).title("Auth Plan");
    let inner = block.inner(area);
    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((app.auth_scroll, 0));
    frame.render_widget(paragraph, area);
    let buffer = frame.buffer_mut();
    let at_end = inner.width == 0
        || inner.height == 0
        || (inner.top()..inner.bottom()).any(|y| {
            (inner.left()..inner.right()).any(|x| buffer[(x, y)].modifier.contains(Modifier::DIM))
        });
    app.auth_at_end.set(at_end);
}

fn draw_doctor(frame: &mut Frame, area: Rect, app: &TuiApp) {
    let title = if app.doctor_stale {
        "Doctor (Previous Results)"
    } else if app.doctor.healthy {
        "Doctor (Local Checks Passed)"
    } else {
        "Doctor (Issues Detected)"
    };
    let header = Row::new(["Check", "Status", "Detail", "Fix Hint"])
        .style(Style::default().add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = app
        .doctor
        .checks
        .iter()
        .map(|check| {
            let status = if check.ok { "OK" } else { "FAIL" };
            let style = if check.ok {
                Style::default().fg(Color::Green)
            } else {
                Style::default().fg(Color::Red)
            };
            Row::new([
                check.name.clone(),
                status.to_owned(),
                check.detail.clone(),
                check.fix_hint.clone().unwrap_or_default(),
            ])
            .style(style)
        })
        .collect();
    let widths = [
        Constraint::Length(14),
        Constraint::Length(8),
        Constraint::Min(20),
        Constraint::Min(16),
    ];
    let table = Table::new(rows, widths)
        .header(header)
        .block(Block::default().borders(Borders::ALL).title(title));
    frame.render_widget(table, area);
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, DisableBracketedPaste, LeaveAlternateScreen, Show);
    }
}

pub fn run_tui(cfg: AppConfig, config_path: PathBuf, systemd_dir: PathBuf) -> anyhow::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        anyhow::bail!("TUI requires an interactive terminal");
    }

    enable_raw_mode()?;
    let _guard = TerminalGuard;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, Hide, EnableBracketedPaste)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    worker::run(&mut terminal, cfg, config_path, systemd_dir)?;

    terminal.show_cursor()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::MockRunner;
    use ratatui::backend::TestBackend;
    use tempfile::tempdir;

    fn sample_config(home: &std::path::Path) -> AppConfig {
        let mut cfg = AppConfig::default_for_home(home);
        cfg.auth.client_id = Some("client-id-123".into());
        cfg.auth.client_secret = Some("super-secret-value".into());
        cfg.partitions[0].crypt_password = Some("super-secret-crypt-pw".into());
        cfg.partitions[0].crypt_salt = Some("super-secret-crypt-salt".into());
        cfg
    }

    fn buffer_to_string(backend: &TestBackend) -> String {
        let buf = backend.buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn tui_renders_all_tabs_at_80x24_without_panic() {
        let dir = tempdir().unwrap();
        let cfg = sample_config(dir.path());
        cfg.save(&dir.path().join("config.toml")).unwrap();
        let runner = Arc::new(MockRunner::default());
        let mut app = TuiApp::new(
            &cfg,
            dir.path().join("config.toml"),
            dir.path().join("systemd"),
            runner,
        );
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();

        let expected_markers = [
            (Tab::Overview, "Partitions"),
            (Tab::Cache, "Cache directory"),
            (Tab::Backup, "No jobs"),
            (Tab::AuthPlan, "Auth Plan"),
            (Tab::Doctor, "Doctor"),
            (Tab::Settings, "Profile label"),
        ];

        for (expected_tab, marker) in expected_markers {
            assert_eq!(app.active_tab, expected_tab);
            terminal.draw(|frame| draw(frame, &app)).unwrap();
            let rendered = buffer_to_string(terminal.backend());
            assert!(
                rendered.contains("Cairndrive"),
                "missing header on {expected_tab:?}"
            );
            assert!(
                rendered.contains(marker),
                "missing marker {marker:?} on {expected_tab:?}:\n{rendered}"
            );
            assert!(!rendered.contains("super-secret-value"));
            assert!(!rendered.contains("super-secret-crypt-pw"));
            assert!(!rendered.contains("super-secret-crypt-salt"));
            assert!(!handle_key(&mut app, KeyCode::Tab));
        }
        assert_eq!(app.active_tab, Tab::Overview);
    }

    #[test]
    fn tui_handles_navigation_and_quit_key() {
        let dir = tempdir().unwrap();
        let mut cfg = sample_config(dir.path());
        let runner = Arc::new(MockRunner::default());
        let mut app = TuiApp::new(
            &cfg,
            dir.path().join("config.toml"),
            dir.path().join("systemd"),
            Arc::clone(&runner) as Arc<dyn CommandRunner>,
        );

        assert!(!handle_key(&mut app, KeyCode::Char('2')));
        assert_eq!(app.active_tab, Tab::Cache);
        assert!(!handle_key(&mut app, KeyCode::Char('3')));
        assert_eq!(app.active_tab, Tab::Backup);
        assert!(!handle_key(&mut app, KeyCode::Char('4')));
        assert_eq!(app.active_tab, Tab::AuthPlan);
        assert!(!handle_key(&mut app, KeyCode::Char('5')));
        assert_eq!(app.active_tab, Tab::Doctor);
        assert!(!handle_key(&mut app, KeyCode::Tab));
        assert_eq!(app.active_tab, Tab::Settings);
        assert!(!handle_key(&mut app, KeyCode::Tab));
        assert_eq!(app.active_tab, Tab::Overview);
        assert!(!handle_key(&mut app, KeyCode::BackTab));
        assert_eq!(app.active_tab, Tab::Settings);
        assert!(!handle_key(&mut app, KeyCode::BackTab));
        assert_eq!(app.active_tab, Tab::Doctor);
        assert!(!handle_key(&mut app, KeyCode::Char('1')));
        assert_eq!(app.active_tab, Tab::Overview);

        assert_eq!(app.selected_partition, 0);
        assert!(!handle_key(&mut app, KeyCode::Char('k')));
        assert_eq!(app.selected_partition, 0);
        assert!(!handle_key(&mut app, KeyCode::Char('j')));
        assert_eq!(app.selected_partition, 1);
        assert!(!handle_key(&mut app, KeyCode::Char('j')));
        assert_eq!(app.selected_partition, 2);
        assert!(!handle_key(&mut app, KeyCode::Char('j')));
        assert_eq!(app.selected_partition, 2);
        assert!(!handle_key(&mut app, KeyCode::Char('k')));
        assert_eq!(app.selected_partition, 1);

        cfg.partitions.clear();
        let mut empty_app = TuiApp::new(
            &cfg,
            dir.path().join("config.toml"),
            dir.path().join("systemd"),
            runner,
        );
        assert!(!handle_key(&mut empty_app, KeyCode::Char('j')));
        assert_eq!(empty_app.selected_partition, 0);
        assert!(!handle_key(&mut empty_app, KeyCode::Char('k')));
        assert_eq!(empty_app.selected_partition, 0);

        assert!(!handle_key(&mut app, KeyCode::Char('x')));
        assert!(handle_key(&mut app, KeyCode::Char('q')));
        assert!(handle_key(&mut app, KeyCode::Esc));
    }

    #[test]
    fn tui_renders_tiny_terminal_without_panic() {
        let dir = tempdir().unwrap();
        let cfg = sample_config(dir.path());
        let runner = Arc::new(MockRunner::default());
        let mut app = TuiApp::new(
            &cfg,
            dir.path().join("config.toml"),
            dir.path().join("systemd"),
            runner,
        );

        for (w, h) in [(20, 8), (10, 5)] {
            let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
            for _ in Tab::ALL {
                terminal.draw(|frame| draw(frame, &app)).unwrap();
                handle_key(&mut app, KeyCode::Tab);
            }
        }
    }

    #[test]
    fn tui_refresh_does_not_leak_parse_details_and_clamps_selection() {
        let dir = tempdir().unwrap();
        let cfg = sample_config(dir.path());
        let config_path = dir.path().join("config.toml");
        std::fs::write(
            &config_path,
            "client_secret = \"super-secret-toml-leak\" invalid",
        )
        .unwrap();
        let runner = Arc::new(MockRunner::default());
        let mut app = TuiApp::new(
            &cfg,
            config_path,
            dir.path().join("systemd"),
            Arc::clone(&runner) as Arc<dyn CommandRunner>,
        );
        app.selected_partition = 99;
        app.refresh(runner);
        assert_eq!(app.selected_partition, 2);
        assert!(!app.status_message.contains("super-secret-toml-leak"));
        assert!(app.status_message.contains("Config reload failed"));
    }
    #[test]
    fn auth_plan_wraps_and_scrolls_to_complete_urls_and_command() {
        let dir = tempdir().unwrap();
        let mut cfg = sample_config(dir.path());
        cfg.auth.client_id = None;
        cfg.auth.client_secret = None;
        let long_name = "x".repeat(160);
        let mut app = TuiApp::new(
            &cfg,
            dir.path().join(&long_name),
            dir.path().join("systemd"),
            Arc::new(MockRunner::default()),
        );
        app.active_tab = Tab::AuthPlan;
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let mut observed = String::new();
        let mut saw_complete_path = false;
        let mut end_screen = None;
        for _ in 0..128 {
            terminal.draw(|frame| draw(frame, &app)).unwrap();
            let screen = buffer_to_string(terminal.backend());
            observed.push_str(&screen);
            let buffer = terminal.backend().buffer();
            let mut body = String::new();
            for y in 5..21 {
                let mut line = String::new();
                for x in 1..79 {
                    line.push_str(buffer[(x, y)].symbol());
                }
                body.push_str(line.trim_end());
            }
            saw_complete_path |= body.contains(&long_name);
            if app.auth_at_end.get() {
                end_screen = Some(screen);
                break;
            }
            handle_key(&mut app, KeyCode::Down);
        }
        assert!(observed.contains("https://console.cloud.google.com/auth/overview"));
        assert!(observed.contains("https://console.cloud.google.com/apis/credentials"));
        assert!(observed.contains("testing mode"));
        assert!(observed.contains("refresh tokens"));
        assert!(observed.contains("seven days"));
        assert!(observed.contains("cairndrive --config"));
        assert!(observed.contains("auth login"));
        assert!(saw_complete_path, "the full long path was not reachable");
        let end_screen = end_screen.expect("the end of the plan was not reachable");
        handle_key(&mut app, KeyCode::Down);
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        assert_eq!(buffer_to_string(terminal.backend()), end_screen);
        handle_key(&mut app, KeyCode::Up);
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        assert_ne!(buffer_to_string(terminal.backend()), end_screen);
    }

    #[test]
    fn unreadable_mounts_are_shown_as_unknown_not_unmounted() {
        let dir = tempdir().unwrap();
        let cfg = sample_config(dir.path());
        let make_app = |mounts| {
            TuiApp::new_with_mounts(
                &cfg,
                dir.path().join("config.toml"),
                dir.path().join("systemd"),
                Arc::new(MockRunner::default()),
                mounts,
            )
        };
        let mut terminal = Terminal::new(TestBackend::new(100, 24)).unwrap();
        let mounted = format!(
            "cairndrive {} fuse rw 0 0\n",
            cfg.partitions[0].mount_point.display()
        );
        terminal
            .draw(|frame| draw(frame, &make_app(Ok(mounted))))
            .unwrap();
        assert!(buffer_to_string(terminal.backend()).contains("mounted: true"));
        let app = make_app(Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private mount detail",
        )));
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let screen = buffer_to_string(terminal.backend());
        assert!(screen.contains("mounted: unknown"), "{screen}");
        assert!(screen.contains("Mount information unavailable"));
        assert!(!screen.contains("mounted: false"));
        assert!(!screen.contains("private mount detail"));
        let app = make_app(Ok(String::new()));
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        assert!(buffer_to_string(terminal.backend()).contains("mounted: false"));
    }

    #[test]
    fn auth_readiness_uses_real_credentials_on_initial_load_and_refresh() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let mut cfg = sample_config(dir.path());
        cfg.auth.oauth_published = true;
        cfg.auth.client_secret = None;
        let runner = Arc::new(MockRunner::default());
        let mut app = TuiApp::new(
            &cfg,
            config_path.clone(),
            dir.path().join("systemd"),
            Arc::clone(&runner) as Arc<dyn CommandRunner>,
        );
        assert!(!app.auth_plan.readiness.has_credentials);
        assert!(
            !app.doctor
                .checks
                .iter()
                .find(|check| check.name == "auth")
                .unwrap()
                .ok
        );
        cfg.auth.client_secret = Some("valid-secret".into());
        cfg.save(&config_path).unwrap();
        app.refresh(Arc::clone(&runner) as Arc<dyn CommandRunner>);
        assert!(app.auth_plan.readiness.has_credentials);
        assert!(
            app.doctor
                .checks
                .iter()
                .find(|check| check.name == "auth")
                .unwrap()
                .ok
        );
        cfg.auth.client_secret = None;
        cfg.save(&config_path).unwrap();
        app.refresh(runner);
        assert!(!app.auth_plan.readiness.has_credentials);
        assert!(
            !app.doctor
                .checks
                .iter()
                .find(|check| check.name == "auth")
                .unwrap()
                .ok
        );
        cfg.auth.client_secret = Some("valid-secret".into());
        cfg.save(&config_path).unwrap();
        app.refresh(Arc::new(MockRunner::default()));
        assert!(app.auth_plan.readiness.has_credentials);
        assert!(
            app.doctor
                .checks
                .iter()
                .find(|check| check.name == "auth")
                .unwrap()
                .ok
        );
        cfg.auth.client_secret = Some(String::new());
        std::fs::write(&config_path, toml::to_string_pretty(&cfg).unwrap()).unwrap();
        app.refresh(Arc::new(MockRunner::default()));
        assert!(app.auth_plan.readiness.has_credentials);
        assert!(
            app.doctor
                .checks
                .iter()
                .find(|check| check.name == "auth")
                .unwrap()
                .ok
        );
        assert_eq!(
            app.status_message,
            "Config reload failed (validation error); keeping previous configuration"
        );
        std::fs::write(&config_path, "invalid = [").unwrap();
        app.refresh(Arc::new(MockRunner::default()));
        assert!(app.auth_plan.readiness.has_credentials);
        assert!(!app.mounts_available);
        let mut terminal = Terminal::new(TestBackend::new(100, 24)).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        assert!(buffer_to_string(terminal.backend()).contains("mounted: unknown"));
        app.active_tab = Tab::Doctor;
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        assert!(buffer_to_string(terminal.backend()).contains("Doctor (Previous Results)"));
    }

    #[test]
    fn auth_command_omits_secret_in_configuration_path_alone() {
        let dir = tempdir().unwrap();
        let mut cfg = sample_config(dir.path());
        let secret = "client's-secret";
        cfg.auth.client_secret = Some(secret.into());
        let app = TuiApp::new(
            &cfg,
            dir.path().join(secret),
            dir.path().join("systemd"),
            Arc::new(MockRunner::default()),
        );
        assert!(app.auth_plan.readiness.has_credentials);
        assert!(app
            .auth_plan
            .steps
            .iter()
            .all(|step| step.command.is_none()));
        assert!(!app.display_paths[0].contains(secret));
    }

    #[test]
    fn tui_redacts_secrets_embedded_in_paths_names_and_diagnostics() {
        let dir = tempdir().unwrap();
        let mut cfg = sample_config(dir.path());
        let secret = "s3cr'et";
        let password = "super-secret-crypt-pw";
        let salt = "super-secret-crypt-salt";
        cfg.auth.client_secret = Some(secret.into());
        cfg.auth.remote_name = format!("remote-{secret}");
        cfg.partitions[0].name = format!("part-{secret}");
        cfg.partitions[0].drive_folder = format!("folder-{password}");
        cfg.partitions[0].mount_point = dir.path().join(salt);
        let not_a_dir = dir.path().join("file");
        std::fs::write(&not_a_dir, b"file").unwrap();
        cfg.cache.dir = not_a_dir.join(secret);
        cfg.backup.repo_folder = format!("backup/{password}");
        cfg.backup.password_file = dir.path().join(salt);
        cfg.backup.sources = vec![dir.path().join(secret)];
        let runner = Arc::new(MockRunner::default());
        let mut app = TuiApp::new_with_mounts(
            &cfg,
            dir.path().join(secret),
            dir.path().join("systemd"),
            runner,
            Ok(String::new()),
        );
        assert!(app.auth_plan.readiness.has_credentials);
        assert!(app
            .auth_plan
            .steps
            .iter()
            .all(|step| step.command.is_none()));
        let mut terminal = Terminal::new(TestBackend::new(160, 40)).unwrap();
        for tab in Tab::ALL {
            app.active_tab = tab;
            terminal.draw(|frame| draw(frame, &app)).unwrap();
            let screen = buffer_to_string(terminal.backend());
            for value in [secret, password, salt, "s3cr'\\''et"] {
                assert!(
                    !screen.contains(value),
                    "secret visible on {tab:?}: {screen}"
                );
            }
            if tab == Tab::Cache {
                assert!(screen.contains("Cache information is unavailable"));
            }
            if tab == Tab::AuthPlan {
                assert!(screen.contains("Authorization command omitted"));
            }
            if tab == Tab::Doctor {
                assert!(!screen.contains("part-s3cr"), "{screen}");
                assert!(screen.contains("Issues Detected"), "{screen}");
            }
        }
    }
}
