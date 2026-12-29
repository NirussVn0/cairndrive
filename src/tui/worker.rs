use super::{
    backup::{Desk, Task},
    *,
};
use crate::jobs::{self, Action, Settings};
use std::{
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread,
};

enum Update {
    Refresh(Box<Result<TuiApp, ConfigError>>),
    Finished {
        desk: Box<Desk>,
        result: anyhow::Result<String>,
        next: Option<Action>,
        origin: Tab,
    },
}

fn spawn(work: impl FnOnce() -> Update + Send + 'static) -> io::Result<Receiver<Update>> {
    let (send, receive) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("cairndrive-tui".into())
        .spawn(move || {
            let _ = send.send(work());
        })?;
    Ok(receive)
}

fn perform(
    path: PathBuf,
    expected: Settings,
    task: Task,
    origin: Tab,
    display: AppConfig,
) -> Update {
    let mut next = None;
    let mut desk = Desk::unavailable();
    let result = (|| {
        let cfg = AppConfig::load(&path).map_err(|_| anyhow::anyhow!("Cannot reload config"))?;
        anyhow::ensure!(
            display_config(&cfg) == display,
            "Profile changed. Reload before proceeding."
        );
        let result = match task {
            Task::Save(settings) => jobs::save(&path, &expected, &settings)
                .map(|()| "Settings saved. Use t to apply timer changes.".to_owned()),
            Task::Preview(id, after) => {
                next = Some(after);
                jobs::execute_reviewed(&path, Action::Preview(id), &expected)
            }
            Task::Execute(action) => jobs::execute_reviewed(&path, action, &expected),
        };
        desk = Desk::load(&path, &cfg);
        result
            .map(|text| redact_text(&cfg, &text))
            .map_err(|err| anyhow::anyhow!("{}", redact_text(&cfg, &err.to_string())))
    })();
    Update::Finished {
        desk: Box::new(desk),
        result,
        next,
        origin,
    }
}

fn apply(app: &mut TuiApp, update: Update) {
    match update {
        Update::Refresh(result) => app.apply_refresh(*result),
        Update::Finished {
            desk,
            result,
            next,
            origin,
        } => {
            app.active_tab = origin;
            app.status_message = if desk.unavailable {
                "Reload required"
            } else if result.is_err() {
                "Action failed"
            } else {
                "Ready"
            }
            .into();
            app.backup.finish(
                *desk,
                result,
                next,
                &app.display_paths[0],
                &app.config.backup.repo_folder,
            );
        }
    }
}

fn input(app: &mut TuiApp, event: Event) -> bool {
    match event {
        Event::Paste(text) => app.backup.paste(&text),
        Event::Key(key) if key.kind == KeyEventKind::Press => {
            if key.modifiers.contains(KeyModifiers::CONTROL) {
                match key.code {
                    KeyCode::Char('u') => app.backup.clear_input(),
                    KeyCode::Char('s') => app.backup.review_draft(),
                    _ => {}
                }
            } else if !key.modifiers.contains(KeyModifiers::ALT) {
                return handle_key(app, key.code);
            }
        }
        _ => {}
    }
    false
}

pub(super) fn run(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    cfg: AppConfig,
    path: PathBuf,
    systemd_dir: PathBuf,
) -> anyhow::Result<()> {
    let receiver = spawn(move || {
        Update::Refresh(Box::new(Ok(TuiApp::new(
            &cfg,
            path,
            systemd_dir,
            Arc::new(SystemRunner),
        ))))
    })?;
    let mut app: Option<TuiApp> = None;
    let mut worker = Some(receiver);
    let mut dirty = true;
    loop {
        if let Some(rx) = &worker {
            match rx.recv_timeout(Duration::from_millis(8)) {
                Ok(update) => {
                    if let Some(current) = &mut app {
                        apply(current, update);
                    } else if let Update::Refresh(first) = update {
                        app = Some((*first)?);
                    }
                    worker = None;
                    dirty = true;
                }
                Err(RecvTimeoutError::Disconnected) => {
                    let Some(current) = &mut app else {
                        anyhow::bail!("Startup scan stopped unexpectedly")
                    };
                    current.backup = Desk::unavailable();
                    current.status_message =
                        "Worker stopped. Check history before retrying; r to reload.".into();
                    worker = None;
                    dirty = true;
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
        if dirty {
            terminal.draw(|frame| match &app {
                Some(current) => draw(frame, current),
                None => frame.render_widget(
                    Paragraph::new("Cairndrive   Reading local status...   q Quit"),
                    frame.area(),
                ),
            })?;
            dirty = false;
        }
        // Block indefinitely while idle. Poll only to collect outstanding work.
        if worker.is_some() && !event::poll(Duration::ZERO)? {
            continue;
        }
        let event = event::read()?;
        dirty = matches!(
            event,
            Event::Resize(..)
                | Event::Paste(_)
                | Event::Key(event::KeyEvent {
                    kind: KeyEventKind::Press,
                    ..
                })
        );
        let Some(current) = &mut app else {
            if matches!(
                event,
                Event::Key(event::KeyEvent {
                    code: KeyCode::Char('q') | KeyCode::Esc,
                    ..
                })
            ) {
                break;
            }
            continue;
        };
        if matches!(
            event,
            Event::Key(event::KeyEvent {
                code: KeyCode::Char('r'),
                kind: KeyEventKind::Press,
                ..
            })
        ) && !current.backup.accepts_input()
            && worker.is_none()
        {
            let config = current.config_path.clone();
            let systemd = current.systemd_dir.clone();
            worker = Some(spawn(move || {
                Update::Refresh(Box::new(
                    AppConfig::load(&config)
                        .map(|cfg| TuiApp::new(&cfg, config, systemd, Arc::new(SystemRunner))),
                ))
            })?);
            current.backup.busy = true;
            current.status_message = "Refreshing local status...".into();
            continue;
        }
        if input(current, event) {
            break;
        }
        if let Some(task) = current.backup.pending.take() {
            let expected = current.backup.settings.clone();
            let path = current.config_path.clone();
            let origin = current.active_tab;
            let display = current.config.clone();
            current.status_message = format!("{}... Wait before quitting.", task.stage());
            current.backup.start();
            worker = Some(spawn(move || {
                perform(path, expected, task, origin, display)
            })?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_rename_preserves_config_and_rejects_stale_editor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profile.toml");
        let cfg = AppConfig::default_for_home(dir.path());
        cfg.save(&path).unwrap();
        let original = std::fs::read(&path).unwrap();
        let expected = jobs::load(&path).unwrap();
        let rename = |name: &str| {
            let mut next = expected.clone();
            next.profile_label = name.into();
            let update = perform(
                path.clone(),
                expected.clone(),
                Task::Save(next),
                Tab::Settings,
                display_config(&cfg),
            );
            let Update::Finished { result, .. } = update else {
                panic!("Expected save result")
            };
            result
        };
        rename("家庭").unwrap();
        assert!(rename("stale").is_err());
        assert_eq!(jobs::load(&path).unwrap().profile_label, "家庭");
        assert_eq!(std::fs::read(path).unwrap(), original);
    }
}
