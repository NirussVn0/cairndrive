use super::*;
use crate::jobs::{self, Action, Job, Settings};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

pub(super) enum Task {
    Save(Settings),
    Execute(Action),
    Preview(String, Action),
}

impl Task {
    pub(super) fn stage(&self) -> &'static str {
        match self {
            Self::Save(_) => "Saving local settings",
            Self::Preview(..) | Self::Execute(Action::Preview(_)) => "Inspecting local sources",
            Self::Execute(Action::Run(_)) => "Backing up and verifying restore",
            Self::Execute(Action::Bind(_)) => "Checking Drive identity",
            Self::Execute(Action::Schedule(_)) => "Applying user timer",
            Self::Execute(Action::Status(_)) => "Reading user timer",
            Self::Execute(Action::History) => "Reading snapshot history",
            Self::Execute(Action::Verify(_)) => "Verifying snapshot",
            Self::Execute(Action::Restore { .. }) => "Restoring snapshot",
        }
    }
}

enum Field {
    Profile,
    Id,
    Name,
    Directory,
    Project,
    Schedule,
    Verify,
    Restore,
    Destination(String),
}

impl Field {
    fn prompt(&self) -> &'static str {
        match self {
            Self::Profile => "Profile label (empty resets)",
            Self::Id => "Permanent job ID (lowercase ASCII slug)",
            Self::Name => "Job display name",
            Self::Directory => "Directory (absolute path)",
            Self::Project => "Code project (absolute Git root)",
            Self::Schedule => "Daily local time (HH:MM or off)",
            Self::Verify => "Snapshot ID to verify",
            Self::Restore => "Snapshot ID to restore",
            Self::Destination(_) => "New absolute path in a private directory",
        }
    }
}

struct Input {
    field: Field,
    text: String,
    cursor: usize,
}

impl Input {
    fn insert(&mut self, text: &str) {
        if self.text.len() + text.len() <= 4096 && !text.chars().any(char::is_control) {
            self.text.insert_str(self.cursor, text);
            self.cursor += text.len();
        }
    }

    fn key(&mut self, key: KeyCode) {
        match key {
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.text.len(),
            KeyCode::Left | KeyCode::Backspace => {
                if let Some((at, _)) = self.text[..self.cursor].char_indices().next_back() {
                    if key == KeyCode::Backspace {
                        self.text.remove(at);
                    }
                    self.cursor = at;
                }
            }
            KeyCode::Right => {
                if let Some(c) = self.text[self.cursor..].chars().next() {
                    self.cursor += c.len_utf8();
                }
            }
            KeyCode::Delete if self.cursor < self.text.len() => {
                self.text.remove(self.cursor);
            }
            KeyCode::Char(c) => self.insert(c.encode_utf8(&mut [0; 4])),
            _ => {}
        }
    }

    fn visible(&self, width: usize) -> String {
        let mut left = &self.text[..self.cursor];
        let mut cells = left.width();
        while cells >= width && !left.is_empty() {
            let c = left.chars().next().unwrap();
            cells = cells.saturating_sub(c.width().unwrap_or_default());
            left = &left[c.len_utf8()..];
        }
        format!("{left}▏{}", &self.text[self.cursor..])
    }
}

#[derive(Default)]
pub(super) struct Desk {
    pub(super) settings: Settings,
    pub(super) unavailable: bool,
    pub(super) busy: bool,
    pub(super) pending: Option<Task>,
    pub(super) scroll: Cell<usize>,
    end: Cell<bool>,
    receipt: Vec<String>,
    selected: usize,
    draft: Option<Job>,
    path: usize,
    input: Option<Input>,
    review: Option<Task>,
    output: String,
    message: String,
}

impl Desk {
    pub(super) fn unavailable() -> Self {
        Self {
            unavailable: true,
            ..Self::default()
        }
    }

    pub(super) fn start(&mut self) {
        self.busy = true;
        self.output.clear();
        self.message.clear();
        self.scroll.set(0);
    }

    pub(super) fn clear_input(&mut self) {
        if let Some(input) = &mut self.input {
            input.text.clear();
            input.cursor = 0;
        }
    }

    pub(super) fn review_draft(&mut self) {
        if !self.busy && self.draft.is_some() && self.input.is_none() && self.review.is_none() {
            self.edit(KeyCode::Char('s'));
        }
    }

    pub(super) fn load(path: &Path, cfg: &AppConfig) -> Self {
        let Ok(settings) = jobs::load(path) else {
            return Self::unavailable();
        };
        // Never edit a redacted copy. Refuse to display sidecar fields containing credentials.
        let sensitive = |value: &str| configured_secrets(cfg).any(|s| value.contains(s));
        if sensitive(&settings.profile_label)
            || settings.jobs.iter().any(|j| {
                sensitive(&j.name)
                    || sensitive(&j.id)
                    || j.projects
                        .iter()
                        .chain(&j.directories)
                        .any(|p| sensitive(&p.to_string_lossy()))
            })
        {
            return Self::unavailable();
        }
        let receipt = settings
            .jobs
            .iter()
            .map(|job| match jobs::last_success(path, &job.id) {
                Ok(Some(line)) => redact_text(cfg, &line),
                Ok(None) => "none recorded".into(),
                Err(_) => "unavailable".into(),
            })
            .collect();
        Self {
            settings,
            receipt,
            ..Self::default()
        }
    }

    pub(super) fn label(&self) -> &str {
        &self.settings.profile_label
    }

    pub(super) fn accepts_input(&self) -> bool {
        self.input.is_some()
            || self.review.is_some()
            || self.draft.is_some()
            || !self.output.is_empty()
    }

    pub(super) fn paste(&mut self, text: &str) {
        if let Some(input) = &mut self.input {
            input.insert(text);
        }
    }

    fn prompt(&mut self, field: Field, text: String) {
        self.scroll.set(0);
        self.input = Some(Input {
            field,
            cursor: text.len(),
            text,
        });
        self.message.clear();
    }

    fn confirm(&mut self, task: Task, details: String) {
        self.review = Some(task);
        self.output = details;
        self.scroll.set(0);
        self.end.set(false);
    }

    fn save(&mut self, next: Settings) {
        if let Err(error) = jobs::validate(&next) {
            self.message = error.to_string();
            return;
        }
        let mut details = format!(
            "Save local settings?\nProfile label: {} -> {}",
            self.label(),
            next.profile_label
        );
        if let Some(job) = &self.draft {
            details.push_str(&format!("\n{}\nSource or time changes require a verified run and timer reapplication with t.",summary(job)));
        }
        self.confirm(Task::Save(next), details);
    }

    fn submit(&mut self) {
        let Input { field, text, .. } = self.input.take().unwrap();
        self.message.clear();
        if text.trim().is_empty() && !matches!(field, Field::Profile) {
            self.prompt(field, text);
            self.message = "A value is required".into();
            return;
        }
        match field {
            Field::Profile => {
                let mut next = self.settings.clone();
                next.profile_label = text;
                self.save(next);
            }
            Field::Id => {
                if self.settings.jobs.iter().any(|job| job.id == text)
                    || !crate::config::is_valid_partition_name(&text)
                {
                    self.prompt(Field::Id, text);
                    self.message = "Use a unique ID of 1-32 lowercase letters, digits, underscores or hyphens starting with a letter or digit".into();
                    return;
                }
                self.draft = Some(Job {
                    name: text.clone(),
                    id: text,
                    ..Job::default()
                });
                self.path = 0;
            }
            Field::Name => self.draft.as_mut().unwrap().name = text,
            Field::Directory | Field::Project | Field::Destination(_)
                if !Path::new(&text).is_absolute() =>
            {
                self.prompt(field, text);
                self.message = "Use an absolute path starting with /".into();
            }
            Field::Directory | Field::Project => {
                let job = self.draft.as_mut().unwrap();
                if matches!(field, Field::Project) {
                    self.path = job.projects.len();
                    job.projects.push(text.into());
                } else {
                    self.path = job.projects.len() + job.directories.len();
                    job.directories.push(text.into());
                }
            }
            Field::Schedule => {
                if text != "off" && !valid_time(&text) {
                    self.prompt(Field::Schedule, text);
                    self.message = "Use 00:00 through 23:59 or off".into();
                    return;
                }
                self.draft.as_mut().unwrap().schedule = (text != "off").then_some(text);
            }
            Field::Verify => self.pending = Some(Task::Execute(Action::Verify(text))),
            Field::Restore => self.prompt(Field::Destination(text), String::new()),
            Field::Destination(snapshot) => {
                let details = format!("Restore named job pack {snapshot}?\nCreate new folder: {text}\nExisting folders cannot be overwritten. Use the CLI for raw backups.");
                self.confirm(
                    Task::Execute(Action::Restore {
                        snapshot,
                        destination: text.into(),
                    }),
                    details,
                );
            }
        }
    }

    fn edit(&mut self, key: KeyCode) {
        let job = self.draft.as_mut().unwrap();
        let count = job.projects.len() + job.directories.len();
        self.message.clear();
        match key {
            KeyCode::Esc => self.draft = None,
            KeyCode::Char('a') => job.agents = !job.agents,
            KeyCode::Char('h') => job.harmer = !job.harmer,
            KeyCode::Char('u') => job.untracked = !job.untracked,
            KeyCode::Char('n') | KeyCode::Enter => {
                let name = job.name.clone();
                self.prompt(Field::Name, name);
            }
            KeyCode::Char('d') => self.prompt(Field::Directory, String::new()),
            KeyCode::Char('p') => self.prompt(Field::Project, String::new()),
            KeyCode::Char('t') => self.prompt(Field::Schedule, String::new()),
            KeyCode::Char('j') | KeyCode::Down => {
                self.path = (self.path + 1).min(count.saturating_sub(1))
            }
            KeyCode::Char('k') | KeyCode::Up => self.path = self.path.saturating_sub(1),
            KeyCode::Char('x') if count > 0 => {
                if self.path < job.projects.len() {
                    job.projects.remove(self.path);
                } else {
                    job.directories.remove(self.path - job.projects.len());
                }
                self.path = self.path.min(count.saturating_sub(2));
            }
            KeyCode::Char('s') => {
                let mut next = self.settings.clone();
                if let Some(existing) = next.jobs.iter_mut().find(|j| j.id == job.id) {
                    *existing = job.clone();
                } else {
                    next.jobs.push(job.clone());
                }
                self.save(next);
            }
            _ => {}
        }
    }

    pub(super) fn key(&mut self, key: KeyCode, tab: Tab, profile: &str, repo: &str) -> bool {
        if let Some(input) = &mut self.input {
            match key {
                KeyCode::Esc => {
                    self.input = None;
                    self.message.clear();
                }
                KeyCode::Enter => self.submit(),
                _ => input.key(key),
            }
            return true;
        }
        match key {
            KeyCode::PageDown | KeyCode::Char(']') => {
                self.scroll.set(self.scroll.get().saturating_add(1));
                return true;
            }
            KeyCode::PageUp | KeyCode::Char('[') => {
                self.scroll.set(self.scroll.get().saturating_sub(1));
                return true;
            }
            _ => {}
        }
        if self.busy {
            return false;
        }
        if !self.output.is_empty() {
            if self.review.is_none()
                && matches!(
                    key,
                    KeyCode::Char('1'..='6' | 's')
                        | KeyCode::Tab
                        | KeyCode::BackTab
                        | KeyCode::Left
                        | KeyCode::Right
                )
            {
                self.output.clear();
                self.scroll.set(0);
                return false;
            }
            match key {
                KeyCode::Char('y') if self.review.is_some() && self.end.get() => {
                    self.pending = self.review.take();
                    self.output.clear();
                }
                KeyCode::Esc | KeyCode::Char('q') => {
                    self.review = None;
                    self.output.clear();
                    self.scroll.set(0);
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    self.scroll.set(self.scroll.get().saturating_add(1))
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.scroll.set(self.scroll.get().saturating_sub(1))
                }
                KeyCode::Char('v') if self.review.is_none() && !self.unavailable => {
                    self.prompt(Field::Verify, String::new())
                }
                KeyCode::Char('o') if self.review.is_none() && !self.unavailable => {
                    self.prompt(Field::Restore, String::new())
                }
                _ => {}
            }
            return true;
        }
        self.scroll.set(0);
        if self.draft.is_some() {
            self.edit(key);
            return true;
        }
        if self.unavailable {
            return false;
        }
        self.message.clear();
        let jobs = &self.settings.jobs;
        match key {
            KeyCode::Down | KeyCode::Char('j') => {
                self.selected = (self.selected + 1).min(jobs.len().saturating_sub(1))
            }
            KeyCode::Up | KeyCode::Char('k') => self.selected = self.selected.saturating_sub(1),
            KeyCode::Char('l') => self.prompt(Field::Profile, self.label().to_owned()),
            KeyCode::Char('n') => self.prompt(Field::Id, String::new()),
            KeyCode::Char('h') => self.pending = Some(Task::Execute(Action::History)),
            KeyCode::Char('v') => self.prompt(Field::Verify, String::new()),
            KeyCode::Char('o') => self.prompt(Field::Restore, String::new()),
            KeyCode::Char('?') => {
                self.output = format!("{HELP}\nConfig: {profile}\nRepository: {repo}")
            }
            KeyCode::Char('e' | 'p' | 'b' | 'R' | 't' | 'i') | KeyCode::Enter => {
                let Some(job) = jobs.get(self.selected) else {
                    self.message = "No jobs. Press n to create one.".into();
                    return true;
                };
                let id = job.id.clone();
                match key {
                    KeyCode::Char('e') | KeyCode::Enter
                        if key != KeyCode::Enter || tab == Tab::Settings =>
                    {
                        self.draft = Some(job.clone());
                        self.path = 0;
                    }
                    KeyCode::Char('i') => self.pending = Some(Task::Execute(Action::Status(id))),
                    KeyCode::Char('b') => {
                        self.pending = Some(Task::Preview(id.clone(), Action::Bind(id)))
                    }
                    KeyCode::Char('t') if job.schedule.is_none() => self.confirm(
                        Task::Execute(Action::Schedule(id)),
                        format!("Disable user timer for {}?\nConfig: {profile}", job.id),
                    ),
                    KeyCode::Char('R' | 't') if job.pin.is_none() => {
                        self.message = "Unbound. Use b to review and pin Drive first.".into()
                    }
                    KeyCode::Char('R') => {
                        self.pending = Some(Task::Preview(id.clone(), Action::Run(id)))
                    }
                    KeyCode::Char('t') => {
                        self.pending = Some(Task::Preview(id.clone(), Action::Schedule(id)))
                    }
                    _ => self.pending = Some(Task::Execute(Action::Preview(id))),
                }
            }
            _ => return false,
        }
        true
    }

    pub(super) fn finish(
        &mut self,
        mut fresh: Self,
        result: anyhow::Result<String>,
        next: Option<Action>,
        app_profile: &str,
        repo: &str,
    ) {
        let id = self
            .draft
            .as_ref()
            .or_else(|| self.settings.jobs.get(self.selected))
            .map(|job| &job.id);
        fresh.selected = fresh
            .settings
            .jobs
            .iter()
            .position(|job| Some(&job.id) == id)
            .unwrap_or_default();
        match result {
            Err(error) => {
                fresh.output = format!("Failed: {error}\nCheck status and history before retrying.")
            }
            Ok(text) => {
                if let Some(action) = next {
                    if fresh.unavailable || fresh.settings != self.settings {
                        fresh.output = "Settings changed during preview. Review again.".into();
                    } else {
                        let job = &fresh.settings.jobs[fresh.selected];
                        let question = match action {
                            Action::Bind(_) if job.pin.is_some() => "Verify the existing identity pin? Create a new job for a different destination.",
                            Action::Bind(_) => "Pin the current Drive account, repository and key? Check the signed-in account first.",
                            Action::Run(_) => "Upload now and verify by restoring?",
                            _ => "Install and enable a daily user timer? This permits unattended uploads.",
                        };
                        let details = format!("{question}\nConfig: {app_profile}\nRepository: {repo}\n{}\nLocal preview:\n{text}",summary(job));
                        fresh.confirm(Task::Execute(action), details);
                    }
                } else {
                    fresh.output = text;
                }
            }
        }
        *self = fresh;
    }

    pub(super) fn hint(&self) -> &'static str {
        if self.input.is_some() {
            "Enter: accept  Esc: back  Left/Right: move  Ctrl+U: clear"
        } else if self.review.is_some() && !self.end.get() {
            "j: read more  Esc: cancel"
        } else if self.review.is_some() {
            "y: confirm  Esc: cancel  j/k: scroll"
        } else if !self.output.is_empty() {
            "Esc: back  j/k: scroll  v: verify  o: restore"
        } else if self.draft.is_some() {
            "s: review  Esc: cancel  [ ] scroll  j/k: select path  x: remove"
        } else if self.unavailable {
            "r: reload  q: quit"
        } else {
            "?: help  [ ] scroll  j/k: select job  r: refresh  Tab: switch  q: quit"
        }
    }

    pub(super) fn draw(&self, frame: &mut Frame, area: Rect, app: &TuiApp) {
        let mut text = String::new();
        if self.unavailable {
            text.push_str("Settings unavailable. Check profile and sidecar, then r to reload.\n");
        }
        if !self.message.is_empty() {
            text.push_str(&self.message);
            text.push('\n');
        }
        if let Some(input) = &self.input {
            let [line, rest] =
                Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(area);
            frame.render_widget(
                Paragraph::new(input.visible(line.width.into()))
                    .style(Style::default().fg(Color::Yellow)),
                line,
            );
            text.push_str(input.field.prompt());
            if !self.output.is_empty() {
                text.push('\n');
                text.push_str(&self.output);
            }
            self.render(frame, rest, &text);
            return;
        }
        if !self.output.is_empty() {
            text.push_str(&self.output);
        } else if let Some(job) = &self.draft {
            text.push_str("Edit job   n Name   a Agents   h Harmer   u Untracked\np Add project   d Add directory   t Time/off   s Review\n");
            if let Some(path) = job.projects.iter().chain(&job.directories).nth(self.path) {
                text.push_str(&format!("Selected for x: {}\n", path.display()));
            }
            text.push_str(&summary(job));
        } else if !self.unavailable {
            if app.active_tab == Tab::Settings {
                text.push_str(&format!(
                    "Profile label: {}   l Rename profile\n",
                    self.label()
                ));
            }
            text.push_str("n New job   e Edit   p Preview   b Pin Drive   R Run now\ni Timer status   t Apply timer   h History   v Verify   o Restore\n");
            if let Some(job) = self.settings.jobs.get(self.selected) {
                text.push_str(&format!("\nJob {}/{}   j/k to change\n{}\nLast verified (local): {}\nTimer state: i to check\n",self.selected+1,self.settings.jobs.len(),summary(job),self.receipt[self.selected]));
                for (index, job) in self.settings.jobs.iter().enumerate() {
                    text.push_str(&format!(
                        "\n{} {} ({})",
                        if index == self.selected { ">" } else { " " },
                        job.name,
                        job.id
                    ));
                }
            } else {
                text.push_str("\nNo jobs. Press n, choose an ID, then select sources.\nReview with s, preview with p and pin with b before uploading.");
            }
            let token = app
                .doctor
                .checks
                .iter()
                .any(|check| check.name == "token" && check.ok);
            text.push_str(&format!("\nCredentials configured: {}   Local token readable: {}\nDrive access not checked on startup.\nRepository: {}\nConfig: {}",app.auth_plan.readiness.has_credentials,token,app.config.backup.repo_folder,app.display_paths[0]));
            if app.active_tab == Tab::Backup {
                text.push_str(&format!(
                    "\nRaw backup (separate): {}\nExcludes: {}\nRaw backup sources:",
                    app.config.backup.schedule,
                    app.config.backup.excludes.join(", ")
                ));
                for path in &app.config.backup.sources {
                    text.push_str(&format!("\n{}", path.display()));
                }
            }
        }
        self.render(frame, area, &text);
    }

    fn render(&self, frame: &mut Frame, area: Rect, text: &str) {
        let width = usize::from(area.width);
        let height = usize::from(area.height);
        if width == 0 || height == 0 {
            self.end.set(false);
            return;
        }
        let mut lines = Vec::new();
        for line in text.lines() {
            let mut row = String::new();
            let mut used = 0;
            for c in line.chars() {
                let c = if c.is_control() { '�' } else { c };
                let cells = c.width().unwrap_or_default();
                if used + cells > width && used > 0 {
                    lines.push(Line::from(std::mem::take(&mut row)));
                    used = 0;
                }
                row.push(c);
                used += cells;
            }
            lines.push(Line::from(row));
        }
        let max = lines.len().saturating_sub(height);
        let start = self.scroll.get().min(max);
        self.scroll.set(start);
        self.end.set(start == max && width >= 2);
        let visible: Vec<_> = lines.into_iter().skip(start).take(height).collect();
        frame.render_widget(Paragraph::new(visible), area);
    }
}

fn valid_time(value: &str) -> bool {
    let b = value.as_bytes();
    matches!(
        b,
        [b'0'..=b'1', b'0'..=b'9', b':', b'0'..=b'5', b'0'..=b'9']
            | [b'2', b'0'..=b'3', b':', b'0'..=b'5', b'0'..=b'9']
    )
}

fn summary(job: &Job) -> String {
    let mut text = format!("{} ({})   Drive: {}   Daily local: {}\nAgents: {}   Harmer: {}   Untracked: {}\nFull restore + comparison required.",job.name,job.id,if job.pin.is_some(){"bound"}else{"unbound"},job.schedule.as_deref().unwrap_or("off"),job.agents,job.harmer,job.untracked);
    if !job.projects.is_empty() {
        text.push_str("\nWorking trees only. No history, submodule checkout or LFS fetch.");
    }
    for path in &job.projects {
        text.push_str(&format!("\nCode: {}", path.display()));
    }
    for path in &job.directories {
        text.push_str(&format!("\nDirectory: {}", path.display()));
    }
    text
}

const HELP: &str = "Settings and Backup\nl Rename profile   n New job   e Edit job\nEditor: n Name, a Agent files, h Harmer, u Include untracked code\np Add Git root, d Add directory, j/k Select path, x Remove path\nt Daily local time or off, s Review draft, Esc Discard\np Preview local files   b Pin current Drive identity   R Run now\ni Read actual timer status   t Apply or disable user timer\nSaving a time does not install a timer. Check for legacy timers first.\nh Remote history   v Verify snapshot   o Restore to new folder\n[ ] Scroll details   r Reload   Tab Switch view   q Quit";

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn press(desk: &mut Desk, code: KeyCode) {
        assert!(desk.key(code, Tab::Settings, "profile", "repo"));
    }

    fn type_text(desk: &mut Desk, text: &str) {
        for c in text.chars() {
            press(desk, KeyCode::Char(c));
        }
    }

    #[test]
    fn editor_preserves_unicode_and_navigation_keys_and_cancel_discards_changes() {
        let mut desk = Desk::default();
        type_text(&mut desk, "nwork_1");
        press(&mut desk, KeyCode::Enter);
        type_text(&mut desk, "ahn");
        desk.clear_input();
        type_text(&mut desk, "q6rs界");
        press(&mut desk, KeyCode::Left);
        press(&mut desk, KeyCode::Backspace);
        press(&mut desk, KeyCode::Enter);
        type_text(&mut desk, "p/src/树");
        press(&mut desk, KeyCode::Enter);
        type_text(&mut desk, "ud/docs");
        press(&mut desk, KeyCode::Enter);
        type_text(&mut desk, "xt24:00");
        press(&mut desk, KeyCode::Enter);
        assert!(desk.input.is_some());
        desk.clear_input();
        type_text(&mut desk, "23:59");
        press(&mut desk, KeyCode::Enter);
        let job = desk.draft.as_ref().unwrap();
        assert_eq!(job.name, "q6r界");
        assert_eq!(job.id, "work_1");
        assert!(job.harmer && job.agents && job.untracked && job.pin.is_none());
        assert_eq!(job.projects, [PathBuf::from("/src/树")]);
        assert!(job.directories.is_empty());
        assert_eq!(job.schedule.as_deref(), Some("23:59"));
        type_text(&mut desk, "toff");
        press(&mut desk, KeyCode::Enter);
        assert!(desk.draft.as_ref().unwrap().schedule.is_none());
        type_text(&mut desk, "s");
        press(&mut desk, KeyCode::Esc);
        press(&mut desk, KeyCode::Esc);
        assert!(desk.pending.is_none() && desk.settings.jobs.is_empty());
    }

    #[test]
    fn narrow_restore_requires_reading_destination_before_confirmation() {
        let mut desk = Desk::default();
        type_text(&mut desk, "o0123456789abcdef0123456789abcdef");
        press(&mut desk, KeyCode::Enter);
        desk.paste("/private/新 folder");
        press(&mut desk, KeyCode::Enter);
        let mut screen = Terminal::new(TestBackend::new(20, 4)).unwrap();
        let render = |frame: &mut Frame, desk: &Desk| {
            let area = frame.area();
            desk.render(frame, area, &desk.output);
        };
        screen.draw(|frame| render(frame, &desk)).unwrap();
        type_text(&mut desk, "y");
        assert!(desk.pending.is_none());
        for _ in 0..32 {
            if desk.end.get() {
                break;
            }
            press(&mut desk, KeyCode::Down);
            screen.draw(|frame| render(frame, &desk)).unwrap();
        }
        type_text(&mut desk, "y");
        assert!(
            matches!(desk.pending,Some(Task::Execute(Action::Restore {destination,..})) if destination == Path::new("/private/新 folder"))
        );
    }

    #[test]
    fn unbound_job_requires_preview_and_pin_before_running() {
        let mut desk = Desk::default();
        desk.settings.jobs.push(Job {
            id: "work".into(),
            agents: true,
            ..Job::default()
        });
        type_text(&mut desk, "R");
        assert!(desk.pending.is_none());
        type_text(&mut desk, "b");
        assert!(
            matches!(desk.pending,Some(Task::Preview(id,Action::Bind(target))) if id=="work" && target==id)
        );
    }
}
