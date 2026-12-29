//! Per-profile jobs live outside the credential-bearing configuration. The config
//! path, never a display label, determines the lock, settings and receipt names.
use crate::{
    config::AppConfig,
    native::runtime::{self, JobPin},
    pack::{self, Input, Kind},
    schedule, sources,
};
use anyhow::{anyhow, bail, ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Instant,
};

const ARCHIVE: &str = "cairndrive-v1.tar.zst";
const MAX_SETTINGS: u64 = 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    pub version: u32,
    pub profile_label: String,
    pub jobs: Vec<Job>,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            version: 1,
            profile_label: String::new(),
            jobs: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Job {
    pub id: String,
    pub name: String,
    pub agents: bool,
    pub harmer: bool,
    pub projects: Vec<PathBuf>,
    pub directories: Vec<PathBuf>,
    pub untracked: bool,
    pub schedule: Option<String>,
    pub pin: Option<JobPin>,
}

#[derive(Debug)]
pub(crate) enum Action {
    Preview(String),
    Bind(String),
    Run(String),
    Verify(String),
    History,
    Restore {
        snapshot: String,
        destination: PathBuf,
    },
    Schedule(String),
    Status(String),
}

fn valid_label(label: &str) -> bool {
    label.trim() == label && label.chars().count() <= 64 && !label.chars().any(char::is_control)
}

pub(crate) fn validate(next: &Settings) -> Result<()> {
    ensure!(
        next.version == 1,
        "Unsupported job settings version; keep the existing file."
    );
    ensure!(
        valid_label(&next.profile_label),
        "Profile label must be at most 64 characters without controls or outer spaces."
    );
    let mut ids = HashSet::new();
    for job in &next.jobs {
        ensure!(crate::config::is_valid_partition_name(&job.id) && ids.insert(&job.id),"Use a unique job ID of 1-32 lowercase letters, digits, underscores or hyphens starting with a letter or digit.");
        ensure!(
            !job.name.is_empty() && valid_label(&job.name),
            "Enter a job name of 1-64 characters without controls or outer spaces."
        );
        ensure!(
            job.agents || job.harmer || !job.projects.is_empty() || !job.directories.is_empty(),
            "Select at least one backup source."
        );
        if let Some(s) = &job.schedule {
            ensure!(
                s.len() == 5
                    && s.as_bytes()[2] == b':'
                    && s.bytes()
                        .enumerate()
                        .all(|(i, c)| i == 2 || c.is_ascii_digit())
                    && &s[..2] <= "23"
                    && &s[3..] <= "59",
                "Use local time HH:MM (00:00 to 23:59)."
            );
        }
        let mut paths = HashSet::new();
        for path in job.projects.iter().chain(&job.directories) {
            ensure!(
                path.is_absolute()
                    && path.file_name().is_some()
                    && path
                        .to_str()
                        .is_some_and(|s| !s.chars().any(char::is_control))
                    && paths.insert(path),
                "Use distinct absolute source directories, not the filesystem root."
            );
        }
    }
    Ok(())
}

fn state(path: &Path) -> Result<PathBuf> {
    let profile = fs::canonicalize(path)?;
    let parent = profile
        .parent()
        .ok_or_else(|| anyhow!("No profile directory"))?;
    let digest = Sha256::digest(profile.as_os_str().as_encoded_bytes());
    Ok(parent.join(format!("jobs-{digest:x}")))
}

fn check_private(meta: &fs::Metadata) -> Result<()> {
    ensure!(
        meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0,
        "Job state must be private and owned by the current user."
    );
    Ok(())
}

fn read_private(dir: &Path, file: &str) -> Result<Option<Vec<u8>>> {
    let meta = match dir.symlink_metadata() {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    ensure!(meta.is_dir(), "Unsafe job state directory");
    check_private(&meta)?;
    let input = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join(file))
    {
        Ok(input) => input,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta = input.metadata()?;
    check_private(&meta)?;
    ensure!(meta.is_file() && meta.nlink() == 1, "Unsafe job state file");
    let mut bytes = Vec::new();
    input.take(MAX_SETTINGS + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_SETTINGS,
        "Job state exceeds 1 MiB"
    );
    Ok(Some(bytes))
}

fn lock(dir: &Path) -> Result<File> {
    let parent = dir
        .parent()
        .ok_or_else(|| anyhow!("Invalid profile directory"))?
        .metadata()?;
    ensure!(
        parent.uid() == unsafe { libc::geteuid() } && parent.mode() & 0o022 == 0,
        "Use an owner-controlled profile directory, not a shared directory."
    );
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => File::open(dir.parent().unwrap())?.sync_all()?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    let meta = dir.symlink_metadata()?;
    ensure!(meta.is_dir(), "Unsafe job state directory");
    check_private(&meta)?;
    let guard = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("lock"))?;
    check_private(&guard.metadata()?)?;
    fs2::FileExt::try_lock_exclusive(&guard)
        .map_err(|_| anyhow!("Another job or settings update is active."))?;
    Ok(guard)
}

fn persist(dir: &Path, name: &str, data: &[u8]) -> Result<()> {
    ensure!(data.len() as u64 <= MAX_SETTINGS, "Job state exceeds 1 MiB");
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join(name)).map_err(|e| e.error)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub(crate) fn load(path: &Path) -> Result<Settings> {
    let Some(bytes) = read_private(&state(path)?, "settings.json")? else {
        return Ok(Settings::default());
    };
    let settings = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow!("Invalid job settings; refusing to reset them."))?;
    validate(&settings)?;
    Ok(settings)
}

pub(crate) fn save(path: &Path, expected: &Settings, next: &Settings) -> Result<()> {
    validate(next)?;
    let dir = state(path)?;
    let _guard = lock(&dir)?;
    ensure!(
        load(path)? == *expected,
        "Settings changed in another session. Reload before editing."
    );
    for job in &next.jobs {
        let old = expected.jobs.iter().find(|old| old.id == job.id);
        ensure!(
            job.pin.as_ref() == old.and_then(|j| j.pin.as_ref()),
            "Bind the destination separately from editing settings."
        );
    }
    persist(&dir, "settings.json", &serde_json::to_vec_pretty(next)?)
}

pub(crate) fn approval(job: &Job) -> Result<String> {
    let mut bound = job.clone();
    bound.name.clear();
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(&bound)?)))
}

pub(crate) fn list(path: &Path) -> Result<String> {
    let settings = load(path)?;
    if settings.jobs.is_empty() {
        return Ok("No jobs. Open cairndrive tui and choose Settings to create one.".into());
    }
    Ok(settings
        .jobs
        .iter()
        .map(|j| {
            format!(
                "{}\t{}\t{}\t{}",
                j.id,
                j.name,
                if j.pin.is_some() { "bound" } else { "unbound" },
                j.schedule.as_deref().unwrap_or("off")
            )
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

#[derive(Serialize, Deserialize)]
struct Receipt {
    snapshot: String,
    verified_unix: i64,
    files: u64,
    bytes: u64,
    packed_bytes: u64,
    prepare_ms: u64,
    pack_ms: u64,
    publish_ms: u64,
    verify_ms: u64,
    approval: String,
}
impl Receipt {
    fn summary(&self) -> Result<String> {
        ensure!(valid_snapshot(&self.snapshot), "Invalid snapshot receipt");
        let date = chrono::DateTime::from_timestamp(self.verified_unix, 0)
            .ok_or_else(|| anyhow!("Invalid receipt date"))?;
        Ok(format!("Verified {} UTC | {} | {} files, {} -> {} bytes | prepare {} ms, pack {} ms, publish {} ms, verify {} ms",date.format("%Y-%m-%d %H:%M"),self.snapshot,self.files,self.bytes,self.packed_bytes,self.prepare_ms,self.pack_ms,self.publish_ms,self.verify_ms))
    }
}

use crate::native::repository::valid_id as valid_snapshot;

pub(crate) fn last_success(path: &Path, id: &str) -> Result<Option<String>> {
    ensure!(crate::config::is_valid_partition_name(id), "Invalid job ID");
    let Some(bytes) = read_private(&state(path)?, &format!("receipt-{id}.json"))? else {
        return Ok(None);
    };
    let receipt: Receipt =
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("Invalid receipt"))?;
    let settings = load(path)?;
    if let Some(job) = settings.jobs.iter().find(|j| j.id == id) {
        if approval(job)? == receipt.approval {
            return receipt.summary().map(Some);
        }
    }
    Ok(None)
}

fn elapsed(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

fn inputs(cfg: &AppConfig, path: &Path, job: &Job, temp: &Path) -> Result<Vec<Input>> {
    let mut all = if job.agents {
        sources::agents()
            .map_err(|_| anyhow!("Agent sources unavailable. Check the preset paths."))?
    } else {
        Vec::new()
    };
    for (index, root) in job.projects.iter().enumerate() {
        all.push(Input {
            root: root.clone(),
            label: format!("project-{}", index + 1),
            kind: Kind::Code {
                untracked: job.untracked,
            },
        });
    }
    for (index, root) in job.directories.iter().enumerate() {
        all.push(Input {
            root: root.clone(),
            label: format!("directory-{}", index + 1),
            kind: Kind::Directory,
        });
    }
    let mut roots: Vec<PathBuf> = vec![];
    let profile = fs::canonicalize(path)?;
    let parent = profile.parent().unwrap();
    let secret = cfg
        .backup
        .password_file
        .canonicalize()
        .unwrap_or_else(|_| cfg.backup.password_file.clone());
    for input in &all {
        let root = fs::canonicalize(&input.root)
            .map_err(|_| anyhow!("A selected source is missing or inaccessible."))?;
        ensure!(root==input.root && !parent.starts_with(&root) && !root.starts_with(parent) && !secret.starts_with(&root) && !roots.iter().any(|r|root.starts_with(r)||r.starts_with(&root)),"Sources must not use links, overlap each other, or include the profile, staging area or backup key.");
        roots.push(root);
    }
    if !roots.is_empty() {
        runtime::validate_job_sources(cfg,&roots).map_err(|_|anyhow!("Check source access and cache or mount overlap. All configured mount directories must exist."))?;
    }
    if job.harmer {
        let export = temp.join("memory");
        fs::DirBuilder::new().mode(0o700).create(&export)?;
        all.push(sources::export_harmer(&export).map_err(|_| {
            anyhow!("Harmer export failed. Check Docker, the active volume and SQLite integrity.")
        })?);
    }
    ensure!(!all.is_empty(), "No available sources");
    Ok(all)
}

fn compare_files(a: &Path, b: &Path) -> Result<()> {
    let mut a = File::open(a)?;
    let mut b = File::open(b)?;
    let mut left = vec![0; 65536];
    let mut right = vec![0; 65536];
    loop {
        let n = a.read(&mut left)?;
        if n == 0 {
            ensure!(
                b.read(&mut right)? == 0,
                "Restored archive is longer than expected"
            );
            return Ok(());
        }
        b.read_exact(&mut right[..n])?;
        ensure!(
            left[..n] == right[..n],
            "Restored archive differs from the source"
        );
    }
}

fn staging(dir: &Path) -> Result<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .prefix("run-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(dir)?)
}

fn run(path: &Path, cfg: &AppConfig, dir: &Path, job: &Job, preview: bool) -> Result<String> {
    let start = Instant::now();
    let temp = staging(dir)?;
    let work = temp.path();
    let inputs = inputs(cfg, path, job, work)?;
    let prepare_ms = elapsed(start);
    if preview {
        let summary = pack::preview(&inputs).map_err(|_| {
            anyhow!("Preview failed. Check repository status, unsupported entries and permissions.")
        })?;
        let mut text = format!(
            "Local preview: {} files, {} bytes; {} skipped. No Drive writes.",
            summary.files, summary.bytes, summary.skipped
        );
        for input in &inputs {
            let source = if input.root.starts_with(work) {
                "Harmer export".to_owned()
            } else {
                input.root.display().to_string()
            };
            text.push_str(&format!("\n{}: {}", input.label, source));
        }
        if job.agents {
            for missing in sources::agent_missing()? {
                text.push_str(&format!("\nMissing: {missing}"));
            }
        }
        return Ok(text);
    }
    let pin = job
        .pin
        .as_ref()
        .ok_or_else(|| anyhow!("Bind the Drive destination first."))?;
    let payload = work.join("payload");
    fs::DirBuilder::new().mode(0o700).create(&payload)?;
    let archive = payload.join(ARCHIVE);
    let start = Instant::now();
    let summary = pack::create(&inputs, &archive).map_err(|_| {
        anyhow!("Packing failed. Check source changes, unsafe entries and disk space.")
    })?;
    ensure!(summary.files > 0, "Refusing to upload an empty selection.");
    let packed_bytes = archive.metadata()?.len();
    let pack_ms = elapsed(start);
    // Leave room for the full restored pack and its expanded contents before publishing.
    let available = fs2::available_space(work)?;
    ensure!(
        available
            >= packed_bytes
                .saturating_add(summary.bytes)
                .saturating_add(16 * 1024 * 1024),
        "Not enough free space for restore verification."
    );
    let start = Instant::now();
    let snapshot=runtime::publish_job(cfg,path,pin,&payload).map_err(|_|anyhow!("Publication not confirmed. Check the bound account, key and private folder. Preserve the journal and reconcile before retrying."))?;
    let publish_ms = elapsed(start);
    ensure!(valid_snapshot(&snapshot), "Unexpected snapshot ID");
    let start = Instant::now();
    let restored = work.join("restored");
    runtime::restore_job(cfg, path, pin, &snapshot, &restored)
        .map_err(|_| anyhow!("Snapshot {snapshot} published, but restore verification failed."))?;
    let copy = restored.join("payload").join(ARCHIVE);
    compare_files(&archive, &copy)?;
    pack::extract(&copy, &work.join("extracted"))
        .map_err(|_| anyhow!("Snapshot {snapshot} published, but archive extraction failed."))?;
    let receipt = Receipt {
        snapshot,
        verified_unix: chrono::Utc::now().timestamp(),
        files: summary.files,
        bytes: summary.bytes,
        packed_bytes,
        prepare_ms,
        pack_ms,
        publish_ms,
        verify_ms: elapsed(start),
        approval: approval(job)?,
    };
    persist(
        dir,
        &format!("receipt-{}.json", job.id),
        &serde_json::to_vec(&receipt)?,
    )?;
    receipt.summary()
}

fn recover(
    cfg: &AppConfig,
    path: &Path,
    dir: &Path,
    id: &str,
    destination: Option<&Path>,
) -> Result<String> {
    ensure!(
        valid_snapshot(id),
        "Expected a 32-character lowercase snapshot ID."
    );
    let tmp = staging(dir)?;
    let restored = tmp.path().join("restored");
    runtime::restore(cfg, path, id, &restored).map_err(|_| {
        anyhow!("Snapshot restore failed. Check the ID, key, authorization and content.")
    })?;
    let archive = restored.join("payload").join(ARCHIVE);
    if archive.try_exists()? {
        let check = tmp.path().join("check");
        pack::extract(&archive,destination.unwrap_or(&check)).map_err(|_|anyhow!("Extraction refused. Check archive integrity and use a new path under a private directory."))?;
    } else if destination.is_some() {
        bail!("Not a named job pack. Use backup restore without --unpack.")
    }
    Ok(if destination.is_some() {
        format!("Restored {id}")
    } else {
        format!("Verified {id}")
    })
}

pub(crate) fn execute_reviewed(path: &Path, action: Action, expected: &Settings) -> Result<String> {
    dispatch(path, action, None, Some(expected))
}

pub(crate) fn execute_approved(
    path: &Path,
    action: Action,
    approved: Option<&str>,
) -> Result<String> {
    dispatch(path, action, approved, None)
}

fn dispatch(
    path: &Path,
    action: Action,
    approved: Option<&str>,
    reviewed: Option<&Settings>,
) -> Result<String> {
    let dir = state(path)?;
    let _lock = lock(&dir)?;
    let cfg = AppConfig::load(path).map_err(|_| anyhow!("Cannot load the private profile."))?;
    let mut settings = load(path)?;
    ensure!(
        reviewed.is_none_or(|s| s == &settings),
        "Settings changed. Reload before proceeding."
    );
    let id = match &action {
        Action::History => {
            return runtime::snapshots(&cfg, path, None)
                .map_err(|_| anyhow!("Snapshot listing failed. Check repository access and key."))
        }
        Action::Verify(id) => return recover(&cfg, path, &dir, id, None),
        Action::Restore {
            snapshot,
            destination,
        } => return recover(&cfg, path, &dir, snapshot, Some(destination)),
        Action::Preview(id)
        | Action::Bind(id)
        | Action::Run(id)
        | Action::Schedule(id)
        | Action::Status(id) => id,
    };

    let job = settings
        .jobs
        .iter_mut()
        .find(|j| &j.id == id)
        .ok_or_else(|| anyhow!("Unknown job. Use backup jobs to list IDs."))?;
    if let Some(expected) = approved {
        ensure!(
            job.schedule.is_some() && approval(job)? == expected,
            "Schedule or sources changed. Review the job and reapply its timer."
        );
    }
    match action {
        Action::Preview(_) => run(path, &cfg, &dir, job, true),
        Action::Bind(_) => {
            if let Some(pin) = &job.pin {
                runtime::verify_pin(&cfg,path,pin).map_err(|_|anyhow!("Destination or key changed, or authorization unavailable. Use a new job for a different destination."))?;
                return Ok("Existing Drive binding verified.".into());
            }
            let pin = runtime::bind_job(&cfg, path).map_err(|_| {
                anyhow!(
                    "Binding failed. Check Google consent, private owned folder and backup key."
                )
            })?;

            job.pin = Some(pin);
            persist(
                &dir,
                "settings.json",
                &serde_json::to_vec_pretty(&settings)?,
            )?;
            Ok("Drive account, private repository and key verified and bound.".into())
        }
        Action::Run(_) => {
            ensure!(
                job.pin.is_some(),
                "Bind the Drive destination before running this job."
            );
            run(path, &cfg, &dir, job, false)
        }
        Action::Schedule(_) => {
            ensure!(
                job.schedule.is_none() || last_success(path, &job.id)?.is_some(),
                "Run and verify this selection before enabling its schedule."
            );
            schedule::apply(path, job)
        }
        Action::Status(_) => Ok(format!(
            "{}\n{}",
            schedule::status(path, job)?,
            last_success(path, &job.id)?
                .unwrap_or_else(|| "No verified run for these settings".into())
        )),
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests;
