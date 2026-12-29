use crate::jobs::{self, Job};
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

const LEGACY_TIMER: &str = "cairndrive-agent-backup.timer";
const LEGACY_SERVICE: &str = "cairndrive-agent-backup.service";
const MAX_UNIT: u64 = 32 * 1024;

#[derive(Debug)]
struct Units {
    config: PathBuf,
    service: String,
    timer: String,
}

impl Units {
    fn new(config: &Path, id: &str) -> Result<Self> {
        ensure!(
            crate::config::is_valid_partition_name(id),
            "invalid backup job ID for a user timer"
        );
        let config = config
            .canonicalize()
            .context("cannot resolve backup profile for timer")?;
        let digest = Sha256::digest(config.as_os_str().as_bytes());
        let base = format!("cairndrive-job-{digest:x}-{id}");
        Ok(Self {
            config,
            service: format!("{base}.service"),
            timer: format!("{base}.timer"),
        })
    }

    fn render(&self, job: &Job, time: &str, executable: &Path) -> Result<(String, String)> {
        validate_time(time)?;
        ensure!(
            job.pin.is_some(),
            "bind the backup job before enabling its timer"
        );
        let approval = jobs::approval(job)?;
        let executable = unit_arg(executable, ":")?;
        let config = unit_arg(&self.config, "")?;
        let id = &job.id;
        Ok((
            format!("[Unit]\nDescription=Cairndrive scheduled backup\n\n[Service]\nType=oneshot\nExecStart={executable} --config {config} backup run --job {id} --approved {approval}\n"),
            format!("[Unit]\nDescription=Cairndrive daily backup timer\n\n[Timer]\nOnCalendar=*-*-* {time}:00\nPersistent=true\nUnit={}\n\n[Install]\nWantedBy=timers.target\n", self.service),
        ))
    }
}

fn validate_time(time: &str) -> Result<()> {
    let b = time.as_bytes();
    ensure!(
        b.len() == 5
            && b[2] == b':'
            && [b[0], b[1], b[3], b[4]].iter().all(u8::is_ascii_digit)
            && &b[..2] < b"24".as_slice()
            && b[3] < b'6',
        "timer must be a local time in HH:MM (00:00 to 23:59)"
    );
    Ok(())
}

fn unit_arg(path: &Path, prefix: &str) -> Result<String> {
    let value = path.to_str().context("timer paths must be valid UTF-8")?;
    ensure!(
        path.is_absolute() && !value.chars().any(char::is_control),
        "invalid timer path"
    );
    let mut result = format!("\"{prefix}");
    for c in value.chars() {
        match c {
            '\\' => result.push_str("\\\\"),
            '"' => result.push_str("\\\""),
            '%' => result.push_str("%%"),
            _ => result.push(c),
        }
    }
    result.push('"');
    Ok(result)
}

fn managed_unit(name: &str, contents: &str) -> String {
    let hash = Sha256::digest(contents);
    format!("# Cairndrive managed unit v1: {name} {hash:x}\n{contents}")
}

fn read_unit(root: &Path, name: &str) -> Result<Option<String>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root.join(name));
    let file = match file {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("cannot open user timer unit safely"),
    };
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.nlink() == 1 && metadata.len() <= MAX_UNIT,
        "refusing to manage a nonregular, aliased, or oversized user unit"
    );
    let mut unit = String::new();
    file.take(MAX_UNIT + 1).read_to_string(&mut unit)?;
    let (_, contents) = unit
        .split_once('\n')
        .context("refusing to manage an unowned user unit")?;
    ensure!(
        unit == managed_unit(name, contents),
        "refusing to manage a foreign or edited user unit"
    );
    Ok(Some(unit))
}

fn publish_unit(root: &Path, name: &str, expected: Option<&str>, next: &str) -> Result<()> {
    if expected == Some(next) {
        return Ok(());
    }
    let mut temp = tempfile::NamedTempFile::new_in(root)?;
    temp.write_all(next.as_bytes())?;
    temp.as_file().sync_all()?;
    let path = root.join(name);
    if let Some(expected) = expected {
        ensure!(
            read_unit(root, name)?.as_deref() == Some(expected),
            "user unit changed during update"
        );
        temp.persist(path)?;
    } else {
        temp.persist_noclobber(path)?;
    }
    File::open(root)?.sync_all()?;
    Ok(())
}

fn systemctl(args: &[&str]) -> Result<std::process::Output> {
    Command::new("systemctl")
        .args(["--user", "--no-pager", "--no-ask-password"])
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .context("systemd user timers require systemctl")
}

fn change(args: &[&str]) -> Result<()> {
    ensure!(
        systemctl(args)?.status.success(),
        "systemd user manager failed to {} the backup timer",
        args[0]
    );
    Ok(())
}

#[derive(Default)]
struct State {
    properties: BTreeMap<String, String>,
}

impl State {
    fn show(name: &str) -> Result<Self> {
        let output = systemctl(&[
            "show", "--property=LoadState,UnitFileState,ActiveState,FragmentPath,DropInPaths,NeedDaemonReload,NextElapseUSecRealtime",
            "--", name,
        ])?;
        let properties = String::from_utf8(output.stdout)?
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect();
        let result = Self { properties };
        ensure!(
            result.get("LoadState") == "not-found"
                || (output.status.success() && !result.get("LoadState").is_empty()),
            "cannot query backup timer: systemd user manager unavailable or unit query failed"
        );
        ensure!(
            !result.get("ActiveState").is_empty(),
            "missing systemd user unit state"
        );
        Ok(result)
    }

    fn get(&self, key: &str) -> &str {
        self.properties.get(key).map(String::as_str).unwrap_or("")
    }

    fn armed(&self) -> bool {
        matches!(self.get("UnitFileState"), "enabled" | "enabled-runtime")
            || !matches!(self.get("ActiveState"), "inactive" | "failed")
    }

    fn ensure_owned(&self, expected: &Path, owned: bool) -> Result<()> {
        let state = self.get("LoadState");
        ensure!(
            self.get("DropInPaths").is_empty(),
            "refusing a backup unit with systemd overrides"
        );
        ensure!(
            (state == "not-found" && !self.armed())
                || (state == "loaded"
                    && owned
                    && self.get("FragmentPath") == expected.to_str().unwrap_or("")),
            "refusing to manage an unowned, masked, or redirected backup unit"
        );
        Ok(())
    }
}

fn unit_root() -> Result<PathBuf> {
    let config = dirs::config_dir().context("cannot locate systemd user configuration")?;
    ensure!(
        config.is_absolute(),
        "systemd user configuration path must be absolute"
    );
    let root = config.join("systemd/user");
    // A redirected user unit directory does not give us a safe ownership boundary.
    for path in [config.join("systemd"), root.clone()] {
        match fs::symlink_metadata(path) {
            Ok(metadata) => ensure!(
                metadata.is_dir(),
                "systemd user unit directory is redirected"
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error).context("cannot inspect systemd user unit directory"),
        }
    }
    Ok(root)
}

fn owned_state(root: &Path, name: &str, contents: Option<&str>) -> Result<State> {
    let state = State::show(name)?;
    state.ensure_owned(&root.join(name), contents.is_some())?;
    Ok(state)
}

pub fn apply(config: &Path, job: &Job) -> Result<String> {
    let names = Units::new(config, &job.id)?;
    let desired = job
        .schedule
        .as_deref()
        .map(|time| {
            names.render(
                job,
                time,
                &std::env::current_exe().context("cannot locate Cairndrive executable")?,
            )
        })
        .transpose()?;
    let root = unit_root()?;
    if desired.is_some() {
        ensure!(
            !State::show(LEGACY_TIMER)?.armed() && !State::show(LEGACY_SERVICE)?.armed(),
            "legacy Cairndrive backup is active or enabled; pause it explicitly before enabling a job timer"
        );
        fs::create_dir_all(&root).context("cannot create user unit directory")?;
    } else if !root.exists() {
        return status(config, job);
    }
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root.join(".cairndrive-job-timers.lock"))?;
    let lock_metadata = lock.metadata()?;
    ensure!(
        lock_metadata.is_file() && lock_metadata.nlink() == 1,
        "invalid Cairndrive timer lock"
    );
    fs2::FileExt::try_lock_exclusive(&lock)
        .context("another Cairndrive timer edit is in progress")?;

    let old_timer = read_unit(&root, &names.timer)?;
    let old_service = read_unit(&root, &names.service)?;
    let timer = owned_state(&root, &names.timer, old_timer.as_deref())?;
    let service = owned_state(&root, &names.service, old_service.as_deref())?;
    if let Some((next_service, next_timer)) = desired {
        let next_service = managed_unit(&names.service, &next_service);
        let next_timer = managed_unit(&names.timer, &next_timer);
        let changed = old_service.as_deref() != Some(&next_service)
            || old_timer.as_deref() != Some(&next_timer);
        if changed {
            ensure!(
                !service.armed(),
                "backup service is running; retry the timer edit when it finishes"
            );
            if timer.armed() {
                change(&["disable", "--now", "--", &names.timer])?;
                ensure!(
                    !owned_state(&root, &names.service, old_service.as_deref())?.armed(),
                    "backup service started during the edit; timer is paused, retry when the service finishes"
                );
            }
            publish_unit(&root, &names.service, old_service.as_deref(), &next_service)?;
            publish_unit(&root, &names.timer, old_timer.as_deref(), &next_timer)?;
        }
        change(&["daemon-reload"])?;
        let published_service = read_unit(&root, &names.service)?;
        ensure!(
            published_service.as_deref() == Some(next_service.as_str()),
            "backup service unit changed during installation"
        );
        let service = owned_state(&root, &names.service, published_service.as_deref())?;
        ensure!(
            service.get("LoadState") == "loaded",
            "systemd did not load the backup job service"
        );
        let published_timer = read_unit(&root, &names.timer)?;
        ensure!(
            published_timer.as_deref() == Some(next_timer.as_str()),
            "backup timer unit changed during installation"
        );
        let loaded = owned_state(&root, &names.timer, published_timer.as_deref())?;
        ensure!(
            loaded.get("UnitFileState") == "enabled"
                || matches!(loaded.get("UnitFileState"), "disabled" | "enabled-runtime"),
            "backup timer is not persistently installable"
        );
        ensure!(
            loaded.get("LoadState") == "loaded",
            "systemd did not load the new backup timer"
        );
        if loaded.get("UnitFileState") != "enabled" {
            // Starting a persistent timer can immediately run a missed backup.
            change(&["enable", "--", &names.timer])?;
        }
    } else if old_timer.is_some() && timer.armed() {
        change(&["disable", "--now", "--", &names.timer])?;
    }
    status(config, job)
}

pub fn status(config: &Path, job: &Job) -> Result<String> {
    let names = Units::new(config, &job.id)?;
    if let Some(time) = job.schedule.as_deref() {
        validate_time(time)?;
    }
    let root = unit_root()?;
    let timer_unit = read_unit(&root, &names.timer)?;
    let timer = owned_state(&root, &names.timer, timer_unit.as_deref())?;
    ensure!(
        timer.get("ActiveState") != "failed",
        "systemd reports the backup timer failed"
    );
    let service_unit = read_unit(&root, &names.service)?;
    let service = owned_state(&root, &names.service, service_unit.as_deref())?;
    if !timer.armed() {
        return Ok("Backup timer disabled".into());
    }
    let time = job.schedule.as_deref().context(
        "backup timer is still active or enabled but settings request disabled; apply schedule",
    )?;
    let (expected_service, expected_timer) = names.render(job, time, &std::env::current_exe()?)?;
    ensure!(
        service_unit.as_deref() == Some(&managed_unit(&names.service, &expected_service))
            && timer_unit.as_deref() == Some(&managed_unit(&names.timer, &expected_timer))
            && timer.get("NeedDaemonReload") != "yes"
            && service.get("NeedDaemonReload") != "yes",
        "backup timer is stale; reapply the schedule"
    );
    ensure!(
        !State::show(LEGACY_TIMER)?.armed() && !State::show(LEGACY_SERVICE)?.armed(),
        "backup timer conflicts with the active or enabled legacy backup"
    );
    ensure!(
        timer.get("UnitFileState") == "enabled",
        "backup timer is active without persistent enablement; reapply the schedule"
    );
    let next = timer.get("NextElapseUSecRealtime");
    if timer.get("ActiveState") == "active" {
        ensure!(
            !matches!(next, "" | "n/a" | "0" | "infinity"),
            "active backup timer has no next firing time"
        );
        Ok(format!("Backup timer enabled: next firing {next}"))
    } else {
        Ok(format!(
            "Backup timer enabled for {time} local but inactive. Start it with systemctl --user start {} (a missed run may start immediately).", names.timer
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn validates_local_calendar_time_and_escapes_paths() -> Result<()> {
        for time in ["00:00", "23:59"] {
            validate_time(time)?;
        }
        for time in ["3:04", "24:00", "23:60", "02:00\n", "0٢:00"] {
            assert!(validate_time(time).is_err(), "{time:?}");
        }
        assert_eq!(
            unit_arg(Path::new("/a b/$x%'\\\""), ":")?,
            "\":/a b/$x%%'\\\\\\\"\""
        );
        assert!(unit_arg(Path::new("/a\nb"), "").is_err());
        Ok(())
    }

    #[test]
    fn timer_names_are_profile_bound_and_reject_untrusted_job_ids() -> Result<()> {
        let root = tempfile::tempdir()?;
        let a = root.path().join("a");
        let b = root.path().join("b");
        fs::write(&a, b"")?;
        fs::write(&b, b"")?;
        let link = root.path().join("link");
        symlink(&a, &link)?;
        let unit = Units::new(&a, "agents")?;
        assert_eq!(unit.timer, Units::new(&link, "agents")?.timer);
        assert_ne!(unit.timer, Units::new(&b, "agents")?.timer);
        assert_ne!(unit.timer, LEGACY_TIMER);
        assert!(Units::new(&a, "../agents").is_err());
        Ok(())
    }

    #[test]
    fn publishing_never_clobbers_foreign_units_and_rejects_edits_and_links() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path();
        let name = "backup.timer";
        let unit = managed_unit(name, "[Timer]\nOnCalendar=daily\n");
        publish_unit(root, name, None, &unit)?;
        let modified = format!("{unit}Persistent=true\n");
        fs::write(root.join(name), &modified)?;
        assert!(read_unit(root, name).is_err());
        assert!(publish_unit(root, name, Some(&unit), "replacement").is_err());
        assert!(publish_unit(root, name, None, &unit).is_err());
        assert_eq!(fs::read_to_string(root.join(name))?, modified);
        symlink(root.join(name), root.join("other.timer"))?;
        assert!(read_unit(root, "other.timer").is_err());
        Ok(())
    }
}
