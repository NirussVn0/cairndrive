use crate::config::{valid_schedule, AppConfig, AuthMode, PartitionConfig};
use anyhow::{bail, Context, Result};
use rustix::fs::{self as rfs, AtFlags, Mode, OFlags};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenderedArtifacts {
    /// Requested output paths may become stale if the directory is renamed.
    pub systemd_units: Vec<PathBuf>,
}

/// A publication failed after zero or more complete units were linked.
/// Paths record successful link operations; concurrent changes are not rolled back.
/// These requested paths are historical records, not proof of current contents.
#[derive(Debug)]
pub struct RenderPublicationError {
    pub published: Vec<PathBuf>,
    pub failed_path: PathBuf,
    pub source: io::Error,
}

impl std::fmt::Display for RenderPublicationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "failed to publish systemd unit {:?}; successfully published unit names:",
            self.failed_path.file_name()
        )?;
        for path in &self.published {
            write!(formatter, " {:?}", path.file_name())?;
        }
        Ok(())
    }
}

impl std::error::Error for RenderPublicationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

// systemd parses its own quoted arguments, not shell quoting; %% and $$ avoid expansion.
fn unit_arg(value: &str) -> String {
    let mut result = String::from("\"");
    for c in value.chars() {
        match c {
            '\\' => result.push_str("\\\\"),
            '"' => result.push_str("\\\""),
            '%' => result.push_str("%%"),
            '$' => result.push_str("$$"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            c if c.is_control() => result.push_str(&format!("\\x{:02x}", c as u32)),
            c => result.push(c),
        }
    }
    result.push('"');
    result
}

fn path_arg(path: &Path) -> String {
    unit_arg(&path.to_string_lossy())
}

pub fn render_mount_unit(part: &PartitionConfig, bin: &Path, config_path: &Path) -> String {
    format!("# Local cache may contain plaintext; use encrypted local storage and restrict access.\n[Unit]\nDescription=Mount Google Drive partition {}\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStartPre=/usr/bin/mkdir -p -- {}\nExecStart={} --config {} partition mount {}\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n", part.name, path_arg(&part.mount_point), path_arg(bin), path_arg(config_path), unit_arg(&part.name))
}

pub fn render_backup_service(bin: &Path, config_path: &Path) -> String {
    format!("[Unit]\nDescription=Back up to Google Drive\nAfter=network-online.target\n\n[Service]\nType=oneshot\nExecStart={} --config {} backup run\n", path_arg(bin), path_arg(config_path))
}

pub fn render_backup_timer(cfg: &AppConfig) -> Result<String> {
    if !valid_schedule(&cfg.backup.schedule) {
        bail!("backup.schedule must be non-empty and contain no control characters or backslashes");
    }
    let schedule = cfg.backup.schedule.replace('%', "%%");
    Ok(format!("[Unit]\nDescription=Schedule Google Drive backup\n\n[Timer]\nOnCalendar={schedule}\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"))
}

pub fn render_server_unit(bin: &Path, config_path: &Path) -> String {
    format!("[Unit]\nDescription=Google Drive HDD server\nAfter=network-online.target\n\n[Service]\nExecStart={} --config {} serve\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n", path_arg(bin), path_arg(config_path))
}

pub fn ensure_no_active_mounts(cfg: &AppConfig, proc_mounts: &str) -> Result<()> {
    use std::os::unix::ffi::OsStringExt;

    let mounts = cfg
        .partitions
        .iter()
        .map(|part| {
            let normalized: PathBuf = part.mount_point.components().collect();
            if !normalized.is_absolute() {
                bail!("partition mount point must be an absolute path");
            }
            let mut ancestor = normalized.as_path();
            let resolved = loop {
                match fs::canonicalize(ancestor) {
                    Ok(path) => {
                        let suffix = normalized
                            .strip_prefix(ancestor)
                            .context("resolving partition mount path")?;
                        break path.join(suffix);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        match fs::symlink_metadata(ancestor) {
                            Ok(metadata) if !metadata.file_type().is_symlink() => {}
                            Ok(_) => bail!("partition mount point cannot be resolved safely"),
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                            Err(error) => {
                                return Err(error).context("resolving partition mount point")
                            }
                        }
                    }
                    // A disconnected FUSE mount can be identified by its resolved parent.
                    Err(error)
                        if ancestor == normalized.as_path()
                            && error.kind() == std::io::ErrorKind::NotConnected => {}
                    Err(error) => return Err(error).context("resolving partition mount point"),
                }
                ancestor = ancestor
                    .parent()
                    .context("partition mount point cannot be resolved safely")?;
            };
            Ok((normalized, resolved))
        })
        .collect::<Result<Vec<_>>>()?;
    if proc_mounts.is_empty() {
        bail!("cannot parse empty active mount table");
    }

    for line in proc_mounts.lines() {
        let mut fields = line.split_whitespace();
        fields.next().context("cannot parse active mounts")?;
        let value = fields.next().context("cannot parse active mounts")?;
        if fields.count() != 4 {
            bail!("cannot parse active mounts");
        }
        let bytes = value.as_bytes();
        let mut decoded = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'\\' {
                if index + 3 >= bytes.len()
                    || !bytes[index + 1..index + 4]
                        .iter()
                        .all(|byte| (b'0'..=b'7').contains(byte))
                {
                    bail!("cannot parse active mount path");
                }
                let value = u16::from(bytes[index + 1] - b'0') * 64
                    + u16::from(bytes[index + 2] - b'0') * 8
                    + u16::from(bytes[index + 3] - b'0');
                if value > 255 || value == 0 {
                    bail!("cannot parse active mount path");
                }
                decoded.push(value as u8);
                index += 4;
            } else {
                decoded.push(bytes[index]);
                index += 1;
            }
        }
        let path = PathBuf::from(std::ffi::OsString::from_vec(decoded));
        if !path.is_absolute() {
            bail!("cannot parse active mount path");
        }
        if mounts.iter().any(|(normalized, resolved)| {
            path.starts_with(normalized) || path.starts_with(resolved)
        }) {
            bail!("active partition mounts must be unmounted before generating systemd units");
        }
    }
    Ok(())
}

pub fn write_rendered_artifacts(
    cfg: &AppConfig,
    config_path: &Path,
    systemd_dir: &Path,
    bin: &Path,
) -> Result<RenderedArtifacts> {
    let mounts = fs::read_to_string("/proc/mounts").context("reading active mounts")?;
    write_rendered_artifacts_inner(cfg, config_path, systemd_dir, bin, &mounts, || {})
}

fn write_rendered_artifacts_inner(
    cfg: &AppConfig,
    config_path: &Path,
    systemd_dir: &Path,
    bin: &Path,
    proc_mounts: &str,
    before_create: impl FnOnce(),
) -> Result<RenderedArtifacts> {
    write_rendered_artifacts_inner_with_writer(
        cfg,
        config_path,
        systemd_dir,
        bin,
        proc_mounts,
        before_create,
        |file, content| file.write_all(content),
    )
}

fn write_rendered_artifacts_inner_with_writer(
    cfg: &AppConfig,
    config_path: &Path,
    systemd_dir: &Path,
    bin: &Path,
    proc_mounts: &str,
    before_create: impl FnOnce(),
    mut write_unit: impl FnMut(&mut File, &[u8]) -> io::Result<()>,
) -> Result<RenderedArtifacts> {
    ensure_no_active_mounts(cfg, proc_mounts)?;
    cfg.validate()?;
    let backup_timer = render_backup_timer(cfg)?;
    if !cfg.cache.dir.is_absolute() {
        bail!("cache.dir must be an absolute path for systemd services");
    }
    for part in &cfg.partitions {
        if !part.mount_point.is_absolute() {
            bail!(
                "mount point for partition {} must be an absolute path for systemd services",
                part.name
            );
        }
    }
    if !cfg.backup.password_file.is_absolute() {
        bail!("backup.password_file must be an absolute path for systemd services");
    }
    if let AuthMode::WorkspaceServiceAccount = cfg.auth.mode {
        if cfg
            .auth
            .service_account_file
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
        {
            bail!("auth.service_account_file must be an absolute path for systemd services");
        }
    }
    let config_path = std::path::absolute(config_path).context("resolving configuration path")?;
    let bin = std::path::absolute(bin).context("resolving executable path")?;
    if config_path.to_str().is_none()
        || bin.to_str().is_none()
        || systemd_dir.to_str().is_none()
        || cfg
            .partitions
            .iter()
            .any(|part| part.mount_point.to_str().is_none())
    {
        bail!("systemd service paths must be valid UTF-8");
    }
    for name in ["vfs", "vfsMeta"] {
        let path = cfg.cache.dir.join(name);
        match fs::read_dir(&path) {
            Ok(mut entries) => {
                if let Some(entry) = entries.next() {
                    entry?;
                    bail!("legacy shared cache is not empty; preserve and reconcile pending data before switching");
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("checking legacy shared cache"),
        }
    }
    fs::create_dir_all(systemd_dir).context("creating systemd unit directory")?;
    let unit_dir = rfs::open(
        systemd_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("opening systemd unit directory")?;
    let mut outputs = Vec::with_capacity(cfg.partitions.len() + 3);
    for part in &cfg.partitions {
        outputs.push((
            format!("cairndrive-mount-{}.service", part.name),
            render_mount_unit(part, &bin, &config_path),
        ));
    }
    outputs.extend([
        (
            "cairndrive-backup.service".into(),
            render_backup_service(&bin, &config_path),
        ),
        ("cairndrive-backup.timer".into(), backup_timer),
        (
            "cairndrive-server.service".into(),
            render_server_unit(&bin, &config_path),
        ),
    ]);
    for (name, _) in &outputs {
        match rfs::statat(&unit_dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => bail!(
                "systemd unit output already exists; choose an unused systemd output directory"
            ),
            Err(error) if error == rustix::io::Errno::NOENT => {}
            Err(error) => return Err(error).context("checking systemd unit output"),
        }
    }
    let mut staged = Vec::with_capacity(outputs.len());
    for (name, content) in outputs {
        // Anonymous files cannot be substituted by another process and disappear
        // automatically on failure; linkat publishes only fully written files.
        let fd = rfs::openat(
            &unit_dir,
            ".",
            OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .context("creating private anonymous systemd unit")?;
        let mut file = File::from(fd);
        write_unit(&mut file, content.as_bytes()).context("writing staged systemd unit")?;
        file.sync_all().context("syncing staged systemd unit")?;
        staged.push((name, file));
    }
    before_create();
    let mut units = Vec::with_capacity(staged.len());
    for (name, file) in staged {
        let path = systemd_dir.join(&name);
        if let Err(error) = rfs::linkat(&file, "", &unit_dir, name.as_str(), AtFlags::EMPTY_PATH) {
            return Err(RenderPublicationError {
                published: units,
                failed_path: path,
                source: error.into(),
            }
            .into());
        }
        units.push(path);
    }
    Ok(RenderedArtifacts {
        systemd_units: units,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AuthMode, PartitionMode};

    fn valid_config(home: &Path) -> AppConfig {
        let mut cfg = AppConfig::default_for_home(home);
        for part in &mut cfg.partitions {
            if part.mode == PartitionMode::Crypt {
                part.crypt_password = Some("obscured-test-value".into());
            }
        }
        cfg
    }

    #[test]
    fn renders_native_services_only_and_leaves_legacy_config_untouched() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = valid_config(dir.path());
        cfg.auth.client_secret = Some("private-client-secret".into());
        let config = dir.path().join("config.toml");
        let legacy = dir.path().join("rclone.conf");
        fs::write(&legacy, "legacy credentials").unwrap();
        fs::set_permissions(&legacy, fs::Permissions::from_mode(0o640)).unwrap();
        let units = dir.path().join("units");
        let artifacts =
            write_rendered_artifacts(&cfg, &config, &units, Path::new("/usr/bin/cairndrive"))
                .unwrap();
        assert_eq!(artifacts.systemd_units.len(), 6);
        for path in &artifacts.systemd_units {
            let text = fs::read_to_string(path).unwrap();
            for forbidden in [
                "rclone",
                "restic",
                "rustic",
                "private-client-secret",
                "obscured-test-value",
            ] {
                assert!(
                    !text.contains(forbidden),
                    "{} contains {forbidden}",
                    path.display()
                );
            }
        }
        let mount = fs::read_to_string(units.join("cairndrive-mount-vault.service")).unwrap();
        assert!(mount.contains(&format!(
            "ExecStart=\"/usr/bin/cairndrive\" --config \"{}\" partition mount \"vault\"\n",
            config.display()
        )));
        assert!(mount.contains("Type=simple\n"));
        for (name, command) in [
            ("cairndrive-backup.service", "backup run"),
            ("cairndrive-server.service", "serve"),
        ] {
            let text = fs::read_to_string(units.join(name)).unwrap();
            assert!(text.contains(&format!(
                "ExecStart=\"/usr/bin/cairndrive\" --config \"{}\" {command}\n",
                config.display()
            )));
        }
        assert_eq!(fs::read_to_string(&legacy).unwrap(), "legacy credentials");
        assert_eq!(
            fs::metadata(&legacy).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }

    #[test]
    fn unit_count_tracks_configured_partitions_without_creating_other_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = valid_config(dir.path());
        cfg.partitions.truncate(1);
        let units = dir.path().join("units");
        let artifacts = write_rendered_artifacts(
            &cfg,
            &dir.path().join("config.toml"),
            &units,
            Path::new("/usr/bin/cairndrive"),
        )
        .unwrap();
        assert_eq!(artifacts.systemd_units.len(), 4);
        assert_eq!(fs::read_dir(&units).unwrap().count(), 4);
        assert!(!dir.path().join("rclone.conf").exists());
        assert!(!cfg.cache.dir.exists());
    }

    #[test]
    fn non_utf8_service_paths_are_rejected_before_writing() {
        use std::os::unix::ffi::OsStringExt;
        let dir = tempfile::tempdir().unwrap();
        let invalid = std::ffi::OsString::from_vec(vec![b'x', 0xff]);
        for field in ["config", "binary", "mount", "output"] {
            let mut cfg = valid_config(dir.path());
            let config = if field == "config" {
                dir.path().join(&invalid)
            } else {
                dir.path().join("config.toml")
            };
            let bin = if field == "binary" {
                dir.path().join(&invalid)
            } else {
                PathBuf::from("/usr/bin/cairndrive")
            };
            if field == "mount" {
                cfg.partitions[0].mount_point = dir.path().join(&invalid);
            }
            let units = if field == "output" {
                dir.path().join(&invalid)
            } else {
                dir.path().join("units")
            };
            let error = write_rendered_artifacts(&cfg, &config, &units, &bin).unwrap_err();
            assert!(error.to_string().contains("UTF-8"), "{field}: {error}");
            assert!(!units.exists());
        }
    }

    #[test]
    fn rendered_units_escape_arguments_and_resolve_relative_paths() {
        let cwd = std::env::current_dir().unwrap();
        let dir = tempfile::tempdir_in(&cwd).unwrap();
        let mut cfg = valid_config(dir.path());
        cfg.partitions[0].mount_point = dir.path().join("drive % $ \" \\ space");
        let units = dir.path().join("units");
        let config = Path::new("relative % $ \\\"-config.toml");
        let bin = Path::new("relative % $ \\\"-bin");
        write_rendered_artifacts(&cfg, config, &units, bin).unwrap();
        let mount = fs::read_to_string(units.join("cairndrive-mount-vault.service")).unwrap();
        let expected = format!(
            "ExecStart={} --config {} partition mount \"vault\"\n",
            path_arg(&cwd.join(bin)),
            path_arg(&cwd.join(config))
        );
        assert!(mount.contains(&expected));
        assert!(mount.contains("drive %% $$ \\\" \\\\ space\"\n"));
        assert!(mount.contains("ExecStartPre=/usr/bin/mkdir -p -- "));
        for name in ["cairndrive-backup.service", "cairndrive-server.service"] {
            let text = fs::read_to_string(units.join(name)).unwrap();
            assert!(text.contains(&format!(
                "ExecStart={} --config {} ",
                path_arg(&cwd.join(bin)),
                path_arg(&cwd.join(config))
            )));
        }
    }

    #[test]
    fn mountpoint_file_is_not_modified_during_rendering() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = valid_config(dir.path());
        let mount = dir.path().join("existing-file");
        fs::write(&mount, b"keep this data").unwrap();
        cfg.partitions[0].mount_point = mount.clone();
        let units = dir.path().join("units");
        write_rendered_artifacts(
            &cfg,
            &dir.path().join("config.toml"),
            &units,
            Path::new("/usr/bin/cairndrive"),
        )
        .unwrap();
        assert_eq!(fs::read(&mount).unwrap(), b"keep this data");
        let unit = fs::read_to_string(units.join("cairndrive-mount-vault.service")).unwrap();
        assert!(unit.contains(&format!(
            "ExecStartPre=/usr/bin/mkdir -p -- {}\n",
            path_arg(&mount)
        )));
    }

    #[test]
    fn timer_rejects_unsafe_schedule_before_writing_units() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = valid_config(dir.path());
        for schedule in [
            "daily\\",
            "daily\n[Install]\nWantedBy=bad.target",
            "daily\0",
            "",
        ] {
            cfg.backup.schedule = schedule.into();
            assert!(render_backup_timer(&cfg).is_err());
            let units = dir.path().join("units");
            assert!(write_rendered_artifacts_inner(
                &cfg,
                &dir.path().join("config.toml"),
                &units,
                Path::new("/usr/bin/cairndrive"),
                "root / rootfs rw 0 0\n",
                || {}
            )
            .is_err());
            assert!(!units.exists());
        }
    }

    #[test]
    fn timer_preserves_calendar_syntax_and_escapes_systemd_specifiers() {
        let mut cfg = valid_config(Path::new("/home/test"));
        cfg.backup.schedule = "Mon..Fri *-*-* 03:30:00 UTC".into();
        assert!(render_backup_timer(&cfg)
            .unwrap()
            .contains("OnCalendar=Mon..Fri *-*-* 03:30:00 UTC\nPersistent=true\n"));
        cfg.backup.schedule = "%x".into();
        assert!(render_backup_timer(&cfg)
            .unwrap()
            .contains("OnCalendar=%%x\n"));
    }

    #[test]
    fn relative_configured_service_paths_are_rejected_before_writing() {
        for field in [
            "cache.dir",
            "mount_point",
            "backup.password_file",
            "auth.service_account_file",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut cfg = valid_config(dir.path());
            match field {
                "cache.dir" => cfg.cache.dir = PathBuf::from("relative-cache"),
                "mount_point" => cfg.partitions[0].mount_point = PathBuf::from("relative-mount"),
                "backup.password_file" => {
                    cfg.backup.password_file = PathBuf::from("relative-password")
                }
                "auth.service_account_file" => {
                    cfg.auth.mode = AuthMode::WorkspaceServiceAccount;
                    cfg.auth.service_account_file = Some(PathBuf::from("relative-credentials"));
                }
                _ => unreachable!(),
            }
            let units = dir.path().join("units");
            let error = write_rendered_artifacts(
                &cfg,
                &dir.path().join("config.toml"),
                &units,
                Path::new("/usr/bin/cairndrive"),
            )
            .unwrap_err();
            assert!(
                error.to_string().contains("absolute path"),
                "{field}: {error}"
            );
            assert!(!units.exists(), "{field}");
        }
    }

    #[test]
    fn existing_unit_file_and_symlinks_are_never_replaced() {
        use std::os::unix::fs::symlink;
        for kind in ["file", "symlink", "dangling"] {
            let dir = tempfile::tempdir().unwrap();
            let cfg = valid_config(dir.path());
            let units = dir.path().join("units");
            fs::create_dir(&units).unwrap();
            let target = dir.path().join("target");
            let unit = units.join("cairndrive-server.service");
            match kind {
                "file" => fs::write(&unit, "old unit").unwrap(),
                "symlink" => {
                    fs::write(&target, "preserved").unwrap();
                    symlink(&target, &unit).unwrap();
                }
                "dangling" => symlink(&target, &unit).unwrap(),
                _ => unreachable!(),
            }
            assert!(write_rendered_artifacts(
                &cfg,
                &dir.path().join("config.toml"),
                &units,
                Path::new("/usr/bin/cairndrive")
            )
            .is_err());
            match kind {
                "file" => assert_eq!(fs::read_to_string(&unit).unwrap(), "old unit"),
                "symlink" => {
                    assert_eq!(fs::read_link(&unit).unwrap(), target);
                    assert_eq!(fs::read_to_string(&target).unwrap(), "preserved");
                }
                "dangling" => {
                    assert_eq!(fs::read_link(&unit).unwrap(), target);
                    assert!(!target.exists());
                }
                _ => unreachable!(),
            }
            assert!(!units.join("cairndrive-mount-vault.service").exists());
        }
    }

    #[test]
    fn concurrent_unit_creation_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = valid_config(dir.path());
        let units = dir.path().join("units");
        let unit = units.join("cairndrive-mount-vault.service");
        let result = write_rendered_artifacts_inner(
            &cfg,
            &dir.path().join("config.toml"),
            &units,
            Path::new("/usr/bin/cairndrive"),
            "root / rootfs rw 0 0\n",
            || {
                fs::write(&unit, "concurrent unit").unwrap();
            },
        );
        assert!(result.is_err());
        assert_eq!(fs::read_to_string(unit).unwrap(), "concurrent unit");
        assert!(!units.join("cairndrive-server.service").exists());
    }

    #[test]
    fn late_collision_reports_published_units_and_preserves_foreign_file() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = valid_config(dir.path());
        let units = dir.path().join("units");
        let target = units.join("cairndrive-server.service");
        let result = write_rendered_artifacts_inner(
            &cfg,
            &dir.path().join("config.toml"),
            &units,
            Path::new("/usr/bin/cairndrive"),
            "root / rootfs rw 0 0\n",
            || {
                fs::write(&target, b"foreign data").unwrap();
            },
        );
        let error = result.unwrap_err();
        let publication = error.downcast_ref::<RenderPublicationError>().unwrap();
        let expected = [
            "cairndrive-mount-vault.service",
            "cairndrive-mount-media.service",
            "cairndrive-mount-work.service",
            "cairndrive-backup.service",
            "cairndrive-backup.timer",
        ];
        assert_eq!(
            publication.published,
            expected
                .iter()
                .map(|name| units.join(name))
                .collect::<Vec<_>>()
        );
        assert_eq!(publication.failed_path, target);
        assert_eq!(publication.source.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), b"foreign data");
        for path in &publication.published {
            let content = fs::read_to_string(path).unwrap();
            assert!(
                content.starts_with("[Unit]\n") || content.starts_with("# Local cache"),
                "{path:?}"
            );
            assert!(
                content.ends_with(".target\n") || content.ends_with(" backup run\n"),
                "{path:?}"
            );
        }
        assert!(
            error.to_string().contains("cairndrive-mount-vault.service"),
            "{error}"
        );
        assert!(
            error.to_string().contains("cairndrive-server.service"),
            "{error}"
        );
    }

    #[test]
    fn staging_write_failure_publishes_no_partial_units() {
        use std::io::{self, Write};
        let dir = tempfile::tempdir().unwrap();
        let cfg = valid_config(dir.path());
        let units = dir.path().join("units");
        fs::create_dir(&units).unwrap();
        let foreign = units.join("foreign.service");
        fs::write(&foreign, b"foreign data").unwrap();
        let result = write_rendered_artifacts_inner_with_writer(
            &cfg,
            &dir.path().join("config.toml"),
            &units,
            Path::new("/usr/bin/cairndrive"),
            "root / rootfs rw 0 0\n",
            || {},
            |file, content| {
                if content.starts_with(b"[Unit]\nDescription=Schedule") {
                    file.write_all(&content[..1])?;
                    Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "injected write failure",
                    ))
                } else {
                    file.write_all(content)
                }
            },
        );
        assert!(result.is_err());
        assert_eq!(fs::read(&foreign).unwrap(), b"foreign data");
        assert_eq!(fs::read_dir(&units).unwrap().count(), 1);
    }

    #[test]
    fn publication_stays_on_pinned_directory_if_path_is_replaced() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let cfg = valid_config(dir.path());
        let units = dir.path().join("units");
        let original = dir.path().join("original-units");
        let foreign = dir.path().join("foreign");
        fs::create_dir(&foreign).unwrap();
        fs::write(foreign.join("cairndrive-server.service"), b"foreign data").unwrap();
        write_rendered_artifacts_inner(
            &cfg,
            &dir.path().join("config.toml"),
            &units,
            Path::new("/usr/bin/cairndrive"),
            "root / rootfs rw 0 0\n",
            || {
                fs::rename(&units, &original).unwrap();
                symlink(&foreign, &units).unwrap();
            },
        )
        .unwrap();
        assert!(original.join("cairndrive-mount-vault.service").exists());
        assert!(original.join("cairndrive-server.service").exists());
        assert_eq!(
            fs::read(foreign.join("cairndrive-server.service")).unwrap(),
            b"foreign data"
        );
        assert_eq!(fs::read_dir(&foreign).unwrap().count(), 1);
    }

    #[test]
    fn late_symlink_collision_preserves_foreign_target_and_partial_outcome() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let cfg = valid_config(dir.path());
        let units = dir.path().join("units");
        let target = dir.path().join("foreign");
        let collision = units.join("cairndrive-backup.timer");
        fs::write(&target, b"foreign data").unwrap();
        let error = write_rendered_artifacts_inner(
            &cfg,
            &dir.path().join("config.toml"),
            &units,
            Path::new("/usr/bin/cairndrive"),
            "root / rootfs rw 0 0\n",
            || {
                symlink(&target, &collision).unwrap();
            },
        )
        .unwrap_err();
        let publication = error.downcast_ref::<RenderPublicationError>().unwrap();
        assert_eq!(publication.failed_path, collision);
        assert_eq!(publication.published.len(), 4);
        assert_eq!(fs::read_link(&collision).unwrap(), target);
        assert_eq!(fs::read(&target).unwrap(), b"foreign data");
        assert!(!units.join("cairndrive-server.service").exists());
    }

    #[test]
    fn dirty_legacy_cache_blocks_regeneration() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = valid_config(dir.path());
        let legacy = cfg.cache.dir.join("vfs");
        fs::create_dir_all(&legacy).unwrap();
        fs::write(legacy.join("dirty"), b"pending data").unwrap();
        let units = dir.path().join("units");
        let error = write_rendered_artifacts(
            &cfg,
            &dir.path().join("config.toml"),
            &units,
            Path::new("/usr/bin/cairndrive"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("legacy"));
        assert_eq!(fs::read(legacy.join("dirty")).unwrap(), b"pending data");
        assert!(!units.exists());
    }

    #[test]
    fn active_mount_blocks_all_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = valid_config(dir.path());
        cfg.partitions[0].mount_point = dir.path().join("drive with space");
        let mount = cfg.partitions[0]
            .mount_point
            .to_string_lossy()
            .replace(' ', "\\040");
        let mounts = format!("rclone {mount} fuse.rclone rw 0 0\n");
        let units = dir.path().join("units");
        let error = write_rendered_artifacts_inner(
            &cfg,
            &dir.path().join("config.toml"),
            &units,
            Path::new("/usr/bin/cairndrive"),
            &mounts,
            || {},
        )
        .unwrap_err();
        assert!(error.to_string().contains("unmount"));
        assert!(!units.exists());
    }

    #[test]
    fn active_mount_guard_resolves_parent_symlinks_and_escaped_names() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        let alias = dir.path().join("alias");
        symlink(&real, &alias).unwrap();
        let mut cfg = valid_config(dir.path());
        cfg.partitions.truncate(1);
        let mount = real.join("drive\rname");
        cfg.partitions[0].mount_point = alias.join("drive\rname");
        let escaped = mount.to_string_lossy().replace('\r', "\\015");
        let mounts = format!("rclone {escaped} fuse.rclone rw 0 0\n");
        let units = dir.path().join("units");
        assert!(write_rendered_artifacts_inner(
            &cfg,
            &dir.path().join("config.toml"),
            &units,
            Path::new("/usr/bin/cairndrive"),
            &mounts,
            || {}
        )
        .is_err());
        assert!(!units.exists());
    }

    #[test]
    fn active_mount_guard_rejects_nested_and_unparseable_mounts() {
        let cfg = valid_config(Path::new("/home/test"));
        let mount = &cfg.partitions[0].mount_point;
        assert!(ensure_no_active_mounts(
            &cfg,
            &format!("rclone {}/child fuse.rclone rw 0 0\n", mount.display())
        )
        .is_err());
        assert!(ensure_no_active_mounts(&cfg, "not a mount table\n").is_err());
    }
}
