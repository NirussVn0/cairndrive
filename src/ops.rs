use crate::{
    auth_plan::build_auth_plan,
    cache::{inspect_cache, CacheReport, PruneReport},
    config::{AppConfig, PartitionMode},
    runner::{CommandOutput, CommandRunner},
};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionStatus {
    pub name: String,
    pub mount_point: PathBuf,
    pub mode: PartitionMode,
    pub mounted: bool,
    pub auto_mount: bool,
    pub drive_folder: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
    pub fix_hint: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub checks: Vec<DoctorCheck>,
}
#[derive(Debug, thiserror::Error)]
pub enum OpsError {
    #[error("partition '{0}' not found")]
    PartitionNotFound(String),
    #[error("cannot safely unmount partition '{0}' automatically; sync pending writes first and preserve the cache")]
    ManualUnmountDisabled(String),
}
pub struct OpsEngine {
    runner: Arc<dyn CommandRunner>,
}

fn decode_mount(value: &str) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let value = u16::from(bytes[i + 1] - b'0') * 64
                + u16::from(bytes[i + 2] - b'0') * 8
                + u16::from(bytes[i + 3] - b'0');
            if value <= 255 {
                out.push(value as u8);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    PathBuf::from(std::ffi::OsString::from_vec(out))
}

impl OpsEngine {
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner }
    }
    pub fn partition_statuses(
        &self,
        cfg: &AppConfig,
        proc_mounts_content: Option<&str>,
    ) -> Vec<PartitionStatus> {
        let contents = proc_mounts_content
            .map(str::to_owned)
            .unwrap_or_else(|| std::fs::read_to_string("/proc/mounts").unwrap_or_default());
        let mounts: Vec<_> = contents
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let source = fields.next()?;
                let mount = fields.next()?;
                let kind = fields.next()?;
                (source == "cairndrive" && matches!(kind, "fuse" | "fuse.cairndrive"))
                    .then(|| decode_mount(mount))
            })
            .collect();
        cfg.partitions
            .iter()
            .map(|part| {
                let resolved = std::fs::canonicalize(&part.mount_point).ok();
                PartitionStatus {
                    name: part.name.clone(),
                    mount_point: part.mount_point.clone(),
                    mode: part.mode.clone(),
                    mounted: mounts
                        .iter()
                        .any(|m| m == &part.mount_point || resolved.as_ref() == Some(m)),
                    auto_mount: part.auto_mount,
                    drive_folder: part.drive_folder.clone(),
                }
            })
            .collect()
    }
    pub fn unmount_partition(&self, cfg: &AppConfig, name: &str) -> anyhow::Result<CommandOutput> {
        if !cfg.partitions.iter().any(|part| part.name == name) {
            return Err(OpsError::PartitionNotFound(name.into()).into());
        }
        Err(OpsError::ManualUnmountDisabled(name.into()).into())
    }
    pub fn prune_cache(
        &self,
        cfg: &AppConfig,
        max_age_hours: u64,
        dry_run: bool,
        _mounts: Option<&str>,
    ) -> anyhow::Result<PruneReport> {
        crate::cache::prune_cache(&cfg.cache.dir, max_age_hours, dry_run)
    }
    pub fn doctor(&self, cfg: &AppConfig, config_path: &Path) -> DoctorReport {
        let cache = inspect_cache(&cfg.cache.dir, cfg.cache.max_size_gib);
        self.doctor_with_cache(cfg, config_path, cache.as_ref().ok())
    }

    pub(crate) fn doctor_with_cache(
        &self,
        cfg: &AppConfig,
        config_path: &Path,
        cache: Option<&CacheReport>,
    ) -> DoctorReport {
        let mut checks = Vec::new();
        let mut add = |name: &str, ok: bool, detail: String, hint: &str| {
            checks.push(DoctorCheck {
                name: name.into(),
                ok,
                detail,
                fix_hint: (!ok).then(|| hint.into()),
            })
        };
        let valid = cfg.validate().is_ok();
        add(
            "config",
            valid,
            if valid { "valid" } else { "invalid" }.into(),
            "Correct the configuration",
        );
        let readiness = build_auth_plan(&cfg.auth, config_path).readiness;
        let ready = readiness.has_credentials;
        let detail = if !ready {
            "native credentials required"
        } else if readiness.published_warning.is_some() {
            "credentials configured; Testing-mode refresh tokens may expire"
        } else {
            "credentials configured"
        };
        add(
            "auth",
            ready,
            detail.into(),
            "Complete native authentication setup",
        );
        let token_ready = crate::native::auth::token_path(config_path)
            .and_then(|path| crate::native::auth::TokenStore::new(path).load())
            .is_ok();
        add(
            "token",
            token_ready,
            if token_ready {
                "local token readable; Drive access not checked"
            } else {
                "no readable local token"
            }
            .into(),
            "Run auth login",
        );
        add(
            "fusermount3",
            self.runner.which("fusermount3").is_some(),
            "FUSE mount helper".into(),
            "Install fusermount3",
        );
        match cache {
            Some(report) => add(
                "cache",
                !report.over_budget,
                format!(
                    "{} bytes in {} files",
                    report.total_bytes, report.file_count
                ),
                "Preserve pending writes and free disk space",
            ),
            None => add(
                "cache",
                false,
                "unavailable".into(),
                "Check cache directory access",
            ),
        }
        DoctorReport {
            healthy: checks.iter().all(|check| check.ok),
            checks,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::MockRunner;
    #[test]
    fn doctor_uses_supplied_cache_observation_even_when_directory_changes() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = AppConfig::default_for_home(dir.path());
        let path = dir.path().join("config.toml");
        let engine = OpsEngine::new(Arc::new(MockRunner::default()));
        std::fs::create_dir_all(&cfg.cache.dir).unwrap();
        let file = cfg.cache.dir.join("item");
        std::fs::write(&file, b"1234").unwrap();
        let cache = inspect_cache(&cfg.cache.dir, 0).unwrap();
        std::fs::remove_file(file).unwrap();
        let check = |report| {
            engine
                .doctor_with_cache(&cfg, &path, report)
                .checks
                .into_iter()
                .find(|check| check.name == "cache")
                .unwrap()
        };
        let observed = check(Some(&cache));
        assert!(!observed.ok);
        assert_eq!(observed.detail, "4 bytes in 1 files");
        assert_eq!(check(None).detail, "unavailable");
    }
    #[test]
    fn doctor_checks_only_the_selected_configs_token() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.toml");
        let second = dir.path().join("second.toml");
        let cfg = AppConfig::default_for_home(dir.path());
        cfg.save(&first).unwrap();
        cfg.save(&second).unwrap();
        let store =
            crate::native::auth::TokenStore::new(crate::native::auth::token_path(&first).unwrap());
        store
            .save(&crate::native::auth::Token {
                access_token: "access".into(),
                refresh_token: "refresh".into(),
                expires_at: 1,
            })
            .unwrap();
        let engine = OpsEngine::new(Arc::new(MockRunner::default()));
        let ready = |path: &Path| {
            engine
                .doctor(&cfg, path)
                .checks
                .into_iter()
                .find(|check| check.name == "token")
                .unwrap()
                .ok
        };
        assert!(ready(&first));
        assert!(!ready(&second));
    }
    #[test]
    fn status_decodes_spaces_and_unknown_unmount_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = AppConfig::default_for_home(dir.path());
        cfg.partitions[0].mount_point = dir.path().join("space here");
        let mount = cfg.partitions[0]
            .mount_point
            .to_string_lossy()
            .replace(' ', "\\040");
        let engine = OpsEngine::new(Arc::new(MockRunner::default()));
        let statuses =
            engine.partition_statuses(&cfg, Some(&format!("cairndrive {mount} fuse rw 0 0\n")));
        assert!(statuses[0].mounted);
        let unrelated =
            engine.partition_statuses(&cfg, Some(&format!("other {mount} ext4 rw 0 0\n")));
        assert!(!unrelated[0].mounted);
        assert!(engine.unmount_partition(&cfg, "absent").is_err());
        assert!(engine
            .unmount_partition(&cfg, &cfg.partitions[0].name)
            .is_err());
    }
}
