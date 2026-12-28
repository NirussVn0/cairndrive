use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    pub schema_version: u32,
    pub auth: GoogleAuthConfig,
    pub cache: CacheConfig,
    pub partitions: Vec<PartitionConfig>,
    pub backup: BackupConfig,
    pub server: ServerConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    PersonalOAuth,
    WorkspaceServiceAccount,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoogleAuthConfig {
    pub mode: AuthMode,
    pub remote_name: String,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub service_account_file: Option<PathBuf>,
    pub team_drive_id: Option<String>,
    pub oauth_published: bool,
}

impl fmt::Debug for GoogleAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleAuthConfig")
            .field("mode", &self.mode)
            .field("remote_name", &self.remote_name)
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret.as_ref().map(|_| "***"))
            .field("service_account_file", &self.service_account_file)
            .field("team_drive_id", &self.team_drive_id)
            .field("oauth_published", &self.oauth_published)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheConfig {
    pub dir: PathBuf,
    pub max_size_gib: u64,
    pub max_age_hours: u64,
    pub dir_cache_hours: u64,
    pub poll_interval_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartitionMode {
    Crypt,
    Plain,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionConfig {
    pub name: String,
    pub drive_folder: String,
    pub mount_point: PathBuf,
    pub mode: PartitionMode,
    pub write_back_secs: u64,
    pub crypt_password: Option<String>,
    pub crypt_salt: Option<String>,
    pub auto_mount: bool,
}

impl fmt::Debug for PartitionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PartitionConfig")
            .field("name", &self.name)
            .field("drive_folder", &self.drive_folder)
            .field("mount_point", &self.mount_point)
            .field("mode", &self.mode)
            .field("write_back_secs", &self.write_back_secs)
            .field(
                "crypt_password",
                &self.crypt_password.as_ref().map(|_| "***"),
            )
            .field("crypt_salt", &self.crypt_salt.as_ref().map(|_| "***"))
            .field("auto_mount", &self.auto_mount)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupEngine {
    Restic,
    Rustic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupConfig {
    pub engine: BackupEngine,
    pub repo_folder: String,
    pub password_file: PathBuf,
    pub sources: Vec<PathBuf>,
    pub excludes: Vec<String>,
    pub schedule: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfig {
    pub bind_addr: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error(
        "legacy configuration cannot be used by the native engine; initialize a new configuration"
    )]
    Legacy,
    #[error("configuration I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid TOML: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("cannot serialize configuration: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error("invalid configuration: {0}")]
    Validation(String),
}

impl AppConfig {
    pub fn default_for_home(home: &Path) -> Self {
        let partitions = [
            ("vault", PartitionMode::Crypt),
            ("media", PartitionMode::Plain),
            ("work", PartitionMode::Crypt),
        ]
        .into_iter()
        .map(|(name, mode)| PartitionConfig {
            name: name.into(),
            drive_folder: format!("cairndrive-native/{name}"),
            mount_point: home.join("cairndrive-native").join(name),
            mode,
            write_back_secs: 30,
            crypt_password: None,
            crypt_salt: None,
            auto_mount: false,
        })
        .collect();
        Self {
            schema_version: 2,
            auth: GoogleAuthConfig {
                mode: AuthMode::PersonalOAuth,
                remote_name: "gdrive-raw".into(),
                client_id: None,
                client_secret: None,
                service_account_file: None,
                team_drive_id: None,
                oauth_published: false,
            },
            cache: CacheConfig {
                dir: home.join(".cache/cairndrive-native"),
                max_size_gib: 40,
                max_age_hours: 168,
                dir_cache_hours: 24,
                poll_interval_secs: 60,
            },
            partitions,
            backup: BackupConfig {
                engine: BackupEngine::Restic,
                repo_folder: "cairndrive-native/backup".into(),
                password_file: home.join(".config/cairndrive-native/backup-password"),
                sources: Vec::new(),
                excludes: Vec::new(),
                schedule: "daily".into(),
            },
            server: ServerConfig {
                bind_addr: "127.0.0.1:8787".into(),
            },
        }
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        let mut file = fs::File::open(path)?;
        let metadata = file.metadata()?;
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        let header: toml::Value = toml::from_str(&text)?;
        if header
            .get("schema_version")
            .and_then(toml::Value::as_integer)
            != Some(2)
        {
            return Err(ConfigError::Legacy);
        }
        let config: Self = toml::from_str(&text)?;
        let has_secrets = config.auth.client_secret.is_some()
            || config
                .partitions
                .iter()
                .any(|part| part.crypt_password.is_some() || part.crypt_salt.is_some());
        if has_secrets
            && (!metadata.is_file()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o077 != 0)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "credentials require a regular configuration file owned by you with mode 0600",
            )
            .into());
        }
        config.validate()?;
        Ok(config)
    }

    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        self.validate()?;
        let content = toml::to_string_pretty(self)?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let (temp_path, mut file) = loop {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT_ID: AtomicU64 = AtomicU64::new(0);
            let name = format!(
                ".cairndrive-{}-{}.tmp",
                std::process::id(),
                NEXT_ID.fetch_add(1, Ordering::Relaxed)
            );
            let temp_path = parent.join(name);
            match options.open(&temp_path) {
                Ok(file) => break (temp_path, file),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        };
        let result = (|| -> std::io::Result<()> {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(content.as_bytes())?;
            file.flush()?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp_path, path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        result?;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != 2 {
            return Err(ConfigError::Legacy);
        }
        if self.cache.max_size_gib == 0 {
            return Err(ConfigError::Validation(
                "cache.max_size_gib must be at least 1".into(),
            ));
        }
        if self.partitions.len() as u64 > self.cache.max_size_gib.saturating_mul(1024) {
            return Err(ConfigError::Validation(
                "cache.max_size_gib must allow at least 1 MiB per partition".into(),
            ));
        }
        if !valid_schedule(&self.backup.schedule) {
            return Err(ConfigError::Validation("backup.schedule must be non-empty and contain no control characters or backslashes".into()));
        }
        let remote = &self.auth.remote_name;
        if remote.is_empty()
            || !remote
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
            || remote == "gdrive-backup"
            || remote.strip_prefix("gdrive-part-").is_some_and(|name| {
                self.partitions
                    .iter()
                    .any(|partition| partition.name == name)
            })
        {
            return Err(ConfigError::Validation(
                "invalid or conflicting raw remote name".into(),
            ));
        }
        for (field, value) in [
            ("auth.client_id", &self.auth.client_id),
            ("auth.client_secret", &self.auth.client_secret),
            ("auth.team_drive_id", &self.auth.team_drive_id),
        ] {
            if value
                .as_deref()
                .is_some_and(|value| !valid_ini_value(value))
            {
                return Err(ConfigError::Validation(format!(
                    "{field} is empty or contains unsafe INI syntax"
                )));
            }
        }
        if let Some(path) = &self.auth.service_account_file {
            if !path.to_str().is_some_and(valid_ini_value) {
                return Err(ConfigError::Validation(
                    "auth.service_account_file is empty or contains unsafe INI syntax".into(),
                ));
            }
        }
        let address = self.server.bind_addr.parse::<SocketAddr>().map_err(|_| {
            ConfigError::Validation("server.bind_addr must be a loopback socket address".into())
        })?;
        if !address.ip().is_loopback() {
            return Err(ConfigError::Validation(
                "server.bind_addr must be a loopback socket address".into(),
            ));
        }
        let cache = resolve_local_path(&self.cache.dir, "cache.dir")?;
        if cache == Path::new("/") {
            return Err(ConfigError::Validation(
                "cache.dir must not be the filesystem root".into(),
            ));
        }
        for source in &self.backup.sources {
            let source = resolve_local_path(source, "backup source")?;
            if paths_overlap(&cache, &source) {
                return Err(ConfigError::Validation(
                    "backup source overlaps cache.dir".into(),
                ));
            }
        }
        if self.backup.repo_folder.trim().is_empty() {
            return Err(ConfigError::Validation(
                "backup.repo_folder must not be empty".into(),
            ));
        }
        let valid_remote_folder = |folder: &str| {
            valid_ini_value(folder)
                && folder.split('/').all(|component| {
                    !component.trim().is_empty() && component != "." && component != ".."
                })
        };
        if !valid_remote_folder(&self.backup.repo_folder) {
            return Err(ConfigError::Validation("backup.repo_folder must be a non-empty relative Drive folder without empty, . or .. components".into()));
        }
        let mut names = HashSet::new();
        let mut mounts: Vec<PathBuf> = Vec::with_capacity(self.partitions.len());
        let repository = Path::new(&self.backup.repo_folder);
        let mut folders = Vec::with_capacity(self.partitions.len());
        for partition in &self.partitions {
            if !valid_remote_folder(&partition.drive_folder) {
                return Err(ConfigError::Validation("partition must have a non-empty relative Drive folder without empty, . or .. components".into()));
            }
            let folder = Path::new(&partition.drive_folder);
            if paths_overlap(folder, repository) {
                return Err(ConfigError::Validation(
                    "partition Drive folder overlaps the backup repository".into(),
                ));
            }
            if folders.iter().any(|&other| paths_overlap(folder, other)) {
                return Err(ConfigError::Validation(
                    "partition Drive folders must not overlap".into(),
                ));
            }
            folders.push(folder);
            if !is_valid_partition_name(&partition.name) {
                return Err(ConfigError::Validation("invalid partition name".into()));
            }
            if !names.insert(&partition.name) {
                return Err(ConfigError::Validation("duplicate partition name".into()));
            }
            for (field, value) in [
                ("crypt_password", &partition.crypt_password),
                ("crypt_salt", &partition.crypt_salt),
            ] {
                if value
                    .as_deref()
                    .is_some_and(|value| !valid_ini_value(value))
                {
                    return Err(ConfigError::Validation(format!(
                        "partition {} {field} is empty or contains unsafe INI syntax",
                        partition.name
                    )));
                }
            }
            let mount = resolve_local_path(&partition.mount_point, "partition mount point")?;
            if mount == Path::new("/") {
                return Err(ConfigError::Validation(
                    "partition mount point must not be the filesystem root".into(),
                ));
            }
            if paths_overlap(&mount, &cache) {
                return Err(ConfigError::Validation(
                    "partition mount point overlaps cache.dir".into(),
                ));
            }
            if mounts.iter().any(|other| paths_overlap(&mount, other)) {
                return Err(ConfigError::Validation(
                    "partition mount points must not overlap".into(),
                ));
            }
            mounts.push(mount);
        }
        Ok(())
    }

    pub fn redacted(&self) -> Self {
        let mut config = self.clone();
        if config.auth.client_secret.is_some() {
            config.auth.client_secret = Some("***".into());
        }
        for partition in &mut config.partitions {
            if partition.crypt_password.is_some() {
                partition.crypt_password = Some("***".into());
            }
            if partition.crypt_salt.is_some() {
                partition.crypt_salt = Some("***".into());
            }
        }
        config
    }
}

pub(crate) fn valid_schedule(schedule: &str) -> bool {
    !schedule.trim().is_empty() && !schedule.chars().any(|c| c.is_control() || c == '\\')
}

fn valid_ini_value(value: &str) -> bool {
    !value.is_empty()
        && value.trim() == value
        && !value.chars().any(char::is_control)
        && !value.starts_with('`')
        && !value.starts_with("\"\"\"")
        && !value.contains("%(")
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

// Resolve existing ancestors as well as nonexistent suffixes, so aliases through a
// symlinked parent cannot hide overlap. Other filesystem errors fail closed.
fn resolve_local_path(path: &Path, field: &str) -> Result<PathBuf, ConfigError> {
    if !path.is_absolute() {
        return Err(ConfigError::Validation(format!(
            "{field} must be an absolute path"
        )));
    }
    if path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(ConfigError::Validation(format!(
            "{field} must not contain .. components"
        )));
    }
    let mut ancestor: PathBuf = path.components().collect();
    let mut suffix = Vec::new();
    loop {
        match fs::canonicalize(&ancestor) {
            Ok(mut resolved) => {
                for component in suffix.iter().rev() {
                    resolved.push(component);
                }
                return Ok(resolved);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match fs::symlink_metadata(&ancestor) {
                    Ok(metadata) if !metadata.file_type().is_symlink() => {}
                    Ok(_) => {
                        return Err(ConfigError::Validation(format!(
                            "{field} cannot be resolved safely"
                        )))
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => {
                        return Err(ConfigError::Validation(format!(
                            "{field} cannot be resolved safely"
                        )))
                    }
                }
                let Some(name) = ancestor.file_name() else {
                    return Err(ConfigError::Validation(format!(
                        "{field} cannot be resolved safely"
                    )));
                };
                suffix.push(name.to_os_string());
                ancestor.pop();
            }
            Err(_) => {
                return Err(ConfigError::Validation(format!(
                    "{field} cannot be resolved safely"
                )))
            }
        }
    }
}

pub fn default_config_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from(".config"))
        .join("cairndrive/config.toml")
}

pub fn is_valid_partition_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..].iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_' || *byte == b'-'
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn default_for_home_produces_valid_four_layer_layout() {
        let config = AppConfig::default_for_home(Path::new("/home/test"));
        config.validate().unwrap();
        assert_eq!(config.partitions.len(), 3);
        assert_eq!(
            (&*config.partitions[0].name, &config.partitions[0].mode),
            ("vault", &PartitionMode::Crypt)
        );
        assert_eq!(
            (&*config.partitions[1].name, &config.partitions[1].mode),
            ("media", &PartitionMode::Plain)
        );
        assert_eq!(
            (&*config.partitions[2].name, &config.partitions[2].mode),
            ("work", &PartitionMode::Crypt)
        );
        assert_eq!(config.backup.repo_folder, "cairndrive-native/backup");
        assert_eq!(
            config.backup.password_file,
            Path::new("/home/test/.config/cairndrive-native/backup-password")
        );
        assert_eq!(
            config.cache.dir,
            Path::new("/home/test/.cache/cairndrive-native")
        );
        for partition in &config.partitions {
            assert_eq!(
                partition.drive_folder,
                format!("cairndrive-native/{}", partition.name)
            );
            assert_eq!(
                partition.mount_point,
                Path::new("/home/test/cairndrive-native").join(&partition.name)
            );
        }
        assert_eq!(config.cache.max_size_gib, 40);
        assert_eq!(config.server.bind_addr, "127.0.0.1:8787");
    }

    #[test]
    fn exposed_credentials_are_rejected_without_echoing_secrets() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut config = AppConfig::default_for_home(dir.path());
        config.auth.client_secret = Some("private-value".into());
        config.save(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let error = AppConfig::load(&path).unwrap_err().to_string();
        assert!(error.contains("0600"));
        assert!(!error.contains("private-value"));
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let config = AppConfig::default_for_home(dir.path());
        config.save(&path).unwrap();
        assert_eq!(AppConfig::load(&path).unwrap(), config);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            config.save(&path).unwrap();
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn existing_schema_two_paths_and_credentials_roundtrip_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut config = AppConfig::default_for_home(dir.path());
        config.cache.dir = dir.path().join(".cache/cairndrive");
        config.backup.repo_folder = "backup/restic".into();
        config.backup.password_file = dir.path().join(".config/cairndrive/restic-password");
        for partition in &mut config.partitions {
            partition.drive_folder = partition.name.clone();
            partition.mount_point = dir.path().join("gdrive").join(&partition.name);
        }
        config.auth.client_secret = Some("existing-secret".into());
        config.partitions[0].crypt_password = Some("existing-password".into());
        config.partitions[0].crypt_salt = Some("existing-salt".into());
        config.save(&path).unwrap();
        assert_eq!(AppConfig::load(&path).unwrap(), config);
    }

    #[cfg(unix)]
    #[test]
    fn save_atomically_replaces_existing_config() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut config = AppConfig::default_for_home(dir.path());
        config.save(&path).unwrap();
        let original = std::fs::File::open(&path).unwrap();
        let old_inode = original.metadata().unwrap().ino();
        config.cache.max_size_gib = 99;
        config.save(&path).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        assert_ne!(metadata.ino(), old_inode);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(AppConfig::load(&path).unwrap(), config);
    }

    #[test]
    fn drive_partitions_reject_equal_and_nested_folders_but_allow_siblings() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = AppConfig::default_for_home(dir.path());
        for folder in ["cairndrive-native/vault", "cairndrive-native/vault/nested"] {
            config.partitions[1].drive_folder = folder.into();
            assert!(config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("Drive folders must not overlap"));
        }
        config.partitions[1].drive_folder = "vault-media".into();
        config.validate().unwrap();
    }

    #[test]
    fn debug_masks_secrets_in_nested_and_individual_configs() {
        let mut config = AppConfig::default_for_home(Path::new("/home/test"));
        config.auth.client_secret = Some("client_secret_value".into());
        config.partitions[0].crypt_password = Some("crypt_password_value".into());
        config.partitions[0].crypt_salt = Some("crypt_salt_value".into());
        for output in [
            format!("{config:?}"),
            format!("{:?}", config.auth),
            format!("{:?}", config.partitions[0]),
        ] {
            assert!(output.contains("***"));
            for secret in [
                "client_secret_value",
                "crypt_password_value",
                "crypt_salt_value",
            ] {
                assert!(!output.contains(secret));
            }
        }
        assert!(format!("{:?}", config.partitions[1]).contains("crypt_password: None"));
    }

    #[test]
    fn validate_rejects_invalid_partition_names_and_duplicates() {
        for name in [
            "../bad",
            "My Vault",
            "",
            "_bad",
            "é",
            "abcdefghijklmnopqrstuvwxyzabcdefg",
        ] {
            let mut config = AppConfig::default_for_home(Path::new("/home/test"));
            config.partitions[0].name = name.into();
            assert!(config.validate().is_err(), "accepted {name:?}");
        }
        assert!(is_valid_partition_name("a"));
        assert!(is_valid_partition_name("a-b_c"));
        assert!(is_valid_partition_name("abcdefghijklmnopqrstuvwxyzabcdef"));
        let mut config = AppConfig::default_for_home(Path::new("/home/test"));
        config.partitions[1].name = "vault".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn validate_rejects_unsafe_timer_values_without_rejecting_calendar_expressions() {
        let mut config = AppConfig::default_for_home(Path::new("/home/test"));
        for schedule in [
            "",
            "   ",
            "daily\\",
            "daily\n[Service]\nExecStart=bad",
            "daily\rOnCalendar=hourly",
            "daily\0",
            "daily\t",
        ] {
            config.backup.schedule = schedule.into();
            assert!(
                config.validate().is_err(),
                "accepted unsafe schedule {schedule:?}"
            );
        }
        for schedule in [
            "daily",
            "Mon..Fri *-*-* 03:30:00 UTC",
            "weekly Pacific/Auckland",
        ] {
            config.backup.schedule = schedule.into();
            assert!(config.validate().is_ok(), "rejected schedule {schedule:?}");
        }
    }

    #[test]
    fn validate_rejects_invalid_or_conflicting_raw_remotes() {
        let mut config = AppConfig::default_for_home(Path::new("/home/test"));
        for remote in [
            "",
            "bad]",
            "evil\n[other",
            "gdrive-backup",
            "gdrive-part-vault",
        ] {
            config.auth.remote_name = remote.into();
            assert!(config.validate().is_err(), "accepted remote {remote:?}");
        }
        config.auth.remote_name = "My-Drive_1".into();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn validate_rejects_unsafe_ini_values_without_disclosing_them() {
        let mut config = AppConfig::default_for_home(Path::new("/home/test"));
        for value in [
            "credential-marker\n[other]",
            " credential-marker",
            "credential-marker ",
            "`credential-marker",
            "`credential-marker`",
            "\"\"\"credential-marker\"\"\"",
            "%(credential-marker)s",
            "credential-marker\0",
        ] {
            config.auth.client_secret = Some(value.into());
            let error = config.validate().unwrap_err().to_string();
            assert!(!error.contains(value), "validation leaked a credential");
        }
        config.auth.client_secret = Some("quote'with\"punctuation".into());
        assert!(config.validate().is_ok());
        config.auth.client_secret = None;
        config.partitions[0].crypt_salt = Some("   ".into());
        assert!(config.validate().is_err());
        config.partitions[0].crypt_salt = None;
        config.partitions[0].crypt_password = Some("".into());
        assert!(config.validate().is_err());
        config.partitions[0].crypt_password = None;
        config.partitions[0].drive_folder = "folder/%(scope)s".into();
        assert!(config.validate().is_err());
        config.partitions[0].drive_folder = "folder".into();
        config.backup.repo_folder = "backup/%(scope)s".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn validate_rejects_values_that_ini_parsing_would_rewrite() {
        let mut config = AppConfig::default_for_home(Path::new("/home/test"));
        config.partitions[0].drive_folder = "dir/ ".into();
        assert!(config.validate().is_err());
        config.partitions[0].drive_folder = "vault".into();
        config.backup.repo_folder = "backup/ ".into();
        assert!(config.validate().is_err());
        config.backup.repo_folder = "backup/restic".into();
        config.auth.service_account_file = Some(PathBuf::from("/path/%(scope)s"));
        assert!(config.validate().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn validate_rejects_broken_cache_and_mount_symlink_ancestors() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let alias = dir.path().join("dangling");
        symlink(dir.path().join("missing"), &alias).unwrap();
        let mut config = AppConfig::default_for_home(dir.path());
        config.cache.dir = alias.join("cache");
        assert!(config.validate().is_err());
        config.cache.dir = dir.path().join(".cache/cairndrive");
        config.partitions[0].mount_point = alias.join("mount");
        assert!(config.validate().is_err());
    }

    #[test]
    fn validate_rejects_overlapping_mounts_and_cache_paths() {
        let mut config = AppConfig::default_for_home(Path::new("/home/test"));
        for mount in [
            "",
            "/",
            "relative/mount",
            "/home/test/cairndrive-native/media",
            "/home/test/cairndrive-native/media/child",
            "/home/test/cairndrive-native",
        ] {
            config.partitions[0].mount_point = mount.into();
            assert!(config.validate().is_err(), "accepted mount {mount:?}");
        }
        config.partitions[0].mount_point = "/home/test/gdrive/vault".into();
        for cache in [
            "relative-cache",
            "/",
            "/home/test/gdrive/vault",
            "/home/test/gdrive",
            "/home/test/gdrive/vault/cache",
        ] {
            config.cache.dir = cache.into();
            assert!(config.validate().is_err(), "accepted cache {cache:?}");
        }
        config.cache.dir = "/home/test/.cache/cairndrive".into();
        config.partitions[0].mount_point = "/home/test/gdrive/media2".into();
        assert!(config.validate().is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn validate_rejects_mount_cache_and_backup_overlap_through_existing_symlink_parents() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let alias = dir.path().join("alias");
        symlink(dir.path(), &alias).unwrap();
        let mut config = AppConfig::default_for_home(dir.path());
        config.partitions[0].mount_point = alias.join("cairndrive-native/media/nested");
        assert!(config.validate().is_err());
        config.partitions[0].mount_point = alias.join(".cache/cairndrive-native/vault");
        assert!(config.validate().is_err());
        config.partitions[0].mount_point = dir.path().join("cairndrive-native/vault");
        for source in [
            dir.path().to_path_buf(),
            config.cache.dir.join("vfs"),
            alias.join(".cache"),
        ] {
            config.backup.sources = vec![source];
            assert!(config.validate().is_err());
        }
        config.backup.sources = vec![dir.path().join("documents")];
        assert!(config.validate().is_ok());
    }

    #[test]
    fn validate_rejects_invalid_or_non_loopback_bind_address() {
        let mut config = AppConfig::default_for_home(Path::new("/home/test"));
        for address in ["localhost:8787", "0.0.0.0:8787", "[::]:8787", "invalid"] {
            config.server.bind_addr = address.into();
            assert!(
                config.validate().is_err(),
                "accepted bind address {address:?}"
            );
        }
        config.server.bind_addr = "[::1]:8787".into();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn validate_rejects_zero_cache_and_empty_backup_repo() {
        let mut config = AppConfig::default_for_home(Path::new("/home/test"));
        config.cache.max_size_gib = 0;
        assert!(config.validate().is_err());
        config.cache.max_size_gib = 1;
        config.backup.repo_folder.clear();
        assert!(config.validate().is_err());
    }

    #[test]
    fn validate_rejects_overlapping_or_ambiguous_remote_folders() {
        let mut config = AppConfig::default_for_home(Path::new("/home/test"));
        for folder in [
            "",
            "/",
            "cairndrive-native",
            "cairndrive-native/backup",
            "backup//restic",
            "backup/./restic",
            "elsewhere/../backup",
        ] {
            config.partitions[0].drive_folder = folder.into();
            assert!(
                config.validate().is_err(),
                "accepted partition folder {folder:?}"
            );
        }
        config.partitions[0].drive_folder = "cairndrive-native/backup/files".into();
        assert!(config.validate().is_err());
        config.partitions[0].drive_folder = "backup2".into();
        assert!(config.validate().is_ok());
        for folder in ["/backup/restic", "backup/../vault", "backup//restic"] {
            config.backup.repo_folder = folder.into();
            assert!(
                config.validate().is_err(),
                "accepted repository folder {folder:?}"
            );
        }
    }

    #[test]
    fn validate_rejects_more_partitions_than_cache_mib() {
        let mut config = AppConfig::default_for_home(Path::new("/home/test"));
        config.cache.max_size_gib = 1;
        let template = config.partitions[0].clone();
        config.partitions = (0..1025)
            .map(|index| {
                let mut part = template.clone();
                part.name = format!("part-{index}");
                part
            })
            .collect();
        assert!(config.validate().unwrap_err().to_string().contains("cache"));
    }

    #[test]
    fn redacted_masks_all_secrets_without_mutating_original() {
        let mut config = AppConfig::default_for_home(Path::new("/home/test"));
        config.auth.client_secret = Some("secret".into());
        config.partitions[0].crypt_password = Some("password".into());
        config.partitions[0].crypt_salt = Some("salt".into());
        let original = config.clone();
        let redacted = config.redacted();
        assert_eq!(redacted.auth.client_secret.as_deref(), Some("***"));
        assert_eq!(
            redacted.partitions[0].crypt_password.as_deref(),
            Some("***")
        );
        assert_eq!(redacted.partitions[0].crypt_salt.as_deref(), Some("***"));
        assert_eq!(redacted.partitions[1].crypt_password, None);
        assert_eq!(redacted.partitions[1].crypt_salt, None);
        assert_eq!(config, original);
        config.auth.client_secret = None;
        assert_eq!(config.redacted().auth.client_secret, None);
    }
}
