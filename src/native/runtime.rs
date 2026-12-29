use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    io::Read,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;

use super::{
    auth::{OAuthSession, TokenStore},
    backup,
    cache::DirtyCache,
    drive::{DriveClient, DriveFolder},
    drive_store::{DriveStore, ManifestJournalStatus, PreparedManifestConflict},
    mount::NativeMount,
    repository,
};
use crate::config::{AppConfig, AuthMode, PartitionMode};

fn session(cfg: &AppConfig, config_path: &Path) -> Result<OAuthSession> {
    if cfg.auth.mode != AuthMode::PersonalOAuth {
        bail!("native OAuth currently requires personal-oauth mode");
    }
    let id = cfg
        .auth
        .client_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .context("Google OAuth client ID is missing")?;
    let secret = cfg
        .auth
        .client_secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .context("Google OAuth client secret is missing")?;
    OAuthSession::new(
        TokenStore::new(super::auth::token_path(config_path)?),
        id,
        secret,
    )
}

pub fn login(
    cfg: &AppConfig,
    config_path: &Path,
    show_url: impl FnOnce(&str) -> Result<()>,
) -> Result<()> {
    session(cfg, config_path)?.login(show_url)
}

fn client(cfg: &AppConfig, config_path: &Path) -> Result<DriveClient> {
    let auth = Arc::new(session(cfg, config_path)?);
    Ok(DriveClient::new(move || auth.access_token())?)
}

fn password(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .context("opening private backup password file")?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
    {
        bail!("backup password file must be private and owned by the current user");
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.by_ref().take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        bail!("backup password file is too large");
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if bytes.is_empty() {
        bail!("backup password is empty");
    }
    Ok(bytes)
}

type RootGuard = Arc<dyn Fn() -> Result<()> + Send + Sync>;

/// A private sidecar identity, never an OAuth credential or a repository key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobPin {
    user: String,
    ancestry: Vec<DriveFolder>,
    password_salt: [u8; 16],
    password_fingerprint: [u8; 32],
}

impl std::fmt::Debug for JobPin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobPin").finish_non_exhaustive()
    }
}

impl JobPin {
    fn fingerprint(password: &[u8], salt: &[u8; 16]) -> Result<[u8; 32]> {
        let key = repository::derive_key(password, salt)?;
        let mut digest = Sha256::new();
        digest.update(b"cairndrive job password pin v1\0");
        digest.update(&key[..]);
        Ok(digest.finalize().into())
    }
}

fn root_paths(cfg: &AppConfig) -> Vec<String> {
    std::iter::once(cfg.backup.repo_folder.clone())
        .chain(cfg.partitions.iter().map(|part| part.drive_folder.clone()))
        .collect()
}

fn resolve_roots(
    drive: &DriveClient,
    paths: &[String],
    private_backup: bool,
) -> Result<Vec<Vec<DriveFolder>>> {
    let root = drive.canonical_folder(&DriveFolder::my_drive())?;
    let mut children: HashMap<_, DriveFolder> = HashMap::new();
    let mut chains: Vec<Vec<DriveFolder>> = Vec::with_capacity(paths.len());
    for (i, path) in paths.iter().enumerate() {
        let mut parent = root.clone();
        let mut chain = vec![root.clone()];
        for component in path.split('/') {
            let child = children.entry((parent.id().clone(), component));
            parent = match child {
                std::collections::hash_map::Entry::Occupied(entry) => entry.get().clone(),
                std::collections::hash_map::Entry::Vacant(entry) => entry
                    .insert(drive.root_child(&parent, component, private_backup && i == 0)?)
                    .clone(),
            };
            if chain.contains(&parent) {
                bail!("configured Drive root has cyclic ancestry");
            }
            chain.push(parent.clone());
        }
        let leaf = chain.last().context("empty Drive root")?;
        if chains.iter().any(|other| {
            other.contains(leaf) || other.last().is_some_and(|folder| chain.contains(folder))
        }) {
            bail!("configured Drive roots overlap by folder identity");
        }
        chains.push(chain);
    }
    Ok(chains)
}

fn guarded_roots(
    drive: DriveClient,
    paths: Vec<String>,
    expected: Vec<Vec<DriveFolder>>,
    private_backup: bool,
) -> RootGuard {
    Arc::new(move || {
        if resolve_roots(&drive, &paths, private_backup)? != expected {
            bail!("configured Drive root identity or ancestry changed");
        }
        Ok(())
    })
}

/// Checks each configured path by stable folder identity, including all ancestors.
/// Drive offers no atomic lock against a move after this check.
pub fn root_guard(drive: DriveClient, cfg: &AppConfig) -> Result<(Vec<DriveFolder>, RootGuard)> {
    let paths = root_paths(cfg);
    let expected = resolve_roots(&drive, &paths, false)?;
    let roots = expected
        .iter()
        .map(|chain| chain.last().expect("validated nonempty root").clone())
        .collect();
    Ok((roots, guarded_roots(drive, paths, expected, false)))
}

fn store(cfg: &AppConfig, config_path: &Path) -> Result<DriveStore> {
    let drive = client(cfg, config_path)?;
    let (roots, guard) = root_guard(drive.clone(), cfg)?;
    Ok(DriveStore::guarded(drive, roots[0].clone(), guard))
}

fn journaled_store(cfg: &AppConfig, config_path: &Path) -> Result<DriveStore> {
    store(cfg, config_path)?.with_manifest_journal(&manifest_journal_path(config_path)?)
}

fn manifest_journal_path(config_path: &Path) -> Result<PathBuf> {
    let token = super::auth::token_path(config_path)?;
    let config_dir = token
        .parent()
        .and_then(Path::parent)
        .context("missing configuration directory")?;
    let digest = token
        .file_stem()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("token-"))
        .context("invalid configuration identity")?;
    Ok(config_dir.join(format!("native-backup-{digest}")))
}

pub fn reconcile_backup(cfg: &AppConfig, config_path: &Path) -> Result<()> {
    journaled_store(cfg, config_path)?.reconcile_manifests()
}

pub fn retry_inflight_backup(cfg: &AppConfig, config_path: &Path) -> Result<()> {
    journaled_store(cfg, config_path)?.retry_inflight_manifest()
}

fn discard_conflicted_backup_in(
    store: &DriveStore,
    confirm: impl FnOnce(&PreparedManifestConflict) -> Result<()>,
) -> Result<()> {
    let conflict = store
        .inspect_prepared_manifest_conflict()
        .context("could not verify a unique conflicting Drive head; no discard attempted")?;
    confirm(&conflict).context("discard was not confirmed; no discard attempted")?;
    store
        .discard_conflicted_prepared_manifest(conflict)
        .context("confirmed discard did not complete or its outcome is unknown")
}

pub fn discard_conflicted_backup(
    cfg: &AppConfig,
    config_path: &Path,
    confirm: impl FnOnce(&PreparedManifestConflict) -> Result<()>,
) -> Result<()> {
    let store = journaled_store(cfg, config_path).context(
        "could not open the configured backup repository or lock its journal; no discard attempted",
    )?;
    discard_conflicted_backup_in(&store, confirm)
}

pub fn finish_discarded_backup(
    cfg: &AppConfig,
    config_path: &Path,
) -> Result<ManifestJournalStatus> {
    let drive = client(cfg, config_path)?;
    let components: Vec<_> = cfg.backup.repo_folder.split('/').collect();
    let root = drive.resolve_root(&components)?;
    DriveStore::for_repository(drive, root)
        .with_manifest_journal(&manifest_journal_path(config_path)?)?
        .finish_discarded_manifest()
}

fn reconciled_store(cfg: &AppConfig, config_path: &Path) -> Result<DriveStore> {
    let store = journaled_store(cfg, config_path)?;
    store
        .reconcile_manifests()
        .context("reconciling pending backup publication")?;
    Ok(store)
}

/// Confirm ownership and scope before creating a local pin. Does not write to Drive.
pub fn bind_job(cfg: &AppConfig, config_path: &Path) -> Result<JobPin> {
    let secret = password(&cfg.backup.password_file)?;
    let password_salt = repository::random_bytes::<16>()?;
    let password_fingerprint = JobPin::fingerprint(&secret, &password_salt)?;
    let (drive, user) = client(cfg, config_path)?.checked_user(None)?;
    let ancestry = resolve_roots(&drive, &root_paths(cfg), true)?.remove(0);
    Ok(JobPin {
        user,
        ancestry,
        password_salt,
        password_fingerprint,
    })
}

fn check_job_password(pin: &JobPin, secret: &[u8]) -> Result<()> {
    if JobPin::fingerprint(secret, &pin.password_salt)? != pin.password_fingerprint {
        bail!("backup password does not match the job pin");
    }
    Ok(())
}

/// Check an existing binding without publishing or changing profile settings.
pub fn verify_pin(cfg: &AppConfig, config_path: &Path, pin: &JobPin) -> Result<()> {
    verified_job_store(cfg, config_path, pin).map(|_| ())
}

fn verified_job_store(
    cfg: &AppConfig,
    config_path: &Path,
    pin: &JobPin,
) -> Result<(Zeroizing<Vec<u8>>, DriveStore)> {
    let secret = password(&cfg.backup.password_file)?;
    check_job_password(pin, &secret)?;
    let store = job_store(client(cfg, config_path)?, cfg, pin)?;
    Ok((secret, store))
}

fn job_store(drive: DriveClient, cfg: &AppConfig, pin: &JobPin) -> Result<DriveStore> {
    let (drive, _) = drive.checked_user(Some(&pin.user))?;
    let paths = root_paths(cfg);
    let expected = resolve_roots(&drive, &paths, true)?;
    if expected[0] != pin.ancestry {
        bail!("backup Drive folder identity or ancestry does not match the job pin");
    }
    let root = expected[0]
        .last()
        .context("empty backup Drive root")?
        .clone();
    let guard = guarded_roots(drive.clone(), paths, expected, true);
    Ok(DriveStore::guarded(drive, root, guard))
}

/// Publish a staged job payload using the checked repository and native journal.
/// The caller still must restore and compare bytes before issuing a receipt.
pub fn publish_job(
    cfg: &AppConfig,
    config_path: &Path,
    pin: &JobPin,
    source: &Path,
) -> Result<String> {
    if source.file_name() != Some(std::ffi::OsStr::new("payload")) {
        bail!("job snapshot source must be named payload");
    }
    let source = source.to_path_buf();
    let sources = std::slice::from_ref(&source);
    validate_job_sources(cfg, sources)?;
    let (secret, store) = verified_job_store(cfg, config_path, pin)?;
    let store = store.with_manifest_journal(&manifest_journal_path(config_path)?)?;
    store.reconcile_before_job()?;
    backup::create_snapshot_from_sources(&store, &secret, sources, &[], false)?
        .context("job snapshot was not published")
}

pub fn restore_job(
    cfg: &AppConfig,
    config_path: &Path,
    pin: &JobPin,
    snapshot: &str,
    destination: &Path,
) -> Result<()> {
    if !repository::valid_id(snapshot) {
        bail!("invalid snapshot identifier");
    }
    check_restore_destination(destination)?;
    let (secret, store) = verified_job_store(cfg, config_path, pin)?;
    backup::restore_snapshot(&store, &secret, snapshot, destination)
}

pub fn mount(cfg: &AppConfig, config_path: &Path, name: &str) -> Result<()> {
    let index = cfg
        .partitions
        .iter()
        .position(|part| part.name == name)
        .context("partition not found")?;
    let part = &cfg.partitions[index];
    let drive = client(cfg, config_path)?;
    let (roots, guard) = root_guard(drive.clone(), cfg)?;
    guard()?;
    let folder = roots[index + 1].clone();
    let key = if part.mode == PartitionMode::Crypt {
        let pass = part
            .crypt_password
            .as_deref()
            .context("partition passphrase is missing")?;
        let salt = part
            .crypt_salt
            .as_deref()
            .context("partition salt is missing")?;
        let digest = <sha2::Sha256 as sha2::Digest>::digest(salt.as_bytes());
        let mut salt_bytes = [0u8; 16];
        salt_bytes.copy_from_slice(&digest[..16]);
        Some(*repository::derive_key(pass.as_bytes(), &salt_bytes)?)
    } else {
        None
    };
    fs::create_dir_all(&cfg.cache.dir)?;
    let budget = cfg.cache.max_size_gib.saturating_mul(1024 * 1024 * 1024)
        / cfg.partitions.len().max(1) as u64;
    let cache = DirtyCache::open(cfg.cache.dir.join(&part.name), budget)?;
    NativeMount::new(drive, folder, cache, budget, key, guard)?.mount(&part.mount_point)?;
    Ok(())
}

// mountinfo identifies bind mounts by filesystem device and the underlying root.
// Comparing only canonical paths misses aliases and mounts nested below a source.
fn mountinfo_path(value: &str) -> Result<PathBuf> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 3 >= bytes.len()
                || !bytes[i + 1..i + 4]
                    .iter()
                    .all(|b| (b'0'..=b'7').contains(b))
            {
                bail!("invalid mountinfo path escape");
            }
            let n = (bytes[i + 1] - b'0') as u16 * 64
                + (bytes[i + 2] - b'0') as u16 * 8
                + (bytes[i + 3] - b'0') as u16;
            if n > 255 || n == 0 {
                bail!("invalid mountinfo path escape");
            }
            decoded.push(n as u8);
            i += 4;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    Ok(PathBuf::from(std::ffi::OsString::from_vec(decoded)))
}

struct LocalMount {
    device: String,
    root: PathBuf,
    point: PathBuf,
}

fn validate_backup_sources(cfg: &AppConfig) -> Result<()> {
    validate_sources(cfg, &cfg.backup.sources, false)
}

/// Reject overlap through canonical paths and bind aliases as well as nested mounts.
pub fn validate_job_sources(cfg: &AppConfig, sources: &[PathBuf]) -> Result<()> {
    validate_sources(cfg, sources, true)
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn resolve_cache_path(path: &Path) -> Result<PathBuf> {
    let mut ancestor = path;
    let mut suffix = Vec::new();
    loop {
        match fs::canonicalize(ancestor) {
            Ok(mut resolved) => {
                if !fs::metadata(&resolved)?.is_dir() {
                    bail!("backup cache path is not a directory");
                }
                resolved.extend(suffix.into_iter().rev());
                return Ok(resolved);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match fs::symlink_metadata(ancestor) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    _ => bail!("cannot verify backup cache path"),
                }
                suffix.push(
                    ancestor
                        .file_name()
                        .context("cannot verify backup cache name")?,
                );
                ancestor = ancestor
                    .parent()
                    .context("cannot verify backup cache parent")?;
            }
            Err(error) => return Err(error).context("cannot verify backup cache path"),
        }
    }
}

fn validate_sources(cfg: &AppConfig, sources: &[PathBuf], job: bool) -> Result<()> {
    if sources.is_empty() {
        return Ok(());
    }
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")
        .context("reading mount table for backup safety")?;
    let mut mounts = Vec::new();
    for line in mountinfo.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 10 || !fields.contains(&"-") {
            bail!("invalid mount table");
        }
        let root = mountinfo_path(fields[3])?;
        let point = mountinfo_path(fields[4])?;
        if !point.is_absolute() {
            bail!("invalid mount table path");
        }
        mounts.push(LocalMount {
            device: fields[2].to_owned(),
            root,
            point,
        });
    }
    validate_sources_on_mounts(cfg, sources, job, &mounts)
}

fn validate_sources_on_mounts(
    cfg: &AppConfig,
    sources: &[PathBuf],
    job: bool,
    mounts: &[LocalMount],
) -> Result<()> {
    let locate = |path: &Path| -> Result<(&LocalMount, PathBuf)> {
        let mount = mounts
            .iter()
            .filter(|m| path.starts_with(&m.point))
            .max_by_key(|m| m.point.as_os_str().as_bytes().len())
            .context("path missing from mount table")?;
        if !mount.root.is_absolute() {
            bail!("cannot verify mount root for {}", path.display());
        }
        Ok((mount, mount.root.join(path.strip_prefix(&mount.point)?)))
    };
    let mut partitions = Vec::new();
    for part in &cfg.partitions {
        let path = fs::canonicalize(&part.mount_point).with_context(|| {
            format!(
                "cannot verify partition mount {}",
                part.mount_point.display()
            )
        })?;
        if !fs::metadata(&path)?.is_dir() {
            bail!("partition mount is not a directory");
        }
        let (mount, root) = locate(&path)?;
        partitions.push((path, &mount.device, root));
    }
    let cache = if job {
        let path = resolve_cache_path(&cfg.cache.dir)?;
        let (mount, root) = locate(&path)?;
        Some((path, &mount.device, root))
    } else {
        None
    };
    let mut seen: Vec<(PathBuf, &String, PathBuf)> = Vec::new();
    for source in sources {
        let path = fs::canonicalize(source)
            .with_context(|| format!("cannot verify backup source {}", source.display()))?;
        if !fs::metadata(&path)?.is_dir() {
            bail!("backup source is not a directory");
        }
        let (source_mount, source_root) = locate(&path)?;
        for (partition, device, root) in &partitions {
            if paths_overlap(&path, partition)
                || (&source_mount.device == *device && paths_overlap(&source_root, root))
            {
                bail!("backup source overlaps a partition mount");
            }
            for nested in mounts.iter().filter(|m| m.point.starts_with(&path)) {
                if &nested.device == *device && paths_overlap(&nested.root, root) {
                    bail!("backup source contains a partition mount alias");
                }
            }
        }
        if let Some((cache, device, root)) = &cache {
            if paths_overlap(&path, cache)
                || (&source_mount.device == *device && paths_overlap(&source_root, root))
                || mounts.iter().any(|nested| {
                    nested.point.starts_with(&path)
                        && &nested.device == *device
                        && paths_overlap(&nested.root, root)
                })
            {
                bail!("job source overlaps the backup cache");
            }
        }
        if job {
            if mounts.iter().any(|mount| mount.point.starts_with(&path)) {
                bail!("job source is a mount point or contains a nested mount");
            }
            if seen.iter().any(|(prior, device, root)| {
                paths_overlap(&path, prior)
                    || (&source_mount.device == *device && paths_overlap(&source_root, root))
            }) {
                bail!("job sources overlap");
            }
            seen.push((path, &source_mount.device, source_root));
        }
    }
    Ok(())
}

pub fn backup(cfg: &AppConfig, config_path: &Path, dry_run: bool) -> Result<String> {
    if cfg.backup.sources.is_empty() {
        bail!("configure at least one backup source");
    }
    validate_backup_sources(cfg)?;
    let secret = password(&cfg.backup.password_file)?;
    let store = if dry_run {
        store(cfg, config_path)?
    } else {
        reconciled_store(cfg, config_path)?
    };
    match backup::create_snapshot_from_sources(
        &store,
        &secret,
        &cfg.backup.sources,
        &cfg.backup.excludes,
        dry_run,
    )? {
        Some(id) => Ok(format!("Snapshot created: {id}")),
        None => Ok("Backup dry run completed".into()),
    }
}

pub fn snapshots(cfg: &AppConfig, config_path: &Path, after: Option<&str>) -> Result<String> {
    let secret = password(&cfg.backup.password_file)?;
    let store = store(cfg, config_path)?;
    let items = backup::list_snapshot_page(&store, &secret, after, repository::MAX_SNAPSHOT_PAGE)?;
    Ok(serde_json::to_string_pretty(
        &items
            .iter()
            .map(|s| serde_json::json!({"id": s.id, "created_unix": s.created_unix}))
            .collect::<Vec<_>>(),
    )?)
}

fn check_restore_destination(destination: &Path) -> Result<()> {
    match fs::symlink_metadata(destination) {
        Ok(_) => bail!("restore destination already exists"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(anyhow!(error).context("checking restore destination")),
    }
    Ok(())
}

pub fn restore(cfg: &AppConfig, config_path: &Path, id: &str, destination: &Path) -> Result<()> {
    check_restore_destination(destination)?;
    let secret = password(&cfg.backup.password_file)?;
    let store = store(cfg, config_path)?;
    backup::restore_snapshot(&store, &secret, id, destination)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_password_rejects_pin_before_opening_the_oauth_profile() {
        let temp = tempfile::tempdir().unwrap();
        let mut cfg = AppConfig::default_for_home(temp.path());
        let pin = JobPin {
            user: "fixture".into(),
            ancestry: vec![DriveFolder::my_drive()],
            password_salt: [7; 16],
            password_fingerprint: JobPin::fingerprint(b"fixture secret", &[7; 16]).unwrap(),
        };
        cfg.backup.password_file = temp.path().join("password");
        use std::io::Write;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&cfg.backup.password_file)
            .unwrap()
            .write_all(b"wrong secret")
            .unwrap();
        let error = verify_pin(&cfg, &temp.path().join("absent-config"), &pin).unwrap_err();
        assert!(error.to_string().contains("password does not match"));
    }

    #[test]
    fn job_source_rejects_cache_alias_pairwise_overlap_and_nested_mount() {
        let temp = tempfile::tempdir().unwrap();
        let mut cfg = AppConfig::default_for_home(temp.path());
        cfg.partitions.clear();
        let cache_parent = temp.path().join("state");
        fs::create_dir(&cache_parent).unwrap();
        let alias = temp.path().join("alias");
        std::os::unix::fs::symlink(&cache_parent, &alias).unwrap();
        cfg.cache.dir = alias.join("future-cache");
        assert!(validate_job_sources(&cfg, &[cache_parent])
            .unwrap_err()
            .to_string()
            .contains("overlaps the backup cache"));

        let source = temp.path().join("source");
        let child = source.join("child");
        fs::create_dir_all(&child).unwrap();
        assert!(validate_job_sources(&cfg, &[source.clone(), child.clone()])
            .unwrap_err()
            .to_string()
            .contains("job sources overlap"));
        validate_job_sources(&cfg, std::slice::from_ref(&source)).unwrap();

        let mounts = [
            LocalMount {
                device: "1:1".into(),
                root: "/".into(),
                point: "/".into(),
            },
            LocalMount {
                device: "1:2".into(),
                root: "/".into(),
                point: child,
            },
        ];
        assert!(validate_sources_on_mounts(&cfg, &[source], true, &mounts)
            .unwrap_err()
            .to_string()
            .contains("nested mount"));
    }

    fn with_recovery_journal(
        phase: &str,
        operation: impl FnOnce(&DriveStore, &std::sync::atomic::AtomicBool),
    ) {
        use crate::native::{
            drive::{DriveClient, DriveFolder},
            drive_store::ManifestJournalStatus,
        };
        use sha2::{Digest, Sha256};
        use std::{
            io::{Read, Write},
            net::TcpListener,
            sync::{
                atomic::{AtomicBool, Ordering},
                mpsc,
            },
            time::Duration,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let changed = Arc::new(AtomicBool::new(false));
        let changed_in_server = changed.clone();
        let unexpected_write = Arc::new(AtomicBool::new(false));
        let wrote_in_server = unexpected_write.clone();
        let (stop, stopped) = mpsc::channel();
        let server = std::thread::spawn(move || loop {
            if stopped.try_recv().is_ok() {
                break;
            }
            let (mut stream, _) = match listener.accept() {
                Ok(connection) => connection,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                Err(error) => panic!("test server: {error}"),
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 2048];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buffer).unwrap();
                assert_ne!(read, 0);
                request.extend_from_slice(&buffer[..read]);
            }
            let first = String::from_utf8_lossy(&request);
            let body = if first.starts_with("GET /drive/v3/files/root?") {
                r#"{"id":"root","mimeType":"application/vnd.google-apps.folder","trashed":false}"#
                    .to_owned()
            } else if first.starts_with("GET /drive/v3/files?") {
                let revision = if changed_in_server.load(Ordering::SeqCst) {
                    "2"
                } else {
                    "1"
                };
                format!(
                    r#"{{"files":[{{"id":"other","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"{revision}","size":"0","trashed":false}}]}}"#
                )
            } else {
                wrote_in_server.store(true, Ordering::SeqCst);
                "{}".to_owned()
            };
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });

        let temp = tempfile::tempdir().unwrap();
        let journal = temp.path().join("journal");
        let client = DriveClient::with_base_url(&endpoint, || Ok("test-token".into())).unwrap();
        let store = DriveStore::new(client, DriveFolder::my_drive())
            .with_manifest_journal(&journal)
            .unwrap();
        if phase != "empty" {
            let metadata = serde_json::to_vec(&serde_json::json!({
                "root": {"id":"root"}, "key":"manifests/one",
                "upload":{"id":"reserved","parent":{"id":"root"},"name":"gdh-manifests-one","base":null,"deleted":false},
                "phase": phase,
            })).unwrap();
            let ciphertext = b"abc";
            let mut record = Vec::new();
            record.extend_from_slice(b"GDHMJ002");
            record.extend_from_slice(&(metadata.len() as u32).to_be_bytes());
            record.extend_from_slice(&(ciphertext.len() as u64).to_be_bytes());
            record.extend_from_slice(&metadata);
            record.extend_from_slice(ciphertext);
            let checksum = Sha256::digest(&record);
            record.extend_from_slice(&checksum);
            let mut pending = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(journal.join("pending.json"))
                .unwrap();
            pending.write_all(&record).unwrap();
            assert_ne!(
                store.manifest_journal_status().unwrap(),
                ManifestJournalStatus::Empty
            );
        }
        operation(&store, &changed);
        drop(store);
        stop.send(()).unwrap();
        server.join().unwrap();
        assert!(
            !unexpected_write.load(Ordering::SeqCst),
            "recovery sent a Drive write"
        );
    }

    #[test]
    fn cancelled_conflict_confirmation_preserves_the_prepared_manifest() {
        use super::super::drive_store::ManifestJournalStatus;
        with_recovery_journal("prepared", |store, _| {
            let result = discard_conflicted_backup_in(store, |_| Err(anyhow!("cancelled")));
            assert!(result.is_err());
            assert_eq!(
                store.manifest_journal_status().unwrap(),
                ManifestJournalStatus::Prepared
            );
        });
    }

    #[test]
    fn confirmed_conflict_discards_only_the_inspected_prepared_manifest() {
        use super::super::drive_store::ManifestJournalStatus;
        with_recovery_journal("prepared", |store, _| {
            discard_conflicted_backup_in(store, |conflict| {
                assert_eq!(
                    (
                        conflict.key(),
                        conflict.reserved_id(),
                        conflict.conflicting_id(),
                        conflict.conflicting_revision()
                    ),
                    ("manifests/one", "reserved", "other", "1")
                );
                Ok(())
            })
            .unwrap();
            assert_eq!(
                store.manifest_journal_status().unwrap(),
                ManifestJournalStatus::Empty
            );
        });
    }

    #[test]
    fn inflight_or_discarded_manifest_never_reaches_confirmation() {
        use super::super::drive_store::ManifestJournalStatus;
        use std::cell::Cell;
        for (phase, expected) in [
            ("inflight", ManifestJournalStatus::Inflight),
            ("discarded", ManifestJournalStatus::Discarded),
        ] {
            with_recovery_journal(phase, |store, _| {
                let asked = Cell::new(false);
                let result = discard_conflicted_backup_in(store, |_| {
                    asked.set(true);
                    Ok(())
                });
                assert!(result.is_err());
                assert!(!asked.get());
                assert_eq!(store.manifest_journal_status().unwrap(), expected);
            });
        }
    }

    #[test]
    fn changed_remote_head_after_confirmation_does_not_discard() {
        use super::super::drive_store::ManifestJournalStatus;
        use std::sync::atomic::Ordering;
        with_recovery_journal("prepared", |store, changed| {
            let result = discard_conflicted_backup_in(store, |_| {
                changed.store(true, Ordering::SeqCst);
                Ok(())
            });
            assert!(result.is_err());
            assert_eq!(
                store.manifest_journal_status().unwrap(),
                ManifestJournalStatus::Prepared
            );
        });
    }

    #[test]
    fn prompt_failures_preserve_journal_and_exact_confirmation_discards() {
        use super::super::drive_store::ManifestJournalStatus;
        use std::io::{self, Write};
        struct BrokenOutput;
        impl Write for BrokenOutput {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        with_recovery_journal("prepared", |store, _| {
            for input in ["", "reserved\n", "reserved\nwrong\n"] {
                let result = discard_conflicted_backup_in(store, |conflict| {
                    crate::cli::confirm_discard_conflict(
                        true,
                        &mut io::Cursor::new(input),
                        &mut Vec::new(),
                        conflict.key(),
                        conflict.reserved_id(),
                        conflict.conflicting_id(),
                        conflict.conflicting_revision(),
                    )
                });
                assert!(result.is_err());
                assert_eq!(
                    store.manifest_journal_status().unwrap(),
                    ManifestJournalStatus::Prepared
                );
            }
            let result = discard_conflicted_backup_in(store, |conflict| {
                crate::cli::confirm_discard_conflict(
                    true,
                    &mut io::Cursor::new("reserved\nother\n"),
                    &mut BrokenOutput,
                    conflict.key(),
                    conflict.reserved_id(),
                    conflict.conflicting_id(),
                    conflict.conflicting_revision(),
                )
            });
            assert!(result.is_err());
            assert_eq!(
                store.manifest_journal_status().unwrap(),
                ManifestJournalStatus::Prepared
            );
            discard_conflicted_backup_in(store, |conflict| {
                crate::cli::confirm_discard_conflict(
                    true,
                    &mut io::Cursor::new("reserved\nother\n"),
                    &mut Vec::new(),
                    conflict.key(),
                    conflict.reserved_id(),
                    conflict.conflicting_id(),
                    conflict.conflicting_revision(),
                )
            })
            .unwrap();
            assert_eq!(
                store.manifest_journal_status().unwrap(),
                ManifestJournalStatus::Empty
            );
        });
    }

    #[test]
    fn finish_discard_cleans_only_empty_or_discarded_journals() {
        use super::super::drive_store::ManifestJournalStatus::*;
        for (phase, expected) in [
            ("empty", Empty),
            ("discarded", Empty),
            ("prepared", Prepared),
            ("inflight", Inflight),
        ] {
            with_recovery_journal(phase, |store, _| {
                assert_eq!(store.finish_discarded_manifest().unwrap(), expected);
                assert_eq!(store.manifest_journal_status().unwrap(), expected);
            });
        }
    }

    #[test]
    fn backup_rejects_partition_overlap_before_opening_credentials() {
        let temp = tempfile::tempdir().unwrap();
        let mount = temp.path().join("mount");
        fs::create_dir_all(mount.join("child")).unwrap();
        let mut cfg = AppConfig::default_for_home(temp.path());
        cfg.partitions.truncate(1);
        cfg.partitions[0].mount_point = mount.clone();
        for source in [
            mount.clone(),
            mount.join("child"),
            temp.path().to_path_buf(),
        ] {
            cfg.backup.sources = vec![source];
            let error = backup(&cfg, temp.path(), true).unwrap_err().to_string();
            assert!(error.contains("partition"), "{error}");
        }
        let alias = temp.path().join("alias");
        std::os::unix::fs::symlink(&mount, &alias).unwrap();
        cfg.backup.sources = vec![alias];
        assert!(backup(&cfg, temp.path(), true)
            .unwrap_err()
            .to_string()
            .contains("partition"));
    }

    #[test]
    fn safe_sibling_source_is_accepted() {
        let temp = tempfile::tempdir().unwrap();
        let mount = temp.path().join("mount");
        let source = temp.path().join("source");
        fs::create_dir(&mount).unwrap();
        fs::create_dir(&source).unwrap();
        let mut cfg = AppConfig::default_for_home(temp.path());
        cfg.partitions.truncate(1);
        cfg.partitions[0].mount_point = mount;
        cfg.backup.sources = vec![source];
        validate_backup_sources(&cfg).unwrap();
    }

    #[test]
    fn backup_rejects_unverifiable_partition_before_opening_credentials() {
        let temp = tempfile::tempdir().unwrap();
        let mut cfg = AppConfig::default_for_home(temp.path());
        cfg.partitions.truncate(1);
        cfg.backup.sources = vec![temp.path().to_path_buf()];
        let error = backup(&cfg, temp.path(), true).unwrap_err().to_string();
        assert!(error.contains("partition"), "{error}");
    }
}
