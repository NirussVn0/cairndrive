//! Private durable checkpoint for one manifest upload.
//!
//! The lock covers the store's lifetime; the mutex also serializes threads that
//! share that store. These protections require cooperating writers: a process
//! with the same UID can ignore advisory locks and replace journal files. A
//! prepared record is safe to retry. An inflight record must be durably
//! published before the first request; only explicit recovery may replay it
//! with the same ID after an exact-ID metadata 404. Legacy records are
//! inflight because their send status is unknowable. A discarded record is an
//! operator-approved, definitely unsent publication.

use super::{object_name, DriveFolder, PendingUpload};
use crate::native::repository::{self, MAX_MANIFEST};
use anyhow::{bail, Context, Result};
use fs2::FileExt;
use rustix::fs::{self as rfs, Mode, RenameFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const LEGACY_MAGIC: &[u8; 8] = b"GDHMJ001";
const MAGIC: &[u8; 8] = b"GDHMJ002";
const MAX_META: usize = 8192;
// Repository envelope: magic, kind, salt, nonce and authentication tag.
const MAX_CIPHERTEXT: usize = MAX_MANIFEST + 8 + 1 + 16 + 24 + 16;
const PENDING: &str = "pending.json";

#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    Prepared,
    Inflight,
    Discarded,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    root: DriveFolder,
    key: String,
    upload: PendingUpload,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    phase: Option<Phase>,
}

pub(super) struct Record {
    pub key: String,
    pub phase: Phase,
    pub upload: PendingUpload,
    pub ciphertext: Vec<u8>,
}

pub(super) struct ManifestJournal {
    dir: File,
    path: PathBuf,
    _lock: File,
    pub confirmation_owner: std::sync::Arc<()>,
    pub mutex: Mutex<()>,
}

fn require_no_acl(file: &File, directory: bool) -> Result<()> {
    for name in [
        Some("system.posix_acl_access"),
        directory.then_some("system.posix_acl_default"),
    ]
    .into_iter()
    .flatten()
    {
        match rfs::fgetxattr_query(file, name) {
            Err(rustix::io::Errno::NODATA) => {}
            Ok(_) => bail!("manifest journal path has an access ACL"),
            Err(error) => return Err(error).context("checking manifest journal access ACL"),
        }
    }
    Ok(())
}

fn private_regular_file(file: &File) -> Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
    {
        bail!("manifest journal file must be private and owned by the current user");
    }
    require_no_acl(file, false)?;
    Ok(())
}

impl ManifestJournal {
    pub fn open(directory: &Path) -> Result<Self> {
        let name = directory
            .file_name()
            .context("manifest journal directory needs a name")?;
        let parent_path = directory
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(parent_path)?;
        let meta = parent.metadata()?;
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
            bail!("manifest journal parent must be owned by the current user and not group/other writable");
        }
        require_no_acl(&parent, true)?;
        match rfs::mkdirat(&parent, name, Mode::RUSR | Mode::WUSR | Mode::XUSR) {
            Ok(()) => {}
            Err(error) if error == rustix::io::Errno::EXIST => {}
            Err(error) => return Err(error.into()),
        }
        let anchored_parent = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd()));
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(anchored_parent.join(name))?;
        let meta = dir.metadata()?;
        if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            bail!("manifest journal directory must be private and owned by the current user");
        }
        require_no_acl(&dir, true)?;
        parent
            .sync_all()
            .context("syncing manifest journal parent")?;
        let path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path.join("lock"))?;
        private_regular_file(&lock)?;
        lock.try_lock_exclusive()
            .context("manifest journal is already in use")?;
        Ok(Self {
            dir,
            path,
            _lock: lock,
            mutex: Mutex::new(()),
            confirmation_owner: std::sync::Arc::new(()),
        })
    }

    pub fn load(&self, root: &DriveFolder) -> Result<Option<Record>> {
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(self.path.join(PENDING))
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        private_regular_file(&file)?;
        let mut header = [0u8; 20];
        file.read_exact(&mut header)
            .context("invalid manifest journal header")?;
        if &header[..8] != MAGIC && &header[..8] != LEGACY_MAGIC {
            bail!("invalid manifest journal format");
        }
        let meta_len = u32::from_be_bytes(header[8..12].try_into()?) as usize;
        let cipher_len = u64::from_be_bytes(header[12..20].try_into()?);
        if meta_len == 0
            || meta_len > MAX_META
            || cipher_len > MAX_CIPHERTEXT as u64
            || file.metadata()?.len() != 20 + meta_len as u64 + cipher_len + 32
        {
            bail!("invalid manifest journal size");
        }
        let mut meta_bytes = vec![0; meta_len];
        file.read_exact(&mut meta_bytes)?;
        let metadata: Metadata =
            serde_json::from_slice(&meta_bytes).context("invalid manifest journal metadata")?;
        let phase = if &header[..8] == LEGACY_MAGIC {
            if metadata.phase.is_some() {
                bail!("invalid legacy manifest journal phase");
            }
            Phase::Inflight
        } else {
            metadata.phase.context("missing manifest journal phase")?
        };
        if &metadata.root != root
            || !metadata.key.starts_with("manifests/")
            || object_name(&metadata.key)? != metadata.upload.name()
            || metadata.upload.base().is_some()
            || metadata.upload.is_tombstone()
            || !valid_drive_id(metadata.upload.id().as_str())
            || !valid_drive_id(metadata.upload.parent().id().as_str())
            || (root.id().as_str() != "root" && metadata.upload.parent() != root)
        {
            bail!("manifest journal identity does not match this repository");
        }
        let mut ciphertext = vec![0; cipher_len as usize];
        file.read_exact(&mut ciphertext)?;
        let mut expected = [0; 32];
        file.read_exact(&mut expected)?;
        let mut hash = Sha256::new();
        hash.update(header);
        hash.update(&meta_bytes);
        hash.update(&ciphertext);
        if hash.finalize().as_slice() != expected {
            bail!("manifest journal checksum mismatch");
        }
        Ok(Some(Record {
            key: metadata.key,
            phase,
            upload: metadata.upload,
            ciphertext,
        }))
    }

    pub fn save_prepared(
        &self,
        root: &DriveFolder,
        key: &str,
        upload: &PendingUpload,
        ciphertext: &[u8],
    ) -> Result<()> {
        self.save(root, key, upload, ciphertext, Phase::Prepared)
    }

    pub fn mark_sending(
        &self,
        root: &DriveFolder,
        key: &str,
        upload: &PendingUpload,
        ciphertext: &[u8],
    ) -> Result<()> {
        let record = self
            .load(root)?
            .context("prepared manifest journal is missing")?;
        if record.phase != Phase::Prepared
            || record.key != key
            || &record.upload != upload
            || record.ciphertext != ciphertext
        {
            bail!("prepared manifest journal changed before sending");
        }
        self.save(root, key, upload, ciphertext, Phase::Inflight)
    }

    pub fn require_prepared(&self, root: &DriveFolder, expected: &Record) -> Result<()> {
        let current = self
            .load(root)?
            .context("prepared manifest journal is missing")?;
        if expected.phase != Phase::Prepared
            || current.phase != Phase::Prepared
            || current.key != expected.key
            || current.upload != expected.upload
            || current.ciphertext != expected.ciphertext
        {
            bail!("prepared manifest journal changed before discard");
        }
        Ok(())
    }

    pub fn mark_discarded(&self, root: &DriveFolder, expected: &Record) -> Result<()> {
        self.require_prepared(root, expected)?;
        self.save(
            root,
            &expected.key,
            &expected.upload,
            &expected.ciphertext,
            Phase::Discarded,
        )
    }

    /// Make an observed absence durable after an earlier unlink or crash.
    pub fn sync_absence(&self) -> Result<()> {
        self.dir
            .sync_all()
            .context("syncing manifest journal absence")
    }

    pub fn finish_discarded(&self) -> Result<()> {
        // A prior marker publication may have returned a directory fsync
        // error. Make the marker durable before removing it, so a crash can
        // only resurrect the discarded record, never its prepared precursor.
        self.dir
            .sync_all()
            .context("syncing discarded manifest journal")?;
        self.remove_discarded()
    }

    /// Durably remove an already-synced discard marker. A failed directory
    /// sync may leave the marker absent or recoverable after a crash; either
    /// outcome prevents the earlier prepared publication from being replayed.
    pub fn remove_discarded(&self) -> Result<()> {
        self.remove_verified()?;
        self.dir
            .sync_all()
            .context("syncing removed manifest discard marker")
    }

    fn save(
        &self,
        root: &DriveFolder,
        key: &str,
        upload: &PendingUpload,
        ciphertext: &[u8],
        phase: Phase,
    ) -> Result<()> {
        if ciphertext.len() > MAX_CIPHERTEXT {
            bail!("manifest ciphertext exceeds journal limit");
        }
        let metadata = serde_json::to_vec(&Metadata {
            root: root.clone(),
            key: key.to_owned(),
            upload: upload.clone(),
            phase: Some(phase),
        })?;
        if metadata.len() > MAX_META {
            bail!("manifest journal metadata exceeds limit");
        }
        let mut header = [0u8; 20];
        header[..8].copy_from_slice(MAGIC);
        header[8..12].copy_from_slice(&(metadata.len() as u32).to_be_bytes());
        header[12..20].copy_from_slice(&(ciphertext.len() as u64).to_be_bytes());
        let mut hash = Sha256::new();
        hash.update(header);
        hash.update(&metadata);
        hash.update(ciphertext);
        let checksum = hash.finalize();
        let name = format!(
            ".pending-{}",
            repository::hex(&repository::random_bytes::<16>()?)
        );
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(self.path.join(&name))?;
        let result = (|| -> Result<()> {
            private_regular_file(&file)?;
            file.write_all(&header)?;
            file.write_all(&metadata)?;
            file.write_all(ciphertext)?;
            file.write_all(&checksum)?;
            file.sync_all().context("syncing manifest journal record")?;
            let flags = if phase == Phase::Prepared {
                RenameFlags::NOREPLACE
            } else {
                RenameFlags::empty()
            };
            rfs::renameat_with(&self.dir, name.as_str(), &self.dir, PENDING, flags)
                .context("publishing manifest journal record")?;
            self.dir
                .sync_all()
                .context("syncing published manifest journal")?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(self.path.join(name));
        }
        result
    }

    pub fn remove_verified(&self) -> Result<()> {
        // If an unsynced deletion reappears, replaying an inflight record or
        // cleaning a discarded record is harmless. This is never used to
        // directly remove a prepared record in production.
        fs::remove_file(self.path.join(PENDING)).context("removing reconciled manifest journal")
    }
}

fn valid_drive_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 1024
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}
