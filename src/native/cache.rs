//! Durable, private staging for one exclusively owned partition.
//!
//! Contents are plaintext. The capacity limits dirty payload bytes, not JSON
//! encoding, metadata, or the temporary copy needed for atomic replacement.

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirtyEntry {
    pub file_id: String,
    pub base_revision: Option<String>,
    pub generation: u64,
    #[serde(default)]
    pub pending_commit_id: Option<String>,
    pub bytes: Vec<u8>,
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    binding: Option<String>,
    next_generation: u64,
    entries: Vec<DirtyEntry>,
}

pub struct DirtyCache {
    directory: PathBuf,
    directory_fd: File,
    _lock: File,
    capacity_bytes: u64,
    state: State,
    // A failed persistence operation can have published its rename. Refuse
    // further operations until reopening reloads the actual durable state.
    poisoned: bool,
}

impl DirtyCache {
    pub fn open(directory: impl AsRef<Path>, capacity_bytes: u64) -> io::Result<Self> {
        let directory = directory.as_ref();
        match fs::DirBuilder::new().mode(0o700).create(directory) {
            Ok(()) => {
                File::open(
                    directory
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or(Path::new(".")),
                )?
                .sync_all()?;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let directory_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(directory)?;
        let metadata = directory_fd.metadata()?;
        use std::os::unix::fs::MetadataExt;
        if !metadata.is_dir()
            || metadata.permissions().mode() & 0o077 != 0
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cache directory must be private and owned by the current user",
            ));
        }
        use std::os::fd::AsRawFd;
        let directory = PathBuf::from(format!("/proc/self/fd/{}", directory_fd.as_raw_fd()));
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(directory.join("lock"))?;
        if !lock.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cache lock must be a regular file",
            ));
        }
        lock.try_lock_exclusive()?;
        // Only this private directory's own interrupted staging files are removed.
        for item in fs::read_dir(&directory)? {
            let item = item?;
            if item
                .file_name()
                .to_string_lossy()
                .starts_with(".state-tmp-")
            {
                fs::remove_file(item.path())?;
            }
        }
        let state = match File::open(directory.join("state.json")) {
            Ok(file) => {
                if file.metadata()?.len() > Self::state_limit(capacity_bytes) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "cache metadata exceeds recovery limit",
                    ));
                }
                serde_json::from_reader(file).map_err(io::Error::other)?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => State::default(),
            Err(error) => return Err(error),
        };
        let cache = Self {
            directory,
            directory_fd,
            _lock: lock,
            capacity_bytes,
            state,
            poisoned: false,
        };
        if cache.used_bytes()? > capacity_bytes {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "existing dirty data exceeds cache capacity",
            ));
        }
        let mut ids = std::collections::HashSet::new();
        let mut generations = std::collections::HashSet::new();
        for entry in &cache.state.entries {
            if entry.generation == 0
                || entry.generation > cache.state.next_generation
                || !ids.insert(&entry.file_id)
                || !generations.insert(entry.generation)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "inconsistent dirty cache metadata",
                ));
            }
        }
        Ok(cache)
    }

    fn state_limit(capacity_bytes: u64) -> u64 {
        capacity_bytes.saturating_mul(4).saturating_add(1024 * 1024)
    }

    /// Bind an empty, previously unbound cache to one opaque partition identity.
    pub fn bind(&mut self, identity: &str) -> io::Result<()> {
        self.ensure_usable()?;
        if identity.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty cache identity",
            ));
        }
        match self.state.binding.as_deref() {
            Some(existing) if existing == identity => return Ok(()),
            Some(_) => return Err(io::Error::other("cache belongs to a different partition")),
            None if !self.state.entries.is_empty() => {
                return Err(io::Error::other(
                    "cannot bind cache containing unbound dirty data",
                ))
            }
            None => {}
        }
        let next = State {
            binding: Some(identity.to_owned()),
            next_generation: self.state.next_generation,
            entries: self.state.entries.clone(),
        };
        self.persist(next)
    }

    pub(crate) fn directory(&self) -> &File {
        &self.directory_fd
    }

    pub fn entries(&self) -> &[DirtyEntry] {
        &self.state.entries
    }

    pub fn stage(
        &mut self,
        file_id: &str,
        base_revision: Option<&str>,
        bytes: &[u8],
    ) -> io::Result<DirtyEntry> {
        self.ensure_usable()?;
        let existing = self
            .state
            .entries
            .iter()
            .position(|entry| entry.file_id == file_id);
        if let Some(index) = existing {
            if self.state.entries[index].base_revision.as_deref() != base_revision {
                return Err(io::Error::other(
                    "dirty entry has a different base revision",
                ));
            }
            if self.state.entries[index].pending_commit_id.is_some() {
                return Err(io::Error::other(
                    "pending commit must be reconciled before restaging",
                ));
            }
        }
        let old_len = existing.map_or(0, |index| self.state.entries[index].bytes.len() as u64);
        let used = self
            .used_bytes()?
            .checked_sub(old_len)
            .and_then(|n| n.checked_add(bytes.len() as u64))
            .ok_or_else(|| io::Error::new(io::ErrorKind::StorageFull, "cache capacity exceeded"))?;
        if used > self.capacity_bytes {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "cache capacity exceeded",
            ));
        }
        let generation = self
            .state
            .next_generation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("cache generation exhausted"))?;
        let entry = DirtyEntry {
            file_id: file_id.to_owned(),
            base_revision: base_revision.map(str::to_owned),
            generation,
            pending_commit_id: None,
            bytes: bytes.to_vec(),
        };
        let mut next = State {
            binding: self.state.binding.clone(),
            next_generation: generation,
            entries: self.state.entries.clone(),
        };
        if let Some(index) = existing {
            next.entries[index] = entry.clone();
        } else {
            next.entries.push(entry.clone());
        }
        self.persist(next)?;
        Ok(entry)
    }

    /// Record the immutable remote generation ID before publishing it.
    pub fn record_pending_commit(
        &mut self,
        file_id: &str,
        generation: u64,
        commit_id: &str,
    ) -> io::Result<()> {
        self.ensure_usable()?;
        if commit_id.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing pending commit ID",
            ));
        }
        let index = self
            .state
            .entries
            .iter()
            .position(|entry| entry.file_id == file_id && entry.generation == generation)
            .ok_or_else(|| io::Error::other("pending commit does not match dirty generation"))?;
        if let Some(existing) = &self.state.entries[index].pending_commit_id {
            return if existing == commit_id {
                Ok(())
            } else {
                Err(io::Error::other("pending commit ID cannot be changed"))
            };
        }
        let mut next = State {
            binding: self.state.binding.clone(),
            next_generation: self.state.next_generation,
            entries: self.state.entries.clone(),
        };
        next.entries[index].pending_commit_id = Some(commit_id.to_owned());
        self.persist(next)
    }

    /// Call only after the transport has verified this exact generation's commit.
    /// Ambiguous responses, conflicts and failures must not call this method.
    pub fn confirm_commit(
        &mut self,
        file_id: &str,
        generation: u64,
        base_revision: Option<&str>,
        committed_revision: &str,
    ) -> io::Result<()> {
        self.ensure_usable()?;
        if committed_revision.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing committed revision",
            ));
        }
        let index = self
            .state
            .entries
            .iter()
            .position(|entry| {
                entry.file_id == file_id
                    && entry.generation == generation
                    && entry.base_revision.as_deref() == base_revision
                    && entry.pending_commit_id.as_deref() == Some(committed_revision)
            })
            .ok_or_else(|| io::Error::other("commit does not match dirty generation"))?;
        let mut next = State {
            binding: self.state.binding.clone(),
            next_generation: self.state.next_generation,
            entries: self.state.entries.clone(),
        };
        next.entries.remove(index);
        self.persist(next)
    }

    fn used_bytes(&self) -> io::Result<u64> {
        self.state.entries.iter().try_fold(0u64, |sum, entry| {
            sum.checked_add(entry.bytes.len() as u64)
                .ok_or_else(|| io::Error::other("cache size overflow"))
        })
    }

    fn ensure_usable(&self) -> io::Result<()> {
        if self.poisoned {
            Err(io::Error::other(
                "cache must be reopened after persistence failure",
            ))
        } else {
            Ok(())
        }
    }

    fn persist(&mut self, next: State) -> io::Result<()> {
        let result = (|| {
            let (path, mut file) = (0u64..)
                .find_map(|number| {
                    let path = self.directory.join(format!(".state-tmp-{number}"));
                    match OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&path)
                    {
                        Ok(file) => Some(Ok((path, file))),
                        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => None,
                        Err(error) => Some(Err(error)),
                    }
                })
                .ok_or_else(|| io::Error::other("temporary namespace exhausted"))??;
            let write = (|| {
                let mut limited = LimitedWriter {
                    file: &mut file,
                    remaining: Self::state_limit(self.capacity_bytes),
                };
                serde_json::to_writer(&mut limited, &next).map_err(io::Error::other)?;
                file.flush()?;
                file.sync_all()?;
                fs::rename(&path, self.directory.join("state.json"))?;
                File::open(&self.directory)?.sync_all()
            })();
            if write.is_err() {
                let _ = fs::remove_file(path);
            }
            write
        })();
        match result {
            Ok(()) => {
                self.state = next;
                Ok(())
            }
            Err(error) => {
                self.poisoned = true;
                Err(error)
            }
        }
    }
}

struct LimitedWriter<'a> {
    file: &'a mut File,
    remaining: u64,
}

impl Write for LimitedWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "cache metadata limit exceeded",
            ));
        }
        let written = self.file.write(data)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn dirty_data_survives_reopen_and_is_private() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("partition");
        {
            let mut cache = DirtyCache::open(&path, 10).unwrap();
            cache.stage("opaque/../id", Some("rev:1"), b"data").unwrap();
        }
        let cache = DirtyCache::open(&path, 10).unwrap();
        let entry = &cache.entries()[0];
        assert_eq!(entry.file_id, "opaque/../id");
        assert_eq!(entry.base_revision.as_deref(), Some("rev:1"));
        assert_eq!(entry.bytes, b"data");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(path.join("state.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn exclusive_owner_and_capacity_rejection_preserve_dirty_data() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("partition");
        let mut cache = DirtyCache::open(&path, 4).unwrap();
        assert!(DirtyCache::open(&path, 4).is_err());
        cache.stage("a", Some("base"), b"1234").unwrap();
        assert!(cache.stage("b", None, b"x").is_err());
        assert!(cache.stage("a", Some("other"), b"1").is_err());
        drop(cache);
        let cache = DirtyCache::open(&path, 4).unwrap();
        assert_eq!(cache.entries()[0].bytes, b"1234");
    }

    #[test]
    fn only_exact_verified_generation_can_be_cleaned() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("partition");
        let mut cache = DirtyCache::open(&path, 32).unwrap();
        let first = cache.stage("id", Some("old"), b"first").unwrap();
        let latest = cache.stage("id", Some("old"), b"second").unwrap();
        assert!(cache
            .record_pending_commit("id", first.generation, "stale")
            .is_err());
        assert!(cache
            .confirm_commit("id", latest.generation, Some("old"), "new")
            .is_err());
        cache
            .record_pending_commit("id", latest.generation, "new")
            .unwrap();
        cache
            .record_pending_commit("id", latest.generation, "new")
            .unwrap();
        assert!(cache
            .record_pending_commit("id", latest.generation, "other")
            .is_err());
        assert!(cache.stage("id", Some("old"), b"later").is_err());
        assert!(cache
            .confirm_commit("id", latest.generation, Some("old"), "other")
            .is_err());
        assert!(cache
            .confirm_commit("id", first.generation, Some("old"), "new")
            .is_err());
        assert!(cache
            .confirm_commit("id", latest.generation, Some("other"), "new")
            .is_err());
        assert!(cache
            .confirm_commit("id", latest.generation, Some("old"), "")
            .is_err());
        drop(cache);
        let mut cache = DirtyCache::open(&path, 32).unwrap();
        assert_eq!(cache.entries()[0].bytes, b"second");
        assert_eq!(cache.entries()[0].pending_commit_id.as_deref(), Some("new"));
        assert!(cache
            .record_pending_commit("id", latest.generation, "other")
            .is_err());
        cache
            .confirm_commit("id", latest.generation, Some("old"), "new")
            .unwrap();
        drop(cache);
        assert!(DirtyCache::open(&path, 32).unwrap().entries().is_empty());
    }
    #[test]
    fn binding_survives_empty_cache_and_mismatch_preserves_dirty_data() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("partition");
        {
            let mut cache = DirtyCache::open(&path, 32).unwrap();
            cache.bind("root:key-a").unwrap();
        }
        {
            let mut cache = DirtyCache::open(&path, 32).unwrap();
            assert!(cache.bind("root:key-b").is_err());
            cache.bind("root:key-a").unwrap();
            cache.stage("id", Some("base"), b"dirty").unwrap();
        }
        let mut cache = DirtyCache::open(&path, 32).unwrap();
        assert!(cache.bind("other:key-a").is_err());
        cache.bind("root:key-a").unwrap();
        assert_eq!(cache.entries()[0].bytes, b"dirty");
    }

    #[test]
    fn corrupt_metadata_is_never_treated_as_empty_cache() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("partition");
        {
            let mut cache = DirtyCache::open(&path, 32).unwrap();
            cache.stage("id", Some("base"), b"dirty").unwrap();
        }
        std::fs::write(path.join("state.json"), b"{invalid").unwrap();
        assert!(DirtyCache::open(&path, 32).is_err());
        std::fs::write(path.join("state.json"), br#"{"next_generation":0,"entries":[{"file_id":"id","base_revision":null,"generation":1,"bytes":[1]}]}"#).unwrap();
        assert!(DirtyCache::open(&path, 32).is_err());
    }
}
