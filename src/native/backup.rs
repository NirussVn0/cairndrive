//! Snapshot creation and transactional restore into an empty directory.

use super::repository::{self, EntryKind, EntryMetadata, Manifest, ManifestEntry, ObjectStore};
use anyhow::{bail, Context, Result};
use rustix::fs::{self as rfs, AtFlags, Dir, FileType, Mode, OFlags, RenameFlags};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub id: String,
    pub created_unix: u64,
}

/// The restore destination was published, but its directory changes could not
/// be fully synchronized. Preserve the destination and staging data for recovery.
#[derive(Debug, thiserror::Error)]
#[error("restore was published, but durability is not confirmed")]
pub struct RestorePublishedNotDurable(#[from] pub anyhow::Error);

// Restore requires an owner-controlled parent with no extended access ACL;
// same-user processes and concurrent permission changes are outside this guard.
/// Version 2 recorded mode bits without recording source ACLs.
#[derive(Debug, thiserror::Error)]
#[error("legacy snapshot modes cannot be restored safely because source ACLs were not recorded")]
pub struct UnsafeLegacyModeRestore;

fn require_no_acl(fd: impl AsFd, directory: bool) -> Result<()> {
    for name in [
        Some("system.posix_acl_access"),
        directory.then_some("system.posix_acl_default"),
    ]
    .into_iter()
    .flatten()
    {
        match rfs::fgetxattr_query(&fd, name) {
            Err(rustix::io::Errno::NODATA) => {}
            Ok(_) => bail!("source has an ACL that cannot be preserved"),
            Err(error) => return Err(error).context("checking source ACL"),
        }
    }
    Ok(())
}

// O_PATH opens even with a restrictive umask. Linux fchmodat2 with AT_EMPTY_PATH
// changes that exact inode without resolving a potentially replaceable name.
fn open_created_dir(parent: impl AsFd, name: &OsStr) -> Result<OwnedFd> {
    let path = open_descendant(
        &parent,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let result = unsafe {
        libc::syscall(
            libc::SYS_fchmodat2,
            path.as_raw_fd(),
            c"".as_ptr(),
            0o700,
            libc::AT_EMPTY_PATH,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .context("setting staging directory permissions");
    }
    let directory = open_child_dir(parent, name)?;
    if !same_file(&rfs::fstat(&path)?, &rfs::fstat(&directory)?) {
        bail!("created directory was replaced");
    }
    Ok(directory)
}

fn scrub_acl(fd: impl AsFd) -> Result<()> {
    for name in ["system.posix_acl_access", "system.posix_acl_default"] {
        match rfs::fremovexattr(&fd, name) {
            Ok(()) | Err(rustix::io::Errno::NODATA) => {}
            Err(error) => return Err(error).context("removing inherited staging ACL"),
        }
    }
    rfs::fchmod(fd, Mode::RUSR | Mode::WUSR | Mode::XUSR)?;
    Ok(())
}

fn directory_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

// Resolve one component at a time. Neither source roots nor destination
// parents may be redirected through symlinks, even if replaced concurrently.
fn open_directory(path: &Path) -> Result<OwnedFd> {
    let mut fd = rfs::open(
        if path.is_absolute() { "/" } else { "." },
        directory_flags(),
        Mode::empty(),
    )?;
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => {
                fd = rfs::openat(&fd, name, directory_flags(), Mode::empty())?
            }
            _ => bail!("directory path must not contain parent traversal"),
        }
    }
    Ok(fd)
}

fn child_name(bytes: &[u8]) -> Result<&OsStr> {
    if bytes.is_empty()
        || bytes.len() > 255
        || bytes == b"."
        || bytes == b".."
        || bytes.contains(&b'/')
        || bytes.contains(&0)
    {
        bail!("unsafe snapshot path component");
    }
    Ok(OsStr::from_bytes(bytes))
}

fn open_descendant(parent: impl AsFd, name: &OsStr, flags: OFlags, mode: Mode) -> Result<OwnedFd> {
    Ok(rfs::openat2(
        parent,
        name,
        flags,
        mode,
        rfs::ResolveFlags::NO_XDEV | rfs::ResolveFlags::NO_SYMLINKS,
    )?)
}

fn open_child_dir(parent: impl AsFd, name: &OsStr) -> Result<OwnedFd> {
    open_descendant(parent, name, directory_flags(), Mode::empty())
}

fn same_file(a: &rfs::Stat, b: &rfs::Stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_mode == b.st_mode
}

fn entry_metadata(stat: &rfs::Stat) -> EntryMetadata {
    EntryMetadata {
        mode: stat.st_mode & 0o777,
        mtime_sec: stat.st_mtime,
        mtime_nsec: stat.st_mtime_nsec as i64,
    }
}

fn apply_metadata(fd: impl AsFd, metadata: &EntryMetadata) -> Result<()> {
    rfs::fchmod(&fd, Mode::from_raw_mode(metadata.mode))?;
    rfs::futimens(
        &fd,
        &rfs::Timestamps {
            last_access: rfs::Timespec {
                tv_sec: 0,
                tv_nsec: rfs::UTIME_OMIT,
            },
            last_modification: rfs::Timespec {
                tv_sec: metadata.mtime_sec,
                tv_nsec: metadata.mtime_nsec,
            },
        },
    )?;
    rfs::fsync(fd)?;
    Ok(())
}

fn add_entry(
    entries: &mut Vec<ManifestEntry>,
    encoded_size: &mut usize,
    entry: ManifestEntry,
) -> Result<()> {
    if entries.len() >= repository::MAX_ENTRIES {
        bail!("snapshot has too many entries");
    }
    let size = serde_json::to_vec(&entry)?
        .len()
        .checked_add(1)
        .context("manifest size overflow")?;
    *encoded_size = encoded_size
        .checked_add(size)
        .context("manifest size overflow")?;
    // Reserve space for the remaining fixed manifest fields.
    if *encoded_size > repository::MAX_MANIFEST - 512 {
        bail!("snapshot manifest exceeds size limit");
    }
    entries.push(entry);
    Ok(())
}

struct CollectionState<'a, S> {
    store: &'a S,
    key: &'a Zeroizing<[u8; 32]>,
    id: &'a str,
    manifest: &'a mut Manifest,
    encoded_size: &'a mut usize,
    chunk_index: &'a mut usize,
    excludes: &'a mut BTreeMap<Vec<Vec<u8>>, bool>,
    dry_run: bool,
}

fn collect_directory<S: ObjectStore>(
    directory: &OwnedFd,
    path: &mut Vec<Vec<u8>>,
    state: &mut CollectionState<'_, S>,
) -> Result<()> {
    let before = rfs::fstat(directory)?;
    let mut iter = Dir::read_from(directory)?;
    while let Some(entry) = iter.read() {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        let name = child_name(name)?;
        if path.len() >= repository::MAX_DEPTH {
            bail!("snapshot path is too deep");
        }
        path.push(name.as_bytes().to_vec());
        if let Some(matched) = state.excludes.get_mut(path.as_slice()) {
            *matched = true;
            path.pop();
            continue;
        }
        let fd = open_descendant(
            directory,
            name,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening source entry {:?}", name))?;
        let stat = rfs::fstat(&fd)?;
        require_no_acl(
            &fd,
            FileType::from_raw_mode(stat.st_mode) == FileType::Directory,
        )?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                add_entry(
                    &mut state.manifest.entries,
                    state.encoded_size,
                    ManifestEntry {
                        path: path.clone(),
                        metadata: Some(entry_metadata(&stat)),
                        kind: EntryKind::Directory,
                    },
                )?;
                collect_directory(&fd, path, state)?;
                let after = rfs::fstat(&fd)?;
                if !same_file(&stat, &after)
                    || stat.st_mtime != after.st_mtime
                    || stat.st_mtime_nsec != after.st_mtime_nsec
                    || stat.st_ctime != after.st_ctime
                    || stat.st_ctime_nsec != after.st_ctime_nsec
                {
                    bail!("source directory metadata changed while it was being backed up");
                }
            }
            FileType::RegularFile => {
                let mut file = File::from(fd);
                let before = file.metadata()?;
                if stat.st_dev != before.dev()
                    || stat.st_ino != before.ino()
                    || stat.st_mode != before.mode()
                    || stat.st_ctime != before.ctime()
                    || stat.st_ctime_nsec as i64 != before.ctime_nsec()
                {
                    bail!("source file metadata changed while its ACL was checked");
                }
                let mut chunks = Vec::new();
                let mut total = 0u64;
                let mut buffer = Zeroizing::new(vec![0u8; repository::CHUNK_SIZE]);
                loop {
                    let mut filled = 0;
                    while filled < buffer.len() {
                        match file.read(&mut buffer[filled..]) {
                            Ok(0) => break,
                            Ok(n) => filled += n,
                            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                                continue
                            }
                            Err(error) => return Err(error).context("reading backup source file"),
                        }
                    }
                    if filled == 0 {
                        break;
                    }
                    if *state.chunk_index >= repository::MAX_CHUNKS {
                        bail!("snapshot has too many data chunks");
                    }
                    let object = format!("objects/{}-{:016x}", state.id, *state.chunk_index);
                    if !state.dry_run {
                        repository::write_object(
                            state.store,
                            state.key,
                            &object,
                            &buffer[..filled],
                        )?;
                    }
                    chunks.push(object);
                    *state.chunk_index += 1;
                    total = total
                        .checked_add(filled as u64)
                        .context("source file size overflow")?;
                    if filled < buffer.len() {
                        break;
                    }
                }
                let after = file.metadata()?;
                if before.dev() != after.dev()
                    || before.ino() != after.ino()
                    || before.mode() != after.mode()
                    || before.len() != total
                    || before.len() != after.len()
                    || before.mtime() != after.mtime()
                    || before.mtime_nsec() != after.mtime_nsec()
                    || before.ctime() != after.ctime()
                    || before.ctime_nsec() != after.ctime_nsec()
                {
                    bail!("source file changed while it was being backed up");
                }
                add_entry(
                    &mut state.manifest.entries,
                    state.encoded_size,
                    ManifestEntry {
                        path: path.clone(),
                        metadata: Some(EntryMetadata {
                            mode: before.mode() & 0o777,
                            mtime_sec: before.mtime(),
                            mtime_nsec: before.mtime_nsec(),
                        }),
                        kind: EntryKind::File {
                            size: total,
                            chunks,
                        },
                    },
                )?;
            }
            _ => bail!("source contains a symlink or unsupported file type"),
        }
        path.pop();
    }
    let after = rfs::fstat(directory)?;
    if !same_file(&before, &after)
        || before.st_mtime != after.st_mtime
        || before.st_mtime_nsec != after.st_mtime_nsec
        || before.st_ctime != after.st_ctime
        || before.st_ctime_nsec != after.st_ctime_nsec
    {
        bail!("source directory changed while it was being backed up");
    }
    Ok(())
}

/// Create a snapshot from a directory. Failed reads/uploads never publish a manifest.
pub fn create_snapshot(store: &impl ObjectStore, password: &[u8], source: &Path) -> Result<String> {
    let source = open_directory(source).context("opening backup source")?;
    let id = repository::hex(&repository::random_bytes::<16>()?);
    let salt = repository::random_bytes::<16>()?;
    let key = repository::derive_key(password, &salt)?;
    let created_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock precedes Unix epoch")?
        .as_secs();
    let root_stat = rfs::fstat(&source)?;
    require_no_acl(&source, true)?;
    let mut manifest = Manifest {
        version: 3,
        id: id.clone(),
        created_unix,
        root_metadata: Some(entry_metadata(&root_stat)),
        entries: Vec::new(),
    };
    let mut encoded_size = 0;
    let mut chunk_index = 0;
    collect_directory(
        &source,
        &mut Vec::new(),
        &mut CollectionState {
            store,
            key: &key,
            id: &id,
            manifest: &mut manifest,
            encoded_size: &mut encoded_size,
            chunk_index: &mut chunk_index,
            excludes: &mut BTreeMap::new(),
            dry_run: false,
        },
    )?;
    let after = rfs::fstat(&source)?;
    if !same_file(&root_stat, &after)
        || root_stat.st_mtime != after.st_mtime
        || root_stat.st_mtime_nsec != after.st_mtime_nsec
        || root_stat.st_ctime != after.st_ctime
        || root_stat.st_ctime_nsec != after.st_ctime_nsec
    {
        bail!("source root metadata changed while it was being backed up");
    }
    repository::publish_manifest(store, password, &manifest, &salt)?;
    Ok(id)
}

/// Back up all directory sources in one snapshot under their unique basename.
/// Exclusions are exact snapshot-relative subtree paths such as `docs/cache`;
/// globs, traversal, duplicate/overlapping exclusions, and unmatched paths are
/// rejected. A dry run reads and validates all included files without writing
/// storage, returning `None`; a published snapshot returns `Some(id)`.
pub fn create_snapshot_from_sources(
    store: &impl ObjectStore,
    password: &[u8],
    sources: &[PathBuf],
    excludes: &[String],
    dry_run: bool,
) -> Result<Option<String>> {
    if sources.is_empty() {
        bail!("at least one backup source is required");
    }
    if sources.len() > repository::MAX_ENTRIES {
        bail!("too many backup sources");
    }
    if excludes.len() > repository::MAX_ENTRIES {
        bail!("too many exclusions");
    }
    let mut parsed_excludes = BTreeMap::new();
    for value in excludes {
        if value.is_empty()
            || value.starts_with('/')
            || value.ends_with('/')
            || value
                .bytes()
                .any(|b| matches!(b, b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'\\'))
        {
            bail!("exclude must be an exact relative subtree path without glob syntax");
        }
        let mut path = Vec::new();
        for component in value.split('/') {
            child_name(component.as_bytes())?;
            path.push(component.as_bytes().to_vec());
        }
        if path.len() > repository::MAX_DEPTH || parsed_excludes.insert(path, false).is_some() {
            bail!("duplicate or too-deep exclusion");
        }
    }
    for path in parsed_excludes.keys() {
        for len in 1..path.len() {
            if parsed_excludes.contains_key(&path[..len]) {
                bail!("overlapping exclusions");
            }
        }
    }
    let mut names = BTreeSet::new();
    for source in sources {
        let name = source
            .file_name()
            .context("backup source requires a directory basename")?;
        child_name(name.as_bytes())?;
        if !names.insert(name.as_bytes().to_vec()) {
            bail!("backup source basenames must be unique");
        }
    }
    let id = repository::hex(&repository::random_bytes::<16>()?);
    let salt = repository::random_bytes::<16>()?;
    let key = repository::derive_key(password, &salt)?;
    let created_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock precedes Unix epoch")?
        .as_secs();
    let mut manifest = Manifest {
        version: 3,
        id: id.clone(),
        created_unix,
        root_metadata: None,
        entries: Vec::new(),
    };
    let mut encoded_size = 0;
    let mut chunk_index = 0;
    for source in sources {
        let name = source
            .file_name()
            .expect("source names were validated")
            .as_bytes()
            .to_vec();
        let directory = open_directory(source)
            .with_context(|| format!("opening backup source {}", source.display()))?;
        let mut path = vec![name];
        if let Some(matched) = parsed_excludes.get_mut(path.as_slice()) {
            *matched = true;
            continue;
        }
        let stat = rfs::fstat(&directory)?;
        require_no_acl(&directory, true)?;
        add_entry(
            &mut manifest.entries,
            &mut encoded_size,
            ManifestEntry {
                path: path.clone(),
                metadata: Some(entry_metadata(&stat)),
                kind: EntryKind::Directory,
            },
        )?;
        collect_directory(
            &directory,
            &mut path,
            &mut CollectionState {
                store,
                key: &key,
                id: &id,
                manifest: &mut manifest,
                encoded_size: &mut encoded_size,
                chunk_index: &mut chunk_index,
                excludes: &mut parsed_excludes,
                dry_run,
            },
        )?;
        let after = rfs::fstat(&directory)?;
        if !same_file(&stat, &after)
            || stat.st_mtime != after.st_mtime
            || stat.st_mtime_nsec != after.st_mtime_nsec
            || stat.st_ctime != after.st_ctime
            || stat.st_ctime_nsec != after.st_ctime_nsec
        {
            bail!("source root metadata changed while it was being backed up");
        }
    }
    if parsed_excludes.values().any(|matched| !matched) {
        bail!("an exclusion did not match a source path");
    }
    if dry_run {
        return Ok(None);
    }
    repository::publish_manifest(store, password, &manifest, &salt)?;
    Ok(Some(id))
}

fn validate_manifest(manifest: &Manifest) -> Result<()> {
    if manifest.entries.len() > repository::MAX_ENTRIES {
        bail!("snapshot has too many entries");
    }
    let valid_metadata = |metadata: &EntryMetadata| {
        metadata.mode <= 0o777 && (0..1_000_000_000).contains(&metadata.mtime_nsec)
    };
    if manifest
        .root_metadata
        .as_ref()
        .is_some_and(|m| !valid_metadata(m))
        || (manifest.version == 1 && manifest.root_metadata.is_some())
    {
        bail!("invalid snapshot root metadata");
    }
    let mut paths = BTreeMap::new();
    let mut objects = BTreeSet::new();
    let object_prefix = format!("objects/{}-", manifest.id);
    for entry in &manifest.entries {
        if (manifest.version >= 2 && entry.metadata.is_none())
            || (manifest.version == 1 && entry.metadata.is_some())
            || entry.metadata.as_ref().is_some_and(|m| !valid_metadata(m))
        {
            bail!("invalid snapshot entry metadata");
        }
        if entry.path.is_empty() || entry.path.len() > repository::MAX_DEPTH {
            bail!("invalid snapshot path depth");
        }
        for component in &entry.path {
            child_name(component)?;
        }
        let is_dir = matches!(entry.kind, EntryKind::Directory);
        if paths.insert(entry.path.clone(), is_dir).is_some() {
            bail!("duplicate snapshot path");
        }
        if let EntryKind::File { size, chunks } = &entry.kind {
            let expected = size
                .checked_add(repository::CHUNK_SIZE as u64 - 1)
                .context("file size overflow")?
                / repository::CHUNK_SIZE as u64;
            if chunks.len() as u64 != expected {
                bail!("snapshot file chunk count mismatch");
            }
            for object in chunks {
                let suffix = object
                    .strip_prefix(&object_prefix)
                    .context("object outside snapshot")?;
                if suffix.len() != 16
                    || !suffix
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    || !objects.insert(object.as_str())
                    || objects.len() > repository::MAX_CHUNKS
                {
                    bail!("invalid or duplicate snapshot object");
                }
            }
        }
    }
    for path in paths.keys() {
        if path.len() > 1 && paths.get(&path[..path.len() - 1]) != Some(&true) {
            bail!("snapshot path has a missing or non-directory parent");
        }
    }
    Ok(())
}

#[cfg(test)]
pub fn list_snapshots(store: &impl ObjectStore, password: &[u8]) -> Result<Vec<Snapshot>> {
    list_snapshot_page(store, password, None, repository::MAX_SNAPSHOT_PAGE)
}

/// List up to `limit` authenticated snapshots in ID order, after an exclusive ID cursor.
pub fn list_snapshot_page(
    store: &impl ObjectStore,
    password: &[u8],
    after: Option<&str>,
    limit: usize,
) -> Result<Vec<Snapshot>> {
    if !(1..=repository::MAX_SNAPSHOT_PAGE).contains(&limit) {
        bail!("invalid snapshot page size");
    }
    if after.is_some_and(|id| !repository::valid_id(id)) {
        bail!("invalid snapshot cursor");
    }
    let names = store.list("manifests/")?;
    let mut seen = BTreeSet::new();
    for name in names {
        let id = name
            .strip_prefix("manifests/")
            .context("invalid manifest key")?;
        if !repository::valid_id(id) || !seen.insert(name) {
            bail!("invalid or duplicate manifest key");
        }
    }
    let mut snapshots = Vec::with_capacity(seen.len().min(limit));
    for name in seen
        .iter()
        .filter(|name| after.is_none_or(|id| &name["manifests/".len()..] > id))
        .take(limit)
    {
        let id = &name["manifests/".len()..];
        let (manifest, _) = repository::open_manifest(store, password, id)?;
        validate_manifest(&manifest)?;
        snapshots.push(Snapshot {
            id: manifest.id,
            created_unix: manifest.created_unix,
        });
    }
    Ok(snapshots)
}

fn restore_entries(
    store: &impl ObjectStore,
    key: &Zeroizing<[u8; 32]>,
    manifest: &mut Manifest,
    root: &OwnedFd,
) -> Result<()> {
    manifest.entries.sort_by(|a, b| a.path.cmp(&b.path));
    for entry in &manifest.entries {
        let mut parent = rfs::openat(root, ".", directory_flags(), Mode::empty())?;
        for component in &entry.path[..entry.path.len() - 1] {
            parent = open_child_dir(&parent, child_name(component)?)?;
        }
        let name = child_name(entry.path.last().expect("validated nonempty path"))?;
        match &entry.kind {
            EntryKind::Directory => {
                rfs::mkdirat(&parent, name, Mode::RUSR | Mode::WUSR | Mode::XUSR)?;
                let _ = open_created_dir(&parent, name)?;
                rfs::fsync(&parent)?;
            }
            EntryKind::File { size, chunks } => {
                let fd = open_descendant(
                    &parent,
                    name,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::RUSR | Mode::WUSR,
                )?;
                let mut file = File::from(fd);
                let mut total = 0u64;
                for (index, chunk) in chunks.iter().enumerate() {
                    let bytes = repository::read_object(store, key, chunk)?;
                    let remaining = size
                        .checked_sub(total)
                        .context("snapshot file size underflow")?;
                    let expected = remaining.min(repository::CHUNK_SIZE as u64) as usize;
                    if bytes.len() != expected
                        || (index + 1 < chunks.len() && expected != repository::CHUNK_SIZE)
                    {
                        bail!("snapshot object has incorrect length");
                    }
                    file.write_all(&bytes)?;
                    total += bytes.len() as u64;
                }
                if total != *size {
                    bail!("snapshot file is incomplete");
                }
                if let Some(metadata) = &entry.metadata {
                    apply_metadata(&file, metadata)?;
                }
                file.sync_all()?;
                rfs::fsync(&parent)?;
            }
        }
    }
    // Defer directory modes until descendants exist; process deepest paths first.
    for entry in manifest
        .entries
        .iter()
        .rev()
        .filter(|entry| matches!(entry.kind, EntryKind::Directory))
    {
        if let Some(metadata) = &entry.metadata {
            let mut directory = rfs::openat(root, ".", directory_flags(), Mode::empty())?;
            for component in &entry.path {
                directory = open_child_dir(&directory, child_name(component)?)?;
            }
            apply_metadata(directory, metadata)?;
        }
    }
    if let Some(metadata) = &manifest.root_metadata {
        apply_metadata(root, metadata)?;
    }
    rfs::fsync(root)?;
    Ok(())
}

/// Restore to a path that does not exist. An existing parent directory is
/// required; publication atomically refuses every destination collision.
/// An error containing [`RestorePublishedNotDurable`] means publication already
/// succeeded and the destination and staging data must be preserved.
pub fn restore_snapshot(
    store: &impl ObjectStore,
    password: &[u8],
    id: &str,
    destination: &Path,
) -> Result<()> {
    restore_snapshot_with_sync(store, password, id, destination, |directory| {
        rfs::fsync(directory)?;
        Ok(())
    })
}

fn restore_snapshot_with_sync(
    store: &impl ObjectStore,
    password: &[u8],
    id: &str,
    destination: &Path,
    mut sync_published_directory: impl FnMut(&OwnedFd) -> Result<()>,
) -> Result<()> {
    let (mut manifest, key) = repository::open_manifest(store, password, id)?;
    validate_manifest(&manifest)?;
    if manifest.version == 2 {
        return Err(UnsafeLegacyModeRestore.into());
    }
    let name = destination
        .file_name()
        .context("restore destination needs a final directory name")?;
    child_name(name.as_bytes())?;
    let parent_path = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = open_directory(parent_path).context("opening restore destination parent")?;
    // A writable untrusted parent permits replacing the new wrapper before its
    // O_PATH descriptor is acquired. Same-UID processes remain trusted.
    let parent_stat = rfs::fstat(&parent)?;
    if parent_stat.st_uid != unsafe { libc::geteuid() } || parent_stat.st_mode & 0o022 != 0 {
        bail!("restore destination parent must be owned by the current user and not group/other writable");
    }
    require_no_acl(&parent, false)
        .context("restore destination parent has an unsafe access ACL")?;
    // Parent permissions must stay stable while restore runs; callers must not
    // concurrently change its ownership, mode, or ACL.
    let mut stage_name = None;
    for _ in 0..16 {
        let candidate = format!(
            ".gdrive-restore-{}",
            repository::hex(&repository::random_bytes::<16>()?)
        );
        match rfs::mkdirat(
            &parent,
            candidate.as_str(),
            Mode::RUSR | Mode::WUSR | Mode::XUSR,
        ) {
            Ok(()) => {
                stage_name = Some(candidate);
                break;
            }
            Err(error) if error == rustix::io::Errno::EXIST => continue,
            Err(error) => return Err(error.into()),
        }
    }
    let stage_name = stage_name.context("could not create unique restore staging directory")?;
    let wrapper = open_created_dir(&parent, OsStr::new(&stage_name))?;
    scrub_acl(&wrapper)?;
    // The wrapper stays private even after applying the restored root mode.
    rfs::mkdirat(&wrapper, "root", Mode::RUSR | Mode::WUSR | Mode::XUSR)?;
    let staged = open_created_dir(&wrapper, OsStr::new("root"))?;
    restore_entries(store, &key, &mut manifest, &staged)?;
    let wrapper_actual = rfs::statat(&parent, stage_name.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
    let staged_actual = rfs::statat(&wrapper, "root", AtFlags::SYMLINK_NOFOLLOW)?;
    if !same_file(&rfs::fstat(&wrapper)?, &wrapper_actual)
        || !same_file(&rfs::fstat(&staged)?, &staged_actual)
    {
        bail!("restore staging directory changed before publication");
    }
    rfs::fsync(&wrapper)?;
    rfs::renameat_with(&wrapper, "root", &parent, name, RenameFlags::NOREPLACE)
        .context("atomically publishing restore; destination must not exist")?;
    let wrapper_sync = sync_published_directory(&wrapper).context("syncing staging directory");
    // Keep the empty wrapper: unlinking by name could remove a replacement.
    let parent_sync = sync_published_directory(&parent).context("syncing destination parent");
    wrapper_sync
        .and(parent_sync)
        .map_err(RestorePublishedNotDurable)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::repository::{self, EntryKind, Manifest, ManifestEntry, ObjectStore};
    use anyhow::{bail, Context, Result};
    use std::cell::{Cell, RefCell};
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Write};
    use std::os::unix::fs::symlink;
    use std::path::{Component, Path, PathBuf};
    use tempfile::TempDir;

    struct DiskStore {
        root: TempDir,
        writes: RefCell<Vec<String>>,
        object_limit: Cell<Option<usize>>,
        object_writes: Cell<usize>,
        collision: RefCell<Option<PathBuf>>,
        partial_object: Cell<bool>,
        partial_manifest: Cell<bool>,
        mutate_source: RefCell<Option<(PathBuf, bool)>>,
    }

    impl DiskStore {
        fn new() -> Self {
            Self {
                root: tempfile::tempdir().unwrap(),
                writes: RefCell::new(Vec::new()),
                object_limit: Cell::new(None),
                object_writes: Cell::new(0),
                collision: RefCell::new(None),
                partial_object: Cell::new(false),
                partial_manifest: Cell::new(false),
                mutate_source: RefCell::new(None),
            }
        }
        fn path(&self, key: &str) -> PathBuf {
            let path = Path::new(key);
            assert!(path.components().all(|c| matches!(c, Component::Normal(_))));
            self.root.path().join(path)
        }
    }

    impl ObjectStore for DiskStore {
        fn create(&self, key: &str, data: &[u8]) -> Result<()> {
            if key.starts_with("objects/") {
                if let Some((path, directory)) = self.mutate_source.borrow_mut().take() {
                    if directory {
                        fs::write(path.join("new-entry"), b"added")?;
                    } else {
                        fs::write(path, b"modified")?;
                    }
                }
            }
            if key.starts_with("objects/") {
                let n = self.object_writes.get();
                if self.object_limit.get().is_some_and(|limit| n >= limit) {
                    bail!("injected upload failure");
                }
                self.object_writes.set(n + 1);
            }
            let path = self.path(key);
            fs::create_dir_all(path.parent().unwrap())?;
            if (key.starts_with("objects/") && self.partial_object.get())
                || (key.starts_with("manifests/") && self.partial_manifest.get())
            {
                let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
                file.write_all(&data[..data.len() / 2])?;
                file.sync_all()?;
                bail!("injected interrupted upload");
            }
            let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
            file.write_all(data)?;
            file.sync_all()?;
            self.writes.borrow_mut().push(key.to_owned());
            Ok(())
        }
        fn read(&self, key: &str, max_bytes: usize) -> Result<Vec<u8>> {
            if key.starts_with("objects/") {
                if let Some(destination) = self.collision.borrow_mut().take() {
                    fs::create_dir(&destination)?;
                    fs::write(destination.join("concurrent"), b"must survive")?;
                }
            }
            let file = fs::File::open(self.path(key))?;
            let mut bytes = Vec::new();
            file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
            if bytes.len() > max_bytes {
                bail!("oversized object");
            }
            Ok(bytes)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            let mut out = Vec::new();
            let directory = self.path(prefix.trim_end_matches('/'));
            if directory.exists() {
                for entry in fs::read_dir(directory)? {
                    let entry = entry?;
                    out.push(format!(
                        "{}{}",
                        prefix,
                        entry.file_name().to_str().context("non-UTF-8 key")?
                    ));
                }
            }
            out.sort();
            Ok(out)
        }
    }

    #[test]
    fn snapshot_cursor_can_reach_past_the_old_repository_limit() {
        let store = DiskStore::new();
        fs::create_dir(store.path("manifests")).unwrap();
        for n in 0..=4096 {
            fs::File::create(store.path(&format!("manifests/{n:032x}"))).unwrap();
        }
        let id = format!("{:032x}", 4097);
        let manifest = Manifest {
            version: 1,
            id: id.clone(),
            created_unix: 123,
            root_metadata: None,
            entries: vec![],
        };
        repository::publish_manifest(&store, b"password", &manifest, &[3; 16]).unwrap();
        assert_eq!(
            list_snapshot_page(&store, b"password", Some(&format!("{:032x}", 4096)), 1).unwrap(),
            vec![Snapshot {
                id: id.clone(),
                created_unix: 123
            }]
        );
        assert!(list_snapshot_page(&store, b"password", Some(&id), 1)
            .unwrap()
            .is_empty());
        assert!(list_snapshot_page(&store, b"password", None, 1).is_err());
        assert!(list_snapshot_page(&store, b"password", Some("invalid"), 1).is_err());
    }

    #[test]
    fn source_acl_is_rejected_and_legacy_modes_are_not_restored() {
        let source = tempfile::tempdir().unwrap();
        let status = std::process::Command::new("setfacl")
            .args(["-m", "u:12345:r-x"])
            .arg(source.path())
            .status()
            .unwrap();
        assert!(status.success());
        let store = DiskStore::new();
        assert!(create_snapshot(&store, b"password", source.path()).is_err());
        assert!(list_snapshots(&store, b"password").unwrap().is_empty());
        let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let legacy = Manifest {
            version: 2,
            id: id.into(),
            created_unix: 0,
            root_metadata: None,
            entries: vec![],
        };
        repository::publish_manifest(&store, b"password", &legacy, &[3; 16]).unwrap();
        assert_eq!(list_snapshots(&store, b"password").unwrap().len(), 1);
        let dest = source.path().join("restore");
        let error = restore_snapshot(&store, b"password", id, &dest).unwrap_err();
        assert!(error.is::<UnsafeLegacyModeRestore>());
        assert!(!dest.exists());
    }

    #[test]
    fn source_file_and_directory_default_acls_are_rejected() {
        for directory_acl in [false, true] {
            let source = tempfile::tempdir().unwrap();
            let nested = source.path().join("nested");
            fs::create_dir(&nested).unwrap();
            let file = nested.join("file");
            fs::write(&file, b"data").unwrap();
            let target = if directory_acl { &nested } else { &file };
            let acl = if directory_acl {
                "d:u:12345:rwx"
            } else {
                "u:12345:r--"
            };
            assert!(std::process::Command::new("setfacl")
                .args(["-m", acl])
                .arg(target)
                .status()
                .unwrap()
                .success());
            let store = DiskStore::new();
            assert!(create_snapshot(&store, b"password", source.path()).is_err());
            assert!(list_snapshots(&store, b"password").unwrap().is_empty());
        }
    }

    #[test]
    fn restore_refuses_untrusted_parent() {
        use std::os::unix::fs::PermissionsExt;
        let source = tempfile::tempdir().unwrap();
        let store = DiskStore::new();
        let id = create_snapshot(&store, b"password", source.path()).unwrap();
        let parent = tempfile::tempdir().unwrap();
        fs::set_permissions(parent.path(), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(restore_snapshot(&store, b"password", &id, &parent.path().join("unsafe")).is_err());
        fs::set_permissions(parent.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(std::process::Command::new("setfacl")
            .args(["-m", "u:12345:rwx"])
            .arg(parent.path())
            .status()
            .unwrap()
            .success());
        assert!(restore_snapshot(&store, b"password", &id, &parent.path().join("unsafe")).is_err());
        assert!(!parent.path().join("unsafe").exists());
    }

    #[test]
    fn restore_scrubs_inherited_default_acl() {
        let source = tempfile::tempdir().unwrap();
        fs::write(source.path().join("data"), b"secret").unwrap();
        let store = DiskStore::new();
        let id = create_snapshot(&store, b"password", source.path()).unwrap();
        let parent = tempfile::tempdir().unwrap();
        assert!(std::process::Command::new("setfacl")
            .args(["-m", "d:u:12345:rwx"])
            .arg(parent.path())
            .status()
            .unwrap()
            .success());
        let destination = parent.path().join("restore");
        restore_snapshot(&store, b"password", &id, &destination).unwrap();
        let stage = fs::read_dir(parent.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                p.file_name()
                    .unwrap()
                    .as_bytes()
                    .starts_with(b".gdrive-restore-")
            })
            .unwrap();
        for path in [&stage, &destination, &destination.join("data")] {
            let fd = File::open(path).unwrap();
            for attr in ["system.posix_acl_access", "system.posix_acl_default"] {
                assert_eq!(
                    rfs::fgetxattr_query(&fd, attr),
                    Err(rustix::io::Errno::NODATA)
                );
            }
        }
    }

    #[test]
    fn restore_works_with_restrictive_umask() {
        if std::env::var_os("GDH_UMASK_TEST").is_none() {
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "native::backup::tests::restore_works_with_restrictive_umask",
                    "--nocapture",
                ])
                .env("GDH_UMASK_TEST", "1");
            assert!(command.status().unwrap().success());
            return;
        }
        let base = tempfile::tempdir().unwrap();
        fs::set_permissions(
            base.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let source = base.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::set_permissions(&source, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        fs::create_dir(source.join("nested")).unwrap();
        fs::set_permissions(
            source.join("nested"),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        fs::write(source.join("nested/data"), b"content").unwrap();
        let store = DiskStore::new();
        fs::set_permissions(
            store.root.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let id = create_snapshot(&store, b"password", &source).unwrap();
        unsafe {
            libc::umask(0o777);
        }
        restore_snapshot(&store, b"password", &id, &base.path().join("restore")).unwrap();
        assert_eq!(
            fs::read(base.path().join("restore/nested/data")).unwrap(),
            b"content"
        );
    }

    #[test]
    fn post_rename_sync_failures_report_published_but_not_durable() {
        let source = tempfile::tempdir().unwrap();
        fs::write(source.path().join("data"), b"restored content").unwrap();
        let store = DiskStore::new();
        let id = create_snapshot(&store, b"password", source.path()).unwrap();
        let parent = tempfile::tempdir().unwrap();
        for failing_sync in [1, 2] {
            let destination = parent.path().join(format!("restore-{failing_sync}"));
            let calls = Cell::new(0);
            let error = restore_snapshot_with_sync(&store, b"password", &id, &destination, |fd| {
                calls.set(calls.get() + 1);
                if calls.get() == failing_sync {
                    bail!("injected directory sync failure");
                }
                rfs::fsync(fd)?;
                Ok(())
            })
            .unwrap_err();
            assert!(error.is::<RestorePublishedNotDurable>(), "{error:#}");
            assert!(format!("{error:#}").contains("injected directory sync failure"));
            assert_eq!(
                fs::read(destination.join("data")).unwrap(),
                b"restored content"
            );
            assert!(error
                .chain()
                .any(|cause| cause.to_string().contains(if failing_sync == 1 {
                    "staging directory"
                } else {
                    "destination parent"
                })));
            assert_eq!(calls.get(), 2);
        }
    }

    #[test]
    fn failed_rename_is_not_reported_as_a_published_restore() {
        let source = tempfile::tempdir().unwrap();
        fs::write(source.path().join("data"), b"restored content").unwrap();
        let store = DiskStore::new();
        let id = create_snapshot(&store, b"password", source.path()).unwrap();
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("restore");
        fs::create_dir(&destination).unwrap();
        fs::write(destination.join("keep"), b"existing content").unwrap();
        let error = restore_snapshot_with_sync(&store, b"password", &id, &destination, |_| {
            panic!("post-rename sync cannot run before publication")
        })
        .unwrap_err();
        assert!(!error.is::<RestorePublishedNotDurable>());
        assert_eq!(
            fs::read(destination.join("keep")).unwrap(),
            b"existing content"
        );
        assert!(!destination.join("data").exists());
    }

    #[test]
    fn failed_publication_keeps_permissive_restore_inside_private_wrapper() {
        use std::os::unix::fs::PermissionsExt;
        let source = tempfile::tempdir().unwrap();
        fs::set_permissions(source.path(), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(source.path().join("data"), b"private backup bytes").unwrap();
        fs::set_permissions(
            source.path().join("data"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let store = DiskStore::new();
        let id = create_snapshot(&store, b"password", source.path()).unwrap();
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("restore");
        fs::create_dir(&destination).unwrap();
        assert!(restore_snapshot(&store, b"password", &id, &destination).is_err());
        let stage = fs::read_dir(parent.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                p.file_name()
                    .unwrap()
                    .as_bytes()
                    .starts_with(b".gdrive-restore-")
            })
            .unwrap();
        assert_eq!(fs::metadata(&stage).unwrap().mode() & 0o777, 0o700);
        let restored = stage.join("root");
        assert_eq!(fs::metadata(&restored).unwrap().mode() & 0o777, 0o755);
        assert_eq!(
            fs::metadata(restored.join("data")).unwrap().mode() & 0o777,
            0o644
        );
        assert_eq!(
            fs::read(restored.join("data")).unwrap(),
            b"private backup bytes"
        );
        assert!(fs::read_dir(destination).unwrap().next().is_none());
    }

    #[test]
    fn descendant_open_rejects_mount_and_symlink_boundaries() {
        let root = open_directory(Path::new("/")).unwrap();
        let proc = rfs::statat(&root, "proc", AtFlags::SYMLINK_NOFOLLOW).unwrap();
        let root_stat = rfs::fstat(&root).unwrap();
        if proc.st_dev != root_stat.st_dev {
            assert!(open_child_dir(&root, OsStr::new("proc")).is_err());
        }
        let base = tempfile::tempdir().unwrap();
        fs::create_dir(base.path().join("directory")).unwrap();
        symlink("directory", base.path().join("link")).unwrap();
        let parent = open_directory(base.path()).unwrap();
        assert!(open_child_dir(&parent, OsStr::new("link")).is_err());
        assert!(open_child_dir(&parent, OsStr::new("directory")).is_ok());
    }

    #[test]
    fn restore_preserves_file_and_directory_metadata() {
        use std::os::unix::fs::PermissionsExt;
        let source = tempfile::tempdir().unwrap();
        fs::create_dir(source.path().join("nested")).unwrap();
        fs::write(source.path().join("nested/run"), b"#!/bin/sh\n").unwrap();
        for (path, mode, seconds) in [
            (source.path().join("nested/run"), 0o751, 1_234_567_890),
            (source.path().join("nested"), 0o750, 1_234_567_800),
            (source.path().to_path_buf(), 0o755, 1_234_567_700),
        ] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let file = fs::File::open(path).unwrap();
            file.set_modified(UNIX_EPOCH + std::time::Duration::new(seconds, 123_456_789))
                .unwrap();
        }
        let store = DiskStore::new();
        let id = create_snapshot(&store, b"password", source.path()).unwrap();
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("restore");
        restore_snapshot(&store, b"password", &id, &destination).unwrap();
        for (path, mode, seconds) in [
            (destination.join("nested/run"), 0o751, 1_234_567_890),
            (destination.join("nested"), 0o750, 1_234_567_800),
            (destination.clone(), 0o755, 1_234_567_700),
        ] {
            let meta = fs::metadata(path).unwrap();
            assert_eq!(meta.mode() & 0o777, mode);
            assert_eq!((meta.mtime(), meta.mtime_nsec()), (seconds, 123_456_789));
        }
    }

    #[test]
    fn legacy_manifest_restores_and_invalid_authenticated_metadata_is_rejected() {
        let store = DiskStore::new();
        let base = tempfile::tempdir().unwrap();
        let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let legacy: Manifest = serde_json::from_str(&format!(r#"{{"version":1,"id":"{id}","created_unix":0,"entries":[{{"path":[[100]],"kind":{{"type":"Directory"}}}}]}}"#)).unwrap();
        repository::publish_manifest(&store, b"password", &legacy, &[3; 16]).unwrap();
        restore_snapshot(&store, b"password", id, &base.path().join("legacy")).unwrap();
        assert!(base.path().join("legacy/d").is_dir());
        for (id, mode, nsec, present) in [
            ("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 0o4755, 0, true),
            (
                "cccccccccccccccccccccccccccccccc",
                0o755,
                1_000_000_000,
                true,
            ),
            ("dddddddddddddddddddddddddddddddd", 0o755, 0, false),
        ] {
            let manifest = Manifest {
                version: 2,
                id: id.into(),
                created_unix: 0,
                root_metadata: None,
                entries: vec![ManifestEntry {
                    path: vec![b"d".to_vec()],
                    kind: EntryKind::Directory,
                    metadata: present.then_some(EntryMetadata {
                        mode,
                        mtime_sec: 0,
                        mtime_nsec: nsec,
                    }),
                }],
            };
            repository::publish_manifest(&store, b"password", &manifest, &[4; 16]).unwrap();
            let dest = base.path().join(id);
            assert!(restore_snapshot(&store, b"password", id, &dest).is_err());
            assert!(!dest.exists());
        }
    }

    #[test]
    fn multi_chunk_backup_publishes_manifest_last_and_restores_exact_bytes() {
        let source = tempfile::tempdir().unwrap();
        fs::create_dir(source.path().join("nested")).unwrap();
        fs::create_dir(source.path().join("empty")).unwrap();
        let bytes = vec![0x69; 2 * repository::CHUNK_SIZE + 13];
        fs::write(source.path().join("nested/data"), &bytes).unwrap();
        let store = DiskStore::new();
        let id = create_snapshot(&store, b"correct horse", source.path()).unwrap();
        let writes = store.writes.borrow();
        assert_eq!(
            writes
                .iter()
                .filter(|key| key.starts_with("objects/"))
                .count(),
            3
        );
        assert_eq!(writes.last().unwrap(), &format!("manifests/{id}"));
        drop(writes);
        assert_eq!(list_snapshots(&store, b"correct horse").unwrap()[0].id, id);
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("restore");
        restore_snapshot(&store, b"correct horse", &id, &destination).unwrap();
        assert_eq!(fs::read(destination.join("nested/data")).unwrap(), bytes);
        assert!(destination.join("empty").is_dir());
    }

    #[test]
    fn multiple_roots_exclusions_and_dry_run_are_honored() {
        let base = tempfile::tempdir().unwrap();
        let a = base.path().join("alpha");
        let b = base.path().join("beta");
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        fs::write(a.join("keep"), b"first").unwrap();
        fs::create_dir(a.join("skip")).unwrap();
        fs::write(a.join("skip/private"), b"excluded").unwrap();
        fs::write(b.join("keep"), b"second").unwrap();
        let sources = vec![a, b];
        let excludes = vec!["alpha/skip".to_owned()];
        let store = DiskStore::new();
        assert!(
            create_snapshot_from_sources(&store, b"password", &sources, &excludes, true)
                .unwrap()
                .is_none()
        );
        assert!(store.writes.borrow().is_empty());
        let id = create_snapshot_from_sources(&store, b"password", &sources, &excludes, false)
            .unwrap()
            .unwrap();
        let destination = base.path().join("restore");
        restore_snapshot(&store, b"password", &id, &destination).unwrap();
        assert_eq!(fs::read(destination.join("alpha/keep")).unwrap(), b"first");
        assert_eq!(fs::read(destination.join("beta/keep")).unwrap(), b"second");
        assert!(!destination.join("alpha/skip").exists());
    }

    #[test]
    fn duplicate_roots_and_unsupported_or_unmatched_excludes_are_rejected() {
        let base = tempfile::tempdir().unwrap();
        let a = base.path().join("same");
        let b = base.path().join("other/same");
        fs::create_dir(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        fs::write(a.join("present"), b"hello").unwrap();
        let store = DiskStore::new();
        assert!(
            create_snapshot_from_sources(&store, b"password", &[a.clone(), b], &[], false).is_err()
        );
        for exclude in ["*.tmp", "../outside", "same/missing"] {
            assert!(create_snapshot_from_sources(
                &store,
                b"password",
                std::slice::from_ref(&a),
                &[exclude.to_owned()],
                false
            )
            .is_err());
        }
        assert!(list_snapshots(&store, b"password").unwrap().is_empty());
    }

    #[test]
    fn restore_refuses_concurrent_destination_write_without_losing_it() {
        let source = tempfile::tempdir().unwrap();
        fs::write(source.path().join("data"), b"backup").unwrap();
        let store = DiskStore::new();
        let id = create_snapshot(&store, b"password", source.path()).unwrap();
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("restore");
        *store.collision.borrow_mut() = Some(destination.clone());
        assert!(restore_snapshot(&store, b"password", &id, &destination).is_err());
        assert_eq!(
            fs::read(destination.join("concurrent")).unwrap(),
            b"must survive"
        );
        assert!(!destination.join("data").exists());
    }

    #[test]
    fn partial_object_upload_never_exposes_a_snapshot() {
        let source = tempfile::tempdir().unwrap();
        fs::write(source.path().join("data"), b"backup").unwrap();
        let store = DiskStore::new();
        store.partial_object.set(true);
        assert!(create_snapshot(&store, b"password", source.path()).is_err());
        assert!(list_snapshots(&store, b"password").unwrap().is_empty());
    }

    #[test]
    fn partial_manifest_is_not_listed_as_a_valid_snapshot() {
        let source = tempfile::tempdir().unwrap();
        fs::write(source.path().join("data"), b"backup").unwrap();
        let store = DiskStore::new();
        store.partial_manifest.set(true);
        assert!(create_snapshot(&store, b"password", source.path()).is_err());
        assert!(list_snapshots(&store, b"password").is_err());
    }

    #[test]
    fn unsupported_source_entry_does_not_publish_a_snapshot() {
        let source = tempfile::tempdir().unwrap();
        let socket = std::os::unix::net::UnixListener::bind(source.path().join("socket")).unwrap();
        let store = DiskStore::new();
        assert!(create_snapshot(&store, b"password", source.path()).is_err());
        assert!(list_snapshots(&store, b"password").unwrap().is_empty());
        drop(socket);
    }

    #[test]
    fn symlinked_source_ancestor_cannot_escape_the_snapshot() {
        let base = tempfile::tempdir().unwrap();
        let outside = base.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::create_dir(outside.join("target")).unwrap();
        fs::write(outside.join("target/secret"), b"sensitive").unwrap();
        symlink(&outside, base.path().join("alias")).unwrap();
        let store = DiskStore::new();
        assert!(create_snapshot(&store, b"password", &base.path().join("alias/target")).is_err());
        assert!(list_snapshots(&store, b"password").unwrap().is_empty());
    }
    #[test]
    fn symlinked_destination_ancestor_is_rejected() {
        let base = tempfile::tempdir().unwrap();
        let source = base.path().join("source");
        let outside = base.path().join("outside");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(source.join("data"), b"content").unwrap();
        symlink(&outside, base.path().join("alias")).unwrap();
        let store = DiskStore::new();
        let id = create_snapshot(&store, b"password", &source).unwrap();
        assert!(
            restore_snapshot(&store, b"password", &id, &base.path().join("alias/restore")).is_err()
        );
        assert!(!outside.join("restore").exists());
    }

    #[test]
    fn source_mutations_do_not_publish_a_snapshot() {
        for directory in [false, true] {
            let source = tempfile::tempdir().unwrap();
            let file = source.path().join("file");
            fs::write(&file, b"original source bytes").unwrap();
            let store = DiskStore::new();
            let path = if directory {
                source.path().to_path_buf()
            } else {
                file
            };
            *store.mutate_source.borrow_mut() = Some((path, directory));
            assert!(create_snapshot(&store, b"password", source.path()).is_err());
            assert!(list_snapshots(&store, b"password").unwrap().is_empty());
        }
    }

    #[test]
    fn failed_upload_leaves_no_visible_snapshot() {
        let source = tempfile::tempdir().unwrap();
        fs::write(
            source.path().join("large"),
            vec![1; repository::CHUNK_SIZE + 1],
        )
        .unwrap();
        let store = DiskStore::new();
        store.object_limit.set(Some(1));
        assert!(create_snapshot(&store, b"password", source.path()).is_err());
        assert!(list_snapshots(&store, b"password").unwrap().is_empty());
        assert_eq!(store.object_writes.get(), 1);
    }

    #[test]
    fn wrong_password_and_modified_or_missing_data_do_not_publish_restore() {
        let source = tempfile::tempdir().unwrap();
        fs::write(source.path().join("a"), b"original").unwrap();
        let store = DiskStore::new();
        let id = create_snapshot(&store, b"right", source.path()).unwrap();
        assert!(list_snapshots(&store, b"wrong").is_err());
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("restore");
        let object = store
            .writes
            .borrow()
            .iter()
            .find(|k| k.starts_with("objects/"))
            .unwrap()
            .clone();
        let original = fs::read(store.path(&object)).unwrap();
        let mut changed = original.clone();
        *changed.last_mut().unwrap() ^= 1;
        fs::write(store.path(&object), changed).unwrap();
        assert!(restore_snapshot(&store, b"right", &id, &destination).is_err());
        assert!(!destination.exists());
        fs::remove_file(store.path(&object)).unwrap();
        assert!(restore_snapshot(&store, b"right", &id, &destination).is_err());
        assert!(!destination.exists());
        fs::write(store.path(&object), original).unwrap();
        let manifest = store.path(&format!("manifests/{id}"));
        let mut data = fs::read(&manifest).unwrap();
        *data.last_mut().unwrap() ^= 1;
        fs::write(manifest, data).unwrap();
        assert!(list_snapshots(&store, b"right").is_err());
        assert!(restore_snapshot(&store, b"right", &id, &destination).is_err());
        assert!(!destination.exists());
    }

    #[test]
    fn source_symlinks_are_rejected_and_no_snapshot_is_published() {
        let source = tempfile::tempdir().unwrap();
        symlink("/etc/passwd", source.path().join("link")).unwrap();
        let store = DiskStore::new();
        assert!(create_snapshot(&store, b"password", source.path()).is_err());
        assert!(list_snapshots(&store, b"password").unwrap().is_empty());
    }

    #[test]
    fn restore_rejects_nonempty_directory_and_symlink_destination() {
        let source = tempfile::tempdir().unwrap();
        fs::write(source.path().join("data"), b"backup").unwrap();
        let store = DiskStore::new();
        let id = create_snapshot(&store, b"password", source.path()).unwrap();
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("destination");
        fs::create_dir(&destination).unwrap();
        fs::write(destination.join("keep"), b"existing").unwrap();
        assert!(restore_snapshot(&store, b"password", &id, &destination).is_err());
        assert_eq!(fs::read(destination.join("keep")).unwrap(), b"existing");
        let link = parent.path().join("link");
        symlink(&destination, &link).unwrap();
        assert!(restore_snapshot(&store, b"password", &id, &link).is_err());
        assert_eq!(fs::read(destination.join("keep")).unwrap(), b"existing");
    }

    #[test]
    fn authenticated_duplicate_and_traversal_paths_are_rejected() {
        let store = DiskStore::new();
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("restore");
        for (id, paths) in [
            (
                "11111111111111111111111111111111",
                vec![vec![b"same".to_vec()], vec![b"same".to_vec()]],
            ),
            (
                "22222222222222222222222222222222",
                vec![vec![b"..".to_vec(), b"escape".to_vec()]],
            ),
            (
                "33333333333333333333333333333333",
                vec![vec![b"/absolute".to_vec()]],
            ),
        ] {
            let manifest = Manifest {
                version: 1,
                id: id.to_owned(),
                created_unix: 0,
                root_metadata: None,
                entries: paths
                    .into_iter()
                    .map(|path| ManifestEntry {
                        path,
                        metadata: None,
                        kind: EntryKind::Directory,
                    })
                    .collect(),
            };
            repository::publish_manifest(&store, b"password", &manifest, &[7; 16]).unwrap();
            assert!(restore_snapshot(&store, b"password", id, &destination).is_err());
            assert!(!destination.exists());
        }
        assert!(!parent.path().join("escape").exists());
    }

    #[test]
    fn snapshots_are_confined_to_the_selected_store_root() {
        let source = tempfile::tempdir().unwrap();
        fs::write(source.path().join("data"), b"one root").unwrap();
        let backup_root = DiskStore::new();
        let other_root = DiskStore::new();
        let id = create_snapshot(&backup_root, b"password", source.path()).unwrap();
        assert!(list_snapshots(&other_root, b"password").unwrap().is_empty());
        let parent = tempfile::tempdir().unwrap();
        let destination = parent.path().join("restore");
        assert!(restore_snapshot(&other_root, b"password", &id, &destination).is_err());
    }
}
