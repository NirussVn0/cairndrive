//! Native FUSE adapter. Dirty data is private plaintext on local disk.
//!
//! Drive generations detect competing writers; they are not remote CAS. A
//! later competing generation can turn a previously successful sync into a
//! conflict. An uncertain upload is never retried under a new identity.

use super::cache::{DirtyCache, DirtyEntry};
use super::drive::{DriveClient, DriveError, DriveFile, DriveFolder, PendingFolder, PendingUpload};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use fuser::{
    FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, ReplyWrite, Request, TimeOrNow,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

#[path = "mount_control.rs"]
pub mod mount_control;
pub use mount_control::sync_mount;

const TTL: Duration = Duration::from_secs(0);
const MAGIC: &[u8; 8] = b"GDHENC01";
const OVERHEAD: usize = 8 + 24 + 16;

fn error(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}
fn errno(err: &io::Error) -> i32 {
    err.raw_os_error().unwrap_or(libc::EIO)
}
fn drive_error(err: DriveError) -> io::Error {
    match err {
        DriveError::Conflict(_) => error(libc::ESTALE),
        DriveError::NotFound(_) => error(libc::ENOENT),
        DriveError::Authentication(_) => error(libc::EACCES),
        DriveError::Transport(_) | DriveError::Protocol(_) | DriveError::Ambiguous(_) => {
            error(libc::EIO)
        }
    }
}
fn invalid_data() -> io::Error {
    error(libc::EIO)
}

fn name(value: &OsStr) -> io::Result<&str> {
    let value = value.to_str().ok_or_else(|| error(libc::EINVAL))?;
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.len() > 255
        || value.contains('/')
        || value.contains('\0')
    {
        return Err(error(libc::EINVAL));
    }
    Ok(value)
}

fn encrypt_content(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> io::Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| invalid_data())?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| invalid_data())?;
    let mut result = Vec::with_capacity(MAGIC.len() + nonce.len() + ciphertext.len());
    result.extend_from_slice(MAGIC);
    result.extend_from_slice(nonce);
    result.extend_from_slice(&ciphertext);
    Ok(result)
}

fn decrypt_content(key: &[u8; 32], aad: &[u8], content: &[u8]) -> io::Result<Vec<u8>> {
    if content.len() < OVERHEAD || &content[..MAGIC.len()] != MAGIC {
        return Err(invalid_data());
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| invalid_data())?;
    cipher
        .decrypt(
            XNonce::from_slice(&content[8..32]),
            Payload {
                msg: &content[32..],
                aad,
            },
        )
        .map_err(|_| invalid_data())
}

fn write_at(bytes: &mut Vec<u8>, offset: u64, data: &[u8], capacity: u64) -> io::Result<()> {
    let end = offset
        .checked_add(data.len() as u64)
        .ok_or_else(|| error(libc::EFBIG))?;
    if end > capacity {
        return Err(error(libc::ENOSPC));
    }
    let start = usize::try_from(offset).map_err(|_| error(libc::EFBIG))?;
    let end = usize::try_from(end).map_err(|_| error(libc::EFBIG))?;
    if end > bytes.len() {
        bytes.resize(end, 0);
    }
    bytes[start..end].copy_from_slice(data);
    Ok(())
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct FolderLink {
    name: String,
    folder: DriveFolder,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
enum Operation {
    Write,
    Delete,
    Directory,
}

// file_id is the complete durable routing and base descriptor, not a path on
// disk. Keeping it unchanged across writes lets DirtyCache enforce one base.
#[derive(Clone, Serialize, Deserialize)]
struct Identity {
    root: DriveFolder,
    chain: Vec<FolderLink>,
    name: String,
    base: Option<DriveFile>,
    key_hash: Option<[u8; 32]>,
    operation: Operation,
}

#[derive(Serialize, Deserialize)]
struct Pending {
    upload: PendingUpload,
    nonce: Option<[u8; 24]>,
}

impl Identity {
    fn parent(&self) -> &DriveFolder {
        self.chain.last().map_or(&self.root, |part| &part.folder)
    }
    fn revision(&self) -> Option<&str> {
        self.base.as_ref().map(|file| file.revision().as_str())
    }
    fn aad(&self) -> Vec<u8> {
        // IDs and Drive names are validated not to contain NUL.
        format!(
            "gdrive-hdd-file-v1\0{}\0{}\0{}",
            self.root.id().as_str(),
            self.parent().id().as_str(),
            self.name
        )
        .into_bytes()
    }
}

#[derive(Clone)]
enum Kind {
    Directory {
        folder: DriveFolder,
        chain: Vec<FolderLink>,
    },
    File {
        base: Option<DriveFile>,
        dirty_id: Option<String>,
    },
}

#[derive(Clone)]
struct Node {
    parent: u64,
    name: String,
    kind: Kind,
}
struct Handle {
    ino: u64,
    flags: i32,
}

/// A single-process, exclusively cached mount rooted at a stable Drive ID.
/// `key` is an already-derived 32-byte key, not a password.
pub struct NativeMount {
    drive: DriveClient,
    root_guard: Arc<dyn Fn() -> anyhow::Result<()> + Send + Sync>,
    root: DriveFolder,
    cache: DirtyCache,
    capacity: u64,
    key: Option<Zeroizing<[u8; 32]>>,
    key_hash: Option<[u8; 32]>,
    nodes: HashMap<u64, Node>,
    names: HashMap<(u64, String), u64>,
    handles: HashMap<u64, Handle>,
    next_ino: u64,
    next_handle: u64,
    uid: u32,
    gid: u32,
}

impl NativeMount {
    pub fn new(
        drive: DriveClient,
        root: DriveFolder,
        mut cache: DirtyCache,
        capacity_bytes: u64,
        key: Option<[u8; 32]>,
        root_guard: Arc<dyn Fn() -> anyhow::Result<()> + Send + Sync>,
    ) -> io::Result<Self> {
        if root.id().as_str() == "root" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "use the resolved, stable Drive root ID",
            ));
        }
        let key_hash = key.as_ref().map(|value| {
            let mut hash = Sha256::new();
            hash.update(b"gdrive-hdd-cache-key-v1\0");
            hash.update(root.id().as_str().as_bytes());
            hash.update(b"\0");
            hash.update(value);
            <[u8; 32]>::from(hash.finalize())
        });
        let binding = serde_json::to_string(&("gdrive-hdd-mount-v1", root.id().as_str(), key_hash))
            .map_err(|_| invalid_data())?;
        cache.bind(&binding)?;
        let mut nodes = HashMap::new();
        nodes.insert(
            1,
            Node {
                parent: 1,
                name: String::new(),
                kind: Kind::Directory {
                    folder: root.clone(),
                    chain: Vec::new(),
                },
            },
        );
        let mount = Self {
            drive,
            root_guard,
            root,
            cache,
            capacity: capacity_bytes,
            key: key.map(Zeroizing::new),
            key_hash,
            nodes,
            names: HashMap::new(),
            handles: HashMap::new(),
            next_ino: 2,
            next_handle: 1,
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        let mut names = BTreeSet::new();
        for entry in mount.cache.entries() {
            let id = mount.identity(entry)?;
            if !names.insert((id.parent().id().as_str().to_owned(), id.name)) {
                return Err(invalid_data());
            }
        }
        Ok(mount)
    }

    /// Mount in the foreground. The mountpoint must already be an empty real directory.
    pub fn mount(mut self, mountpoint: impl AsRef<Path>) -> io::Result<()> {
        let mountpoint = mountpoint.as_ref();
        let metadata = std::fs::symlink_metadata(mountpoint)?;
        if !metadata.file_type().is_dir()
            || std::fs::read_dir(mountpoint)?.next().transpose()?.is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mountpoint must be an empty directory",
            ));
        }
        if let Err(err) = self.sync_all() {
            // The CLI currently replaces error chains with a generic message.
            eprintln!("{err}");
            return Err(err);
        }
        let mountpoint = std::fs::canonicalize(mountpoint)?;
        let shared = Arc::new(std::sync::Mutex::new(self));
        fuser::mount2(
            SharedMount {
                mount: shared,
                mountpoint: mountpoint.clone(),
                control: None,
            },
            &mountpoint,
            &[
                MountOption::FSName("cairndrive".into()),
                MountOption::DefaultPermissions,
                MountOption::NoDev,
                MountOption::NoSuid,
            ],
        )
    }

    fn identity(&self, entry: &DirtyEntry) -> io::Result<Identity> {
        let id: Identity = serde_json::from_str(&entry.file_id).map_err(|_| invalid_data())?;
        if id.root != self.root
            || id.key_hash != self.key_hash
            || id.revision() != entry.base_revision.as_deref()
            || name(OsStr::new(&id.name)).is_err()
            || id
                .chain
                .iter()
                .any(|part| name(OsStr::new(&part.name)).is_err())
            || (id.operation == Operation::Delete && (id.base.is_none() || !entry.bytes.is_empty()))
            || (id.operation == Operation::Directory
                && (id.base.is_some() || !entry.bytes.is_empty()))
        {
            return Err(invalid_data());
        }
        Ok(id)
    }
    fn check_root(&self) -> io::Result<()> {
        (self.root_guard)().map_err(|_| error(libc::EIO))
    }

    fn validate_parent(&self, id: &Identity) -> io::Result<()> {
        self.check_root()?;
        let mut parent = &self.root;
        for part in &id.chain {
            let files = self.drive.list_children(parent).map_err(drive_error)?;
            let mut matches = files.iter().filter(|file| file.name() == part.name);
            let file = matches.next().ok_or_else(|| error(libc::ESTALE))?;
            if matches.next().is_some() || !file.is_folder() || file.id() != part.folder.id() {
                return Err(error(libc::ESTALE));
            }
            parent = &part.folder;
        }
        Ok(())
    }

    fn cache_entry(&self, id: &str) -> Option<&DirtyEntry> {
        self.cache
            .entries()
            .iter()
            .find(|entry| entry.file_id == id)
    }

    fn entry_for_name(
        &self,
        folder: &DriveFolder,
        name: &str,
    ) -> io::Result<Option<(String, Identity)>> {
        for entry in self.cache.entries() {
            let id = self.identity(entry)?;
            if id.parent() == folder && id.name == name {
                return Ok(Some((entry.file_id.clone(), id)));
            }
        }
        Ok(None)
    }

    fn directory(&self, ino: u64) -> io::Result<(DriveFolder, Vec<FolderLink>)> {
        match &self
            .nodes
            .get(&ino)
            .ok_or_else(|| error(libc::ENOENT))?
            .kind
        {
            Kind::Directory { folder, chain } => Ok((folder.clone(), chain.clone())),
            Kind::File { .. } => Err(error(libc::ENOTDIR)),
        }
    }

    fn intern(&mut self, parent: u64, name: &str, kind: Kind) -> io::Result<u64> {
        let key = (parent, name.to_owned());
        if let Some(&ino) = self.names.get(&key) {
            let same = match (&self.nodes[&ino].kind, &kind) {
                (Kind::Directory { folder: a, .. }, Kind::Directory { folder: b, .. }) => a == b,
                (
                    Kind::File {
                        base: a,
                        dirty_id: da,
                    },
                    Kind::File {
                        base: b,
                        dirty_id: db,
                    },
                ) => a == b && da == db,
                _ => false,
            };
            if same {
                return Ok(ino);
            }
            if self.handles.values().any(|handle| handle.ino == ino) {
                return Err(error(libc::ESTALE));
            }
        }
        let ino = self.next_ino;
        self.next_ino = ino.checked_add(1).ok_or_else(invalid_data)?;
        self.nodes.insert(
            ino,
            Node {
                parent,
                name: name.to_owned(),
                kind,
            },
        );
        self.names.insert(key, ino);
        Ok(ino)
    }

    fn lookup_node(&mut self, parent: u64, child: &str) -> io::Result<u64> {
        self.lookup_node_inner(parent, child, true)
    }

    fn lookup_node_inner(&mut self, parent: u64, child: &str, check_root: bool) -> io::Result<u64> {
        name(OsStr::new(child))?;
        let (folder, chain) = self.directory(parent)?;
        if let Some((dirty_id, id)) = self.entry_for_name(&folder, child)? {
            if id.operation == Operation::Delete {
                return Err(error(libc::ENOENT));
            }
            if id.operation == Operation::Directory {
                return Err(error(libc::EIO));
            }
            return self.intern(
                parent,
                child,
                Kind::File {
                    base: id.base,
                    dirty_id: Some(dirty_id),
                },
            );
        }
        if check_root {
            self.check_root()?;
        }
        let files = self.drive.list_children(&folder).map_err(drive_error)?;
        let matching: Vec<_> = files.iter().filter(|file| file.name() == child).collect();
        if matching.iter().any(|file| file.is_folder()) {
            if matching.len() != 1 {
                return Err(error(libc::ESTALE));
            }
            let subfolder = matching[0].as_folder().map_err(drive_error)?;
            let mut child_chain = chain;
            child_chain.push(FolderLink {
                name: child.to_owned(),
                folder: subfolder.clone(),
            });
            return self.intern(
                parent,
                child,
                Kind::Directory {
                    folder: subfolder,
                    chain: child_chain,
                },
            );
        }
        let file = self
            .drive
            .resolve_generation(&folder, child)
            .map_err(drive_error)?
            .ok_or_else(|| error(libc::ENOENT))?;
        self.intern(
            parent,
            child,
            Kind::File {
                base: Some(file),
                dirty_id: None,
            },
        )
    }

    fn list(&mut self, ino: u64) -> io::Result<Vec<(u64, FileType, String)>> {
        let (folder, _) = self.directory(ino)?;
        self.check_root()?;
        let mut names = BTreeSet::new();
        for file in self.drive.list_children(&folder).map_err(drive_error)? {
            name(OsStr::new(file.name()))?;
            names.insert(file.name().to_owned());
        }
        for entry in self.cache.entries() {
            let id = self.identity(entry)?;
            if id.parent() == &folder {
                names.insert(id.name);
            }
        }
        let mut result = Vec::new();
        for child in names {
            match self.lookup_node_inner(ino, &child, false) {
                Ok(child_ino) => {
                    let kind = match self.nodes[&child_ino].kind {
                        Kind::Directory { .. } => FileType::Directory,
                        Kind::File { .. } => FileType::RegularFile,
                    };
                    result.push((child_ino, kind, child));
                }
                Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(result)
    }

    fn attr(&self, ino: u64) -> io::Result<FileAttr> {
        let node = self.nodes.get(&ino).ok_or_else(|| error(libc::ENOENT))?;
        let (kind, size) = match &node.kind {
            Kind::Directory { .. } => (FileType::Directory, 0),
            Kind::File { base, dirty_id } => {
                let size = if let Some(id) = dirty_id {
                    self.cache_entry(id).ok_or_else(invalid_data)?.bytes.len() as u64
                } else if let Some(file) = base {
                    if self.key.is_some() {
                        file.size()
                            .checked_sub(OVERHEAD as u64)
                            .ok_or_else(invalid_data)?
                    } else {
                        file.size()
                    }
                } else {
                    return Err(invalid_data());
                };
                (FileType::RegularFile, size)
            }
        };
        Ok(FileAttr {
            ino,
            size,
            blocks: size.saturating_add(511) / 512,
            atime: UNIX_EPOCH,
            mtime: UNIX_EPOCH,
            ctime: UNIX_EPOCH,
            crtime: UNIX_EPOCH,
            kind,
            perm: if kind == FileType::Directory {
                0o700
            } else {
                0o600
            },
            nlink: if kind == FileType::Directory { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        })
    }

    fn file_identity(
        &self,
        ino: u64,
        base: Option<DriveFile>,
        operation: Operation,
    ) -> io::Result<Identity> {
        let node = self.nodes.get(&ino).ok_or_else(|| error(libc::ENOENT))?;
        let (_, chain) = self.directory(node.parent)?;
        Ok(Identity {
            root: self.root.clone(),
            chain,
            name: node.name.clone(),
            base,
            key_hash: self.key_hash,
            operation,
        })
    }

    fn contents(&self, ino: u64) -> io::Result<Vec<u8>> {
        let node = self.nodes.get(&ino).ok_or_else(|| error(libc::ENOENT))?;
        let (base, dirty_id) = match &node.kind {
            Kind::File { base, dirty_id } => (base, dirty_id),
            Kind::Directory { .. } => return Err(error(libc::EISDIR)),
        };
        if let Some(id) = dirty_id {
            return Ok(self.cache_entry(id).ok_or_else(invalid_data)?.bytes.clone());
        }
        let file = base.as_ref().ok_or_else(invalid_data)?;
        let limit = self.capacity.saturating_add(if self.key.is_some() {
            OVERHEAD as u64
        } else {
            0
        });
        if file.size() > limit {
            return Err(error(libc::ENOSPC));
        }
        let len = usize::try_from(file.size()).map_err(|_| error(libc::EFBIG))?;
        self.check_root()?;
        let bytes = self.drive.read_range(file, 0, len).map_err(drive_error)?;
        match &self.key {
            Some(key) => decrypt_content(
                key,
                &self
                    .file_identity(ino, base.clone(), Operation::Write)?
                    .aad(),
                &bytes,
            ),
            None => Ok(bytes),
        }
    }

    fn stage(&mut self, ino: u64, bytes: &[u8]) -> io::Result<()> {
        let (base, dirty_id) = match &self
            .nodes
            .get(&ino)
            .ok_or_else(|| error(libc::ENOENT))?
            .kind
        {
            Kind::File { base, dirty_id } => (base.clone(), dirty_id.clone()),
            Kind::Directory { .. } => return Err(error(libc::EISDIR)),
        };
        let identity = self.file_identity(ino, base.clone(), Operation::Write)?;
        if let Some((existing, _)) = self.entry_for_name(identity.parent(), &identity.name)? {
            if dirty_id.as_deref() != Some(existing.as_str()) {
                return Err(error(libc::ESTALE));
            }
        }
        if let Some(id) = &dirty_id {
            if self
                .cache_entry(id)
                .ok_or_else(invalid_data)?
                .pending_commit_id
                .is_some()
            {
                self.sync_entry(id)?;
                return self.stage(ino, bytes);
            }
        }
        let identity = self.file_identity(ino, base, Operation::Write)?;
        let id = match dirty_id {
            Some(id) => id,
            None => serde_json::to_string(&identity).map_err(|_| invalid_data())?,
        };
        self.cache.stage(&id, identity.revision(), bytes)?;
        let parent = self.nodes.get(&ino).ok_or_else(invalid_data)?.parent;
        for node in self.nodes.values_mut() {
            if node.parent == parent && node.name == identity.name {
                if let Kind::File { base, dirty_id } = &mut node.kind {
                    if base.as_ref() == identity.base.as_ref() && dirty_id.is_none() {
                        *dirty_id = Some(id.clone());
                    }
                }
            }
        }
        Ok(())
    }

    fn encoded(&self, identity: &Identity, pending: &Pending, bytes: &[u8]) -> io::Result<Vec<u8>> {
        if identity.operation == Operation::Delete {
            if pending.nonce.is_some() || !bytes.is_empty() {
                return Err(invalid_data());
            }
            return Ok(Vec::new());
        }
        match (&self.key, pending.nonce) {
            (Some(key), Some(nonce)) => encrypt_content(key, &nonce, &identity.aad(), bytes),
            (None, None) => Ok(bytes.to_vec()),
            _ => Err(invalid_data()),
        }
    }

    fn sync_entry(&mut self, cache_id: &str) -> io::Result<()> {
        let entry = match self.cache_entry(cache_id) {
            Some(entry) => entry.clone(),
            None => return Ok(()),
        };
        let id = self.identity(&entry)?;
        self.validate_parent(&id)?;
        if id.operation == Operation::Directory {
            let (marker, pending, first) = if let Some(marker) = &entry.pending_commit_id {
                let pending: PendingFolder =
                    serde_json::from_str(marker).map_err(|_| invalid_data())?;
                (marker.clone(), pending, false)
            } else {
                let pending = self
                    .drive
                    .prepare_folder(id.parent(), &id.name)
                    .map_err(drive_error)?;
                let marker = serde_json::to_string(&pending).map_err(|_| invalid_data())?;
                self.cache
                    .record_pending_commit(cache_id, entry.generation, &marker)?;
                (marker, pending, true)
            };
            if pending.parent() != id.parent() || pending.name() != id.name {
                return Err(invalid_data());
            }
            let folder = if first {
                self.drive.commit_folder(&pending)
            } else {
                self.drive.reconcile_folder(&pending)
            }
            .map_err(drive_error)?;
            if folder.id() != pending.id() {
                return Err(invalid_data());
            }
            self.cache
                .confirm_commit(cache_id, entry.generation, id.revision(), &marker)?;
            return Ok(());
        }
        let (marker, pending, first) = if let Some(marker) = &entry.pending_commit_id {
            let pending: Pending = serde_json::from_str(marker).map_err(|_| invalid_data())?;
            (marker.clone(), pending, false)
        } else {
            let upload = match id.operation {
                Operation::Write => {
                    self.drive
                        .prepare_upload(id.parent(), &id.name, id.base.as_ref())
                }
                Operation::Delete => self.drive.prepare_tombstone(
                    id.parent(),
                    &id.name,
                    id.base.as_ref().ok_or_else(invalid_data)?,
                ),
                Operation::Directory => return Err(invalid_data()),
            }
            .map_err(drive_error)?;
            let nonce = if self.key.is_some() && id.operation == Operation::Write {
                let mut nonce = [0; 24];
                OsRng.fill_bytes(&mut nonce);
                Some(nonce)
            } else {
                None
            };
            let pending = Pending { upload, nonce };
            let marker = serde_json::to_string(&pending).map_err(|_| invalid_data())?;
            self.cache
                .record_pending_commit(cache_id, entry.generation, &marker)?;
            (marker, pending, true)
        };
        if pending.upload.parent() != id.parent()
            || pending.upload.name() != id.name
            || pending.upload.base() != id.base.as_ref()
            || pending.upload.is_tombstone() != (id.operation == Operation::Delete)
        {
            return Err(invalid_data());
        }
        let bytes = self.encoded(&id, &pending, &entry.bytes)?;
        let file = if first {
            self.drive.commit_upload(&pending.upload, &bytes)
        } else {
            self.drive.reconcile_upload(&pending.upload, &bytes)
        }
        .map_err(drive_error)?;
        if file.id() != pending.upload.id()
            || file.is_tombstone() != (id.operation == Operation::Delete)
        {
            return Err(invalid_data());
        }
        self.cache
            .confirm_commit(cache_id, entry.generation, id.revision(), &marker)?;
        for node in self.nodes.values_mut() {
            if let Kind::File { base, dirty_id } = &mut node.kind {
                if dirty_id.as_deref() == Some(cache_id) {
                    *base = Some(file.clone());
                    *dirty_id = None;
                }
            }
        }
        Ok(())
    }

    /// Sync every dirty generation; on any error the remaining data stays dirty.
    pub fn sync_all(&mut self) -> io::Result<()> {
        self.check_root()?;
        let ids: Vec<_> = self
            .cache
            .entries()
            .iter()
            .map(|entry| entry.file_id.clone())
            .collect();
        for id in ids {
            if let Err(err) = self.sync_entry(&id) {
                let category = match err.raw_os_error() {
                    Some(libc::ESTALE) => "remote conflict",
                    Some(libc::EACCES) => "authorization failure",
                    Some(libc::ENOENT) => "remote object missing",
                    _ => "I/O failure or uncertain remote operation",
                };
                return Err(io::Error::new(err.kind(), format!(
                    "dirty cache recovery failed: {category}; preserve the cache and resolve the issue before retrying"
                )));
            }
        }
        Ok(())
    }

    fn sync_inode(&mut self, ino: u64) -> io::Result<()> {
        let id = match &self
            .nodes
            .get(&ino)
            .ok_or_else(|| error(libc::ENOENT))?
            .kind
        {
            Kind::File { dirty_id, .. } => dirty_id.clone(),
            Kind::Directory { .. } => return Err(error(libc::EISDIR)),
        };
        if let Some(id) = id {
            self.sync_entry(&id)?;
        }
        Ok(())
    }

    fn open_handle(&mut self, ino: u64, flags: i32) -> io::Result<u64> {
        if !matches!(
            self.nodes.get(&ino).map(|node| &node.kind),
            Some(Kind::File { .. })
        ) {
            return Err(error(libc::EISDIR));
        }
        if self.key.is_some() {
            self.contents(ino)?;
        }
        let handle = self.next_handle;
        self.next_handle = handle.checked_add(1).ok_or_else(invalid_data)?;
        self.handles.insert(handle, Handle { ino, flags });
        Ok(handle)
    }

    fn handle(&self, ino: u64, fh: u64, write: bool) -> io::Result<i32> {
        let handle = self
            .handles
            .get(&fh)
            .filter(|handle| handle.ino == ino)
            .ok_or_else(|| error(libc::EBADF))?;
        let mode = handle.flags & libc::O_ACCMODE;
        if (write && mode == libc::O_RDONLY) || (!write && mode == libc::O_WRONLY) {
            return Err(error(libc::EBADF));
        }
        Ok(handle.flags)
    }

    fn create_file(&mut self, parent: u64, child: &str) -> io::Result<u64> {
        name(OsStr::new(child))?;
        let (folder, chain) = self.directory(parent)?;
        if self.entry_for_name(&folder, child)?.is_some() {
            return Err(error(libc::EEXIST));
        }
        let mut identity = Identity {
            root: self.root.clone(),
            chain,
            name: child.to_owned(),
            base: None,
            key_hash: self.key_hash,
            operation: Operation::Write,
        };
        self.validate_parent(&identity)?;
        let files = self.drive.list_children(&folder).map_err(drive_error)?;
        if files
            .iter()
            .any(|file| file.name() == child && file.is_folder())
        {
            return Err(error(libc::EEXIST));
        }
        let base = self
            .drive
            .resolve_head(&folder, child)
            .map_err(drive_error)?;
        if base.as_ref().is_some_and(|file| !file.is_tombstone()) {
            return Err(error(libc::EEXIST));
        }
        identity.base = base.clone();
        let id = serde_json::to_string(&identity).map_err(|_| invalid_data())?;
        self.cache.stage(&id, identity.revision(), &[])?;
        self.intern(
            parent,
            child,
            Kind::File {
                base,
                dirty_id: Some(id),
            },
        )
    }

    fn unlink_file(&mut self, parent: u64, child: &str) -> io::Result<()> {
        let ino = self.lookup_node(parent, child)?;
        if self.handles.values().any(|handle| {
            self.nodes
                .get(&handle.ino)
                .is_some_and(|node| node.parent == parent && node.name == child)
        }) {
            return Err(error(libc::EBUSY));
        }
        self.sync_inode(ino)?;
        let base = match &self.nodes.get(&ino).ok_or_else(invalid_data)?.kind {
            Kind::File {
                base: Some(file), ..
            } => file.clone(),
            Kind::Directory { .. } => return Err(error(libc::EISDIR)),
            _ => return Err(invalid_data()),
        };
        let id = self.file_identity(ino, Some(base), Operation::Delete)?;
        self.validate_parent(&id)?;
        let encoded = serde_json::to_string(&id).map_err(|_| invalid_data())?;
        if self.cache_entry(&encoded).is_some() {
            return Err(error(libc::ESTALE));
        }
        self.cache.stage(&encoded, id.revision(), &[])?;
        self.names.remove(&(parent, child.to_owned()));
        self.sync_entry(&encoded)
    }
}

struct SharedMount {
    mount: Arc<std::sync::Mutex<NativeMount>>,
    mountpoint: std::path::PathBuf,
    control: Option<mount_control::ControlServer>,
}

macro_rules! forward {
    ($name:ident($($arg:ident: $ty:ty),* $(,)?)) => {
        fn $name(&mut self, $($arg: $ty),*) {
            match self.mount.lock() {
                Ok(mut mount) => Filesystem::$name(&mut *mount, $($arg),*),
                Err(_) => reply_poisoned!($name, $($arg),*),
            }
        }
    };
}

macro_rules! reply_poisoned {
    ($name:ident, $($args:ident),*) => { reply_poisoned!(@last $($args),*) };
    (@last $last:ident) => { $last.error(libc::EIO) };
    (@last $first:ident, $($rest:ident),+) => { reply_poisoned!(@last $($rest),+) };
}

impl Filesystem for SharedMount {
    fn init(
        &mut self,
        _req: &Request<'_>,
        _config: &mut fuser::KernelConfig,
    ) -> Result<(), libc::c_int> {
        self.control = Some(
            mount_control::ControlServer::start(self.mount.clone(), &self.mountpoint)
                .map_err(|_| libc::EIO)?,
        );
        Ok(())
    }
    forward!(lookup(req: &Request<'_>, parent: u64, child: &OsStr, reply: ReplyEntry));
    forward!(getattr(req: &Request<'_>, ino: u64, fh: Option<u64>, reply: ReplyAttr));
    forward!(readdir(req: &Request<'_>, ino: u64, fh: u64, offset: i64, reply: ReplyDirectory));
    forward!(open(req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen));
    forward!(
        create(
            req: &Request<'_>,
            parent: u64,
            child: &OsStr,
            mode: u32,
            umask: u32,
            flags: i32,
            reply: ReplyCreate,
        )
    );
    forward!(
        read(
            req: &Request<'_>,
            ino: u64,
            fh: u64,
            offset: i64,
            size: u32,
            flags: i32,
            owner: Option<u64>,
            reply: ReplyData,
        )
    );
    forward!(
        write(
            req: &Request<'_>,
            ino: u64,
            fh: u64,
            offset: i64,
            data: &[u8],
            write_flags: u32,
            flags: i32,
            owner: Option<u64>,
            reply: ReplyWrite,
        )
    );
    forward!(
        setattr(
            req: &Request<'_>,
            ino: u64,
            mode: Option<u32>,
            uid: Option<u32>,
            gid: Option<u32>,
            size: Option<u64>,
            atime: Option<TimeOrNow>,
            mtime: Option<TimeOrNow>,
            ctime: Option<SystemTime>,
            fh: Option<u64>,
            crtime: Option<SystemTime>,
            chgtime: Option<SystemTime>,
            bkuptime: Option<SystemTime>,
            flags: Option<u32>,
            reply: ReplyAttr,
        )
    );
    forward!(flush(req: &Request<'_>, ino: u64, fh: u64, owner: u64, reply: ReplyEmpty));
    forward!(fsync(req: &Request<'_>, ino: u64, fh: u64, datasync: bool, reply: ReplyEmpty));
    forward!(
        release(
            req: &Request<'_>,
            ino: u64,
            fh: u64,
            flags: i32,
            owner: Option<u64>,
            flush: bool,
            reply: ReplyEmpty,
        )
    );
    forward!(
        mkdir(
            req: &Request<'_>,
            parent: u64,
            child: &OsStr,
            mode: u32,
            umask: u32,
            reply: ReplyEntry,
        )
    );
    forward!(unlink(req: &Request<'_>, parent: u64, child: &OsStr, reply: ReplyEmpty));
    forward!(
        rename(
            req: &Request<'_>,
            parent: u64,
            name: &OsStr,
            newparent: u64,
            newname: &OsStr,
            flags: u32,
            reply: ReplyEmpty,
        )
    );
    forward!(rmdir(req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty));
}

impl Filesystem for NativeMount {
    fn lookup(&mut self, _req: &Request<'_>, parent: u64, child: &OsStr, reply: ReplyEntry) {
        let result = name(child)
            .and_then(|child| self.lookup_node(parent, child))
            .and_then(|ino| self.attr(ino));
        match result {
            Ok(attr) => reply.entry(&TTL, &attr, 0),
            Err(err) => reply.error(errno(&err)),
        }
    }
    fn getattr(&mut self, _req: &Request<'_>, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
        match self.attr(ino) {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(err) => reply.error(errno(&err)),
        }
    }
    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        let result = (|| {
            let offset = usize::try_from(offset).map_err(|_| error(libc::EINVAL))?;
            let parent = self
                .nodes
                .get(&ino)
                .ok_or_else(|| error(libc::ENOENT))?
                .parent;
            let mut entries = vec![
                (ino, FileType::Directory, ".".to_owned()),
                (parent, FileType::Directory, "..".to_owned()),
            ];
            entries.extend(self.list(ino)?);
            for (index, (child, kind, child_name)) in entries.into_iter().enumerate().skip(offset) {
                if reply.add(child, (index + 1) as i64, kind, child_name) {
                    break;
                }
            }
            Ok(())
        })();
        match result {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(errno(&err)),
        }
    }
    fn open(&mut self, _req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        match self.open_handle(ino, flags) {
            Ok(handle) => reply.opened(handle, fuser::consts::FOPEN_DIRECT_IO),
            Err(err) => reply.error(errno(&err)),
        }
    }
    fn create(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        child: &OsStr,
        _mode: u32,
        _umask: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        let result = name(child)
            .and_then(|child| self.create_file(parent, child))
            .and_then(|ino| {
                let attr = self.attr(ino)?;
                let handle = self.open_handle(ino, flags)?;
                Ok((attr, handle))
            });
        match result {
            Ok((attr, handle)) => {
                reply.created(&TTL, &attr, 0, handle, fuser::consts::FOPEN_DIRECT_IO)
            }
            Err(err) => reply.error(errno(&err)),
        }
    }
    fn read(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _owner: Option<u64>,
        reply: ReplyData,
    ) {
        let result = (|| {
            self.handle(ino, fh, false)?;
            let offset = u64::try_from(offset).map_err(|_| error(libc::EINVAL))?;
            let node = self.nodes.get(&ino).ok_or_else(|| error(libc::ENOENT))?;
            if self.key.is_none() {
                if let Kind::File {
                    base: Some(file),
                    dirty_id: None,
                } = &node.kind
                {
                    self.check_root()?;
                    return self
                        .drive
                        .read_range(file, offset, size as usize)
                        .map_err(drive_error);
                }
            }
            let bytes = self.contents(ino)?;
            let start = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(bytes.len());
            let end = start.saturating_add(size as usize).min(bytes.len());
            Ok(bytes[start..end].to_vec())
        })();
        match result {
            Ok(bytes) => reply.data(&bytes),
            Err(err) => reply.error(errno(&err)),
        }
    }
    fn write(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        let result = (|| {
            let flags = self.handle(ino, fh, true)?;
            let mut bytes = self.contents(ino)?;
            let offset = if flags & libc::O_APPEND != 0 {
                bytes.len() as u64
            } else {
                u64::try_from(offset).map_err(|_| error(libc::EINVAL))?
            };
            write_at(&mut bytes, offset, data, self.capacity)?;
            self.stage(ino, &bytes)?;
            if flags & libc::O_SYNC == libc::O_SYNC || flags & libc::O_DSYNC != 0 {
                self.sync_inode(ino)?;
            }
            Ok(data.len() as u32)
        })();
        match result {
            Ok(written) => reply.written(written),
            Err(err) => reply.error(errno(&err)),
        }
    }
    fn setattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        ctime: Option<SystemTime>,
        fh: Option<u64>,
        crtime: Option<SystemTime>,
        chgtime: Option<SystemTime>,
        bkuptime: Option<SystemTime>,
        flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        let result = (|| {
            if mode.is_some()
                || uid.is_some()
                || gid.is_some()
                || atime.is_some()
                || mtime.is_some()
                || ctime.is_some()
                || crtime.is_some()
                || chgtime.is_some()
                || bkuptime.is_some()
                || flags.is_some()
            {
                return Err(error(libc::EOPNOTSUPP));
            }
            if let Some(size) = size {
                if let Some(fh) = fh {
                    self.handle(ino, fh, true)?;
                }
                if size > self.capacity {
                    return Err(error(libc::ENOSPC));
                }
                let mut bytes = self.contents(ino)?;
                bytes.resize(usize::try_from(size).map_err(|_| error(libc::EFBIG))?, 0);
                self.stage(ino, &bytes)?;
            }
            self.attr(ino)
        })();
        match result {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(err) => reply.error(errno(&err)),
        }
    }
    fn flush(&mut self, _req: &Request<'_>, ino: u64, fh: u64, _owner: u64, reply: ReplyEmpty) {
        let result = if self
            .handles
            .get(&fh)
            .is_some_and(|handle| handle.ino == ino)
        {
            self.sync_inode(ino)
        } else {
            Err(error(libc::EBADF))
        };
        match result {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(errno(&err)),
        }
    }
    fn fsync(&mut self, _req: &Request<'_>, ino: u64, fh: u64, _datasync: bool, reply: ReplyEmpty) {
        let result = if self
            .handles
            .get(&fh)
            .is_some_and(|handle| handle.ino == ino)
        {
            self.sync_inode(ino)
        } else {
            Err(error(libc::EBADF))
        };
        match result {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(errno(&err)),
        }
    }
    fn release(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        fh: u64,
        _flags: i32,
        _owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        if self
            .handles
            .get(&fh)
            .is_some_and(|handle| handle.ino == ino)
        {
            self.handles.remove(&fh);
            reply.ok();
        } else {
            reply.error(libc::EBADF);
        }
    }
    fn mkdir(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        child: &OsStr,
        _mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        let result = (|| {
            let child = name(child)?;
            let (folder, mut chain) = self.directory(parent)?;
            if self.entry_for_name(&folder, child)?.is_some() {
                return Err(error(libc::EEXIST));
            }
            let identity = Identity {
                root: self.root.clone(),
                chain: chain.clone(),
                name: child.to_owned(),
                base: None,
                key_hash: self.key_hash,
                operation: Operation::Directory,
            };
            self.validate_parent(&identity)?;
            let id = serde_json::to_string(&identity).map_err(|_| invalid_data())?;
            self.cache.stage(&id, None, &[])?;
            self.sync_entry(&id)?;
            self.check_root()?;
            let files = self.drive.list_children(&folder).map_err(drive_error)?;
            let mut matches = files.iter().filter(|file| file.name() == child);
            let created = matches
                .next()
                .ok_or_else(invalid_data)?
                .as_folder()
                .map_err(drive_error)?;
            if matches.next().is_some() {
                return Err(error(libc::ESTALE));
            }
            chain.push(FolderLink {
                name: child.to_owned(),
                folder: created.clone(),
            });
            let ino = self.intern(
                parent,
                child,
                Kind::Directory {
                    folder: created,
                    chain,
                },
            )?;
            self.attr(ino)
        })();
        match result {
            Ok(attr) => reply.entry(&TTL, &attr, 0),
            Err(err) => reply.error(errno(&err)),
        }
    }
    fn unlink(&mut self, _req: &Request<'_>, parent: u64, child: &OsStr, reply: ReplyEmpty) {
        match name(child).and_then(|child| self.unlink_file(parent, child)) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(errno(&err)),
        }
    }
    fn rename(
        &mut self,
        _req: &Request<'_>,
        _parent: u64,
        _name: &OsStr,
        _newparent: u64,
        _newname: &OsStr,
        _flags: u32,
        reply: ReplyEmpty,
    ) {
        reply.error(libc::EOPNOTSUPP);
    }
    fn rmdir(&mut self, _req: &Request<'_>, _parent: u64, _name: &OsStr, reply: ReplyEmpty) {
        reply.error(libc::EOPNOTSUPP);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use tempfile::TempDir;

    fn folder(id: &str) -> DriveFolder {
        serde_json::from_value(serde_json::json!({"id": id})).unwrap()
    }

    fn mount_at(path: &Path, url: &str, root: &str, key: Option<[u8; 32]>) -> NativeMount {
        let drive = DriveClient::with_base_url(url, || Ok("test-token".into())).unwrap();
        let cache = DirtyCache::open(path, 4096).unwrap();
        NativeMount::new(drive, folder(root), cache, 4096, key, Arc::new(|| Ok(()))).unwrap()
    }

    fn dirty_file(mount: &mut NativeMount, contents: &[u8]) -> u64 {
        let ino = mount
            .intern(
                1,
                "file",
                Kind::File {
                    base: None,
                    dirty_id: None,
                },
            )
            .unwrap();
        mount.stage(ino, contents).unwrap();
        ino
    }

    #[test]
    #[ignore = "requires /dev/fuse and fusermount3"]
    fn fuse_mount_writes_syncs_and_reads_synthetic_drive() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        let dir = TempDir::new().unwrap();
        let mountpoint = dir.path().join("mount");
        let cache = dir.path().join("cache");
        std::fs::create_dir(&mountpoint).unwrap();
        eprintln!("FUSE smoke resources: {}", dir.path().display());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = stop.clone();
        let (uploaded_tx, uploaded_rx) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            let mut uploaded = None::<Vec<u8>>;
            while !server_stop.load(Ordering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(err) => panic!("Drive listener: {err}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut request = Vec::new();
                let mut chunk = [0; 4096];
                let end = loop {
                    let n = stream.read(&mut chunk).unwrap();
                    assert_ne!(n, 0);
                    request.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers = String::from_utf8(request[..end].to_vec()).unwrap();
                let line = headers.lines().next().unwrap();
                let length = headers
                    .lines()
                    .find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                while request.len() - end < length {
                    let n = stream.read(&mut chunk).unwrap();
                    assert_ne!(n, 0);
                    request.extend_from_slice(&chunk[..n]);
                }
                let metadata = r#"{"id":"reserved","name":"file","mimeType":"application/octet-stream","parents":["rootid"],"version":"1","size":"6","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
                let (status, extra, body) = if line.starts_with("GET /drive/v3/files/generateIds?")
                {
                    ("200 OK", "", r#"{"ids":["reserved"]}"#.to_owned())
                } else if line.starts_with("POST /upload/drive/v3/files?") {
                    ("200 OK", "Location: /session\r\n", String::new())
                } else if line.starts_with("PUT /session ") {
                    let bytes = request[end..end + length].to_vec();
                    uploaded_tx.send(bytes.clone()).unwrap();
                    uploaded = Some(bytes);
                    ("200 OK", "", String::new())
                } else if line.starts_with("GET /drive/v3/files/reserved?")
                    && line.contains("alt=media")
                {
                    (
                        "206 Partial Content",
                        "Content-Range: bytes 0-5/6\r\n",
                        String::from_utf8(uploaded.clone().unwrap()).unwrap(),
                    )
                } else if line.starts_with("GET /drive/v3/files/reserved?") {
                    ("200 OK", "", metadata.to_owned())
                } else if line.starts_with("GET /drive/v3/files?") {
                    (
                        "200 OK",
                        "",
                        if uploaded.is_some() {
                            format!(r#"{{"files":[{metadata}]}}"#)
                        } else {
                            r#"{"files":[]}"#.to_owned()
                        },
                    )
                } else {
                    panic!("unexpected synthetic Drive request: {line}");
                };
                write!(stream, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}", body.len()).unwrap();
            }
        });
        let mut failure: Option<Box<dyn std::any::Any + Send>> = None;
        for round in 0..2 {
            // FUSE unmount removes the control endpoint immediately, but its
            // worker can still hold the cache lock while it exits.
            let deadline = Instant::now() + Duration::from_secs(5);
            let cache_handle = loop {
                match DirtyCache::open(&cache, 4096) {
                    Ok(handle) => break handle,
                    Err(err)
                        if err.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(err) => panic!("could not acquire smoke cache: {err}"),
                }
            };
            let drive = DriveClient::with_base_url(&url, || Ok("test-token".into())).unwrap();
            let mount = NativeMount::new(
                drive,
                folder("rootid"),
                cache_handle,
                4096,
                None,
                Arc::new(|| Ok(())),
            )
            .unwrap();
            let target = mountpoint.clone();
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let mount_thread = thread::spawn(move || {
                let _ = done_tx.send(mount.mount(target));
            });
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut mounted = false;
            let mut exited = false;
            let ready = loop {
                let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
                mounted |= mounts
                    .lines()
                    .any(|line| line.split_whitespace().nth(4) == mountpoint.to_str());
                if mounted && sync_mount(&cache, &mountpoint).is_ok() {
                    break true;
                }
                if let Ok(result) = done_rx.try_recv() {
                    eprintln!("mount exited before readiness: {result:?}");
                    exited = true;
                    break false;
                }
                if Instant::now() >= deadline {
                    eprintln!("mount readiness timed out");
                    break false;
                }
                thread::sleep(Duration::from_millis(10));
            };
            let result = if ready {
                std::panic::catch_unwind(|| {
                    if round == 0 {
                        let mut file = std::fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(mountpoint.join("file"))
                            .unwrap();
                        file.write_all(b"abcdef").unwrap();
                        sync_mount(&cache, &mountpoint).unwrap();
                        assert_eq!(
                            uploaded_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
                            b"abcdef"
                        );
                        drop(file);
                    } else {
                        assert_eq!(std::fs::read(mountpoint.join("file")).unwrap(), b"abcdef");
                    }
                })
            } else {
                Err(Box::new("mount did not become ready") as Box<dyn std::any::Any + Send>)
            };
            if mounted {
                let unmounted = std::process::Command::new("fusermount3")
                    .arg("-u")
                    .arg(&mountpoint)
                    .status()
                    .is_ok_and(|status| status.success());
                if !unmounted {
                    let path = dir.keep();
                    panic!(
                        "normal unmount failed; resources preserved at {}",
                        path.display()
                    );
                }
            }
            if !exited {
                match done_rx.recv_timeout(Duration::from_secs(5)) {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        if failure.is_none() {
                            failure = Some(Box::new(err));
                        }
                    }
                    Err(_) => {
                        let path = dir.keep();
                        panic!(
                            "mount did not exit; resources preserved at {}",
                            path.display()
                        );
                    }
                }
            }
            mount_thread.join().unwrap();
            if let Err(err) = result {
                failure = Some(err);
            }
            if failure.is_some() {
                break;
            }
        }
        stop.store(true, Ordering::SeqCst);
        server.join().unwrap();
        if let Some(err) = failure {
            std::panic::resume_unwind(err);
        }
    }

    #[test]
    fn control_barrier_checks_root_and_preserves_dirty_data_on_failure() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cache");
        let drive =
            DriveClient::with_base_url("http://127.0.0.1:1", || Ok("test-token".into())).unwrap();
        let cache = DirtyCache::open(&path, 4096).unwrap();
        let mut mount = NativeMount::new(
            drive,
            folder("rootid"),
            cache,
            4096,
            None,
            Arc::new(|| anyhow::bail!("root moved")),
        )
        .unwrap();
        dirty_file(&mut mount, b"valuable");
        let mount = Arc::new(std::sync::Mutex::new(mount));
        let control = mount_control::ControlServer::start(mount.clone(), dir.path()).unwrap();
        assert!(sync_mount(&path, dir.path()).is_err());
        assert_eq!(mount.lock().unwrap().cache.entries()[0].bytes, b"valuable");
        drop(control);
    }

    #[test]
    fn control_barrier_waits_for_mount_mutations_and_fails_without_owner() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cache");
        let mount = Arc::new(std::sync::Mutex::new(mount_at(
            &path,
            "http://127.0.0.1:1",
            "rootid",
            None,
        )));
        let control = mount_control::ControlServer::start(mount.clone(), dir.path()).unwrap();
        let other = dir.path().join("other");
        std::fs::create_dir(&other).unwrap();
        assert!(sync_mount(&path, &other).is_err());
        let locked = mount.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let target = path.clone();
        let mountpoint = dir.path().to_owned();
        let client = thread::spawn(move || {
            tx.send(sync_mount(target, mountpoint)).unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
        drop(locked);
        assert!(rx.recv_timeout(Duration::from_secs(3)).unwrap().is_ok());
        client.join().unwrap();
        drop(control);
        drop(mount);
        assert!(sync_mount(&path, dir.path()).is_err());
    }
    #[test]
    fn control_barrier_publishes_dirty_generation() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cache");
        let empty = r#"{"files":[]}"#;
        let file = r#"{"id":"reserved","name":"file","mimeType":"application/octet-stream","parents":["rootid"],"version":"1","size":"0","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
        let listing = r#"{"files":[{"id":"reserved","name":"file","mimeType":"application/octet-stream","parents":["rootid"],"version":"1","size":"0","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}]}"#;
        let (url, drive_server) = server(vec![
            ("GET", "/drive/v3/files?", Some(empty)),
            (
                "GET",
                "/drive/v3/files/generateIds?",
                Some(r#"{"ids":["reserved"]}"#),
            ),
            ("GET", "/drive/v3/files?", Some(empty)),
            ("POST", "/drive/v3/files?", Some(file)),
            ("GET", "/drive/v3/files/reserved?", Some(file)),
            ("GET", "/drive/v3/files/reserved?", Some(file)),
            ("GET", "/drive/v3/files?", Some(listing)),
        ]);
        let mut mount = mount_at(&path, &url, "rootid", None);
        dirty_file(&mut mount, b"");
        let mount = Arc::new(std::sync::Mutex::new(mount));
        let control = mount_control::ControlServer::start(mount.clone(), dir.path()).unwrap();
        sync_mount(&path, dir.path()).unwrap();
        assert!(mount.lock().unwrap().cache.entries().is_empty());
        drop(control);
        drive_server.join().unwrap();
    }

    // A tiny scripted loopback Drive transport: actual client parsing and
    // persistence remain in use; no credentials or remote service are used.
    fn server(
        steps: Vec<(&'static str, &'static str, Option<&'static str>)>,
    ) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let handle = thread::spawn(move || {
            for (method, path, body) in steps {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut request = Vec::new();
                let mut chunk = [0; 1024];
                let header_end = loop {
                    let count = stream.read(&mut chunk).unwrap();
                    assert_ne!(count, 0);
                    request.extend_from_slice(&chunk[..count]);
                    if let Some(end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                        break end + 4;
                    }
                };
                let headers = String::from_utf8(request[..header_end].to_vec()).unwrap();
                assert!(
                    headers.starts_with(&format!("{method} {path}")),
                    "unexpected request: {headers}"
                );
                let length = headers
                    .lines()
                    .find_map(|line| {
                        let (header, value) = line.split_once(':')?;
                        header
                            .eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                while request.len() - header_end < length {
                    let count = stream.read(&mut chunk).unwrap();
                    assert_ne!(count, 0);
                    request.extend_from_slice(&chunk[..count]);
                }
                if let Some(body) = body {
                    let status = if body == "NOT_FOUND" {
                        "404 Not Found"
                    } else {
                        "200 OK"
                    };
                    let body = if body == "NOT_FOUND" { "{}" } else { body };
                    write!(stream, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
                }
            }
        });
        (address, handle)
    }

    #[test]
    fn moved_root_blocks_publication_and_recovery_preserves_dirty_bytes() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cache");
        let moved = Arc::new(AtomicBool::new(false));
        let guard: Arc<dyn Fn() -> anyhow::Result<()> + Send + Sync> = {
            let moved = moved.clone();
            Arc::new(move || {
                anyhow::ensure!(!moved.load(Ordering::SeqCst), "root moved");
                Ok(())
            })
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut request = [0; 1024];
            let count = stream.read(&mut request).unwrap();
            if &request[..count] != b"stop" {
                write!(stream, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                return false;
            }
            true
        });
        let drive =
            DriveClient::with_base_url(&format!("http://{address}"), || Ok("test-token".into()))
                .unwrap();
        let cache = DirtyCache::open(&path, 4096).unwrap();
        let mut mount = NativeMount::new(
            drive.clone(),
            folder("rootid"),
            cache,
            4096,
            None,
            guard.clone(),
        )
        .unwrap();
        let ino = dirty_file(&mut mount, b"valuable");
        moved.store(true, Ordering::SeqCst);
        assert_eq!(
            mount.sync_inode(ino).unwrap_err().raw_os_error(),
            Some(libc::EIO)
        );
        assert_eq!(
            mount.create_file(1, "other").unwrap_err().raw_os_error(),
            Some(libc::EIO)
        );
        assert_eq!(mount.cache.entries()[0].bytes, b"valuable");
        assert!(mount.cache.entries()[0].pending_commit_id.is_none());
        drop(mount);
        let cache = DirtyCache::open(&path, 4096).unwrap();
        let mut recovered =
            NativeMount::new(drive, folder("rootid"), cache, 4096, None, guard).unwrap();
        assert!(recovered.sync_all().is_err());
        drop(recovered);
        let mut stop = std::net::TcpStream::connect(address).unwrap();
        stop.write_all(b"stop").unwrap();
        assert!(
            server.join().unwrap(),
            "Drive was contacted after root moved"
        );
        assert_eq!(
            DirtyCache::open(&path, 4096).unwrap().entries()[0].bytes,
            b"valuable"
        );
    }

    #[test]
    fn startup_refuses_unrecoverable_dirty_data_and_preserves_it() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cache");
        let mountpoint = dir.path().join("mount");
        std::fs::create_dir(&mountpoint).unwrap();
        let mut mount = mount_at(&path, "http://127.0.0.1:1", "rootid", None);
        dirty_file(&mut mount, b"valuable");
        let err = mount.mount(&mountpoint).unwrap_err();
        assert!(err.to_string().contains("dirty cache recovery failed"));
        assert!(!err.to_string().contains("file"));
        let cache = DirtyCache::open(&path, 4096).unwrap();
        assert_eq!(cache.entries()[0].bytes, b"valuable");
    }

    #[test]
    fn recovery_publishes_uncommitted_data_and_clears_only_verified_entry() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cache");
        let empty = r#"{"files":[]}"#;
        let file = r#"{"id":"reserved","name":"file","mimeType":"application/octet-stream","parents":["rootid"],"version":"1","size":"0","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
        let (url, server) = server(vec![
            ("GET", "/drive/v3/files?", Some(empty)),
            (
                "GET",
                "/drive/v3/files/generateIds?",
                Some(r#"{"ids":["reserved"]}"#),
            ),
            ("GET", "/drive/v3/files?", Some(empty)),
            ("POST", "/drive/v3/files?", Some(file)),
            ("GET", "/drive/v3/files/reserved?", Some(file)),
            ("GET", "/drive/v3/files/reserved?", Some(file)),
            (
                "GET",
                "/drive/v3/files?",
                Some(
                    r#"{"files":[{"id":"reserved","name":"file","mimeType":"application/octet-stream","parents":["rootid"],"version":"1","size":"0","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}]}"#,
                ),
            ),
        ]);
        let mut mount = mount_at(&path, &url, "rootid", None);
        dirty_file(&mut mount, b"");
        drop(mount);
        let mut recovered = mount_at(&path, &url, "rootid", None);
        recovered.sync_all().unwrap();
        drop(recovered);
        assert!(DirtyCache::open(&path, 4096).unwrap().entries().is_empty());
        server.join().unwrap();
    }

    #[test]
    fn recovery_reconciles_committed_upload_without_recreating_it() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cache");
        let empty = r#"{"files":[]}"#;
        let file = r#"{"id":"reserved","name":"file","mimeType":"application/octet-stream","parents":["rootid"],"version":"1","size":"0","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
        let (url, server) = server(vec![
            ("GET", "/drive/v3/files?", Some(empty)),
            (
                "GET",
                "/drive/v3/files/generateIds?",
                Some(r#"{"ids":["reserved"]}"#),
            ),
            ("GET", "/drive/v3/files/reserved?", Some(file)),
            ("GET", "/drive/v3/files/reserved?", Some(file)),
            (
                "GET",
                "/drive/v3/files?",
                Some(
                    r#"{"files":[{"id":"reserved","name":"file","mimeType":"application/octet-stream","parents":["rootid"],"version":"1","size":"0","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}]}"#,
                ),
            ),
        ]);
        let mut mount = mount_at(&path, &url, "rootid", None);
        dirty_file(&mut mount, b"");
        let entry = mount.cache.entries()[0].clone();
        let identity = mount.identity(&entry).unwrap();
        let upload = mount
            .drive
            .prepare_upload(identity.parent(), &identity.name, None)
            .unwrap();
        let marker = serde_json::to_string(&Pending {
            upload,
            nonce: None,
        })
        .unwrap();
        mount
            .cache
            .record_pending_commit(&entry.file_id, entry.generation, &marker)
            .unwrap();
        drop(mount);
        let mut recovered = mount_at(&path, &url, "rootid", None);
        recovered.sync_all().unwrap();
        drop(recovered);
        assert!(DirtyCache::open(&path, 4096).unwrap().entries().is_empty());
        server.join().unwrap();
    }

    #[test]
    fn acknowledged_dirty_file_survives_restart_and_rejects_wrong_key_or_root() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cache");
        let mut mount = mount_at(&path, "http://127.0.0.1:1", "rootid", Some([4; 32]));
        let ino = dirty_file(&mut mount, b"recover me");
        assert_eq!(mount.contents(ino).unwrap(), b"recover me");
        drop(mount);
        let drive =
            DriveClient::with_base_url("http://127.0.0.1:1", || Ok("test-token".into())).unwrap();
        let cache = DirtyCache::open(&path, 4096).unwrap();
        assert!(NativeMount::new(
            drive.clone(),
            folder("rootid"),
            cache,
            4096,
            Some([5; 32]),
            Arc::new(|| Ok(()))
        )
        .is_err());
        let cache = DirtyCache::open(&path, 4096).unwrap();
        assert!(NativeMount::new(
            drive,
            folder("otherroot"),
            cache,
            4096,
            Some([4; 32]),
            Arc::new(|| Ok(()))
        )
        .is_err());
        let mut recovered = mount_at(&path, "http://127.0.0.1:1", "rootid", Some([4; 32]));
        let ino = recovered.lookup_node(1, "file").unwrap();
        assert_eq!(recovered.contents(ino).unwrap(), b"recover me");
    }

    #[test]
    fn empty_cache_cannot_be_rebound_to_another_root_or_key() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cache");
        drop(mount_at(
            &path,
            "http://127.0.0.1:1",
            "rootid",
            Some([4; 32]),
        ));
        let drive =
            DriveClient::with_base_url("http://127.0.0.1:1", || Ok("test-token".into())).unwrap();
        let cache = DirtyCache::open(&path, 4096).unwrap();
        assert!(NativeMount::new(
            drive.clone(),
            folder("rootid"),
            cache,
            4096,
            Some([5; 32]),
            Arc::new(|| Ok(()))
        )
        .is_err());
        let cache = DirtyCache::open(&path, 4096).unwrap();
        assert!(NativeMount::new(
            drive,
            folder("otherroot"),
            cache,
            4096,
            Some([4; 32]),
            Arc::new(|| Ok(()))
        )
        .is_err());
    }
    #[test]

    fn conflicting_remote_head_preserves_staged_bytes() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cache");
        let listing = r#"{"files":[{"id":"remote","name":"file","mimeType":"application/octet-stream","parents":["rootid"],"version":"1","size":"0","trashed":false}]}"#;
        let (url, server) = server(vec![("GET", "/drive/v3/files?", Some(listing))]);
        let mut mount = mount_at(&path, &url, "rootid", None);
        let ino = dirty_file(&mut mount, b"local");
        assert_eq!(
            mount.sync_inode(ino).unwrap_err().raw_os_error(),
            Some(libc::ESTALE)
        );
        assert_eq!(mount.contents(ino).unwrap(), b"local");
        drop(mount);
        server.join().unwrap();
        let recovered = DirtyCache::open(&path, 4096).unwrap();
        assert_eq!(recovered.entries()[0].bytes, b"local");
    }

    #[test]
    fn ambiguous_upload_reconciles_same_identity_without_resending() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cache");
        let empty = r#"{"files":[]}"#;
        let (url, server) = server(vec![
            ("GET", "/drive/v3/files?", Some(empty)),
            (
                "GET",
                "/drive/v3/files/generateIds?",
                Some(r#"{"ids":["reserved"]}"#),
            ),
            ("GET", "/drive/v3/files?", Some(empty)),
            ("POST", "/upload/drive/v3/files?", None),
            ("GET", "/drive/v3/files/reserved?", Some("NOT_FOUND")),
        ]);
        let mut mount = mount_at(&path, &url, "rootid", Some([8; 32]));
        let ino = dirty_file(&mut mount, b"important");
        assert!(mount.sync_inode(ino).is_err());
        let original_marker = mount.cache.entries()[0].pending_commit_id.clone().unwrap();
        drop(mount);
        let mut recovered = mount_at(&path, &url, "rootid", Some([8; 32]));
        assert!(recovered.sync_all().is_err());
        assert_eq!(
            recovered.cache.entries()[0].pending_commit_id.as_deref(),
            Some(original_marker.as_str())
        );
        assert_eq!(recovered.cache.entries()[0].bytes, b"important");
        server.join().unwrap();
    }

    #[test]
    fn ambiguous_folder_creation_blocks_replacement_after_restart() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cache");
        let empty = r#"{"files":[]}"#;
        let (url, server) = server(vec![
            ("GET", "/drive/v3/files?", Some(empty)),
            (
                "GET",
                "/drive/v3/files/generateIds?",
                Some(r#"{"ids":["folderid"]}"#),
            ),
            ("GET", "/drive/v3/files?", Some(empty)),
            ("POST", "/drive/v3/files?", None),
            ("GET", "/drive/v3/files/folderid?", Some("NOT_FOUND")),
        ]);
        let mut mount = mount_at(&path, &url, "rootid", None);
        let id = Identity {
            root: folder("rootid"),
            chain: Vec::new(),
            name: "dir".into(),
            base: None,
            key_hash: None,
            operation: Operation::Directory,
        };
        let encoded = serde_json::to_string(&id).unwrap();
        mount.cache.stage(&encoded, None, &[]).unwrap();
        assert!(mount.sync_entry(&encoded).is_err());
        let marker = mount.cache.entries()[0].pending_commit_id.clone().unwrap();
        drop(mount);
        let mut recovered = mount_at(&path, &url, "rootid", None);
        assert!(recovered.sync_all().is_err());
        assert_eq!(
            recovered.cache.entries()[0].pending_commit_id.as_deref(),
            Some(marker.as_str())
        );
        assert_eq!(
            recovered.lookup_node(1, "dir").unwrap_err().raw_os_error(),
            Some(libc::EIO)
        );
        server.join().unwrap();
    }

    #[test]
    fn stale_open_inode_cannot_replace_another_dirty_generation() {
        let dir = TempDir::new().unwrap();
        let mut mount = mount_at(
            &dir.path().join("cache"),
            "http://127.0.0.1:1",
            "rootid",
            None,
        );
        let old = mount
            .intern(
                1,
                "file",
                Kind::File {
                    base: None,
                    dirty_id: None,
                },
            )
            .unwrap();
        let id = mount.file_identity(old, None, Operation::Write).unwrap();
        let encoded = serde_json::to_string(&id).unwrap();
        mount.cache.stage(&encoded, None, b"first writer").unwrap();
        assert_eq!(
            mount
                .stage(old, b"second writer")
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ESTALE)
        );
        assert_eq!(mount.cache.entries()[0].bytes, b"first writer");
    }

    #[test]
    fn encrypted_content_rejects_wrong_key_and_tampering() {
        let key = [1u8; 32];
        let wrong_key = [2u8; 32];
        let nonce = [3u8; 24];
        let aad = b"root/folder\0file";
        let mut encoded = encrypt_content(&key, &nonce, aad, b"valuable data").unwrap();
        assert_eq!(
            decrypt_content(&key, aad, &encoded).unwrap(),
            b"valuable data"
        );
        assert!(decrypt_content(&wrong_key, aad, &encoded).is_err());
        assert!(decrypt_content(&key, b"other-file", &encoded).is_err());
        let last = encoded.len() - 1;
        encoded[last] ^= 1;
        assert!(decrypt_content(&key, aad, &encoded).is_err());
    }

    #[test]
    fn writes_preserve_existing_bytes_and_fill_holes() {
        let mut data = b"abcd".to_vec();
        write_at(&mut data, 1, b"XY", 16).unwrap();
        assert_eq!(data, b"aXYd");
        write_at(&mut data, 6, b"z", 16).unwrap();
        assert_eq!(data, b"aXYd\0\0z");
    }

    #[test]
    fn out_of_capacity_write_does_not_modify_data() {
        let mut data = b"safe".to_vec();
        assert!(write_at(&mut data, 10, b"x", 10).is_err());
        assert_eq!(data, b"safe");
        assert!(write_at(&mut data, u64::MAX, b"xx", 100).is_err());
        assert_eq!(data, b"safe");
    }
}
