//! Private, bounded working-tree packs. Published archives contain only tar data.

use anyhow::{bail, ensure, Context, Result};
use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use std::ffi::OsStr;
use std::fs::{File, Permissions};
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

mod restore;
mod source;
#[cfg(test)]
mod tests;

pub use restore::extract;

#[derive(Debug)]
pub struct Input {
    pub root: PathBuf,
    pub label: String,
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug)]
pub enum Kind {
    Directory,
    Code { untracked: bool },
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub files: u64,
    pub bytes: u64,
    pub skipped: u64,
}

const MAX_BYTES: u64 = 48 * 1024 * 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_ENTRIES: u64 = 200_000;
const MAX_PATH: usize = 4095;
const MAX_DEPTH: usize = 64;
const WINDOW_LOG: u32 = 26;
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

pub fn preview(inputs: &[Input]) -> Result<Summary> {
    source::collect::<io::Sink>(inputs, None, None)
}

pub fn create(inputs: &[Input], archive: &Path) -> Result<Summary> {
    let (parent, name) = private_parent(archive)?;
    require_absent(&parent, name)?;
    let pinned_parent = fd_path(&parent);
    let parent_path = pinned_parent.canonicalize()?;
    let mut staged = tempfile::Builder::new()
        .prefix(".cairndrive-pack-")
        .permissions(Permissions::from_mode(0o600))
        .tempfile_in(&pinned_parent)?;
    let mut encoder = zstd::stream::write::Encoder::new(staged.as_file_mut(), 3)?;
    encoder.include_checksum(true)?;
    let mut tar = tar::Builder::new(encoder);
    let summary = source::collect(inputs, Some(&mut tar), Some(&parent_path))?;
    let file = tar.into_inner()?.finish()?;
    ensure!(
        file.metadata()?.len() <= MAX_ARCHIVE_BYTES,
        "compressed pack size limit exceeded"
    );
    file.sync_all()?;
    staged.persist_noclobber(pinned_parent.join(name))?;
    rfs::fsync(&parent).context("pack archive published but parent sync failed")?;
    Ok(summary)
}

fn fd_path(fd: impl AsFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd()))
}

fn open_directory(path: &Path) -> Result<OwnedFd> {
    ensure!(!path.as_os_str().is_empty(), "empty directory path");
    let path_base = if path.is_absolute() { "/" } else { "." };
    let base = rfs::open(path_base, DIRECTORY, Mode::empty())?;
    ensure!(
        path.components()
            .all(|part| !matches!(part, Component::ParentDir)),
        "directory path contains parent traversal"
    );
    let relative = if path.is_absolute() {
        path.strip_prefix("/")?
    } else {
        path
    };
    if relative.as_os_str().is_empty() {
        return Ok(base);
    }
    Ok(rfs::openat2(
        &base,
        relative,
        DIRECTORY,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    )?)
}

fn open_child(parent: impl AsFd, relative: &Path, flags: OFlags) -> rustix::io::Result<OwnedFd> {
    rfs::openat2(
        parent,
        relative,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
    )
}

fn open_regular(parent: impl AsFd, name: &OsStr) -> Result<File> {
    let fd = open_child(parent, Path::new(name), OFlags::PATH)?;
    ensure!(
        FileType::from_raw_mode(rfs::fstat(&fd)?.st_mode) == FileType::RegularFile,
        "expected a regular pack file"
    );
    Ok(File::open(fd_path(&fd))?)
}

fn private_parent(path: &Path) -> Result<(OwnedFd, &OsStr)> {
    let name = path.file_name().context("path needs a final name")?;
    let parent = path.parent().filter(|path| !path.as_os_str().is_empty());
    let fd = open_directory(parent.unwrap_or(Path::new(".")))?;
    let stat = rfs::fstat(&fd)?;
    ensure!(
        stat.st_uid == unsafe { libc::geteuid() } && stat.st_mode & 0o077 == 0,
        "pack output parent must be private and owned by the current user"
    );
    Ok((fd, name))
}

fn require_absent(parent: impl AsFd, name: &OsStr) -> Result<()> {
    match rfs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => Ok(()),
        Ok(_) => bail!("pack output already exists"),
        Err(error) => Err(error.into()),
    }
}

fn safe_path(bytes: &[u8]) -> Result<&Path> {
    ensure!(bytes.len() <= MAX_PATH, "pack path is too long");
    let mut depth = 0;
    for name in bytes.split(|&byte| byte == b'/') {
        ensure!(
            !name.is_empty()
                && name.len() <= 255
                && !matches!(name, b"." | b"..")
                && !name.contains(&0),
            "unsafe pack path component"
        );
        depth += 1;
    }
    ensure!(depth <= MAX_DEPTH, "pack path is too deep");
    Ok(Path::new(OsStr::from_bytes(bytes)))
}

fn count_entry(count: &mut u64) -> Result<()> {
    *count += 1;
    ensure!(*count <= MAX_ENTRIES, "pack entry limit exceeded");
    Ok(())
}

fn add_bytes(total: &mut u64, size: u64) -> Result<()> {
    ensure!(
        size <= MAX_BYTES - *total,
        "pack payload size limit exceeded"
    );
    *total += size;
    Ok(())
}

fn file_times(seconds: i64) -> rfs::Timestamps {
    let time = rfs::Timespec {
        tv_sec: seconds,
        tv_nsec: 0,
    };
    rfs::Timestamps {
        last_access: time,
        last_modification: time,
    }
}

fn stat_same(a: &rfs::Stat, b: &rfs::Stat) -> bool {
    a.st_dev == b.st_dev
        && a.st_ino == b.st_ino
        && a.st_mode == b.st_mode
        && a.st_size == b.st_size
        && a.st_mtime == b.st_mtime
        && a.st_mtime_nsec == b.st_mtime_nsec
        && a.st_ctime == b.st_ctime
        && a.st_ctime_nsec == b.st_ctime_nsec
}

fn path_parent(path: &Path) -> Result<(OwnedFd, &OsStr)> {
    let name = path.file_name().context("archive needs a final name")?;
    let parent = path.parent().filter(|path| !path.as_os_str().is_empty());
    Ok((open_directory(parent.unwrap_or(Path::new(".")))?, name))
}

fn read_exact_or_invalid(reader: &mut impl io::Read, buf: &mut [u8]) -> Result<()> {
    reader
        .read_exact(buf)
        .context("reading complete pack record")
}
