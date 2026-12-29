use super::*;
use rustix::fs::RenameFlags;
use std::io::{BufRead, Read};
use tar::{EntryType, Header};

const BLOCK: usize = 512;
const PRIVATE_DIR: Mode = Mode::RUSR.union(Mode::WUSR).union(Mode::XUSR);

pub fn extract(archive: &Path, destination: &Path) -> Result<()> {
    let (parent, name) = private_parent(destination)?;
    require_absent(&parent, name)?;
    let (archive_parent, archive_name) = path_parent(archive)?;
    let input = open_regular(&archive_parent, archive_name)?;
    let before = rfs::fstat(&input)?;
    ensure!(
        u64::try_from(before.st_size)? <= MAX_ARCHIVE_BYTES,
        "compressed pack size limit exceeded"
    );

    let stage = tempfile::Builder::new()
        .prefix(".cairndrive-extract-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(fd_path(&parent))?;
    let stage_name = stage.path().file_name().context("missing stage name")?;
    let root = open_child(&parent, Path::new(stage_name), DIRECTORY)?;
    for attr in ["system.posix_acl_access", "system.posix_acl_default"] {
        match rfs::fremovexattr(&root, attr) {
            Ok(()) | Err(Errno::NODATA | Errno::NOTSUP) => (),
            Err(error) => return Err(error).context("removing inherited restore ACL"),
        }
    }
    let mut decoded = zstd::stream::read::Decoder::new(&input)?.single_frame();
    decoded.window_log_max(WINDOW_LOG)?;
    extract_tar(&mut decoded, &root)?;
    ensure!(
        decoded.finish().fill_buf()?.is_empty(),
        "unexpected bytes after zstd frame"
    );
    ensure!(
        stat_same(&before, &rfs::fstat(&input)?),
        "pack archive changed during extraction"
    );
    rfs::fsync(&root)?;
    rfs::renameat_with(&parent, stage_name, &parent, name, RenameFlags::NOREPLACE)
        .context("publishing pack restore; destination must not exist")?;
    let _ = stage.keep();
    // On sync failure, preserve the completed destination and report uncertain durability.
    rfs::fsync(&parent).context("pack restore published but destination parent sync failed")?;
    Ok(())
}

fn extract_tar(reader: &mut impl Read, root: &OwnedFd) -> Result<()> {
    let mut block = [0; BLOCK];
    let mut long_name = Vec::new();
    let mut entries = 0;
    let mut bytes = 0;
    let mut directories = Vec::new();
    loop {
        read_exact_or_invalid(reader, &mut block)?;
        if block.iter().all(|&byte| byte == 0) {
            ensure!(long_name.is_empty(), "orphan pack long name record");
            read_exact_or_invalid(reader, &mut block)?;
            ensure!(
                block.iter().all(|&byte| byte == 0),
                "invalid pack terminator"
            );
            ensure!(reader.read(&mut block[..1])? == 0, "trailing tar data");
            break;
        }
        let header = Header::from_byte_slice(&block);
        let checksum = block[..148]
            .iter()
            .chain(&block[156..])
            .map(|&byte| u32::from(byte))
            .sum::<u32>()
            + 8 * 32;
        ensure!(header.cksum()? == checksum, "pack header checksum mismatch");
        let kind = header.entry_type();
        let size = header.entry_size()?;
        if kind.is_gnu_longname() {
            ensure!(
                long_name.is_empty() && (2..=MAX_PATH as u64 + 1).contains(&size),
                "invalid pack long name record"
            );
            long_name.resize(size as usize, 0);
            read_exact_or_invalid(reader, &mut long_name)?;
            ensure!(long_name.pop() == Some(0), "unterminated pack long name");
            read_padding(reader, size)?;
            continue;
        }
        ensure!(
            matches!(kind, EntryType::Directory | EntryType::Regular),
            "unsupported pack entry type"
        );
        let header_path = header.path_bytes();
        let name = if long_name.is_empty() {
            header_path.as_ref()
        } else {
            long_name.as_slice()
        };
        let name = if kind == EntryType::Directory {
            name.strip_suffix(b"/").unwrap_or(name)
        } else {
            name
        };
        let path = safe_path(name)?;
        let time = i64::try_from(header.mtime()?)?;
        if kind == EntryType::Directory {
            ensure!(size == 0, "pack directory has a body");
        } else {
            add_bytes(&mut bytes, size)?;
        }
        count_entry(&mut entries)?;
        let parent = open_or_create_parents(root, path, &mut entries)?;
        let file_name = path.file_name().context("missing entry name")?;
        if kind == EntryType::Directory {
            rfs::mkdirat(&parent, file_name, PRIVATE_DIR)
                .context("creating exclusive pack directory")?;
            directories.push((path.to_owned(), time));
        } else {
            let fd = rfs::openat(
                &parent,
                file_name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .context("creating exclusive pack file")?;
            let mut file = File::from(fd);
            ensure!(
                io::copy(&mut reader.take(size), &mut file)? == size,
                "truncated pack file"
            );
            let mode = Mode::from_raw_mode(0o600 | (header.mode()? & 0o100));
            rfs::fchmod(&file, mode)?;
            rfs::futimens(&file, &file_times(time))?;
            file.sync_all()?;
            read_padding(reader, size)?;
        }
        long_name.clear();
    }
    ensure!(entries != 0, "pack contains no entries");
    // Parents must retain their final timestamps after all children are created.
    for (directory, time) in directories.into_iter().rev() {
        let fd = open_child(root, &directory, DIRECTORY)?;
        rfs::futimens(&fd, &file_times(time))?;
        rfs::fsync(&fd)?;
    }
    Ok(())
}

fn open_or_create_parents(root: &OwnedFd, entry: &Path, entries: &mut u64) -> Result<OwnedFd> {
    let path = entry.parent().context("pack path has no parent")?;
    if path.as_os_str().is_empty() {
        return Ok(root.try_clone()?);
    }
    match open_child(root, path, DIRECTORY) {
        Ok(fd) => return Ok(fd),
        Err(Errno::NOENT) => (),
        Err(error) => return Err(error).context("opening pack entry parent"),
    }
    let mut parent = root.try_clone()?;
    for part in path.iter() {
        match rfs::mkdirat(&parent, part, PRIVATE_DIR) {
            Ok(()) => count_entry(entries)?,
            Err(Errno::EXIST) => (),
            Err(error) => return Err(error).context("creating pack entry parent"),
        }
        parent = open_child(&parent, Path::new(part), DIRECTORY)?;
    }
    Ok(parent)
}

fn read_padding(reader: &mut impl Read, size: u64) -> Result<()> {
    let padding = (BLOCK - (size % BLOCK as u64) as usize) % BLOCK;
    let mut bytes = [0; BLOCK];
    read_exact_or_invalid(reader, &mut bytes[..padding])?;
    ensure!(
        bytes[..padding].iter().all(|&byte| byte == 0),
        "invalid tar record padding"
    );
    Ok(())
}
