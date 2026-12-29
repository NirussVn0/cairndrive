use super::*;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt};
use std::process::Command;
use tar::{EntryType, Header};

fn private_work() -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
}

fn input(root: &Path, kind: Kind) -> Input {
    Input {
        root: root.to_owned(),
        label: "project".to_owned(),
        kind,
    }
}

#[test]
fn directory_round_trip_is_private_and_exclusive() -> Result<()> {
    let work = private_work()?;
    let root = work.path().join("source");
    fs::create_dir(&root)?;
    fs::create_dir(root.join("empty"))?;
    let long = "é".repeat(100);
    fs::write(root.join(&long), b"contents")?;
    fs::set_permissions(root.join(&long), Permissions::from_mode(0o755))?;
    fs::write(root.join(".env.local"), b"secret")?;
    fs::write(work.path().join("outside"), b"outside")?;
    symlink(work.path().join("outside"), root.join("alias"))?;
    fs::hard_link(work.path().join("outside"), root.join("hard"))?;
    let _socket = std::os::unix::net::UnixListener::bind(root.join("socket"))?;
    let inputs = [input(&root, Kind::Directory)];
    let archive = work.path().join("archive");
    let output = work.path().join("output");
    let expected = Summary {
        files: 1,
        bytes: 8,
        skipped: 4,
    };
    assert_eq!(preview(&inputs)?, expected);
    assert_eq!(create(&inputs, &archive)?, expected);
    assert!(create(&inputs, &archive).is_err());
    assert_eq!(archive.metadata()?.mode() & 0o777, 0o600);
    extract(&archive, &output)?;
    let restored = output.join("project");
    assert_eq!(fs::read(restored.join(&long))?, b"contents");
    assert_eq!(restored.join(&long).metadata()?.mode() & 0o777, 0o700);
    assert_eq!(
        restored.join(&long).metadata()?.mtime(),
        root.join(&long).metadata()?.mtime()
    );
    assert!(restored.join("empty").is_dir());
    assert_eq!(fs::read_dir(&restored)?.count(), 2);
    assert!(extract(&archive, &output).is_err());
    assert_eq!(fs::read(work.path().join("outside"))?, b"outside");
    Ok(())
}

#[test]
fn git_uses_worktree_not_index_or_hooks() -> Result<()> {
    let work = private_work()?;
    let root = work.path().join("repo");
    fs::create_dir(&root)?;
    let git = |args: &[&str]| -> Result<()> {
        let status = Command::new("/usr/bin/git")
            .current_dir(&root)
            .env_clear()
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .status()?;
        ensure!(status.success(), "creating disposable Git fixture");
        Ok(())
    };
    git(&["init", "-q"])?;
    fs::write(root.join("tracked"), b"index")?;
    fs::write(root.join("deleted"), b"gone")?;
    fs::write(root.join(".env"), b"secret")?;
    fs::write(
        root.join("pointer"),
        b"version https://git-lfs.github.com/spec/v1\noid sha256:0000\nsize 100\n",
    )?;
    fs::write(root.join(".gitignore"), b"ignored\n")?;
    git(&[
        "add",
        "-f",
        "--",
        "tracked",
        "deleted",
        ".env",
        "pointer",
        ".gitignore",
    ])?;
    fs::write(root.join("tracked"), b"working")?;
    fs::remove_file(root.join("deleted"))?;
    fs::write(root.join("ignored"), b"ignored")?;
    fs::write(root.join("new\nfile"), b"untracked")?;
    let hook = root.join(".git/hooks/monitor");
    fs::write(&hook, b"#!/bin/sh\ntouch ran-hook\n")?;
    fs::set_permissions(&hook, Permissions::from_mode(0o700))?;
    git(&["config", "core.fsmonitor", ".git/hooks/monitor"])?;
    for untracked in [false, true] {
        let inputs = [input(&root, Kind::Code { untracked })];
        let archive = work.path().join(format!("{untracked}.zst"));
        let dest = work.path().join(untracked.to_string());
        let summary = create(&inputs, &archive)?;
        assert_eq!(summary.skipped, 3);
        assert_eq!(summary.files, if untracked { 3 } else { 2 });
        extract(&archive, &dest)?;
        let restored = dest.join("project");
        assert_eq!(fs::read(restored.join("tracked"))?, b"working");
        assert_eq!(restored.join("new\nfile").exists(), untracked);
        for name in [".env", "deleted", "ignored", ".git", "pointer"] {
            assert!(!restored.join(name).exists());
        }
        assert!(!root.join("ran-hook").exists());
    }
    Ok(())
}

fn header(name: &[u8], kind: EntryType, size: u64) -> Header {
    let mut header = Header::new_gnu();
    header.as_old_mut().name[..name.len()].copy_from_slice(name);
    header.set_entry_type(kind);
    header.set_size(size);
    header.set_mode(0o7777);
    header.set_mtime(0);
    header.set_cksum();
    header
}

#[test]
fn hostile_records_never_publish_partial_output() -> Result<()> {
    let work = private_work()?;
    let archive = work.path().join("archive");
    let dest = work.path().join("dest");
    let first = header(b"valid", EntryType::Regular, 0);
    for invalid in [
        header(b"../escape", EntryType::Regular, 0),
        header(b"/absolute", EntryType::Regular, 0),
        header(b"dir/../escape", EntryType::Regular, 0),
        header(b"valid", EntryType::Regular, 0),
        header(b"valid/child", EntryType::Regular, 0),
        header(b"link", EntryType::Symlink, 0),
        header(b"link", EntryType::Link, 0),
        header(b"device", EntryType::Char, 0),
        header(b"fifo", EntryType::Fifo, 0),
        header(b"sparse", EntryType::GNUSparse, 0),
        header(b"pax", EntryType::XHeader, u64::MAX),
        header(b"long", EntryType::GNULongName, MAX_PATH as u64 + 2),
        header(b"large", EntryType::Regular, MAX_BYTES + 1),
    ] {
        let mut data = first.as_bytes().to_vec();
        data.extend_from_slice(invalid.as_bytes());
        data.extend_from_slice(&[0; 1024]);
        fs::write(&archive, zstd::stream::encode_all(data.as_slice(), 1)?)?;
        assert!(extract(&archive, &dest).is_err());
        assert!(!dest.exists());
        assert!(!work.path().join("escape").exists());
        assert_eq!(fs::read_dir(work.path())?.count(), 1);
    }
    Ok(())
}

#[test]
fn truncated_or_appended_data_is_not_a_complete_archive() -> Result<()> {
    let work = private_work()?;
    let archive = work.path().join("archive");
    let dest = work.path().join("dest");
    let mut data = header(b"file", EntryType::Regular, 0).as_bytes().to_vec();
    data.extend_from_slice(&[0; 1024]);
    let frame = zstd::stream::encode_all(data.as_slice(), 1)?;
    for bad in [
        zstd::stream::encode_all(&data[..1024], 1)?,
        zstd::stream::encode_all(&data[..512], 1)?,
        frame[..frame.len() - 1].to_vec(),
        [frame.as_slice(), b"trailing"].concat(),
        [frame.as_slice(), frame.as_slice()].concat(),
    ] {
        fs::write(&archive, bad)?;
        assert!(extract(&archive, &dest).is_err());
        assert!(!dest.exists());
    }
    Ok(())
}

#[test]
fn rejects_unsafe_roots_and_output_parents() -> Result<()> {
    let work = private_work()?;
    let root = work.path().join("source");
    fs::create_dir(&root)?;
    let alias = work.path().join("alias");
    symlink(&root, &alias)?;
    assert!(preview(&[input(&alias, Kind::Directory)]).is_err());
    assert!(preview(&[input(&root, Kind::Code { untracked: false })]).is_err());
    let mut bad = input(&root, Kind::Directory);
    bad.label = "../unsafe".into();
    assert!(preview(&[bad]).is_err());
    assert!(create(&[input(&root, Kind::Directory)], &alias.join("archive")).is_err());
    assert!(create(&[input(&root, Kind::Directory)], &root.join("archive")).is_err());
    assert!(!root.join("archive").exists());
    Ok(())
}
