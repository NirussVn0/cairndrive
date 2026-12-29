use super::*;
use rustix::fs::Dir;
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use tar::{Builder, EntryType, Header};

const LFS_SIGNATURE: &[u8] = b"version https://git-lfs.github.com/spec/v1\n";

pub(super) fn collect<W: Write>(
    inputs: &[Input],
    tar: Option<&mut Builder<W>>,
    output_parent: Option<&Path>,
) -> Result<Summary> {
    ensure!(!inputs.is_empty(), "pack has no inputs");
    let mut seen = HashSet::new();
    for input in inputs {
        let label = safe_path(input.label.as_bytes())?;
        ensure!(
            label.parent() == Some(Path::new(""))
                && !excluded_component(input.label.as_bytes())
                && seen.insert(input.label.as_str()),
            "invalid or duplicate pack input label"
        );
    }
    let mut collector = Collector {
        summary: Summary::default(),
        examined: 0,
        tar,
    };
    for input in inputs {
        let root = open_directory(&input.root).context("opening pack source root")?;
        if let Some(parent) = output_parent {
            ensure!(
                !parent.starts_with(fd_path(&root).canonicalize()?),
                "pack output cannot be inside a source root"
            );
        }
        let before = rfs::fstat(&root)?;
        let label = Path::new(&input.label);
        collector.directory_header(label, &before)?;
        match input.kind {
            Kind::Directory => collector.directory(&root, &mut label.to_owned())?,
            Kind::Code { untracked } => collector.code(&root, label, untracked)?,
        }
        let current = open_directory(&input.root).context("reopening pack source root")?;
        ensure!(
            stat_same(&before, &rfs::fstat(current)?),
            "pack source root changed during collection"
        );
    }
    Ok(collector.summary)
}

struct Collector<'a, W: Write> {
    summary: Summary,
    examined: u64,
    tar: Option<&'a mut Builder<W>>,
}

impl<W: Write> Collector<'_, W> {
    fn directory_header(&mut self, path: &Path, stat: &rfs::Stat) -> Result<()> {
        count_entry(&mut self.examined)?;
        if let Some(tar) = &mut self.tar {
            append(tar, path, stat, EntryType::Directory, 0, io::empty())?;
        }
        Ok(())
    }

    fn skip(&mut self) -> Result<()> {
        count_entry(&mut self.examined)?;
        self.summary.skipped += 1;
        Ok(())
    }

    fn directory(&mut self, directory: impl AsFd, path: &mut PathBuf) -> Result<()> {
        let before = rfs::fstat(&directory)?;
        let mut iter = Dir::read_from(&directory)?;
        while let Some(entry) = iter.read() {
            let entry = entry?;
            let bytes = entry.file_name().to_bytes();
            if matches!(bytes, b"." | b"..") {
                continue;
            }
            if excluded_component(bytes) {
                self.skip()?;
                continue;
            }
            let name = OsStr::from_bytes(bytes);
            let Some(node) = open_source(&directory, Path::new(name), false)? else {
                self.skip()?;
                continue;
            };
            let stat = rfs::fstat(&node)?;
            path.push(name);
            safe_path(path.as_os_str().as_bytes())?;
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::Directory => {
                    self.directory_header(path, &stat)?;
                    let child = File::open(fd_path(&node))?;
                    self.directory(child, path)?;
                    ensure!(
                        stat_same(&stat, &rfs::fstat(&node)?),
                        "pack source directory changed during collection"
                    );
                }
                FileType::RegularFile => self.file(&node, &stat, path, false)?,
                _ => self.skip()?,
            }
            path.pop();
        }
        ensure!(
            stat_same(&before, &rfs::fstat(directory)?),
            "pack source directory changed during collection"
        );
        Ok(())
    }

    fn code(&mut self, root: &OwnedFd, label: &Path, untracked: bool) -> Result<()> {
        let git = open_child(root, Path::new(".git"), OFlags::PATH)?;
        ensure!(
            matches!(
                FileType::from_raw_mode(rfs::fstat(&git)?.st_mode),
                FileType::Directory | FileType::RegularFile
            ),
            "invalid Git metadata"
        );
        self.git_files(root, label, true)?;
        if untracked {
            self.git_files(root, label, false)?;
        }
        Ok(())
    }

    fn git_files(&mut self, root: &OwnedFd, label: &Path, tracked: bool) -> Result<()> {
        // Only index and ignore enumeration. Do not discover an enclosing repo,
        // allow inherited Git overrides or use a repository's fsmonitor hook.
        let mut cmd = Command::new("/usr/bin/git");
        cmd.current_dir(fd_path(root))
            .env_clear()
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args([
                "--no-pager",
                "--no-optional-locks",
                "--git-dir=.git",
                "--work-tree=.",
                "-c",
                "core.fsmonitor=false",
                "ls-files",
                "-z",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if tracked {
            cmd.args(["--cached", "--stage"]);
        } else {
            cmd.args(["--others", "--exclude-standard"]);
        }
        let mut child = cmd
            .spawn()
            .context("starting read-only Git file enumeration")?;
        let mut stdout = BufReader::new(child.stdout.take().context("missing Git stdout")?);
        let result = self.git_records(root, label, tracked, &mut stdout);
        drop(stdout);
        if result.is_err() {
            let _ = child.kill();
        }
        let status = child.wait();
        result?;
        ensure!(
            status?.success(),
            "could not enumerate selected Git worktree"
        );
        Ok(())
    }

    fn git_records(
        &mut self,
        root: &OwnedFd,
        label: &Path,
        tracked: bool,
        records: &mut impl BufRead,
    ) -> Result<()> {
        let mut record = Vec::new();
        loop {
            record.clear();
            let count = (&mut *records)
                .take((MAX_PATH + 129) as u64)
                .read_until(0, &mut record)?;
            if count == 0 {
                return Ok(());
            }
            ensure!(
                record.pop() == Some(0),
                "invalid or overlong Git file record"
            );
            let bytes = if tracked {
                let tab = record
                    .iter()
                    .position(|&byte| byte == b'\t')
                    .context("missing Git index metadata")?;
                let meta = &record[..tab];
                ensure!(
                    meta.ends_with(b" 0"),
                    "unmerged Git index entries are unsupported"
                );
                if meta.starts_with(b"160000 ") || meta.starts_with(b"120000 ") {
                    self.skip()?;
                    continue;
                }
                &record[tab + 1..]
            } else {
                &record
            };
            if !tracked && bytes.ends_with(b"/") {
                // Git represents an embedded repository as a single directory record.
                safe_path(&bytes[..bytes.len() - 1])?;
                self.skip()?;
                continue;
            }
            let relative = safe_path(bytes)?;
            if bytes.split(|&byte| byte == b'/').any(excluded_component) {
                self.skip()?;
                continue;
            }
            let Some(node) = open_source(root, relative, true)? else {
                self.skip()?;
                continue;
            };
            let stat = rfs::fstat(&node)?;
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                self.skip()?;
                continue;
            }
            let path = label.join(relative);
            safe_path(path.as_os_str().as_bytes())?;
            self.file(&node, &stat, &path, true)?;
            let current = open_child(root, relative, OFlags::PATH | OFlags::NOFOLLOW)?;
            ensure!(
                stat_same(&stat, &rfs::fstat(current)?),
                "pack source path changed during collection"
            );
        }
    }

    fn file(&mut self, node: &OwnedFd, stat: &rfs::Stat, path: &Path, code: bool) -> Result<()> {
        // Do not copy aliases that could refer to otherwise excluded files.
        if stat.st_nlink != 1 {
            return self.skip();
        }
        let size = u64::try_from(stat.st_size)?;
        let mut file = File::open(fd_path(node))?;
        if code && (LFS_SIGNATURE.len() as u64..=1024).contains(&size) {
            let mut signature = [0; LFS_SIGNATURE.len()];
            file.read_exact(&mut signature)?;
            if signature == LFS_SIGNATURE {
                ensure!(
                    stat_same(stat, &rfs::fstat(&file)?),
                    "pack source file changed during collection"
                );
                return self.skip();
            }
            io::Seek::rewind(&mut file)?;
        }
        count_entry(&mut self.examined)?;
        add_bytes(&mut self.summary.bytes, size)?;
        if let Some(tar) = &mut self.tar {
            ensure!(
                stat_same(stat, &rfs::fstat(&file)?),
                "pack source file changed during collection"
            );
            let mut data = (&mut file).take(size);
            append(tar, path, stat, EntryType::Regular, size, &mut data)?;
            ensure!(
                data.limit() == 0,
                "pack source file was truncated during collection"
            );
        }
        ensure!(
            stat_same(stat, &rfs::fstat(&file)?),
            "pack source file changed during collection"
        );
        self.summary.files += 1;
        Ok(())
    }
}

fn open_source(parent: impl AsFd, path: &Path, code: bool) -> Result<Option<OwnedFd>> {
    match open_child(parent, path, OFlags::PATH | OFlags::NOFOLLOW) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::LOOP | Errno::XDEV) => Ok(None),
        Err(Errno::NOENT | Errno::NOTDIR) if code => Ok(None),
        Err(error) => Err(error).context("opening pack source entry"),
    }
}

fn append<W: Write>(
    tar: &mut Builder<W>,
    path: &Path,
    stat: &rfs::Stat,
    kind: EntryType,
    size: u64,
    data: impl Read,
) -> Result<()> {
    let mut header = Header::new_gnu();
    header.set_entry_type(kind);
    header.set_size(size);
    // Preserve only private access and the owner's executable bit.
    header.set_mode(if kind == EntryType::Directory {
        0o700
    } else {
        0o600 | (stat.st_mode & 0o100)
    });
    header.set_mtime(stat.st_mtime.max(0) as u64);
    tar.append_data(&mut header, path, data)?;
    Ok(())
}

fn excluded_component(name: &[u8]) -> bool {
    matches!(
        name,
        b".git"
            | b".hg"
            | b".svn"
            | b".cache"
            | b"node_modules"
            | b"target"
            | b"dist"
            | b"build"
            | b"__pycache__"
            | b".venv"
            | b".tox"
            | b".ssh"
            | b".gnupg"
            | b".aws"
            | b".kube"
            | b".netrc"
            | b".npmrc"
            | b".pypirc"
            | b".git-credentials"
            | b".docker"
            | b".secrets"
            | b"secrets"
            | b"credentials"
            | b"credentials.json"
            | b"token.json"
            | b"tokens.json"
            | b"cairndrive.toml"
            | b"id_rsa"
            | b"id_ed25519"
            | b"id_ecdsa"
            | b".password-store"
            | b"gcloud"
            | b"keyrings"
            | b".config"
            | b".azure"
    ) || name.starts_with(b".env")
        || name.starts_with(b"credentials.")
        || name.starts_with(b"secrets.")
        || name.starts_with(b"client_secret")
        || name.starts_with(b"id_rsa.")
        || name.starts_with(b"id_ed25519.")
        || [b".pem".as_slice(), b".key", b".p12", b".pfx", b".kdbx"]
            .iter()
            .any(|ext| name.ends_with(ext))
}
