use crate::pack::{Input, Kind};
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const AGENT_ROOTS: &[(&str, &str)] = &[
    (".omp/agent/agents", "omp-agents"),
    (".omp/agent/commands", "omp-commands"),
    (".omp/agent/rules", "omp-rules"),
    (".omp/agent/skills", "omp-skills"),
    (".omp/agent/managed-skills", "omp-managed-skills"),
    (".omp/agent/memories", "omp-memories"),
    (".agents/skills", "shared-skills"),
    (".claude/skills", "claude-skills"),
    (".codex/skills", "codex-skills"),
];

fn agent_roots(home: &Path) -> Result<(Vec<Input>, Vec<String>)> {
    let mut inputs = Vec::new();
    let mut skipped = Vec::new();
    for &(relative, label) in AGENT_ROOTS {
        let mut path = home.to_path_buf();
        let mut reason = None;
        for component in Path::new(relative).components() {
            path.push(component);
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_dir() => (),
                Ok(metadata) if metadata.is_symlink() => {
                    reason = Some("symlink");
                    break;
                }
                Ok(_) => {
                    reason = Some("not a directory");
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    reason = Some("missing");
                    break;
                }
                Err(error) => return Err(error).context("cannot inspect agent preset directory"),
            }
        }
        if let Some(reason) = reason {
            skipped.push(format!("{label}: {reason}"));
        } else {
            inputs.push(Input {
                root: path,
                label: label.to_owned(),
                kind: Kind::Directory,
            });
        }
    }
    Ok((inputs, skipped))
}

fn agent_home() -> Result<PathBuf> {
    dirs::home_dir()
        .context("cannot locate the home directory for the agent preset")?
        .canonicalize()
        .context("cannot resolve the agent preset home directory")
}

pub fn agents() -> Result<Vec<Input>> {
    let (inputs, _) = agent_roots(&agent_home()?)?;
    ensure!(
        !inputs.is_empty(),
        "no agent preset directories are available"
    );
    Ok(inputs)
}

pub fn agent_missing() -> Result<Vec<String>> {
    Ok(agent_roots(&agent_home()?)?.1)
}

const HARMER_CONTAINER: &str = "ai-memory-harmer-memory-1";
const HARMER_VOLUME: &str = "ai-memory-harmer-data";
const EXPORT_IMAGE: &str = "busybox:musl";
const INSPECT: &str = concat!(
    "{{.State.Status}}\n",
    "{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}\n",
    "{{range .Mounts}}{{.Type}} {{.Name}} {{json .Destination}}{{println}}{{end}}"
);

fn check_harmer(inspect: &str) -> Result<()> {
    let mut lines = inspect.lines();
    ensure!(lines.next() == Some("running"), "Harmer is not running");
    ensure!(
        matches!(lines.next(), Some("healthy" | "none")),
        "Harmer is not healthy"
    );
    let mut expected = false;
    for line in lines.filter(|line| !line.is_empty()) {
        let mut fields = line.splitn(3, ' ');
        let kind = fields.next().context("missing Harmer mount type")?;
        let name = fields.next().context("missing Harmer mount name")?;
        let destination: String =
            serde_json::from_str(fields.next().context("missing Harmer mount destination")?)
                .map_err(|_| anyhow::anyhow!("invalid Harmer mount destination"))?;
        let destination = Path::new(&destination);
        if destination == Path::new("/data") {
            ensure!(
                !expected && kind == "volume" && name == HARMER_VOLUME,
                "unexpected Harmer data volume"
            );
            expected = true;
        } else {
            ensure!(
                !destination.starts_with("/data"),
                "Harmer has an unexpected nested data mount"
            );
        }
    }
    ensure!(expected, "expected Harmer data volume is not mounted");
    Ok(())
}

// Copies bracket the online backup. Rust checks the two complete wiki trees
// before returning a source; the second copy is never part of the pack.
const EXPORT: &str = r#"
set -eu
set -o pipefail
umask 077
data=$1
out=$2
shift 2
db=$data/db/memory.sqlite
wiki=$data/wiki
for dir in "$data/db" "$wiki"; do
    [ -d "$dir" ]
    [ ! -L "$dir" ]
done
[ -f "$db" ]
for file in "$db" "$db-wal" "$db-shm"; do
    [ ! -L "$file" ]
done
copy_wiki() {
    unexpected=$(find "$wiki" -name .git -prune -o ! -type d ! -type f -print)
    [ -z "$unexpected" ] || return 1
    mkdir "$1"
    tar -C "$wiki" --exclude='.git' -cf - . | tar -C "$1" -xf -
}
copy_wiki "$out/snapshot/wiki"
# The output path is fixed by the caller and has no shell or SQLite quoting syntax.
"$@" -batch -bail -init /dev/null -readonly -cmd '.timeout 3000' "$db" ".backup '$out/snapshot/memory.sqlite'"
[ "$("$@" -batch -bail -init /dev/null "$out/snapshot/memory.sqlite" 'PRAGMA journal_mode=DELETE; PRAGMA integrity_check;')" = "$(printf 'delete\nok')" ]
copy_wiki "$out/wiki-after"
"#;

#[derive(PartialEq, Eq)]
enum WikiEntry {
    Directory,
    File([u8; 32]),
}

fn wiki_inventory(root: &Path) -> Result<BTreeMap<PathBuf, WikiEntry>> {
    fn visit(
        root: &Path,
        relative: &Path,
        inventory: &mut BTreeMap<PathBuf, WikiEntry>,
    ) -> Result<()> {
        let path = root.join(relative);
        let metadata = fs::symlink_metadata(&path)?;
        let entry = if metadata.is_dir() {
            for child in fs::read_dir(&path)? {
                let child = child?;
                ensure!(
                    child.file_name() != ".git",
                    "Harmer wiki export includes Git metadata"
                );
                visit(root, &relative.join(child.file_name()), inventory)?;
            }
            WikiEntry::Directory
        } else {
            ensure!(
                metadata.is_file() && metadata.nlink() == 1,
                "unexpected link or special file in Harmer wiki"
            );
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&path)?;
            let mut hash = Sha256::new();
            let mut buffer = [0; 16 * 1024];
            loop {
                let count = file.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                hash.update(&buffer[..count]);
            }
            WikiEntry::File(hash.finalize().into())
        };
        inventory.insert(relative.to_owned(), entry);
        Ok(())
    }
    let mut inventory = BTreeMap::new();
    ensure!(
        fs::symlink_metadata(root)?.is_dir(),
        "missing Harmer wiki directory"
    );
    visit(root, Path::new(""), &mut inventory)?;
    Ok(inventory)
}

pub fn export_harmer(work: &Path) -> Result<Input> {
    let metadata = fs::symlink_metadata(work).context("Harmer staging is unavailable")?;
    let uid = rustix::process::geteuid().as_raw();
    let gid = rustix::process::getegid().as_raw();
    ensure!(
        metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o077 == 0,
        "Harmer staging must be an owner-only directory"
    );
    ensure!(
        fs::read_dir(work)?.next().is_none(),
        "Harmer staging must be empty"
    );
    let work = work.canonicalize()?;
    let mount_path = work.to_str().context("Harmer staging path must be UTF-8")?;
    ensure!(
        !mount_path.contains([',', '"', '\n', '\r']),
        "Harmer staging path is not representable in a Docker mount"
    );
    ensure!(
        ["/usr/bin/sqlite3", "/usr/lib/ld-linux-x86-64.so.2"]
            .iter()
            .all(|path| Path::new(path).is_file()),
        "Harmer export requires the host SQLite CLI and x86-64 glibc loader"
    );
    let inspected = Command::new("docker")
        .args(["--host", "unix:///var/run/docker.sock"])
        .args([
            "container",
            "inspect",
            "--format",
            INSPECT,
            HARMER_CONTAINER,
        ])
        .stderr(Stdio::null())
        .output()
        .context("Docker is required for the Harmer preset")?;
    ensure!(
        inspected.status.success(),
        "cannot inspect the expected Harmer container"
    );
    check_harmer(std::str::from_utf8(&inspected.stdout)?)?;
    let snapshot = work.join("snapshot");
    fs::create_dir(&snapshot)?;
    let status = Command::new("docker")
        .args(["--host", "unix:///var/run/docker.sock"])
        .args([
            "run",
            "--rm",
            "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--no-healthcheck",
            "--user",
            &format!("{uid}:{gid}"),
            "--mount",
            &format!("type=volume,src={HARMER_VOLUME},dst=/data,readonly,volume-nocopy"),
            "--mount",
            &format!("type=bind,src={mount_path},dst=/out"),
            "--mount",
            "type=bind,src=/usr/bin/sqlite3,dst=/bin/sqlite3,readonly",
            "--mount",
            "type=bind,src=/usr/lib,dst=/hostlib,readonly",
            "--entrypoint",
            "/bin/sh",
            EXPORT_IMAGE,
            "-c",
            EXPORT,
            "harmer-export",
            "/data",
            "/out",
            "/hostlib/ld-linux-x86-64.so.2",
            "--library-path",
            "/hostlib",
            "/bin/sqlite3",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("cannot start the isolated Harmer export")?;
    ensure!(
        status.success(),
        "Harmer export failed; confirm the local busybox:musl image, SQLite access, and wiki entry types"
    );
    let wiki_before =
        wiki_inventory(&snapshot.join("wiki")).context("invalid staged Harmer wiki")?;
    let wiki_after =
        wiki_inventory(&work.join("wiki-after")).context("invalid second Harmer wiki copy")?;
    ensure!(
        wiki_before == wiki_after,
        "Harmer wiki changed during export; retry the job"
    );
    Ok(Input {
        root: snapshot,
        label: "harmer".into(),
        kind: Kind::Directory,
    })
}

#[cfg(test)]
mod export_tests {
    use super::*;

    #[test]
    fn online_backup_includes_committed_wal_and_excludes_wiki_git() -> Result<()> {
        let root = tempfile::tempdir()?;
        let data = root.path().join("data");
        let out = root.path().join("out");
        fs::create_dir_all(data.join("db"))?;
        fs::create_dir_all(data.join("wiki/.git"))?;
        fs::write(data.join("wiki/.git/config"), "unrelated")?;
        fs::write(data.join("wiki/page.md"), "page")?;
        fs::create_dir_all(out.join("snapshot"))?;
        let mut writer = match Command::new("sqlite3")
            .args(["-batch", "-bail", "-init", "/dev/null"])
            .arg(data.join("db/memory.sqlite"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        use std::io::{BufRead, BufReader, Write};
        let mut input = writer.stdin.take().unwrap();
        let mut output = BufReader::new(writer.stdout.take().unwrap());
        writeln!(input, "PRAGMA journal_mode=WAL; CREATE TABLE records(x); INSERT INTO records VALUES(42); SELECT x FROM records;")?;
        let mut line = String::new();
        output.read_line(&mut line)?;
        assert_eq!(line.trim(), "wal");
        line.clear();
        output.read_line(&mut line)?;
        assert_eq!(line.trim(), "42");
        let result = Command::new("bash")
            .args(["-c", EXPORT, "harmer-export"])
            .arg(&data)
            .arg(&out)
            .arg("sqlite3")
            .status();
        drop(input);
        assert!(writer.wait()?.success());
        assert!(result?.success());
        let snapshot = out.join("snapshot");
        let query = Command::new("sqlite3")
            .args(["-readonly", "-init", "/dev/null"])
            .arg(snapshot.join("memory.sqlite"))
            .arg("SELECT x FROM records;")
            .output()?;
        assert!(query.status.success());
        assert_eq!(query.stdout, b"42\n");
        assert!(!snapshot.join("wiki/.git").exists());
        assert_eq!(fs::read_to_string(snapshot.join("wiki/page.md"))?, "page");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn agent_preset_ignores_sibling_stores_and_reports_missing_and_linked_roots() -> Result<()> {
        let home = tempfile::tempdir()?;
        let root = home.path();
        fs::create_dir_all(root.join(".omp/agent/agents"))?;
        fs::create_dir_all(root.join(".omp/agent/sessions"))?;
        fs::create_dir(root.join(".codex"))?;
        symlink(root.join(".omp/agent/agents"), root.join(".codex/skills"))?;
        let (inputs, skipped) = agent_roots(root)?;
        assert_eq!(
            inputs.iter().map(|input| &*input.label).collect::<Vec<_>>(),
            ["omp-agents"]
        );
        assert!(skipped.contains(&"codex-skills: symlink".into()));
        assert!(skipped.contains(&"claude-skills: missing".into()));
        Ok(())
    }

    #[test]
    fn harmer_inspection_requires_running_expected_volume_without_nested_mounts() {
        let good = format!("running\nhealthy\nvolume {HARMER_VOLUME} \"/data\"\n");
        assert!(check_harmer(&good).is_ok());
        assert!(check_harmer(&good.replace("healthy", "unhealthy")).is_err());
        assert!(check_harmer(&good.replace(HARMER_VOLUME, "other")).is_err());
        assert!(check_harmer(&format!("{good}bind  \"/data/wiki\"\n")).is_err());
    }

    #[test]
    fn wiki_inventory_detects_content_changes_and_does_not_follow_links() -> Result<()> {
        let wiki = tempfile::tempdir()?;
        let page = wiki.path().join("page.md");
        fs::write(&page, b"one")?;
        let baseline = wiki_inventory(wiki.path())?;
        fs::write(&page, b"two")?;
        assert!(baseline != wiki_inventory(wiki.path())?);
        symlink(&page, wiki.path().join("link.md"))?;
        assert!(wiki_inventory(wiki.path()).is_err());
        Ok(())
    }
}
