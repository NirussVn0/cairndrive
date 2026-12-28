use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheReport {
    pub dir: PathBuf,
    pub exists: bool,
    pub total_bytes: u64,
    pub file_count: usize,
    pub budget_bytes: u64,
    pub usage_percent: f64,
    pub over_budget: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PruneReport {
    pub scanned_files: usize,
    pub candidate_files: usize,
    pub deleted_files: usize,
    pub reclaimed_bytes: u64,
    pub dry_run: bool,
}

fn visit(path: &Path, f: &mut impl FnMut(&Path, &fs::Metadata) -> Result<()>) -> Result<bool> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_dir() {
        for entry in fs::read_dir(path)? {
            visit(&entry?.path(), f)?;
        }
    } else if metadata.file_type().is_file() {
        f(path, &metadata)?;
    }
    Ok(true)
}

pub fn inspect_cache(cache_dir: &Path, budget_gib: u64) -> Result<CacheReport> {
    let mut report = CacheReport {
        dir: cache_dir.to_owned(),
        exists: false,
        total_bytes: 0,
        file_count: 0,
        budget_bytes: budget_gib.saturating_mul(1024 * 1024 * 1024),
        usage_percent: 0.0,
        over_budget: false,
    };
    report.exists = visit(cache_dir, &mut |_, metadata| {
        report.file_count += 1;
        report.total_bytes = report.total_bytes.saturating_add(metadata.len());
        Ok(())
    })?;
    report.over_budget = report.total_bytes > report.budget_bytes;
    if report.budget_bytes > 0 {
        report.usage_percent = report.total_bytes as f64 * 100.0 / report.budget_bytes as f64;
    }
    Ok(report)
}

pub fn prune_cache(cache_dir: &Path, _max_age_hours: u64, dry_run: bool) -> Result<PruneReport> {
    if !dry_run {
        anyhow::bail!("destructive cache pruning is disabled: cache files may contain pending uploads; preserve the cache until all pending writes are safely synchronized");
    }
    // Cache ownership and pending write state cannot be established here.
    let mut report = PruneReport {
        scanned_files: 0,
        candidate_files: 0,
        deleted_files: 0,
        reclaimed_bytes: 0,
        dry_run,
    };
    visit(cache_dir, &mut |_, _| {
        report.scanned_files += 1;
        Ok(())
    })?;
    Ok(report)
}

#[cfg(test)]
mod nested_vfs_tests {
    use super::*;
    #[test]
    fn protects_dirty_content_with_nested_vfs_directory() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("vault/vfs/gdrive/vfs/nested_dirty.txt");
        let meta = dir.path().join("vault/vfsMeta/gdrive/vfs/nested_dirty.txt");
        fs::create_dir_all(data.parent().unwrap()).unwrap();
        fs::create_dir_all(meta.parent().unwrap()).unwrap();
        fs::write(&data, b"pending").unwrap();
        fs::write(&meta, br#"{"Dirty": true}"#).unwrap();
        assert!(prune_cache(dir.path(), 0, false).is_err());
        assert_eq!(fs::read(&data).unwrap(), b"pending");
        assert_eq!(fs::read(&meta).unwrap(), br#"{"Dirty": true}"#);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        time::{Duration, SystemTime},
    };
    #[test]
    fn inspect_cache_counts_nested_files_and_flags_over_budget() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("nested")).unwrap();
        fs::write(dir.path().join("nested/a"), b"abc").unwrap();
        let report = inspect_cache(dir.path(), 0).unwrap();
        assert_eq!((report.file_count, report.total_bytes), (1, 3));
        assert!(report.over_budget);
    }
    #[test]
    fn prune_dry_run_reports_no_safe_candidates_and_apply_refuses() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["old", "old.partial", "fresh"] {
            fs::write(dir.path().join(name), b"abc").unwrap();
        }
        for name in ["old", "old.partial"] {
            fs::File::open(dir.path().join(name))
                .unwrap()
                .set_modified(SystemTime::now() - Duration::from_secs(7200))
                .unwrap();
        }
        let report = prune_cache(dir.path(), 1, true).unwrap();
        assert_eq!(
            (
                report.scanned_files,
                report.candidate_files,
                report.deleted_files,
                report.reclaimed_bytes,
                report.dry_run
            ),
            (3, 0, 0, 0, true)
        );
        let error = prune_cache(dir.path(), 1, false).unwrap_err().to_string();
        assert!(
            error.contains("pending") && error.contains("preserve"),
            "{error}"
        );
        for name in ["old", "old.partial", "fresh"] {
            assert_eq!(fs::read(dir.path().join(name)).unwrap(), b"abc");
        }
    }
    #[test]
    fn prune_preserves_vfs_metadata_and_symlinks() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let meta = dir.path().join("part/vfsMeta/nested");
        fs::create_dir_all(&meta).unwrap();
        fs::write(meta.join("dirty"), b"pending").unwrap();
        fs::write(dir.path().join("clean"), b"clean").unwrap();
        symlink(meta.join("dirty"), dir.path().join("link")).unwrap();
        assert!(prune_cache(dir.path(), 0, false).is_err());
        assert_eq!(fs::read(dir.path().join("clean")).unwrap(), b"clean");
        assert_eq!(fs::read(meta.join("dirty")).unwrap(), b"pending");
        assert!(fs::symlink_metadata(dir.path().join("link")).is_ok());
    }
    #[test]
    fn inspect_counts_vfs_metadata() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("vfsMeta/remote")).unwrap();
        fs::write(dir.path().join("vfsMeta/remote/file"), b"metadata").unwrap();
        let report = inspect_cache(dir.path(), 0).unwrap();
        assert_eq!(
            (report.file_count, report.total_bytes, report.over_budget),
            (1, 8, true)
        );
    }
    #[test]
    fn prune_preserves_all_vfs_content_and_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("partition/vfs/remote");
        let meta = dir.path().join("partition/vfsMeta/remote");
        fs::create_dir_all(&cache).unwrap();
        fs::create_dir_all(&meta).unwrap();
        for name in ["dirty", "clean", "invalid", "absent"] {
            fs::write(cache.join(name), b"data").unwrap();
        }
        fs::write(meta.join("dirty"), br#"{"Dirty": true}"#).unwrap();
        fs::write(meta.join("clean"), br#"{"Dirty": false}"#).unwrap();
        fs::write(meta.join("invalid"), b"invalid").unwrap();
        let report = prune_cache(dir.path(), 0, true).unwrap();
        assert_eq!(
            (
                report.scanned_files,
                report.candidate_files,
                report.deleted_files,
                report.reclaimed_bytes
            ),
            (7, 0, 0, 0)
        );
        assert!(prune_cache(dir.path(), 0, false).is_err());
        for name in ["dirty", "clean", "invalid", "absent"] {
            assert_eq!(fs::read(cache.join(name)).unwrap(), b"data");
        }
        assert_eq!(fs::read(meta.join("dirty")).unwrap(), br#"{"Dirty": true}"#);
        assert_eq!(
            fs::read(meta.join("clean")).unwrap(),
            br#"{"Dirty": false}"#
        );
        assert_eq!(fs::read(meta.join("invalid")).unwrap(), b"invalid");
    }
    #[test]
    fn prune_apply_refuses_missing_and_empty_caches() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        for cache in [dir.path(), missing.as_path()] {
            assert!(prune_cache(cache, 0, false).is_err());
            let report = prune_cache(cache, 0, true).unwrap();
            assert_eq!(
                (
                    report.scanned_files,
                    report.candidate_files,
                    report.deleted_files
                ),
                (0, 0, 0)
            );
        }
        assert!(!missing.exists());
    }
}
