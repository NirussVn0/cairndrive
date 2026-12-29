use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

fn fixture() -> (tempfile::TempDir, PathBuf, Settings) {
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("profile/config.toml");
    let mut cfg = AppConfig::default_for_home(home.path());
    cfg.partitions.clear();
    cfg.auth.client_secret = Some("sensitive-value".into());
    cfg.save(&config).unwrap();
    let source = home.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("example"), b"abc").unwrap();
    let settings = Settings {
        jobs: vec![Job {
            id: "local".into(),
            name: "Local files".into(),
            directories: vec![source],
            ..Job::default()
        }],
        ..Settings::default()
    };
    (home, config, settings)
}

#[test]
fn local_preview_needs_no_drive_and_never_authorizes_a_run() {
    let (_home, path, next) = fixture();
    save(&path, &Settings::default(), &next).unwrap();
    let text = execute_reviewed(&path, Action::Preview("local".into()), &next).unwrap();
    assert!(text.contains("1 files, 3 bytes"), "{text}");
    assert!(!text.contains("sensitive-value"));
    assert!(execute_reviewed(&path, Action::Run("local".into()), &next)
        .unwrap_err()
        .to_string()
        .contains("Bind"));
    assert_eq!(last_success(&path, "local").unwrap(), None);
    let mut stale = next.clone();
    stale.jobs[0].untracked = true;
    assert!(
        execute_reviewed(&path, Action::Preview("local".into()), &stale)
            .unwrap_err()
            .to_string()
            .contains("Reload")
    );
}

#[test]
fn approval_survives_rename_but_not_selection_or_time_changes() {
    let (_home, path, mut next) = fixture();
    next.jobs[0].schedule = Some("02:00".into());
    let digest = approval(&next.jobs[0]).unwrap();
    next.jobs[0].name = "New name".into();
    assert_eq!(approval(&next.jobs[0]).unwrap(), digest);
    next.jobs[0].schedule = Some("02:01".into());
    assert_ne!(approval(&next.jobs[0]).unwrap(), digest);
    next.jobs[0].schedule = Some("02:00".into());
    next.jobs[0].agents = true;
    save(&path, &Settings::default(), &next).unwrap();
    assert!(
        execute_approved(&path, Action::Run("local".into()), Some(&digest))
            .unwrap_err()
            .to_string()
            .contains("reapply")
    );
    assert!(
        execute_approved(&path, Action::Schedule("local".into()), None)
            .unwrap_err()
            .to_string()
            .contains("verify")
    );
}

#[test]
fn refuse_stale_unsafe_or_unreadable_state_without_replacing_it() {
    let (home, path, next) = fixture();
    let dir = state(&path).unwrap();
    let guard = lock(&dir).unwrap();
    assert!(save(&path, &Settings::default(), &next).is_err());
    drop(guard);
    save(&path, &Settings::default(), &next).unwrap();
    let file = dir.join("settings.json");
    let bytes = fs::read(&file).unwrap();
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!String::from_utf8(bytes.clone())
        .unwrap()
        .contains("sensitive-value"));
    assert!(save(&path, &Settings::default(), &Settings::default()).is_err());
    assert_eq!(fs::read(&file).unwrap(), bytes);
    fs::write(&file, b"{\"version\":3,\"profile_label\":\"\",\"jobs\":[]}").unwrap();
    assert!(load(&path).is_err());
    fs::write(&file, b"{").unwrap();
    assert!(save(&path, &next, &next).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"{");
    let target = home.path().join("other");
    fs::rename(&file, &target).unwrap();
    symlink(&target, &file).unwrap();
    assert!(load(&path).is_err());
}

#[test]
fn invalid_time_labels_and_profile_sources_are_not_accepted() {
    let (_home, path, mut next) = fixture();
    for bad in ["24:00", "1:00", "12:60", "12:3é", "12:00\n"] {
        next.jobs[0].schedule = Some(bad.into());
        assert!(validate(&next).is_err());
    }
    next.jobs[0].schedule = None;
    next.profile_label = "\x1b[0m".into();
    assert!(validate(&next).is_err());
    next.profile_label.clear();
    next.jobs[0].directories = vec![path.parent().unwrap().to_owned()];
    save(&path, &Settings::default(), &next).unwrap();
    assert!(execute_reviewed(&path, Action::Preview("local".into()), &next).is_err());
}

#[test]
fn verification_rejects_modified_short_and_long_restores() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("source");
    let b = dir.path().join("restored");
    fs::write(&a, b"hello").unwrap();
    for bad in ["hell", "hellX", "hello!"] {
        fs::write(&b, bad).unwrap();
        assert!(compare_files(&a, &b).is_err());
    }
}
