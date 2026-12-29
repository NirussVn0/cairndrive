use anyhow::{bail, Context, Result};
use std::{collections::HashSet, path::Path};

use super::{
    drive::{DriveClient, DriveError, DriveFile, DriveFolder, PendingUpload},
    repository::ObjectStore,
};

#[path = "manifest_journal.rs"]
mod manifest_journal;
use manifest_journal::{ManifestJournal, Phase, Record};

/// The folder is dedicated to this repository; names are never used to update
/// existing objects. Every access resolves a unique generation again.
pub struct DriveStore {
    client: DriveClient,
    root: DriveFolder,
    guard: Option<std::sync::Arc<dyn Fn() -> Result<()> + Send + Sync>>,
    journal: Option<ManifestJournal>,
}

/// An exact prepared publication and unique conflicting Drive head inspected
/// for an operator. Keep it within this journal session and consume it only
/// after displaying the manifest key and IDs and receiving explicit approval.
pub struct PreparedManifestConflict {
    root: DriveFolder,
    owner: std::sync::Arc<()>,
    // Retain the exact ciphertext in memory to reject a changed journal.
    record: Record,
    conflicting: DriveFile,
}

/// Validated local state only; the remote outcome of an inflight record is
/// unknown. Status inspection never publishes or contacts Drive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManifestJournalStatus {
    Empty,
    Prepared,
    Inflight,
    Discarded,
}

impl From<Phase> for ManifestJournalStatus {
    fn from(phase: Phase) -> Self {
        match phase {
            Phase::Prepared => Self::Prepared,
            Phase::Inflight => Self::Inflight,
            Phase::Discarded => Self::Discarded,
        }
    }
}

impl PreparedManifestConflict {
    pub fn key(&self) -> &str {
        &self.record.key
    }
    pub fn reserved_id(&self) -> &str {
        self.record.upload.id().as_str()
    }
    pub fn conflicting_id(&self) -> &str {
        self.conflicting.id().as_str()
    }
    pub fn conflicting_revision(&self) -> &str {
        self.conflicting.revision().as_str()
    }
}

impl DriveStore {
    pub(super) fn for_repository(client: DriveClient, root: DriveFolder) -> Self {
        Self {
            client,
            root,
            guard: None,
            journal: None,
        }
    }

    #[cfg(test)]
    pub fn new(client: DriveClient, root: DriveFolder) -> Self {
        Self::for_repository(client, root)
    }

    pub fn guarded(
        client: DriveClient,
        root: DriveFolder,
        guard: std::sync::Arc<dyn Fn() -> Result<()> + Send + Sync>,
    ) -> Self {
        Self {
            client,
            root,
            guard: Some(guard),
            journal: None,
        }
    }

    /// Open the private, exclusively locked journal for manifest publication.
    pub fn with_manifest_journal(mut self, directory: &Path) -> Result<Self> {
        if self.journal.is_some() {
            bail!("manifest journal is already configured");
        }
        self.journal = Some(ManifestJournal::open(directory)?);
        Ok(self)
    }

    /// A job must not send another manifest while an earlier one is unresolved.
    /// Reconcile the exact inflight ID read-only, then return it to the operator
    /// instead of starting a second publication in the same invocation.
    pub(super) fn reconcile_before_job(&self) -> Result<()> {
        let journal = self
            .journal
            .as_ref()
            .context("manifest journal is not configured")?;
        let _guard = journal
            .mutex
            .lock()
            .map_err(|_| anyhow::anyhow!("manifest journal lock is poisoned"))?;
        let Some(record) = journal.load(&self.root)? else {
            return journal.sync_absence();
        };
        match record.phase {
            Phase::Prepared => {
                bail!("a prepared backup publication requires explicit reconciliation")
            }
            Phase::Discarded => bail!("an interrupted backup discard requires explicit completion"),
            Phase::Inflight => {
                self.check_root()?;
                self.client
                    .reconcile_upload(&record.upload, &record.ciphertext)?;
                self.check_root()?;
                journal.remove_verified()?;
                let id = record
                    .key
                    .strip_prefix("manifests/")
                    .filter(|id| super::repository::valid_id(id))
                    .context(
                        "reconciled a pending publication; verify it before starting another job",
                    )?;
                bail!("reconciled snapshot {id}; verify it before starting another job");
            }
        }
    }

    /// Resume a definitely unsent record or reconcile a possibly sent exact ID.
    pub fn reconcile_manifests(&self) -> Result<()> {
        let journal = self
            .journal
            .as_ref()
            .context("manifest journal is not configured")?;
        let _guard = journal
            .mutex
            .lock()
            .map_err(|_| anyhow::anyhow!("manifest journal lock is poisoned"))?;
        let Some(record) = journal.load(&self.root)? else {
            return journal.sync_absence();
        };
        if record.phase == Phase::Discarded {
            return journal.finish_discarded();
        }
        self.check_root()?;
        if self.root.id().as_str() == "root" {
            let canonical = self.client.resolve_root(&[])?;
            if record.upload.parent() != &canonical {
                bail!("manifest journal target does not match this repository");
            }
        }
        match record.phase {
            Phase::Discarded => {
                unreachable!("discarded records are handled locally before remote validation")
            }
            Phase::Prepared => {
                self.commit_manifest(journal, &record.key, &record.upload, &record.ciphertext)
            }
            Phase::Inflight => {
                self.client
                    .reconcile_upload(&record.upload, &record.ciphertext)?;
                self.check_root()?;
                journal.remove_verified()
            }
        }
    }

    /// Explicitly retry an inflight publication using only its reserved ID and
    /// durable ciphertext. A 404 permits a single send, not journal removal.
    pub fn retry_inflight_manifest(&self) -> Result<()> {
        let journal = self
            .journal
            .as_ref()
            .context("manifest journal is not configured")?;
        let _guard = journal
            .mutex
            .lock()
            .map_err(|_| anyhow::anyhow!("manifest journal lock is poisoned"))?;
        let record = journal
            .load(&self.root)?
            .context("inflight manifest journal is missing")?;
        if record.phase != Phase::Inflight {
            bail!("manifest journal is not inflight");
        }
        self.check_root()?;
        if self.root.id().as_str() == "root" {
            let canonical = self.client.resolve_root(&[])?;
            if record.upload.parent() != &canonical {
                bail!("manifest journal target does not match this repository");
            }
        }
        if self
            .client
            .reconcile_upload_or_missing(&record.upload, &record.ciphertext)?
            .is_none()
        {
            self.client
                .preflight_upload(&record.upload, &record.ciphertext)?;
            let request = self
                .client
                .prepare_upload_request(&record.upload, &record.ciphertext)?;
            self.check_root()?;
            if self.root.id().as_str() == "root" {
                let canonical = self.client.resolve_root(&[])?;
                if record.upload.parent() != &canonical {
                    bail!("manifest journal target does not match this repository");
                }
            }
            match self.client.send_preflighted_upload(
                &record.upload,
                &record.ciphertext,
                request,
                || self.check_content_target(),
            ) {
                Ok(_) => {}
                Err(DriveError::Ambiguous(_)) => {
                    self.check_root()?;
                    self.client
                        .reconcile_upload(&record.upload, &record.ciphertext)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        self.check_root()?;
        journal.remove_verified()
    }

    /// Inspect the validated local journal without publishing or contacting
    /// Drive. Empty is a point-in-time observation, not a durability claim.
    /// Legacy records are reported as Inflight; malformed records are errors.
    pub fn manifest_journal_status(&self) -> Result<ManifestJournalStatus> {
        let journal = self
            .journal
            .as_ref()
            .context("manifest journal is not configured")?;
        let _guard = journal
            .mutex
            .lock()
            .map_err(|_| anyhow::anyhow!("manifest journal lock is poisoned"))?;
        Ok(journal
            .load(&self.root)?
            .map_or(ManifestJournalStatus::Empty, |record| record.phase.into()))
    }

    /// Complete an interrupted discard without publishing or contacting
    /// Drive. Discarded and already-empty journals return Empty only after
    /// their directory entries are synced; Prepared and Inflight are left
    /// intact and returned to the caller for an explicit recovery decision.
    pub fn finish_discarded_manifest(&self) -> Result<ManifestJournalStatus> {
        let journal = self
            .journal
            .as_ref()
            .context("manifest journal is not configured")?;
        let _guard = journal
            .mutex
            .lock()
            .map_err(|_| anyhow::anyhow!("manifest journal lock is poisoned"))?;
        match journal.load(&self.root)? {
            None => journal.sync_absence()?,
            Some(record) if record.phase == Phase::Discarded => journal.finish_discarded()?,
            Some(record) => return Ok(record.phase.into()),
        }
        Ok(ManifestJournalStatus::Empty)
    }

    /// Inspect a definitely unsent record and its unique, different Drive
    /// head. Errors do not authorize discard; this value is tied to this open
    /// journal session and the exact record and head observed here.
    pub fn inspect_prepared_manifest_conflict(&self) -> Result<PreparedManifestConflict> {
        let journal = self
            .journal
            .as_ref()
            .context("manifest journal is not configured")?;
        let _guard = journal
            .mutex
            .lock()
            .map_err(|_| anyhow::anyhow!("manifest journal lock is poisoned"))?;
        let record = journal
            .load(&self.root)?
            .context("prepared manifest journal is missing")?;
        if record.phase != Phase::Prepared {
            bail!("manifest journal is not prepared");
        }
        let conflicting = self.conflicting_manifest_head(&record)?;
        Ok(PreparedManifestConflict {
            root: self.root.clone(),
            owner: journal.confirmation_owner.clone(),
            record,
            conflicting,
        })
    }

    /// Destructively discard only the exact, still-prepared local publication
    /// inspected above, after rechecking the same unique head. The caller
    /// must first obtain explicit operator confirmation. No Drive objects are
    /// changed. Inflight and legacy records are never eligible.
    ///
    /// The safety guarantee assumes cooperating local writers respect the
    /// journal lock; another same-UID process can bypass it and replace files.
    ///
    /// A successful result does not make the remote name unique or prevent a
    /// concurrent remote change. It also does not publish or recover the
    /// discarded manifest. An I/O error during marker publication can leave
    /// either the original prepared record or the discard marker; after
    /// unlink, the marker or its absence may survive. Do not call
    /// `reconcile_manifests` after an error: it can publish Prepared records.
    /// Inspect with `manifest_journal_status` and clean only Discarded using
    /// `finish_discarded_manifest`. Older versions do not understand markers.
    pub fn discard_conflicted_prepared_manifest(
        &self,
        conflict: PreparedManifestConflict,
    ) -> Result<()> {
        let journal = self
            .journal
            .as_ref()
            .context("manifest journal is not configured")?;
        let _guard = journal
            .mutex
            .lock()
            .map_err(|_| anyhow::anyhow!("manifest journal lock is poisoned"))?;
        if self.root != conflict.root
            || !std::sync::Arc::ptr_eq(&journal.confirmation_owner, &conflict.owner)
        {
            bail!("manifest discard belongs to a different repository session");
        }
        journal.require_prepared(&self.root, &conflict.record)?;
        if self.conflicting_manifest_head(&conflict.record)? != conflict.conflicting {
            bail!("manifest conflict changed before discard");
        }
        journal.mark_discarded(&self.root, &conflict.record)?;
        journal.remove_discarded()
    }

    fn conflicting_manifest_head(&self, record: &Record) -> Result<DriveFile> {
        self.check_root()?;
        if self.root.id().as_str() == "root" {
            let canonical = self.client.resolve_root(&[])?;
            if record.upload.parent() != &canonical {
                bail!("manifest journal target does not match this repository");
            }
        }
        let head = self
            .client
            .resolve_head(record.upload.parent(), record.upload.name())?
            .context("manifest has no confirmed conflicting head")?;
        if head.id() == record.upload.id() {
            bail!("manifest head uses the reserved upload ID");
        }
        self.check_root()?;
        Ok(head)
    }

    fn commit_manifest(
        &self,
        journal: &ManifestJournal,
        key: &str,
        pending: &PendingUpload,
        data: &[u8],
    ) -> Result<()> {
        // Keep the exact ciphertext and ID on all errors. A later recovery
        // retries this read-only check before it may send the prepared record.
        self.client.preflight_upload(pending, data)?;
        let request = self.client.prepare_upload_request(pending, data)?;
        // Once this rename and directory sync succeed, any crash must recover
        // via reconciliation even if the request has not left this process yet.
        journal.mark_sending(&self.root, key, pending, data)?;
        match self
            .client
            .send_preflighted_upload(pending, data, request, || self.check_content_target())
        {
            Ok(_) => {}
            Err(DriveError::Ambiguous(_)) => {
                self.check_root()?;
                self.client.reconcile_upload(pending, data)?;
            }
            Err(error) => return Err(error.into()),
        }
        self.check_root()?;
        journal.remove_verified()
    }

    fn check_root(&self) -> Result<()> {
        if let Some(guard) = &self.guard {
            guard()?;
        }
        Ok(())
    }

    fn check_content_target(&self) -> super::drive::DriveResult<()> {
        self.check_root().map_err(|_| {
            DriveError::Conflict("repository root could not be verified before sending content")
        })
    }
}

fn object_name(key: &str) -> Result<String> {
    let (namespace, suffix) = key
        .split_once('/')
        .context("invalid repository object key")?;
    if !matches!(namespace, "objects" | "manifests")
        || suffix.is_empty()
        || suffix.len() > 128
        || !suffix
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        bail!("invalid repository object key");
    }
    Ok(format!("gdh-{namespace}-{suffix}"))
}

impl ObjectStore for DriveStore {
    fn create(&self, key: &str, data: &[u8]) -> Result<()> {
        let name = object_name(key)?;
        if key.starts_with("manifests/") {
            let journal = self
                .journal
                .as_ref()
                .context("manifest journal is not configured")?;
            let _guard = journal
                .mutex
                .lock()
                .map_err(|_| anyhow::anyhow!("manifest journal lock is poisoned"))?;
            if journal.load(&self.root)?.is_some() {
                bail!("pending manifest must be reconciled before another publication");
            }
            self.check_root()?;
            let pending = self.client.prepare_upload(&self.root, &name, None)?;
            journal.save_prepared(&self.root, key, &pending, data)?;
            self.commit_manifest(journal, key, &pending, data)?;
        } else {
            self.check_root()?;
            let pending = self.client.prepare_upload(&self.root, &name, None)?;
            self.client.preflight_upload(&pending, data)?;
            let request = self.client.prepare_upload_request(&pending, data)?;
            match self
                .client
                .send_preflighted_upload(&pending, data, request, || self.check_content_target())
            {
                Ok(_) => {}
                Err(DriveError::Ambiguous(_)) => {
                    self.check_root()?;
                    self.client.reconcile_upload(&pending, data)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn read(&self, key: &str, max_bytes: usize) -> Result<Vec<u8>> {
        self.check_root()?;
        let name = object_name(key)?;
        let file = self
            .client
            .resolve_head(&self.root, &name)?
            .context("repository object is missing")?;
        let length = usize::try_from(file.size())?;
        if file.is_folder() || file.is_tombstone() || length > max_bytes {
            bail!("invalid or oversized repository object");
        }
        Ok(self.client.read_range(&file, 0, length)?)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.check_root()?;
        if !matches!(prefix, "manifests/" | "objects/") {
            bail!("invalid repository namespace");
        }
        let remote = format!("gdh-{}-", prefix.trim_end_matches('/'));
        let mut names = HashSet::new();
        for file in self.client.list_children(&self.root)? {
            let Some(suffix) = file.name().strip_prefix(&remote) else {
                continue;
            };
            let key = format!("{prefix}{suffix}");
            object_name(&key)?;
            if file.is_folder() || file.is_tombstone() || !names.insert(key) {
                bail!("invalid or duplicate repository entry");
            }
        }
        Ok(names.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    const ROOT: &str =
        r#"{"id":"root","mimeType":"application/vnd.google-apps.folder","trashed":false}"#;
    const OBJECT: &str = r#"{"id":"obj","name":"gdh-objects-abc-123","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"3","trashed":false}"#;
    const EMPTY_OBJECT: &str = r#"{"id":"newid","name":"gdh-objects-empty","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"0","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;

    struct Step {
        method: &'static str,
        path: &'static str,
        status: &'static str,
        headers: &'static str,
        body: String,
        request_body: Option<&'static str>,
        request_id: Option<&'static str>,
        fail_next_token: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
        request_bytes: Option<&'static [u8]>,
    }

    fn step(method: &'static str, path: &'static str, body: impl Into<String>) -> Step {
        Step {
            method,
            path,
            status: "200 OK",
            headers: "",
            body: body.into(),
            request_body: None,
            request_id: None,
            request_bytes: None,
            fail_next_token: None,
        }
    }

    fn store(steps: Vec<Step>) -> (DriveStore, std::thread::JoinHandle<()>) {
        store_with_token(steps, || Ok("test-token".into()))
    }

    fn store_with_token(
        steps: Vec<Step>,
        provider: impl Fn() -> anyhow::Result<String> + Send + Sync + 'static,
    ) -> (DriveStore, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let session_url = format!("{url}/session");
        let handle = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut steps = steps.into_iter();
            let mut expected = steps.next();
            while let Some(step) = expected.as_ref() {
                let (mut stream, _) = loop {
                    match listener.accept() {
                        Ok(connection) => break connection,
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(2))
                        }
                        Err(e) => panic!("test server did not receive request: {e}"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                let mut buf = [0; 4096];
                let end = loop {
                    let n = stream.read(&mut buf).unwrap();
                    assert_ne!(n, 0);
                    request.extend_from_slice(&buf[..n]);
                    if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&request[..end]).into_owned();
                let line = headers.lines().next().unwrap();
                let length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                while request.len() - end < length {
                    let n = stream.read(&mut buf).unwrap();
                    assert_ne!(n, 0);
                    request.extend_from_slice(&buf[..n]);
                }
                let root = line.starts_with("GET /drive/v3/files/root?");
                let (status, extra, body) = if root {
                    ("200 OK", "", ROOT)
                } else {
                    assert!(
                        line.starts_with(&format!("{} {}", step.method, step.path)),
                        "unexpected request: {line}"
                    );
                    if let Some(expected_body) = step.request_body {
                        let json: serde_json::Value =
                            serde_json::from_slice(&request[end..end + length]).unwrap();
                        assert_eq!(json["name"], expected_body);
                    }
                    if let Some(expected_id) = step.request_id {
                        let json: serde_json::Value =
                            serde_json::from_slice(&request[end..end + length]).unwrap();
                        assert_eq!(json["id"], expected_id);
                    }
                    if let Some(expected_bytes) = step.request_bytes {
                        assert_eq!(&request[end..end + length], expected_bytes);
                    }
                    (step.status, step.headers, step.body.as_str())
                };
                if !root {
                    if let Some(fail) = &step.fail_next_token {
                        fail.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                if !root && step.headers == "SESSION" {
                    write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\nLocation: {session_url}\r\n\r\n").unwrap();
                } else {
                    write!(stream, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}", body.len()).unwrap();
                }
                if !root {
                    expected = steps.next();
                }
            }
        });
        let client = DriveClient::with_base_url(&url, provider).unwrap();
        (DriveStore::new(client, DriveFolder::my_drive()), handle)
    }

    fn page(files: &str) -> String {
        format!(r#"{{"files":[{files}]}}"#)
    }

    #[test]
    fn key_encoding_accepts_only_bounded_repository_names() {
        assert_eq!(
            object_name("objects/abc-123").unwrap(),
            "gdh-objects-abc-123"
        );
        assert_eq!(object_name("manifests/a").unwrap(), "gdh-manifests-a");
        assert!(object_name(&format!("objects/{}", "a".repeat(128))).is_ok());
        for key in [
            "objects/",
            "other/a",
            "objects/A",
            "objects/a/b",
            "objects/a_b",
            "objects/é",
            &format!("objects/{}", "a".repeat(129)),
        ] {
            assert!(object_name(key).is_err(), "accepted {key:?}");
        }
    }

    #[test]
    fn create_empty_object_publishes_encoded_name_and_rejects_duplicate() {
        let mut create = step("POST", "/drive/v3/files?", EMPTY_OBJECT);
        create.request_body = Some("gdh-objects-empty");
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page("")),
            create,
            step("GET", "/drive/v3/files/newid?", EMPTY_OBJECT),
            step("GET", "/drive/v3/files/newid?", EMPTY_OBJECT),
            step("GET", "/drive/v3/files?", page(EMPTY_OBJECT)),
            step("GET", "/drive/v3/files?", page(EMPTY_OBJECT)),
        ]);
        store.create("objects/empty", b"").unwrap();
        assert!(store.create("objects/empty", b"").is_err());
        server.join().unwrap();
    }

    #[test]
    fn create_nonempty_object_verifies_uploaded_content() {
        let created = r#"{"id":"newid","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"3","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
        let mut start = step("POST", "/upload/drive/v3/files?", "");
        start.headers = "SESSION";
        start.request_body = Some("gdh-manifests-one");
        let mut content = step("GET", "/drive/v3/files/newid?", "abc");
        content.status = "206 Partial Content";
        content.headers = "Content-Range: bytes 0-2/3\r\n";
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page("")),
            start,
            step("PUT", "/session", ""),
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files/newid?", created),
            content,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files?", page(created)),
        ]);
        let journal = tempfile::tempdir().unwrap();
        let store = store
            .with_manifest_journal(&journal.path().join("journal"))
            .unwrap();
        store.create("manifests/one", b"abc").unwrap();
        server.join().unwrap();
    }
    #[test]
    fn ambiguous_upload_reconciles_exact_reserved_object_and_bytes() {
        let created = r#"{"id":"newid","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"3","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
        let mut start = step("POST", "/upload/drive/v3/files?", "");
        start.status = "500 Internal Server Error";
        let mut content = step("GET", "/drive/v3/files/newid?", "abc");
        content.status = "206 Partial Content";
        content.headers = "Content-Range: bytes 0-2/3\r\n";
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page("")),
            start,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files/newid?", created),
            content,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files?", page(created)),
        ]);
        let journal = tempfile::tempdir().unwrap();
        let store = store
            .with_manifest_journal(&journal.path().join("journal"))
            .unwrap();
        store.create("manifests/one", b"abc").unwrap();
        server.join().unwrap();
    }

    #[test]
    fn ambiguous_upload_with_different_content_remains_an_error() {
        let created = r#"{"id":"newid","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"3","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
        let mut start = step("POST", "/upload/drive/v3/files?", "");
        start.status = "500 Internal Server Error";
        let mut content = step("GET", "/drive/v3/files/newid?", "xyz");
        content.status = "206 Partial Content";
        content.headers = "Content-Range: bytes 0-2/3\r\n";
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page("")),
            start,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files/newid?", created),
            content,
            step("GET", "/drive/v3/files/newid?", created),
        ]);
        let journal = tempfile::tempdir().unwrap();
        let store = store
            .with_manifest_journal(&journal.path().join("journal"))
            .unwrap();
        assert!(store.create("manifests/one", b"abc").is_err());
        server.join().unwrap();
    }

    #[test]
    fn failed_token_after_request_dispatch_stays_inflight() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let fail_chunk = std::sync::Arc::new(AtomicBool::new(false));
        let provider_flag = fail_chunk.clone();
        let mut start = step("POST", "/upload/drive/v3/files?", "");
        start.headers = "SESSION";
        start.request_id = Some("newid");
        start.fail_next_token = Some(fail_chunk);
        let mut missing = step("GET", "/drive/v3/files/newid?", "{}");
        missing.status = "404 Not Found";
        let mut status = step("PUT", "/session", "");
        status.status = "404 Not Found";
        let (store, server) = store_with_token(
            vec![
                step("GET", "/drive/v3/files?", page("")),
                step(
                    "GET",
                    "/drive/v3/files/generateIds?",
                    r#"{"ids":["newid"]}"#,
                ),
                step("GET", "/drive/v3/files?", page("")),
                start,
                status,
                missing,
            ],
            move || {
                if provider_flag.swap(false, Ordering::SeqCst) {
                    anyhow::bail!("token unavailable");
                }
                Ok("test-token".into())
            },
        );
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        assert!(store.create("manifests/one", b"abc").is_err());
        let record = store
            .journal
            .as_ref()
            .unwrap()
            .load(&store.root)
            .unwrap()
            .unwrap();
        assert!(matches!(record.phase, Phase::Inflight));
        assert_eq!(record.upload.id().as_str(), "newid");
        assert_eq!(record.ciphertext, b"abc");
        assert!(store.create("manifests/two", b"").is_err());
        server.join().unwrap();
    }

    #[test]
    fn manifest_requires_a_journal_before_reserving_an_upload() {
        let (store, server) = store(vec![]);
        assert!(store.create("manifests/one", b"abc").is_err());
        server.join().unwrap();
    }

    #[test]
    fn changed_repository_after_session_start_blocks_content_and_keeps_reserved_id() {
        let mut start = step("POST", "/upload/drive/v3/files?", "");
        start.headers = "SESSION";
        let (mut store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["reserved"]}"#,
            ),
            step("GET", "/drive/v3/files?", page("")),
            start,
        ]);
        let checks = std::sync::atomic::AtomicUsize::new(0);
        store.guard = Some(std::sync::Arc::new(move || {
            if checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 {
                bail!("repository moved");
            }
            Ok(())
        }));
        let temp = tempfile::tempdir().unwrap();
        let store = store
            .with_manifest_journal(&temp.path().join("journal"))
            .unwrap();
        let error = store.create("manifests/one", b"abc").unwrap_err();
        assert!(error.to_string().contains("before sending content"));
        let journal = store.journal.as_ref().unwrap();
        let record = journal.load(&store.root).unwrap().unwrap();
        assert_eq!(record.upload.id().as_str(), "reserved");
        assert!(record.phase == Phase::Inflight);
        server.join().unwrap();
    }

    #[test]
    fn restart_reconciles_the_reserved_manifest_and_then_allows_new_writes() {
        let created = r#"{"id":"newid","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"3","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
        let next = EMPTY_OBJECT
            .replace("gdh-objects-empty", "gdh-manifests-two")
            .replace("newid", "nextid");
        let mut start = step("POST", "/upload/drive/v3/files?", "");
        start.status = "500 Internal Server Error";
        let mut missing = step("GET", "/drive/v3/files/newid?", "{}");
        missing.status = "404 Not Found";
        let mut content = step("GET", "/drive/v3/files/newid?", "abc");
        content.status = "206 Partial Content";
        content.headers = "Content-Range: bytes 0-2/3\r\n";
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page("")),
            start,
            missing,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files/newid?", created),
            content,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files?", page(created)),
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["nextid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page("")),
            step("POST", "/drive/v3/files?", &next),
            step("GET", "/drive/v3/files/nextid?", &next),
            step("GET", "/drive/v3/files/nextid?", &next),
            step("GET", "/drive/v3/files?", page(&next)),
        ]);
        let client = store.client.clone();
        let root = store.root.clone();
        let temp = tempfile::tempdir().unwrap();
        let journal = temp.path().join("journal");
        let store = store.with_manifest_journal(&journal).unwrap();
        assert!(store.create("manifests/one", b"abc").is_err());
        drop(store);
        let store = DriveStore::new(client, root)
            .with_manifest_journal(&journal)
            .unwrap();
        assert!(store.create("manifests/two", b"").is_err());
        store.reconcile_manifests().unwrap();
        store.create("manifests/two", b"").unwrap();
        server.join().unwrap();
    }

    #[test]
    fn restart_replays_a_pre_send_checkpoint_with_the_original_id_and_ciphertext() {
        let created = r#"{"id":"newid","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"3","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
        let mut start = step("POST", "/upload/drive/v3/files?", "");
        start.headers = "SESSION";
        start.request_body = Some("gdh-manifests-one");
        start.request_id = Some("newid");
        let mut upload = step("PUT", "/session", "");
        upload.request_bytes = Some(b"abc");
        let mut content = step("GET", "/drive/v3/files/newid?", "abc");
        content.status = "206 Partial Content";
        content.headers = "Content-Range: bytes 0-2/3\r\n";
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page("")),
            start,
            upload,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files/newid?", created),
            content,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files?", page(created)),
        ]);
        let client = store.client.clone();
        let root = store.root.clone();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        let pending = store
            .client
            .prepare_upload(&root, "gdh-manifests-one", None)
            .unwrap();
        store
            .journal
            .as_ref()
            .unwrap()
            .save_prepared(&root, "manifests/one", &pending, b"abc")
            .unwrap();
        drop(store);
        let store = DriveStore::new(client, root)
            .with_manifest_journal(&path)
            .unwrap();
        store.reconcile_manifests().unwrap();
        store.reconcile_manifests().unwrap();
        assert!(!path.join("pending.json").exists());
        server.join().unwrap();
    }

    #[test]
    fn initial_upload_token_failure_retains_prepared_record_for_recovery() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let fail_initial_post = std::sync::Arc::new(AtomicBool::new(false));
        let fail_from_provider = fail_initial_post.clone();
        let created = r#"{"id":"newid","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"3","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
        let mut preflight = step("GET", "/drive/v3/files?", page(""));
        preflight.fail_next_token = Some(fail_initial_post.clone());
        let mut start = step("POST", "/upload/drive/v3/files?", "");
        start.headers = "SESSION";
        start.request_id = Some("newid");
        let mut upload = step("PUT", "/session", "");
        upload.request_bytes = Some(b"abc");
        let mut content = step("GET", "/drive/v3/files/newid?", "abc");
        content.status = "206 Partial Content";
        content.headers = "Content-Range: bytes 0-2/3\r\n";
        let (store, server) = store_with_token(
            vec![
                step("GET", "/drive/v3/files?", page("")),
                step(
                    "GET",
                    "/drive/v3/files/generateIds?",
                    r#"{"ids":["newid"]}"#,
                ),
                preflight,
                step("GET", "/drive/v3/files?", page("")),
                start,
                upload,
                step("GET", "/drive/v3/files/newid?", created),
                step("GET", "/drive/v3/files/newid?", created),
                content,
                step("GET", "/drive/v3/files/newid?", created),
                step("GET", "/drive/v3/files?", page(created)),
            ],
            move || {
                if fail_from_provider.swap(false, Ordering::SeqCst) {
                    anyhow::bail!("token unavailable");
                }
                Ok("test-token".into())
            },
        );
        let client = store.client.clone();
        let root = store.root.clone();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        assert!(store.create("manifests/one", b"abc").is_err());
        let record = store
            .journal
            .as_ref()
            .unwrap()
            .load(&root)
            .unwrap()
            .unwrap();
        assert!(matches!(record.phase, Phase::Prepared));
        assert_eq!(record.upload.id().as_str(), "newid");
        assert_eq!(record.ciphertext, b"abc");
        drop(store);
        let store = DriveStore::new(client, root)
            .with_manifest_journal(&path)
            .unwrap();
        store.reconcile_manifests().unwrap();
        assert!(!path.join("pending.json").exists());
        server.join().unwrap();
    }

    #[test]
    fn empty_upload_token_failure_retains_prepared_record_for_recovery() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let fail_initial_post = std::sync::Arc::new(AtomicBool::new(false));
        let fail_from_provider = fail_initial_post.clone();
        let created = EMPTY_OBJECT.replace("gdh-objects-empty", "gdh-manifests-one");
        let mut preflight = step("GET", "/drive/v3/files?", page(""));
        preflight.fail_next_token = Some(fail_initial_post);
        let mut create = step("POST", "/drive/v3/files?", &created);
        create.request_id = Some("newid");
        let (store, server) = store_with_token(
            vec![
                step("GET", "/drive/v3/files?", page("")),
                step(
                    "GET",
                    "/drive/v3/files/generateIds?",
                    r#"{"ids":["newid"]}"#,
                ),
                preflight,
                step("GET", "/drive/v3/files?", page("")),
                create,
                step("GET", "/drive/v3/files/newid?", &created),
                step("GET", "/drive/v3/files/newid?", &created),
                step("GET", "/drive/v3/files?", page(&created)),
            ],
            move || {
                if fail_from_provider.swap(false, Ordering::SeqCst) {
                    anyhow::bail!("token unavailable");
                }
                Ok("test-token".into())
            },
        );
        let client = store.client.clone();
        let root = store.root.clone();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        assert!(store.create("manifests/one", b"").is_err());
        let record = store
            .journal
            .as_ref()
            .unwrap()
            .load(&root)
            .unwrap()
            .unwrap();
        assert!(matches!(record.phase, Phase::Prepared));
        assert_eq!(record.upload.id().as_str(), "newid");
        assert!(record.ciphertext.is_empty());
        drop(store);
        let store = DriveStore::new(client, root)
            .with_manifest_journal(&path)
            .unwrap();
        store.reconcile_manifests().unwrap();
        assert!(!path.join("pending.json").exists());
        server.join().unwrap();
    }

    #[test]
    fn confirmed_prepared_conflict_can_be_discarded() {
        let competing = r#"{"id":"other","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"0","trashed":false}"#;
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page(competing)),
            step("GET", "/drive/v3/files?", page(competing)),
            step("GET", "/drive/v3/files?", page(competing)),
        ]);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        assert!(store.create("manifests/one", b"abc").is_err());
        let conflict = store.inspect_prepared_manifest_conflict().unwrap();
        assert_eq!(conflict.key(), "manifests/one");
        assert_eq!(conflict.reserved_id(), "newid");
        assert_eq!(conflict.conflicting_id(), "other");
        store
            .discard_conflicted_prepared_manifest(conflict)
            .unwrap();
        assert!(store
            .journal
            .as_ref()
            .unwrap()
            .load(&store.root)
            .unwrap()
            .is_none());
        assert!(!path.join("pending.json").exists());
        server.join().unwrap();
    }

    #[test]
    fn unconfirmed_prepared_conflicts_do_not_authorize_discard() {
        let first = r#"{"id":"other","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"0","trashed":false}"#;
        let second = first.replace("\"id\":\"other\"", "\"id\":\"second\"");
        for (status, contents) in [
            ("200 OK", page("")),
            ("200 OK", page(&format!("{first},{second}"))),
            ("409 Conflict", "{}".to_owned()),
            ("500 Internal Server Error", "{}".to_owned()),
            (
                "200 OK",
                page(&first.replace("\"id\":\"other\"", "\"id\":\"newid\"")),
            ),
        ] {
            let mut observation = step("GET", "/drive/v3/files?", contents);
            observation.status = status;
            let (store, server) = store(vec![
                step("GET", "/drive/v3/files?", page("")),
                step(
                    "GET",
                    "/drive/v3/files/generateIds?",
                    r#"{"ids":["newid"]}"#,
                ),
                observation,
            ]);
            let temp = tempfile::tempdir().unwrap();
            let store = store
                .with_manifest_journal(&temp.path().join("journal"))
                .unwrap();
            let pending = store
                .client
                .prepare_upload(&store.root, "gdh-manifests-one", None)
                .unwrap();
            store
                .journal
                .as_ref()
                .unwrap()
                .save_prepared(&store.root, "manifests/one", &pending, b"abc")
                .unwrap();
            assert!(store.inspect_prepared_manifest_conflict().is_err());
            let record = store
                .journal
                .as_ref()
                .unwrap()
                .load(&store.root)
                .unwrap()
                .unwrap();
            assert!(matches!(record.phase, Phase::Prepared));
            assert_eq!(record.ciphertext, b"abc");
            server.join().unwrap();
        }
    }

    #[test]
    fn discard_rechecks_the_same_conflict_before_removal() {
        let competing = r#"{"id":"other","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"0","trashed":false}"#;
        let changed = competing.replace("\"id\":\"other\"", "\"id\":\"second\"");
        for replacement in [
            page(""),
            page(&changed),
            page(&competing.replace("\"version\":\"1\"", "\"version\":\"2\"")),
        ] {
            let (store, server) = store(vec![
                step("GET", "/drive/v3/files?", page("")),
                step(
                    "GET",
                    "/drive/v3/files/generateIds?",
                    r#"{"ids":["newid"]}"#,
                ),
                step("GET", "/drive/v3/files?", page(competing)),
                step("GET", "/drive/v3/files?", replacement),
            ]);
            let temp = tempfile::tempdir().unwrap();
            let store = store
                .with_manifest_journal(&temp.path().join("journal"))
                .unwrap();
            let pending = store
                .client
                .prepare_upload(&store.root, "gdh-manifests-one", None)
                .unwrap();
            store
                .journal
                .as_ref()
                .unwrap()
                .save_prepared(&store.root, "manifests/one", &pending, b"abc")
                .unwrap();
            let conflict = store.inspect_prepared_manifest_conflict().unwrap();
            assert!(store
                .discard_conflicted_prepared_manifest(conflict)
                .is_err());
            assert_eq!(
                store
                    .journal
                    .as_ref()
                    .unwrap()
                    .load(&store.root)
                    .unwrap()
                    .unwrap()
                    .ciphertext,
                b"abc"
            );
            server.join().unwrap();
        }
    }

    #[test]
    fn discard_preserves_record_when_conflict_recheck_fails() {
        let competing = r#"{"id":"other","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"0","trashed":false}"#;
        let mut unavailable = step("GET", "/drive/v3/files?", "{}");
        unavailable.status = "500 Internal Server Error";
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page(competing)),
            unavailable,
        ]);
        let temp = tempfile::tempdir().unwrap();
        let store = store
            .with_manifest_journal(&temp.path().join("journal"))
            .unwrap();
        let pending = store
            .client
            .prepare_upload(&store.root, "gdh-manifests-one", None)
            .unwrap();
        let journal = store.journal.as_ref().unwrap();
        journal
            .save_prepared(&store.root, "manifests/one", &pending, b"abc")
            .unwrap();
        let conflict = store.inspect_prepared_manifest_conflict().unwrap();
        assert!(store
            .discard_conflicted_prepared_manifest(conflict)
            .is_err());
        let record = journal.load(&store.root).unwrap().unwrap();
        assert!(matches!(record.phase, Phase::Prepared));
        assert_eq!(record.ciphertext, b"abc");
        server.join().unwrap();
    }

    #[test]
    fn stale_discard_confirmation_cannot_remove_a_replaced_record() {
        let competing = r#"{"id":"other","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"0","trashed":false}"#;
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page(competing)),
        ]);
        let temp = tempfile::tempdir().unwrap();
        let store = store
            .with_manifest_journal(&temp.path().join("journal"))
            .unwrap();
        let pending = store
            .client
            .prepare_upload(&store.root, "gdh-manifests-one", None)
            .unwrap();
        let journal = store.journal.as_ref().unwrap();
        journal
            .save_prepared(&store.root, "manifests/one", &pending, b"abc")
            .unwrap();
        let conflict = store.inspect_prepared_manifest_conflict().unwrap();
        journal.remove_verified().unwrap();
        journal
            .save_prepared(&store.root, "manifests/one", &pending, b"xyz")
            .unwrap();
        assert!(store
            .discard_conflicted_prepared_manifest(conflict)
            .is_err());
        assert_eq!(
            journal.load(&store.root).unwrap().unwrap().ciphertext,
            b"xyz"
        );
        server.join().unwrap();
    }

    #[test]
    fn discard_confirmation_cannot_remove_a_record_that_became_inflight() {
        let competing = r#"{"id":"other","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"0","trashed":false}"#;
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page(competing)),
        ]);
        let temp = tempfile::tempdir().unwrap();
        let store = store
            .with_manifest_journal(&temp.path().join("journal"))
            .unwrap();
        let pending = store
            .client
            .prepare_upload(&store.root, "gdh-manifests-one", None)
            .unwrap();
        let journal = store.journal.as_ref().unwrap();
        journal
            .save_prepared(&store.root, "manifests/one", &pending, b"abc")
            .unwrap();
        let conflict = store.inspect_prepared_manifest_conflict().unwrap();
        journal
            .mark_sending(&store.root, "manifests/one", &pending, b"abc")
            .unwrap();
        assert!(store
            .discard_conflicted_prepared_manifest(conflict)
            .is_err());
        assert!(matches!(
            journal.load(&store.root).unwrap().unwrap().phase,
            Phase::Inflight
        ));
        assert!(store.inspect_prepared_manifest_conflict().is_err());
        server.join().unwrap();
    }

    #[test]
    fn discard_holds_journal_lock_while_rechecking_root() {
        use std::sync::{mpsc, Arc, Mutex, TryLockError};
        let competing = r#"{"id":"other","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"0","trashed":false}"#;
        let (mut store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page(competing)),
            step("GET", "/drive/v3/files?", page(competing)),
        ]);
        let temp = tempfile::tempdir().unwrap();
        store = store
            .with_manifest_journal(&temp.path().join("journal"))
            .unwrap();
        let pending = store
            .client
            .prepare_upload(&store.root, "gdh-manifests-one", None)
            .unwrap();
        store
            .journal
            .as_ref()
            .unwrap()
            .save_prepared(&store.root, "manifests/one", &pending, b"abc")
            .unwrap();
        let conflict = store.inspect_prepared_manifest_conflict().unwrap();
        let (entered_tx, entered_rx) = mpsc::sync_channel(0);
        let (resume_tx, resume_rx) = mpsc::sync_channel(0);
        let resume_rx = Mutex::new(resume_rx);
        let entered = std::sync::atomic::AtomicBool::new(false);
        store.guard = Some(Arc::new(move || {
            if !entered.swap(true, std::sync::atomic::Ordering::SeqCst) {
                entered_tx.send(()).unwrap();
                resume_rx.lock().unwrap().recv().unwrap();
            }
            Ok(())
        }));
        let store = Arc::new(store);
        let worker_store = Arc::clone(&store);
        let worker =
            std::thread::spawn(move || worker_store.discard_conflicted_prepared_manifest(conflict));
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(
            store.journal.as_ref().unwrap().mutex.try_lock(),
            Err(TryLockError::WouldBlock)
        ));
        resume_tx.send(()).unwrap();
        worker.join().unwrap().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn corrupt_prepared_checkpoint_is_never_discarded() {
        let competing = r#"{"id":"other","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"0","trashed":false}"#;
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page(competing)),
        ]);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        let pending = store
            .client
            .prepare_upload(&store.root, "gdh-manifests-one", None)
            .unwrap();
        store
            .journal
            .as_ref()
            .unwrap()
            .save_prepared(&store.root, "manifests/one", &pending, b"abc")
            .unwrap();
        let conflict = store.inspect_prepared_manifest_conflict().unwrap();
        let record_path = path.join("pending.json");
        let mut bytes = std::fs::read(&record_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&record_path, &bytes).unwrap();
        assert!(store
            .discard_conflicted_prepared_manifest(conflict)
            .is_err());
        assert_eq!(std::fs::read(record_path).unwrap(), bytes);
        server.join().unwrap();
    }

    #[test]
    fn discard_confirmation_cannot_cross_journal_sessions() {
        let competing = r#"{"id":"other","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"0","trashed":false}"#;
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page(competing)),
        ]);
        let client = store.client.clone();
        let root = store.root.clone();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        let pending = store
            .client
            .prepare_upload(&root, "gdh-manifests-one", None)
            .unwrap();
        store
            .journal
            .as_ref()
            .unwrap()
            .save_prepared(&root, "manifests/one", &pending, b"abc")
            .unwrap();
        let conflict = store.inspect_prepared_manifest_conflict().unwrap();
        drop(store);
        let store = DriveStore::new(client, root.clone())
            .with_manifest_journal(&path)
            .unwrap();
        assert!(store
            .discard_conflicted_prepared_manifest(conflict)
            .is_err());
        assert_eq!(
            store
                .journal
                .as_ref()
                .unwrap()
                .load(&root)
                .unwrap()
                .unwrap()
                .ciphertext,
            b"abc"
        );
        server.join().unwrap();
    }

    #[test]
    fn local_status_and_cleanup_never_publish_prepared_or_inflight_records() {
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
        ]);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        assert_eq!(
            store.manifest_journal_status().unwrap(),
            ManifestJournalStatus::Empty
        );
        assert_eq!(
            store.finish_discarded_manifest().unwrap(),
            ManifestJournalStatus::Empty
        );
        let pending = store
            .client
            .prepare_upload(&store.root, "gdh-manifests-one", None)
            .unwrap();
        let journal = store.journal.as_ref().unwrap();
        journal
            .save_prepared(&store.root, "manifests/one", &pending, b"abc")
            .unwrap();
        assert_eq!(
            store.manifest_journal_status().unwrap(),
            ManifestJournalStatus::Prepared
        );
        assert_eq!(
            store.finish_discarded_manifest().unwrap(),
            ManifestJournalStatus::Prepared
        );
        assert_eq!(
            journal.load(&store.root).unwrap().unwrap().ciphertext,
            b"abc"
        );
        journal
            .mark_sending(&store.root, "manifests/one", &pending, b"abc")
            .unwrap();
        assert_eq!(
            store.manifest_journal_status().unwrap(),
            ManifestJournalStatus::Inflight
        );
        assert_eq!(
            store.finish_discarded_manifest().unwrap(),
            ManifestJournalStatus::Inflight
        );
        assert!(matches!(
            journal.load(&store.root).unwrap().unwrap().phase,
            Phase::Inflight
        ));
        server.join().unwrap();
    }

    #[test]
    fn interrupted_discard_marker_is_cleaned_without_uploading() {
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
        ]);
        let client = store.client.clone();
        let root = store.root.clone();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        let pending = store
            .client
            .prepare_upload(&root, "gdh-manifests-one", None)
            .unwrap();
        let journal = store.journal.as_ref().unwrap();
        journal
            .save_prepared(&root, "manifests/one", &pending, b"abc")
            .unwrap();
        let record = journal.load(&root).unwrap().unwrap();
        journal.mark_discarded(&root, &record).unwrap();
        assert_eq!(
            store.manifest_journal_status().unwrap(),
            ManifestJournalStatus::Discarded
        );
        drop(store);
        let store = DriveStore::new(client, root)
            .with_manifest_journal(&path)
            .unwrap();
        assert_eq!(
            store.manifest_journal_status().unwrap(),
            ManifestJournalStatus::Discarded
        );
        assert_eq!(
            store.finish_discarded_manifest().unwrap(),
            ManifestJournalStatus::Empty
        );
        assert!(store.inspect_prepared_manifest_conflict().is_err());
        assert_eq!(
            store.manifest_journal_status().unwrap(),
            ManifestJournalStatus::Empty
        );
        store.reconcile_manifests().unwrap();
        assert!(!path.join("pending.json").exists());
        server.join().unwrap();
    }

    #[test]
    fn conflicting_pre_send_check_retains_the_unsent_checkpoint() {
        let competing = r#"{"id":"other","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"0","trashed":false}"#;
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page(competing)),
        ]);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        let error = store.create("manifests/one", b"abc").unwrap_err();
        assert!(matches!(
            error.downcast_ref::<DriveError>(),
            Some(DriveError::Conflict(_))
        ));
        let record = store
            .journal
            .as_ref()
            .unwrap()
            .load(&store.root)
            .unwrap()
            .unwrap();
        assert_eq!(record.upload.id().as_str(), "newid");
        assert_eq!(record.ciphertext, b"abc");
        assert!(path.join("pending.json").exists());
        assert!(store.create("manifests/two", b"").is_err());
        server.join().unwrap();
    }

    #[test]
    fn recovered_prepared_checkpoint_rechecks_the_base_before_sending() {
        let competing = r#"{"id":"other","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"0","trashed":false}"#;
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page(competing)),
        ]);
        let client = store.client.clone();
        let root = store.root.clone();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        let pending = store
            .client
            .prepare_upload(&root, "gdh-manifests-one", None)
            .unwrap();
        store
            .journal
            .as_ref()
            .unwrap()
            .save_prepared(&root, "manifests/one", &pending, b"abc")
            .unwrap();
        drop(store);
        let store = DriveStore::new(client, root)
            .with_manifest_journal(&path)
            .unwrap();
        let error = store.reconcile_manifests().unwrap_err();
        assert!(matches!(
            error.downcast_ref::<DriveError>(),
            Some(DriveError::Conflict(_))
        ));
        assert!(path.join("pending.json").exists());
        assert!(store.create("manifests/two", b"").is_err());
        server.join().unwrap();
    }
    #[test]
    fn failed_recovery_preflight_retains_the_checkpoint_until_retry_succeeds() {
        let mut unavailable = step("GET", "/drive/v3/files?", "");
        unavailable.status = "500 Internal Server Error";
        let created = r#"{"id":"newid","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"3","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
        let mut start = step("POST", "/upload/drive/v3/files?", "");
        start.headers = "SESSION";
        start.request_id = Some("newid");
        let mut upload = step("PUT", "/session", "");
        upload.request_bytes = Some(b"abc");
        let mut content = step("GET", "/drive/v3/files/newid?", "abc");
        content.status = "206 Partial Content";
        content.headers = "Content-Range: bytes 0-2/3\r\n";
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            unavailable,
            step("GET", "/drive/v3/files?", page("")),
            start,
            upload,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files/newid?", created),
            content,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files?", page(created)),
        ]);
        let client = store.client.clone();
        let root = store.root.clone();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        let pending = store
            .client
            .prepare_upload(&root, "gdh-manifests-one", None)
            .unwrap();
        store
            .journal
            .as_ref()
            .unwrap()
            .save_prepared(&root, "manifests/one", &pending, b"abc")
            .unwrap();
        drop(store);
        let store = DriveStore::new(client, root)
            .with_manifest_journal(&path)
            .unwrap();
        assert!(store.reconcile_manifests().is_err());
        assert!(path.join("pending.json").exists());
        store.reconcile_manifests().unwrap();
        assert!(!path.join("pending.json").exists());
        server.join().unwrap();
    }

    #[test]
    fn durable_inflight_checkpoint_is_never_replayed_when_id_is_missing() {
        let mut missing = step("GET", "/drive/v3/files/newid?", "{}");
        missing.status = "404 Not Found";
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            missing,
        ]);
        let client = store.client.clone();
        let root = store.root.clone();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        let pending = store
            .client
            .prepare_upload(&root, "gdh-manifests-one", None)
            .unwrap();
        let journal = store.journal.as_ref().unwrap();
        journal
            .save_prepared(&root, "manifests/one", &pending, b"abc")
            .unwrap();
        journal
            .mark_sending(&root, "manifests/one", &pending, b"abc")
            .unwrap();
        drop(store);
        let store = DriveStore::new(client, root.clone())
            .with_manifest_journal(&path)
            .unwrap();
        assert!(store.reconcile_before_job().is_err());
        let record = store
            .journal
            .as_ref()
            .unwrap()
            .load(&root)
            .unwrap()
            .unwrap();
        assert_eq!(record.upload.id().as_str(), "newid");
        assert_eq!(record.ciphertext, b"abc");
        assert!(store.create("manifests/two", b"").is_err());
        server.join().unwrap();
    }

    #[test]
    fn explicit_inflight_retry_reuses_reserved_id_and_ciphertext_after_404() {
        let created = r#"{"id":"newid","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"3","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
        let mut missing = step("GET", "/drive/v3/files/newid?", "{}");
        missing.status = "404 Not Found";
        let mut start = step("POST", "/upload/drive/v3/files?", "");
        start.headers = "SESSION";
        start.request_id = Some("newid");
        let mut upload = step("PUT", "/session", "");
        upload.request_bytes = Some(b"abc");
        let mut content = step("GET", "/drive/v3/files/newid?", "abc");
        content.status = "206 Partial Content";
        content.headers = "Content-Range: bytes 0-2/3\r\n";
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            missing,
            step("GET", "/drive/v3/files?", page("")),
            start,
            upload,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files/newid?", created),
            content,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files?", page(created)),
        ]);
        let temp = tempfile::tempdir().unwrap();
        let store = store
            .with_manifest_journal(&temp.path().join("journal"))
            .unwrap();
        let pending = store
            .client
            .prepare_upload(&store.root, "gdh-manifests-one", None)
            .unwrap();
        let journal = store.journal.as_ref().unwrap();
        journal
            .save_prepared(&store.root, "manifests/one", &pending, b"abc")
            .unwrap();
        journal
            .mark_sending(&store.root, "manifests/one", &pending, b"abc")
            .unwrap();
        store.retry_inflight_manifest().unwrap();
        assert!(journal.load(&store.root).unwrap().is_none());
        server.join().unwrap();
    }

    #[test]
    fn explicit_inflight_retry_refuses_competing_head_and_unverified_results() {
        let competing = r#"{"id":"other","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"0","trashed":false}"#;
        for (status, body, competing_head) in [
            ("404 Not Found", "{}", true),
            ("403 Forbidden", "{}", false),
            ("500 Internal Server Error", "{}", false),
            ("200 OK", "{}", false),
        ] {
            let mut result = step("GET", "/drive/v3/files/newid?", body);
            result.status = status;
            let mut steps = vec![
                step("GET", "/drive/v3/files?", page("")),
                step(
                    "GET",
                    "/drive/v3/files/generateIds?",
                    r#"{"ids":["newid"]}"#,
                ),
                result,
            ];
            if competing_head {
                steps.push(step("GET", "/drive/v3/files?", page(competing)));
            }
            let (store, server) = store(steps);
            let temp = tempfile::tempdir().unwrap();
            let store = store
                .with_manifest_journal(&temp.path().join("journal"))
                .unwrap();
            let pending = store
                .client
                .prepare_upload(&store.root, "gdh-manifests-one", None)
                .unwrap();
            let journal = store.journal.as_ref().unwrap();
            journal
                .save_prepared(&store.root, "manifests/one", &pending, b"abc")
                .unwrap();
            journal
                .mark_sending(&store.root, "manifests/one", &pending, b"abc")
                .unwrap();
            assert!(store.retry_inflight_manifest().is_err(), "{status}");
            let record = journal.load(&store.root).unwrap().unwrap();
            assert_eq!(record.upload.id().as_str(), "newid");
            assert_eq!(record.ciphertext, b"abc");
            server.join().unwrap();
        }
    }

    #[test]
    fn explicit_retry_never_resends_after_content_mismatch_or_later_404() {
        let created = r#"{"id":"newid","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"3","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
        for missing_media in [false, true] {
            let mut content = step(
                "GET",
                "/drive/v3/files/newid?",
                if missing_media { "{}" } else { "xyz" },
            );
            if missing_media {
                content.status = "404 Not Found";
            } else {
                content.status = "206 Partial Content";
                content.headers = "Content-Range: bytes 0-2/3\r\n";
            }
            let mut steps = vec![
                step("GET", "/drive/v3/files?", page("")),
                step(
                    "GET",
                    "/drive/v3/files/generateIds?",
                    r#"{"ids":["newid"]}"#,
                ),
                step("GET", "/drive/v3/files/newid?", created),
                step("GET", "/drive/v3/files/newid?", created),
                content,
            ];
            if !missing_media {
                steps.push(step("GET", "/drive/v3/files/newid?", created));
            }
            let (store, server) = store(steps);
            let temp = tempfile::tempdir().unwrap();
            let store = store
                .with_manifest_journal(&temp.path().join("journal"))
                .unwrap();
            let pending = store
                .client
                .prepare_upload(&store.root, "gdh-manifests-one", None)
                .unwrap();
            let journal = store.journal.as_ref().unwrap();
            journal
                .save_prepared(&store.root, "manifests/one", &pending, b"abc")
                .unwrap();
            journal
                .mark_sending(&store.root, "manifests/one", &pending, b"abc")
                .unwrap();
            assert!(store.retry_inflight_manifest().is_err());
            assert!(journal.load(&store.root).unwrap().is_some());
            server.join().unwrap();
        }
    }

    #[test]
    fn explicit_retry_verifies_reserved_id_after_create_conflict() {
        let created = r#"{"id":"newid","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"3","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
        let mut missing = step("GET", "/drive/v3/files/newid?", "{}");
        missing.status = "404 Not Found";
        let mut conflict = step("POST", "/upload/drive/v3/files?", "{}");
        conflict.status = "409 Conflict";
        conflict.request_id = Some("newid");
        let mut content = step("GET", "/drive/v3/files/newid?", "abc");
        content.status = "206 Partial Content";
        content.headers = "Content-Range: bytes 0-2/3\r\n";
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            missing,
            step("GET", "/drive/v3/files?", page("")),
            conflict,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files/newid?", created),
            content,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files?", page(created)),
        ]);
        let temp = tempfile::tempdir().unwrap();
        let store = store
            .with_manifest_journal(&temp.path().join("journal"))
            .unwrap();
        let pending = store
            .client
            .prepare_upload(&store.root, "gdh-manifests-one", None)
            .unwrap();
        let journal = store.journal.as_ref().unwrap();
        journal
            .save_prepared(&store.root, "manifests/one", &pending, b"abc")
            .unwrap();
        journal
            .mark_sending(&store.root, "manifests/one", &pending, b"abc")
            .unwrap();
        store.retry_inflight_manifest().unwrap();
        assert!(journal.load(&store.root).unwrap().is_none());
        server.join().unwrap();
    }

    #[test]
    fn changed_prepared_record_is_not_sent() {
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page("")),
        ]);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        let pending = store
            .client
            .prepare_upload(&store.root, "gdh-manifests-one", None)
            .unwrap();
        let journal = store.journal.as_ref().unwrap();
        journal
            .save_prepared(&store.root, "manifests/one", &pending, b"abc")
            .unwrap();
        assert!(store
            .commit_manifest(journal, "manifests/one", &pending, b"xyz")
            .is_err());
        let record = journal.load(&store.root).unwrap().unwrap();
        assert_eq!(record.upload.id().as_str(), "newid");
        assert_eq!(record.ciphertext, b"abc");
        server.join().unwrap();
    }

    #[test]
    fn prepared_checkpoint_from_another_root_cannot_be_replayed() {
        let other = r#"{"id":"other","name":"other-repo","mimeType":"application/vnd.google-apps.folder","parents":["root"],"version":"1","trashed":false}"#;
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page(other)),
        ]);
        let client = store.client.clone();
        let root = store.root.clone();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        let pending = store
            .client
            .prepare_upload(&root, "gdh-manifests-one", None)
            .unwrap();
        store
            .journal
            .as_ref()
            .unwrap()
            .save_prepared(&root, "manifests/one", &pending, b"abc")
            .unwrap();
        drop(store);
        let other_root = client.resolve_root(&["other-repo"]).unwrap();
        let store = DriveStore::new(client, other_root)
            .with_manifest_journal(&path)
            .unwrap();
        assert!(store.reconcile_manifests().is_err());
        assert!(store.create("manifests/two", b"").is_err());
        assert!(path.join("pending.json").exists());
        server.join().unwrap();
    }

    #[test]
    fn missing_ambiguous_upload_is_never_replayed_or_discarded_after_restart() {
        let mut start = step("POST", "/upload/drive/v3/files?", "");
        start.status = "500 Internal Server Error";
        start.request_id = Some("newid");
        let mut missing = step("GET", "/drive/v3/files/newid?", "{}");
        missing.status = "404 Not Found";
        let mut still_missing = step("GET", "/drive/v3/files/newid?", "{}");
        still_missing.status = "404 Not Found";
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page("")),
            start,
            missing,
            still_missing,
        ]);
        let client = store.client.clone();
        let root = store.root.clone();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        assert!(store.create("manifests/one", b"abc").is_err());
        drop(store);
        let store = DriveStore::new(client, root.clone())
            .with_manifest_journal(&path)
            .unwrap();
        assert!(store.reconcile_manifests().is_err());
        let record = store
            .journal
            .as_ref()
            .unwrap()
            .load(&root)
            .unwrap()
            .unwrap();
        assert_eq!(record.upload.id().as_str(), "newid");
        assert_eq!(record.ciphertext, b"abc");
        assert!(store.create("manifests/two", b"").is_err());
        assert!(path.join("pending.json").exists());
        server.join().unwrap();
    }

    #[test]
    fn corrupted_send_state_cannot_be_replayed_as_prepared() {
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
        ]);
        let client = store.client.clone();
        let root = store.root.clone();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        let pending = store
            .client
            .prepare_upload(&root, "gdh-manifests-one", None)
            .unwrap();
        let journal = store.journal.as_ref().unwrap();
        journal
            .save_prepared(&root, "manifests/one", &pending, b"abc")
            .unwrap();
        journal
            .mark_sending(&root, "manifests/one", &pending, b"abc")
            .unwrap();
        let record_path = path.join("pending.json");
        let mut bytes = std::fs::read(&record_path).unwrap();
        let offset = bytes
            .windows(8)
            .position(|part| part == b"inflight")
            .unwrap();
        bytes[offset..offset + 8].copy_from_slice(b"prepared");
        std::fs::write(&record_path, bytes).unwrap();
        drop(store);
        let store = DriveStore::new(client, root)
            .with_manifest_journal(&path)
            .unwrap();
        assert!(store.reconcile_manifests().is_err());
        assert!(store.create("manifests/two", b"").is_err());
        assert!(record_path.exists());
        server.join().unwrap();
    }

    #[test]
    fn legacy_checkpoint_is_treated_as_possibly_sent() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::OpenOptionsExt;
        let mut missing = step("GET", "/drive/v3/files/newid?", "{}");
        missing.status = "404 Not Found";
        let (store, server) = store(vec![missing]);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal");
        let store = store.with_manifest_journal(&path).unwrap();
        let metadata = br#"{"root":{"id":"root"},"key":"manifests/one","upload":{"id":"newid","parent":{"id":"root"},"name":"gdh-manifests-one","base":null,"deleted":false}}"#;
        let mut bytes = b"GDHMJ001".to_vec();
        bytes.extend_from_slice(&(metadata.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&3u64.to_be_bytes());
        bytes.extend_from_slice(metadata);
        bytes.extend_from_slice(b"abc");
        let checksum = Sha256::digest(&bytes);
        bytes.extend_from_slice(&checksum);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path.join("pending.json"))
            .unwrap();
        file.write_all(&bytes).unwrap();
        assert_eq!(
            store.manifest_journal_status().unwrap(),
            ManifestJournalStatus::Inflight
        );
        assert_eq!(
            store.finish_discarded_manifest().unwrap(),
            ManifestJournalStatus::Inflight
        );
        assert!(store.inspect_prepared_manifest_conflict().is_err());
        assert!(store.reconcile_manifests().is_err());
        assert!(store.create("manifests/two", b"").is_err());
        assert!(path.join("pending.json").exists());
        server.join().unwrap();
    }

    #[test]
    fn restart_retains_uncertain_manifest_after_content_mismatch() {
        let created = r#"{"id":"newid","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"3","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
        let mut start = step("POST", "/upload/drive/v3/files?", "");
        start.status = "500 Internal Server Error";
        let mut missing = step("GET", "/drive/v3/files/newid?", "{}");
        missing.status = "404 Not Found";
        let mut content = step("GET", "/drive/v3/files/newid?", "xyz");
        content.status = "206 Partial Content";
        content.headers = "Content-Range: bytes 0-2/3\r\n";
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page("")),
            start,
            missing,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files/newid?", created),
            content,
            step("GET", "/drive/v3/files/newid?", created),
        ]);
        let client = store.client.clone();
        let root = store.root.clone();
        let temp = tempfile::tempdir().unwrap();
        let journal = temp.path().join("journal");
        let store = store.with_manifest_journal(&journal).unwrap();
        assert!(store.create("manifests/one", b"abc").is_err());
        drop(store);
        let store = DriveStore::new(client, root)
            .with_manifest_journal(&journal)
            .unwrap();
        assert!(store.reconcile_manifests().is_err());
        assert!(store.create("manifests/two", b"").is_err());
        server.join().unwrap();
    }

    #[test]
    fn malformed_journal_blocks_recovery_and_manifest_creation() {
        use std::os::unix::fs::OpenOptionsExt;
        let (store, server) = store(vec![]);
        let temp = tempfile::tempdir().unwrap();
        let journal = temp.path().join("journal");
        let store = store.with_manifest_journal(&journal).unwrap();
        let mut record = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(journal.join("pending.json"))
            .unwrap();
        record.write_all(b"{broken").unwrap();
        assert!(store.manifest_journal_status().is_err());
        assert!(store.finish_discarded_manifest().is_err());
        assert!(store.reconcile_manifests().is_err());
        assert!(store.create("manifests/two", b"").is_err());
        assert!(journal.join("pending.json").exists());
        server.join().unwrap();
    }

    #[test]
    fn a_journal_cannot_be_opened_concurrently() {
        let (store, server) = store(vec![]);
        let client = store.client.clone();
        let root = store.root.clone();
        let temp = tempfile::tempdir().unwrap();
        let journal = temp.path().join("journal");
        let _store = store.with_manifest_journal(&journal).unwrap();
        assert!(DriveStore::new(client, root)
            .with_manifest_journal(&journal)
            .is_err());
        server.join().unwrap();
    }

    #[test]
    fn restart_rejects_a_journal_from_another_repository() {
        let other = r#"{"id":"other","name":"other-repo","mimeType":"application/vnd.google-apps.folder","parents":["root"],"version":"1","trashed":false}"#;
        let mut start = step("POST", "/upload/drive/v3/files?", "");
        start.status = "500 Internal Server Error";
        let mut missing = step("GET", "/drive/v3/files/newid?", "{}");
        missing.status = "404 Not Found";
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page("")),
            start,
            missing,
            step("GET", "/drive/v3/files?", page(other)),
        ]);
        let client = store.client.clone();
        let temp = tempfile::tempdir().unwrap();
        let journal = temp.path().join("journal");
        let store = store.with_manifest_journal(&journal).unwrap();
        assert!(store.create("manifests/one", b"abc").is_err());
        drop(store);
        let other_root = client.resolve_root(&["other-repo"]).unwrap();
        let store = DriveStore::new(client, other_root)
            .with_manifest_journal(&journal)
            .unwrap();
        assert!(store.reconcile_manifests().is_err());
        assert!(store.create("manifests/two", b"").is_err());
        assert!(journal.join("pending.json").exists());
        server.join().unwrap();
    }

    #[test]
    fn successful_send_with_conflicting_content_remains_recoverable() {
        let created = r#"{"id":"newid","name":"gdh-manifests-one","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"3","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
        let mut start = step("POST", "/upload/drive/v3/files?", "");
        start.headers = "SESSION";
        let mut wrong = step("GET", "/drive/v3/files/newid?", "xyz");
        wrong.status = "206 Partial Content";
        wrong.headers = "Content-Range: bytes 0-2/3\r\n";
        let mut correct = step("GET", "/drive/v3/files/newid?", "abc");
        correct.status = "206 Partial Content";
        correct.headers = "Content-Range: bytes 0-2/3\r\n";
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page("")),
            step(
                "GET",
                "/drive/v3/files/generateIds?",
                r#"{"ids":["newid"]}"#,
            ),
            step("GET", "/drive/v3/files?", page("")),
            start,
            step("PUT", "/session", ""),
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files/newid?", created),
            wrong,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files/newid?", created),
            correct,
            step("GET", "/drive/v3/files/newid?", created),
            step("GET", "/drive/v3/files?", page(created)),
        ]);
        let client = store.client.clone();
        let root = store.root.clone();
        let temp = tempfile::tempdir().unwrap();
        let journal = temp.path().join("journal");
        let store = store.with_manifest_journal(&journal).unwrap();
        assert!(store.create("manifests/one", b"abc").is_err());
        assert!(journal.join("pending.json").exists());
        drop(store);
        let store = DriveStore::new(client, root)
            .with_manifest_journal(&journal)
            .unwrap();
        store.reconcile_manifests().unwrap();
        assert!(!journal.join("pending.json").exists());
        server.join().unwrap();
    }

    #[test]
    fn read_enforces_size_and_detects_conflicting_objects() {
        let mut content = step("GET", "/drive/v3/files/obj?", "abc");
        content.status = "206 Partial Content";
        content.headers = "Content-Range: bytes 0-2/3\r\n";
        let duplicate = OBJECT.replace("\"id\":\"obj\"", "\"id\":\"other\"");
        let (store, server) = store(vec![
            step("GET", "/drive/v3/files?", page(OBJECT)),
            step("GET", "/drive/v3/files/obj?", OBJECT),
            content,
            step("GET", "/drive/v3/files/obj?", OBJECT),
            step("GET", "/drive/v3/files?", page(OBJECT)),
            step(
                "GET",
                "/drive/v3/files?",
                page(&format!("{OBJECT},{duplicate}")),
            ),
            step("GET", "/drive/v3/files?", page("")),
        ]);
        assert_eq!(store.read("objects/abc-123", 3).unwrap(), b"abc");
        assert!(store.read("objects/abc-123", 2).is_err());
        assert!(store.read("objects/abc-123", 3).is_err());
        assert!(store.read("objects/missing", 3).is_err());
        server.join().unwrap();
    }

    #[test]
    fn refuses_repository_operations_after_root_identity_changes() {
        let before = r#"{"id":"old","name":"repo","mimeType":"application/vnd.google-apps.folder","parents":["root"],"version":"1","trashed":false}"#;
        let after = before.replace("\"old\"", "\"new\"");
        let (mut store, server) = store(vec![
            step("GET", "/drive/v3/files?", page(before)),
            step("GET", "/drive/v3/files?", page(&after)),
        ]);
        let client = store.client.clone();
        let expected = client.resolve_root(&["repo"]).unwrap();
        store.guard = Some(std::sync::Arc::new(move || {
            anyhow::ensure!(
                client.resolve_root(&["repo"])? == expected,
                "repository root changed"
            );
            Ok(())
        }));
        assert!(store.list("objects/").is_err());
        server.join().unwrap();
    }

    #[test]
    fn listings_are_complete_namespace_scoped_and_reject_duplicates() {
        let manifest = OBJECT
            .replace("\"obj\"", "\"manifest\"")
            .replace("gdh-objects-abc-123", "gdh-manifests-def");
        let duplicate = OBJECT.replace("\"id\":\"obj\"", "\"id\":\"other\"");
        let (store, server) = store(vec![
            step(
                "GET",
                "/drive/v3/files?",
                format!(r#"{{"files":[{OBJECT}],"nextPageToken":"next"}}"#),
            ),
            step("GET", "/drive/v3/files?", page(&manifest)),
            step(
                "GET",
                "/drive/v3/files?",
                page(&format!("{OBJECT},{duplicate}")),
            ),
            step("GET", "/drive/v3/files?", page("")),
        ]);
        assert_eq!(store.list("objects/").unwrap(), vec!["objects/abc-123"]);
        assert!(store.list("objects/").is_err());
        assert!(store.list("objects/").unwrap().is_empty());
        assert!(store.list("other/").is_err());
        server.join().unwrap();
    }
}
