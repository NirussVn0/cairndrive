//! Parent-scoped Drive transport with immutable, conflict-detecting generations.
//!
//! Drive does not provide a proven compare-and-swap for this protocol. A writer
//! can succeed and a competing sibling can appear later: every reader must
//! resolve the complete generation chain and reject branches. Never discard
//! staged bytes after an ambiguous result. Persist `PendingUpload` before the
//! first commit attempt; explicit recovery may replay only the same reserved ID.

use reqwest::blocking::{Client, Request, RequestBuilder, Response};
use reqwest::header::{CONTENT_RANGE, CONTENT_TYPE, LOCATION, RANGE};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

const FOLDER_MIME: &str = "application/vnd.google-apps.folder";
const SHORTCUT_MIME: &str = "application/vnd.google-apps.shortcut";
const BINARY_MIME: &str = "application/octet-stream";
const FIELDS: &str = "id,name,mimeType,parents,version,size,trashed,appProperties";
const CHUNK: usize = 8 * 1024 * 1024;
const MAX_JSON: u64 = 8 * 1024 * 1024;
const MAX_PAGES: usize = 10_000;

pub type DriveResult<T> = Result<T, DriveError>;

#[derive(Debug, thiserror::Error)]
pub enum DriveError {
    #[error("Drive authentication failed: {0}")]
    Authentication(&'static str),
    #[error("Drive transport failed: {0}")]
    Transport(&'static str),
    #[error("Drive protocol error: {0}")]
    Protocol(&'static str),
    #[error("Drive conflict: {0}")]
    Conflict(&'static str),
    #[error("Drive operation outcome is ambiguous for file {0:?}")]
    Ambiguous(FileId),
    #[error("Drive object not found: {0}")]
    NotFound(&'static str),
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct FileId(String);
impl FileId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Revision(String);
impl Revision {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DriveFolder {
    id: FileId,
}
impl DriveFolder {
    pub fn my_drive() -> Self {
        Self {
            id: FileId("root".into()),
        }
    }
    pub fn id(&self) -> &FileId {
        &self.id
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Generation {
    base_id: Option<FileId>,
    base_revision: Option<Revision>,
    deleted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DriveFile {
    id: FileId,
    name: String,
    mime_type: String,
    parent: FileId,
    revision: Revision,
    size: u64,
    generation: Option<Generation>,
}
impl DriveFile {
    pub fn id(&self) -> &FileId {
        &self.id
    }
    pub fn revision(&self) -> &Revision {
        &self.revision
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn is_folder(&self) -> bool {
        self.mime_type == FOLDER_MIME
    }
    pub fn is_tombstone(&self) -> bool {
        self.generation.as_ref().is_some_and(|g| g.deleted)
    }
    pub fn as_folder(&self) -> DriveResult<DriveFolder> {
        if !self.is_folder() {
            return Err(DriveError::Conflict("object is not a folder"));
        }
        Ok(DriveFolder {
            id: self.id.clone(),
        })
    }
}

/// Persist this record before starting an upload. It identifies exactly one
/// preallocated Drive ID; it is not a server-side write lock.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PendingUpload {
    id: FileId,
    parent: DriveFolder,
    name: String,
    base: Option<DriveFile>,
    deleted: bool,
}
impl PendingUpload {
    pub fn id(&self) -> &FileId {
        &self.id
    }
    pub fn parent(&self) -> &DriveFolder {
        &self.parent
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn base(&self) -> Option<&DriveFile> {
        self.base.as_ref()
    }
    pub fn is_tombstone(&self) -> bool {
        self.deleted
    }
}

/// Persist before sending folder creation; Drive name uniqueness is not atomic.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingFolder {
    id: FileId,
    parent: DriveFolder,
    name: String,
}
impl PendingFolder {
    pub fn id(&self) -> &FileId {
        &self.id
    }
    pub fn parent(&self) -> &DriveFolder {
        &self.parent
    }
    pub fn name(&self) -> &str {
        &self.name
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireFile {
    id: String,
    name: String,
    mime_type: String,
    parents: Vec<String>,
    version: String,
    size: Option<String>,
    #[serde(default)]
    trashed: bool,
    #[serde(default)]
    app_properties: HashMap<String, String>,
    owned_by_me: Option<bool>,
    shared: Option<bool>,
    drive_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    files: Vec<WireFile>,
    next_page_token: Option<String>,
    #[serde(default)]
    incomplete_search: bool,
}

#[derive(Deserialize)]
struct Ids {
    ids: Vec<String>,
}

#[derive(Clone)]
pub struct DriveClient {
    http: Client,
    base: reqwest::Url,
    token: Arc<dyn Fn() -> anyhow::Result<Zeroizing<String>> + Send + Sync>,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 1024
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

fn validate_name(name: &str) -> DriveResult<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(DriveError::Protocol("invalid path component"));
    }
    Ok(())
}

fn wire_file(wire: WireFile, parent: &FileId) -> DriveResult<DriveFile> {
    if !valid_id(&wire.id)
        || wire.parents.len() != 1
        || wire.parents[0] != parent.0
        || wire.trashed
        || wire.version.is_empty()
    {
        return Err(DriveError::Protocol(
            "invalid parent, identity, revision or trashed object",
        ));
    }
    validate_name(&wire.name)?;
    let generation = if wire.app_properties.contains_key("gdhGeneration") {
        if wire.app_properties.get("gdhGeneration").map(String::as_str) != Some("1") {
            return Err(DriveError::Conflict("unknown generation format"));
        }
        let base_id = wire
            .app_properties
            .get("gdhBaseId")
            .ok_or(DriveError::Conflict("missing generation predecessor"))?;
        let base_revision = wire
            .app_properties
            .get("gdhBaseRevision")
            .ok_or(DriveError::Conflict("missing predecessor revision"))?;
        let (base_id, base_revision) = if base_id == "-" && base_revision == "-" {
            (None, None)
        } else if valid_id(base_id) && !base_revision.is_empty() && base_revision != "-" {
            (
                Some(FileId(base_id.clone())),
                Some(Revision(base_revision.clone())),
            )
        } else {
            return Err(DriveError::Conflict("invalid generation predecessor"));
        };
        let deleted = match wire.app_properties.get("gdhDeleted").map(String::as_str) {
            None => false,
            Some("1") => true,
            _ => return Err(DriveError::Conflict("invalid tombstone marker")),
        };
        Some(Generation {
            base_id,
            base_revision,
            deleted,
        })
    } else {
        if wire.app_properties.keys().any(|key| key.starts_with("gdh")) {
            return Err(DriveError::Conflict("incomplete generation metadata"));
        }
        None
    };
    let size = match wire.size {
        Some(size) => size
            .parse()
            .map_err(|_| DriveError::Protocol("invalid file size"))?,
        None if wire.mime_type == FOLDER_MIME || wire.mime_type == SHORTCUT_MIME => 0,
        None => return Err(DriveError::Protocol("file size missing")),
    };
    if generation.as_ref().is_some_and(|g| g.deleted) && size != 0 {
        return Err(DriveError::Conflict("nonempty tombstone"));
    }
    Ok(DriveFile {
        id: FileId(wire.id),
        name: wire.name,
        mime_type: wire.mime_type,
        parent: parent.clone(),
        revision: Revision(wire.version),
        size,
        generation,
    })
}

fn status_error(response: &Response) -> DriveError {
    match response.status().as_u16() {
        401 | 403 => DriveError::Authentication("server rejected credentials"),
        404 => DriveError::NotFound("server did not find the object"),
        409 | 412 => DriveError::Conflict("server rejected the operation"),
        _ => DriveError::Transport("server rejected the request"),
    }
}

fn json_response<T: serde::de::DeserializeOwned>(response: Response) -> DriveResult<T> {
    if !response.status().is_success() {
        return Err(status_error(&response));
    }
    let mut bytes = Vec::new();
    response
        .take(MAX_JSON + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| DriveError::Transport("reading response failed"))?;
    if bytes.len() as u64 > MAX_JSON {
        return Err(DriveError::Protocol("response exceeds limit"));
    }
    serde_json::from_slice(&bytes).map_err(|_| DriveError::Protocol("invalid JSON response"))
}

impl DriveClient {
    pub fn new(
        provider: impl Fn() -> anyhow::Result<String> + Send + Sync + 'static,
    ) -> DriveResult<Self> {
        Self::build("https://www.googleapis.com/", provider)
    }

    #[cfg(test)]
    pub(crate) fn with_base_url(
        base: &str,
        provider: impl Fn() -> anyhow::Result<String> + Send + Sync + 'static,
    ) -> DriveResult<Self> {
        let url =
            reqwest::Url::parse(base).map_err(|_| DriveError::Protocol("invalid base URL"))?;
        if url.scheme() != "http" || url.host_str() != Some("127.0.0.1") {
            return Err(DriveError::Protocol("test endpoint must be loopback"));
        }
        Self::build(base, provider)
    }

    fn build(
        base: &str,
        provider: impl Fn() -> anyhow::Result<String> + Send + Sync + 'static,
    ) -> DriveResult<Self> {
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|_| DriveError::Transport("client initialization failed"))?;
        let base =
            reqwest::Url::parse(base).map_err(|_| DriveError::Protocol("invalid base URL"))?;
        Ok(Self {
            http,
            base,
            token: Arc::new(move || provider().map(Zeroizing::new)),
        })
    }

    fn endpoint(&self, path: &str) -> DriveResult<reqwest::Url> {
        self.base
            .join(path)
            .map_err(|_| DriveError::Protocol("invalid endpoint"))
    }

    fn access_token(&self) -> DriveResult<Zeroizing<String>> {
        let token =
            (self.token)().map_err(|_| DriveError::Authentication("token provider failed"))?;
        if token.is_empty() {
            return Err(DriveError::Authentication("empty token"));
        }
        Ok(token)
    }

    fn authorize(&self, request: RequestBuilder) -> DriveResult<Request> {
        let token = self.access_token()?;
        request
            .bearer_auth(token.as_str())
            .build()
            .map_err(|_| DriveError::Protocol("building authorized request failed"))
    }

    fn send(&self, request: RequestBuilder) -> DriveResult<Response> {
        let request = self.authorize(request)?;
        self.http
            .execute(request)
            .map_err(|_| DriveError::Transport("request failed"))
    }

    fn user_identity(&self, token: &str) -> DriveResult<String> {
        #[derive(Deserialize)]
        struct About {
            user: User,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct User {
            permission_id: String,
        }
        let url = self.endpoint("/drive/v3/about")?;
        let request = self
            .http
            .get(url)
            .query(&[("fields", "user(permissionId)")]);
        let about: About = json_response(
            request
                .bearer_auth(token)
                .send()
                .map_err(|_| DriveError::Transport("checking Drive user failed"))?,
        )?;
        if !valid_id(&about.user.permission_id) {
            return Err(DriveError::Protocol("invalid Drive user identity"));
        }
        Ok(format!("{:x}", Sha256::digest(about.user.permission_id)))
    }

    /// Bind the identity to the exact bearer used for requests, not just the
    /// token file. A refreshed or replaced bearer needs its own proof.
    pub(super) fn checked_user(&self, expected: Option<&str>) -> DriveResult<(Self, String)> {
        let token = self.access_token()?;
        let identity = self.user_identity(&token)?;
        if expected.is_some_and(|id| id != identity) {
            return Err(DriveError::Authentication(
                "Drive user does not match the job pin",
            ));
        }
        let source = self.clone();
        let verified = Mutex::new(token);
        let user = identity.clone();
        let mut checked = self.clone();
        checked.token = Arc::new(move || {
            let token = source.access_token()?;
            let mut previous = verified
                .lock()
                .map_err(|_| DriveError::Authentication("Drive identity lock failed"))?;
            if token.as_str() != previous.as_str() {
                if source.user_identity(&token)? != user {
                    return Err(
                        DriveError::Authentication("Drive user changed during the job").into(),
                    );
                }
                *previous = Zeroizing::new(token.to_string());
            }
            Ok(token)
        });
        Ok((checked, identity))
    }

    pub(super) fn canonical_folder(&self, folder: &DriveFolder) -> DriveResult<DriveFolder> {
        if folder.id.as_str() != "root" {
            return Ok(folder.clone());
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Root {
            id: String,
            mime_type: String,
            #[serde(default)]
            trashed: bool,
        }
        let url = self.endpoint("/drive/v3/files/root")?;
        let root: Root = json_response(
            self.send(
                self.http
                    .get(url)
                    .query(&[("fields", "id,mimeType,trashed")]),
            )?,
        )?;
        if !valid_id(&root.id) || root.mime_type != FOLDER_MIME || root.trashed {
            return Err(DriveError::Protocol("invalid My Drive root"));
        }
        Ok(DriveFolder {
            id: FileId(root.id),
        })
    }

    /// Returns all direct children, including raw generation records and
    /// shortcuts. Resolve each logical name with `resolve_head` before use.
    pub fn list_children(&self, parent: &DriveFolder) -> DriveResult<Vec<DriveFile>> {
        self.list_matching_children(parent, None)
    }

    fn list_matching_children(
        &self,
        parent: &DriveFolder,
        name: Option<&str>,
    ) -> DriveResult<Vec<DriveFile>> {
        self.list_children_with_policy(parent, name, false)
    }

    fn list_children_with_policy(
        &self,
        parent: &DriveFolder,
        name: Option<&str>,
        private: bool,
    ) -> DriveResult<Vec<DriveFile>> {
        if !valid_id(parent.id.as_str()) {
            return Err(DriveError::Protocol("invalid parent ID"));
        }
        let canonical = self.canonical_folder(parent)?;
        let parent = &canonical;
        let url = self.endpoint("/drive/v3/files")?;
        let mut query = format!("'{}' in parents and trashed = false", parent.id.0);
        if let Some(name) = name {
            validate_name(name)?;
            let escaped = name.replace('\\', "\\\\").replace('\'', "\\'");
            query.push_str(&format!(" and name = '{escaped}'"));
        }
        let privacy_fields = if private {
            ",ownedByMe,shared,driveId"
        } else {
            ""
        };
        let fields = format!("nextPageToken,incompleteSearch,files({FIELDS}{privacy_fields})");
        let mut page_token = None::<String>;
        let mut seen_tokens = HashSet::new();
        let mut seen_ids = HashSet::new();
        let mut files = Vec::new();
        for _ in 0..MAX_PAGES {
            let mut request = self.http.get(url.clone()).query(&[
                ("q", query.as_str()),
                ("fields", fields.as_str()),
                ("pageSize", "1000"),
                ("spaces", "drive"),
            ]);
            if let Some(token) = &page_token {
                request = request.query(&[("pageToken", token)]);
            }
            let page: Page = json_response(self.send(request)?)?;
            if page.incomplete_search {
                return Err(DriveError::Protocol("incomplete Drive listing"));
            }
            for file in page.files {
                if name.is_some_and(|name| file.name != name) {
                    continue;
                }
                if private
                    && (file.owned_by_me != Some(true)
                        || file.shared != Some(false)
                        || file.drive_id.is_some())
                {
                    return Err(DriveError::Conflict(
                        "backup folder must be private and owned by the Drive user",
                    ));
                }
                let file = wire_file(file, &parent.id)?;
                if !seen_ids.insert(file.id.clone()) {
                    return Err(DriveError::Conflict("duplicate ID in listing"));
                }
                files.push(file);
            }
            match page.next_page_token {
                None => return Ok(files),
                Some(token) if !token.is_empty() && seen_tokens.insert(token.clone()) => {
                    page_token = Some(token)
                }
                _ => return Err(DriveError::Protocol("invalid pagination token")),
            }
        }
        Err(DriveError::Protocol("too many listing pages"))
    }

    pub fn resolve_root(&self, path: &[&str]) -> DriveResult<DriveFolder> {
        let mut parent = self.canonical_folder(&DriveFolder::my_drive())?;
        for component in path {
            parent = self.root_child(&parent, component, false)?;
        }
        Ok(parent)
    }

    pub(super) fn root_child(
        &self,
        parent: &DriveFolder,
        name: &str,
        private: bool,
    ) -> DriveResult<DriveFolder> {
        let mut matches = self
            .list_children_with_policy(parent, Some(name), private)?
            .into_iter();
        let found = matches.next().ok_or(DriveError::NotFound("folder"))?;
        if matches.next().is_some() || !found.is_folder() || found.generation.is_some() {
            return Err(DriveError::Conflict("ambiguous folder or shortcut"));
        }
        found.as_folder()
    }

    /// Resolve every generation, including a unique tombstone head.
    pub fn resolve_head(&self, parent: &DriveFolder, name: &str) -> DriveResult<Option<DriveFile>> {
        validate_name(name)?;
        let files = self.list_matching_children(parent, Some(name))?;
        if files.is_empty() {
            return Ok(None);
        }
        if files.iter().any(|f| {
            f.is_folder()
                || f.mime_type == SHORTCUT_MIME
                || f.mime_type.starts_with("application/vnd.google-apps.")
        }) {
            return Err(DriveError::Conflict(
                "name refers to a folder, shortcut or native document",
            ));
        }
        let by_id: HashMap<_, _> = files.iter().map(|f| (&f.id, f)).collect();
        let mut children = HashSet::new();
        let mut roots = 0usize;
        for file in &files {
            match file.generation.as_ref().and_then(|g| g.base_id.as_ref()) {
                None => roots += 1,
                Some(id) => {
                    let base = by_id
                        .get(id)
                        .ok_or(DriveError::Conflict("missing generation predecessor"))?;
                    if file
                        .generation
                        .as_ref()
                        .and_then(|g| g.base_revision.as_ref())
                        != Some(&base.revision)
                        || !children.insert(id)
                    {
                        return Err(DriveError::Conflict(
                            "changed predecessor or competing generations",
                        ));
                    }
                }
            }
        }
        if roots != 1 {
            return Err(DriveError::Conflict("multiple generation roots"));
        }
        let mut heads = files.iter().filter(|f| !children.contains(&f.id));
        let head = heads
            .next()
            .ok_or(DriveError::Conflict("cyclic generations"))?;
        if heads.next().is_some() {
            return Err(DriveError::Conflict("competing generation heads"));
        }
        // An isolated cycle can coexist with one ordinary root/head.
        let mut cursor = head;
        let mut visited = 1usize;
        while let Some(id) = cursor.generation.as_ref().and_then(|g| g.base_id.as_ref()) {
            cursor = by_id
                .get(id)
                .ok_or(DriveError::Conflict("missing predecessor"))?;
            visited += 1;
            if visited > files.len() {
                return Err(DriveError::Conflict("cyclic generations"));
            }
        }
        if visited != files.len() {
            return Err(DriveError::Conflict("disconnected generations"));
        }
        Ok(Some(head.clone()))
    }

    pub fn resolve_generation(
        &self,
        parent: &DriveFolder,
        name: &str,
    ) -> DriveResult<Option<DriveFile>> {
        Ok(self
            .resolve_head(parent, name)?
            .filter(|f| !f.is_tombstone()))
    }

    fn metadata(&self, file: &DriveFile) -> DriveResult<DriveFile> {
        if !valid_id(file.id.as_str()) || !valid_id(file.parent.as_str()) {
            return Err(DriveError::Protocol("invalid object identity"));
        }
        let url = self.endpoint(&format!("/drive/v3/files/{}", file.id.as_str()))?;
        let wire: WireFile =
            json_response(self.send(self.http.get(url).query(&[("fields", FIELDS)]))?)?;
        let current = wire_file(wire, &file.parent)?;
        if &current != file {
            return Err(DriveError::Conflict("object changed or moved"));
        }
        Ok(current)
    }

    /// Reads no more than `length` bytes and rejects changed revisions and
    /// incorrect or ignored HTTP byte ranges.
    pub fn read_range(&self, file: &DriveFile, offset: u64, length: usize) -> DriveResult<Vec<u8>> {
        if file.is_folder()
            || file.is_tombstone()
            || file.mime_type.starts_with("application/vnd.google-apps.")
        {
            return Err(DriveError::Conflict("object is not readable file content"));
        }
        self.metadata(file)?;
        let length = (file.size.saturating_sub(offset)).min(length as u64);
        if length == 0 {
            return Ok(Vec::new());
        }
        let end = offset
            .checked_add(length - 1)
            .ok_or(DriveError::Protocol("range overflow"))?;
        let url = self.endpoint(&format!("/drive/v3/files/{}", file.id.as_str()))?;
        let response = self.send(
            self.http
                .get(url)
                .query(&[("alt", "media")])
                .header(RANGE, format!("bytes={offset}-{end}")),
        )?;
        if response.status().as_u16() != 206 {
            return Err(if response.status().is_success() {
                DriveError::Protocol("server ignored byte range")
            } else {
                status_error(&response)
            });
        }
        let expected = format!("bytes {offset}-{end}/{}", file.size);
        if response
            .headers()
            .get(CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            != Some(expected.as_str())
        {
            return Err(DriveError::Protocol("incorrect content range"));
        }
        let mut bytes = Vec::new();
        response
            .take(length + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| DriveError::Transport("reading file content failed"))?;
        if bytes.len() as u64 != length {
            return Err(DriveError::Protocol("incorrect range length"));
        }
        self.metadata(file)?;
        Ok(bytes)
    }

    fn generate_id(&self) -> DriveResult<FileId> {
        let url = self.endpoint("/drive/v3/files/generateIds")?;
        let ids: Ids = json_response(
            self.send(
                self.http
                    .get(url)
                    .query(&[("count", "1"), ("space", "drive")]),
            )?,
        )?;
        if ids.ids.len() != 1 || !valid_id(&ids.ids[0]) {
            return Err(DriveError::Protocol("invalid generated ID"));
        }
        Ok(FileId(ids.ids.into_iter().next().unwrap()))
    }

    fn check_base(
        &self,
        parent: &DriveFolder,
        name: &str,
        base: Option<&DriveFile>,
    ) -> DriveResult<()> {
        let current = self.resolve_head(parent, name)?;
        if current.as_ref() != base {
            return Err(DriveError::Conflict("base is no longer the unique head"));
        }
        Ok(())
    }

    pub fn prepare_upload(
        &self,
        parent: &DriveFolder,
        name: &str,
        base: Option<&DriveFile>,
    ) -> DriveResult<PendingUpload> {
        self.prepare(parent, name, base, false)
    }

    pub fn prepare_tombstone(
        &self,
        parent: &DriveFolder,
        name: &str,
        base: &DriveFile,
    ) -> DriveResult<PendingUpload> {
        if base.is_tombstone() {
            return Err(DriveError::Conflict("already deleted"));
        }
        self.prepare(parent, name, Some(base), true)
    }

    fn prepare(
        &self,
        parent: &DriveFolder,
        name: &str,
        base: Option<&DriveFile>,
        deleted: bool,
    ) -> DriveResult<PendingUpload> {
        validate_name(name)?;
        let canonical = self.canonical_folder(parent)?;
        let parent = &canonical;
        self.check_base(parent, name, base)?;
        let id = self.generate_id()?;
        Ok(PendingUpload {
            id,
            parent: parent.clone(),
            name: name.into(),
            base: base.cloned(),
            deleted,
        })
    }

    fn upload_metadata(pending: &PendingUpload) -> serde_json::Value {
        let mut properties = serde_json::Map::new();
        properties.insert("gdhGeneration".into(), "1".into());
        properties.insert(
            "gdhBaseId".into(),
            pending.base.as_ref().map_or("-", |f| f.id.as_str()).into(),
        );
        properties.insert(
            "gdhBaseRevision".into(),
            pending
                .base
                .as_ref()
                .map_or("-", |f| f.revision.as_str())
                .into(),
        );
        if pending.deleted {
            properties.insert("gdhDeleted".into(), "1".into());
        }
        serde_json::json!({"id": pending.id.as_str(), "name": pending.name, "parents": [pending.parent.id.as_str()], "mimeType": BINARY_MIME, "appProperties": properties})
    }

    /// Initiates once. After an ambiguous result, reconcile the exact ID;
    /// only explicit journal recovery may replay it after a metadata 404.
    pub fn commit_upload(&self, pending: &PendingUpload, content: &[u8]) -> DriveResult<DriveFile> {
        self.preflight_upload(pending, content)?;
        let request = self.prepare_upload_request(pending, content)?;
        self.send_preflighted_upload(pending, content, request, || Ok(()))
    }

    pub(crate) fn preflight_upload(
        &self,
        pending: &PendingUpload,
        content: &[u8],
    ) -> DriveResult<()> {
        if !valid_id(pending.id.as_str()) || !valid_id(pending.parent.id.as_str()) {
            return Err(DriveError::Protocol("invalid pending identity"));
        }
        validate_name(&pending.name)?;
        if pending.deleted && !content.is_empty() {
            return Err(DriveError::Protocol("tombstone must be empty"));
        }
        self.check_base(&pending.parent, &pending.name, pending.base.as_ref())
    }

    /// Build the first authorized request while the upload is still unsent.
    pub(crate) fn prepare_upload_request(
        &self,
        pending: &PendingUpload,
        content: &[u8],
    ) -> DriveResult<Request> {
        if content.is_empty() {
            let url = self.endpoint("/drive/v3/files")?;
            self.authorize(
                self.http
                    .post(url)
                    .query(&[("fields", FIELDS)])
                    .json(&Self::upload_metadata(pending)),
            )
        } else {
            let url = self.endpoint("/upload/drive/v3/files")?;
            self.authorize(
                self.http
                    .post(url)
                    .query(&[("uploadType", "resumable"), ("fields", FIELDS)])
                    .header("X-Upload-Content-Type", BINARY_MIME)
                    .header("X-Upload-Content-Length", content.len().to_string())
                    .json(&Self::upload_metadata(pending)),
            )
        }
    }

    /// Caller must durably mark the operation inflight before executing the
    /// request. Explicit recovery may resend only the exact ID and bytes.
    pub(crate) fn send_preflighted_upload(
        &self,
        pending: &PendingUpload,
        content: &[u8],
        request: Request,
        check_before_content: impl Fn() -> DriveResult<()>,
    ) -> DriveResult<DriveFile> {
        let ambiguous = || DriveError::Ambiguous(pending.id.clone());
        let response = self.http.execute(request).map_err(|_| ambiguous())?;
        if !response.status().is_success() {
            return Err(ambiguous());
        }
        if content.is_empty() {
            let _: WireFile = json_response(response).map_err(|_| ambiguous())?;
            return self.reconcile_upload(pending, content);
        }
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|h| h.to_str().ok())
            .ok_or_else(ambiguous)?;
        let session = self.base.join(location).map_err(|_| ambiguous())?;
        if session.origin() != self.base.origin()
            || !session.username().is_empty()
            || session.password().is_some()
            || session.fragment().is_some()
        {
            return Err(ambiguous());
        }
        let mut offset = 0usize;
        let mut stalled = 0usize;
        while offset < content.len() {
            check_before_content()?;
            let end = offset.saturating_add(CHUNK).min(content.len());
            let request = self
                .http
                .put(session.clone())
                .header(CONTENT_TYPE, BINARY_MIME)
                .header(
                    CONTENT_RANGE,
                    format!("bytes {offset}-{}/{}", end - 1, content.len()),
                )
                .body(content[offset..end].to_vec());
            let response = match self.send(request) {
                Ok(response) if response.status().is_success() => {
                    return self.reconcile_upload(pending, content)
                }
                Ok(response) if response.status().as_u16() == 308 => response,
                _ => {
                    let query = self
                        .http
                        .put(session.clone())
                        .header(CONTENT_RANGE, format!("bytes */{}", content.len()))
                        .body(Vec::new());
                    match self.send(query) {
                        Ok(response) if response.status().is_success() => {
                            return self.reconcile_upload(pending, content)
                        }
                        Ok(response) if response.status().as_u16() == 308 => response,
                        _ => return Err(ambiguous()),
                    }
                }
            };
            let next = match response.headers().get(RANGE) {
                None => 0,
                Some(value) => {
                    let value = value.to_str().map_err(|_| ambiguous())?;
                    let last: usize = value
                        .strip_prefix("bytes=0-")
                        .ok_or_else(ambiguous)?
                        .parse()
                        .map_err(|_| ambiguous())?;
                    last.checked_add(1).ok_or_else(ambiguous)?
                }
            };
            if next > end || next < offset || next >= content.len() {
                return Err(ambiguous());
            }
            if next == offset {
                stalled += 1;
            } else {
                stalled = 0;
            }
            if stalled > 2 {
                return Err(ambiguous());
            }
            offset = next;
        }
        Err(ambiguous())
    }

    /// Verifies exact ID, metadata, bytes and current unique head. A missing or
    /// unreadable ID remains ambiguous, never proof that creation failed.
    pub fn reconcile_upload(
        &self,
        pending: &PendingUpload,
        content: &[u8],
    ) -> DriveResult<DriveFile> {
        self.reconcile_upload_or_missing(pending, content)?
            .ok_or_else(|| DriveError::Ambiguous(pending.id.clone()))
    }

    /// Returns None only when the initial exact-ID metadata request is 404.
    pub(crate) fn reconcile_upload_or_missing(
        &self,
        pending: &PendingUpload,
        content: &[u8],
    ) -> DriveResult<Option<DriveFile>> {
        let ambiguous = || DriveError::Ambiguous(pending.id.clone());
        if !valid_id(pending.id.as_str()) || !valid_id(pending.parent.id.as_str()) {
            return Err(DriveError::Protocol("invalid pending identity"));
        }
        let url = self.endpoint(&format!("/drive/v3/files/{}", pending.id.as_str()))?;
        let response = self
            .send(self.http.get(url).query(&[("fields", FIELDS)]))
            .map_err(|_| ambiguous())?;
        if response.status().as_u16() == 404 {
            return Ok(None);
        }
        let wire: WireFile = json_response(response).map_err(|_| ambiguous())?;
        let file = wire_file(wire, &pending.parent.id).map_err(|_| ambiguous())?;
        let expected = Generation {
            base_id: pending.base.as_ref().map(|f| f.id.clone()),
            base_revision: pending.base.as_ref().map(|f| f.revision.clone()),
            deleted: pending.deleted,
        };
        if file.id != pending.id
            || file.name != pending.name
            || file.mime_type != BINARY_MIME
            || file.size != content.len() as u64
            || file.generation.as_ref() != Some(&expected)
        {
            return Err(DriveError::Conflict(
                "committed generation metadata differs",
            ));
        }
        let mut offset = 0usize;
        while offset < content.len() {
            let count = (content.len() - offset).min(CHUNK);
            let bytes = self
                .read_range(&file, offset as u64, count)
                .map_err(|_| ambiguous())?;
            if bytes != content[offset..offset + count] {
                return Err(DriveError::Conflict("committed generation content differs"));
            }
            offset += count;
        }
        if content.is_empty() {
            self.metadata(&file).map_err(|_| ambiguous())?;
        }
        let head = self
            .resolve_head(&pending.parent, &pending.name)
            .map_err(|e| match e {
                DriveError::Conflict(_) => e,
                _ => ambiguous(),
            })?;
        if head.as_ref() != Some(&file) {
            return Err(DriveError::Conflict(
                "committed generation is not unique head",
            ));
        }
        Ok(Some(file))
    }

    /// Reserve an ID and inspect the name before a caller durably records the
    /// operation. A concurrent writer may still create the same name later.
    pub fn prepare_folder(&self, parent: &DriveFolder, name: &str) -> DriveResult<PendingFolder> {
        validate_name(name)?;
        let parent = self.canonical_folder(parent)?;
        if !self.list_matching_children(&parent, Some(name))?.is_empty() {
            return Err(DriveError::Conflict("name already exists"));
        }
        let id = self.generate_id()?;
        Ok(PendingFolder {
            id,
            parent,
            name: name.into(),
        })
    }

    /// Send a persisted folder creation once. After uncertainty, reconcile
    /// its ID instead of starting another create request.
    pub fn commit_folder(&self, pending: &PendingFolder) -> DriveResult<DriveFolder> {
        validate_name(&pending.name)?;
        if !valid_id(pending.id.as_str()) || !valid_id(pending.parent.id.as_str()) {
            return Err(DriveError::Protocol("invalid pending folder"));
        }
        if !self
            .list_matching_children(&pending.parent, Some(&pending.name))?
            .is_empty()
        {
            return Err(DriveError::Conflict("name already exists"));
        }
        let ambiguous = || DriveError::Ambiguous(pending.id.clone());
        let url = self.endpoint("/drive/v3/files")?;
        let body = serde_json::json!({"id": pending.id.as_str(), "name": pending.name, "parents": [pending.parent.id.as_str()], "mimeType": FOLDER_MIME});
        let response = self
            .send(self.http.post(url).query(&[("fields", FIELDS)]).json(&body))
            .map_err(|_| ambiguous())?;
        let wire: WireFile = json_response(response).map_err(|_| ambiguous())?;
        let folder = wire_file(wire, &pending.parent.id).map_err(|_| ambiguous())?;
        if folder.id != pending.id
            || folder.name != pending.name
            || !folder.is_folder()
            || folder.generation.is_some()
        {
            return Err(DriveError::Conflict("created folder metadata differs"));
        }
        self.reconcile_folder(pending)
    }

    /// Verify the exact reserved folder and reject any duplicate names.
    pub fn reconcile_folder(&self, pending: &PendingFolder) -> DriveResult<DriveFolder> {
        validate_name(&pending.name)?;
        if !valid_id(pending.id.as_str()) || !valid_id(pending.parent.id.as_str()) {
            return Err(DriveError::Protocol("invalid pending folder"));
        }
        let ambiguous = || DriveError::Ambiguous(pending.id.clone());
        let url = self.endpoint(&format!("/drive/v3/files/{}", pending.id.as_str()))?;
        let wire: WireFile = json_response(
            self.send(self.http.get(url).query(&[("fields", FIELDS)]))
                .map_err(|_| ambiguous())?,
        )
        .map_err(|_| ambiguous())?;
        let folder = wire_file(wire, &pending.parent.id).map_err(|_| ambiguous())?;
        if folder.id != pending.id
            || folder.name != pending.name
            || !folder.is_folder()
            || folder.generation.is_some()
        {
            return Err(DriveError::Conflict("created folder metadata differs"));
        }
        let matches = self
            .list_matching_children(&pending.parent, Some(&pending.name))
            .map_err(|_| ambiguous())?;
        if matches.len() != 1 || matches[0] != folder {
            return Err(DriveError::Conflict("ambiguous created folder"));
        }
        folder.as_folder()
    }

    pub fn create_folder(&self, parent: &DriveFolder, name: &str) -> DriveResult<DriveFolder> {
        let pending = self.prepare_folder(parent, name)?;
        self.commit_folder(&pending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    struct Step {
        method: &'static str,
        path: &'static str,
        response: String,
        body: Option<&'static str>,
    }

    fn server(steps: Vec<Step>) -> (String, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let session = format!("{url}/session");
        let explicit_root = steps
            .first()
            .is_some_and(|s| s.path == "/drive/v3/files/root?");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = requests.clone();
        let handle = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut steps = steps.into_iter();
            let mut step = steps.next();
            while let Some(expected) = step.as_ref() {
                let (mut stream, _) = loop {
                    match listener.accept() {
                        Ok(connection) => break connection,
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(5))
                        }
                        Err(e) => panic!("test server did not receive request: {e}"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut request = Vec::new();
                let mut chunk = [0; 4096];
                let header_end = loop {
                    let n = stream.read(&mut chunk).unwrap();
                    assert_ne!(n, 0);
                    request.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&request[..header_end]).into_owned();
                let line = headers.lines().next().unwrap().to_owned();
                if !explicit_root && line.starts_with("GET /drive/v3/files/root?") {
                    let reply = response(
                        "200 OK",
                        "",
                        r#"{"id":"root","mimeType":"application/vnd.google-apps.folder","trashed":false}"#,
                    );
                    stream.write_all(reply.as_bytes()).unwrap();
                    continue;
                }
                assert!(
                    line.starts_with(&format!("{} {}", expected.method, expected.path)),
                    "unexpected request: {line}"
                );
                let length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                while request.len() - header_end < length {
                    let n = stream.read(&mut chunk).unwrap();
                    assert_ne!(n, 0);
                    request.extend_from_slice(&chunk[..n]);
                }
                if let Some(body) = expected.body {
                    assert_eq!(&request[header_end..header_end + length], body.as_bytes());
                }
                captured.lock().unwrap().push(line.clone());
                if line.starts_with("PUT /session") {
                    let range = headers.lines().find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-range")
                            .then_some(value.trim())
                    });
                    match expected.body {
                        Some("abcdef") => assert_eq!(range, Some("bytes 0-5/6")),
                        Some("") => assert_eq!(range, Some("bytes */6")),
                        Some("def") => assert_eq!(range, Some("bytes 3-5/6")),
                        _ => {}
                    }
                }
                if expected.response == "SESSION" {
                    let reply = response("200 OK", &format!("Location: {session}\r\n"), "");
                    stream.write_all(reply.as_bytes()).unwrap();
                } else if !expected.response.is_empty() {
                    stream.write_all(expected.response.as_bytes()).unwrap();
                }
                step = steps.next();
            }
        });
        (url, requests, handle)
    }

    fn response(status: &str, headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
            body.len()
        )
    }

    fn client(url: &str) -> DriveClient {
        DriveClient::with_base_url(url, || Ok("test-token".into())).unwrap()
    }

    fn json_step(path: &'static str, body: &str) -> Step {
        Step {
            method: "GET",
            path,
            response: response("200 OK", "", body),
            body: None,
        }
    }

    #[test]
    fn checked_user_rejects_another_account_before_folder_lookup() {
        let (url, _, handle) = server(vec![json_step(
            "/drive/v3/about?",
            r#"{"user":{"permissionId":"other-user"}}"#,
        )]);
        let expected = format!("{:x}", Sha256::digest(b"known-user"));
        assert!(matches!(
            client(&url).checked_user(Some(&expected)),
            Err(DriveError::Authentication(_))
        ));
        handle.join().unwrap();
    }

    #[test]
    fn checked_user_revalidates_changed_bearer_but_not_unchanged_tokens() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let known = r#"{"user":{"permissionId":"known-user"}}"#;
        let (url, requests, handle) = server(vec![
            json_step("/drive/v3/about?", known),
            json_step("/drive/v3/files?", r#"{"files":[]}"#),
            json_step("/drive/v3/about?", known),
            json_step("/drive/v3/files?", r#"{"files":[]}"#),
            json_step(
                "/drive/v3/about?",
                r#"{"user":{"permissionId":"other-user"}}"#,
            ),
        ]);
        let count = AtomicUsize::new(0);
        let drive = DriveClient::with_base_url(&url, move || {
            Ok(match count.fetch_add(1, Ordering::SeqCst) {
                0 | 1 => "initial",
                2 => "refresh",
                _ => "replaced",
            }
            .into())
        })
        .unwrap();
        let (checked, _) = drive.checked_user(None).unwrap();
        let root = DriveFolder {
            id: FileId("folder".into()),
        };
        checked.list_children(&root).unwrap();
        checked.list_children(&root).unwrap();
        assert!(matches!(
            checked.list_children(&root),
            Err(DriveError::Authentication(_))
        ));
        handle.join().unwrap();
        assert!(requests.lock().unwrap()[0].contains("user%28permissionId%29"));
    }

    #[test]
    fn job_root_rejects_unowned_shared_moved_duplicate_and_incomplete_folders() {
        let folder = serde_json::json!({
            "id":"repo", "name":"work", "mimeType": FOLDER_MIME, "parents":["area"],
            "version":"1", "trashed":false, "ownedByMe":true, "shared":false
        });
        let mut cases = Vec::new();
        for (field, value) in [
            ("ownedByMe", serde_json::json!(false)),
            ("shared", serde_json::json!(true)),
            ("shared", serde_json::Value::Null),
            ("driveId", serde_json::json!("shared-drive")),
            ("parents", serde_json::json!(["elsewhere"])),
        ] {
            let mut changed = folder.clone();
            changed[field] = value;
            cases.push(serde_json::json!({"files":[changed]}));
        }
        let mut other = folder.clone();
        other["id"] = "different".into();
        cases.push(serde_json::json!({"files":[folder, other]}));
        cases.push(serde_json::json!({"files":[folder], "incompleteSearch":true}));
        let (url, requests, handle) = server(
            cases
                .iter()
                .map(|case| json_step("/drive/v3/files?", &case.to_string()))
                .collect(),
        );
        let drive = client(&url);
        let parent = DriveFolder {
            id: FileId("area".into()),
        };
        for _ in cases {
            assert!(drive.root_child(&parent, "work", true).is_err());
        }
        handle.join().unwrap();
        assert!(requests.lock().unwrap()[0].contains("ownedByMe"));
    }

    #[test]
    fn my_drive_alias_resolves_actual_parent_identity() {
        let root = response(
            "200 OK",
            "",
            r#"{"id":"realroot","mimeType":"application/vnd.google-apps.folder","trashed":false}"#,
        );
        let page = response(
            "200 OK",
            "",
            r#"{"files":[{"id":"folder","name":"work","mimeType":"application/vnd.google-apps.folder","parents":["realroot"],"version":"1","trashed":false}]}"#,
        );
        let (url, _, handle) = server(vec![
            Step {
                method: "GET",
                path: "/drive/v3/files/root?",
                response: root,
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: page,
                body: None,
            },
        ]);
        let client = client(&url);
        let folder = client.resolve_root(&["work"]).unwrap();
        assert_eq!(folder.id().as_str(), "folder");
        handle.join().unwrap();
    }

    const FOLDER: &str = r#"{"id":"folder","name":"work","mimeType":"application/vnd.google-apps.folder","parents":["root"],"version":"1","trashed":false}"#;
    const FILE: &str = r#"{"id":"file","name":"data","mimeType":"application/octet-stream","parents":["root"],"version":"7","size":"6","trashed":false}"#;
    const NEW_FILE: &str = r#"{"id":"newid","name":"data","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"6","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;

    #[test]
    fn root_resolution_consumes_every_page() {
        let page1 = response(
            "200 OK",
            "Content-Type: application/json\r\n",
            r#"{"files":[],"nextPageToken":"next"}"#,
        );
        let page2 = response(
            "200 OK",
            "Content-Type: application/json\r\n",
            &format!("{{\"files\":[{FOLDER}]}}"),
        );
        let (url, requests, handle) = server(vec![
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: page1,
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: page2,
                body: None,
            },
        ]);
        let folder = client(&url).resolve_root(&["work"]).unwrap();
        assert_eq!(folder.id().as_str(), "folder");
        handle.join().unwrap();
        let requests = requests.lock().unwrap();
        assert!(requests[1].contains("pageToken=next"));
        assert!(requests
            .iter()
            .all(|r| r.contains("root") && r.contains("parents")));
    }

    #[test]
    fn root_resolution_rejects_distinct_matching_folders_on_later_page() {
        let page1 = response(
            "200 OK",
            "",
            &format!("{{\"files\":[{FOLDER}],\"nextPageToken\":\"next\"}}"),
        );
        let other = FOLDER.replace("\"id\":\"folder\"", "\"id\":\"folder2\"");
        let page2 = response("200 OK", "", &format!("{{\"files\":[{other}]}}"));
        let (url, _, handle) = server(vec![
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: page1,
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: page2,
                body: None,
            },
        ]);
        assert!(matches!(
            client(&url).resolve_root(&["work"]),
            Err(DriveError::Conflict(_))
        ));
        handle.join().unwrap();
    }

    #[test]
    fn exact_lookups_ignore_unrelated_invalid_objects_and_escape_query() {
        let unrelated = r#"{"id":"other","name":"unrelated","mimeType":"application/vnd.google-apps.document","parents":["root"],"version":"1","trashed":false}"#;
        let folder = FOLDER.replace("\"work\"", "\"a'b\\\\c\"");
        let page = response(
            "200 OK",
            "",
            &format!("{{\"files\":[{unrelated},{folder}]}}"),
        );
        let (url, requests, handle) = server(vec![Step {
            method: "GET",
            path: "/drive/v3/files?",
            response: page,
            body: None,
        }]);
        assert_eq!(
            client(&url)
                .resolve_root(&["a'b\\c"])
                .unwrap()
                .id()
                .as_str(),
            "folder"
        );
        handle.join().unwrap();
        let line = requests.lock().unwrap()[0].clone();
        let target = line.split_whitespace().nth(1).unwrap();
        let url = reqwest::Url::parse(&format!("http://localhost{target}")).unwrap();
        let query = url.query_pairs().find(|(key, _)| key == "q").unwrap().1;
        assert_eq!(
            query,
            "'root' in parents and trashed = false and name = 'a\\'b\\\\c'"
        );
    }

    #[test]
    fn head_lookup_ignores_unrelated_invalid_objects_but_enumeration_rejects_them() {
        let unrelated = r#"{"id":"other","name":"unrelated","mimeType":"application/vnd.google-apps.document","parents":["root"],"version":"1","trashed":false}"#;
        let page = response("200 OK", "", &format!("{{\"files\":[{unrelated},{FILE}]}}"));
        let (url, _, handle) = server(vec![
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: page.clone(),
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: page,
                body: None,
            },
        ]);
        let client = client(&url);
        assert_eq!(
            client
                .resolve_head(&DriveFolder::my_drive(), "data")
                .unwrap()
                .unwrap()
                .id()
                .as_str(),
            "file"
        );
        assert!(client.list_children(&DriveFolder::my_drive()).is_err());
        handle.join().unwrap();
    }

    #[test]
    fn exact_lookup_rejects_invalid_matching_metadata_and_incomplete_pages() {
        let bad = response(
            "200 OK",
            "",
            r#"{"files":[{"id":"bad","name":"work","mimeType":"application/vnd.google-apps.document","parents":["root"],"version":"1"}]}"#,
        );
        let incomplete = response("200 OK", "", r#"{"files":[],"incompleteSearch":true}"#);
        let (url, _, handle) = server(vec![
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: bad,
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: incomplete,
                body: None,
            },
        ]);
        let client = client(&url);
        assert!(client.resolve_root(&["work"]).is_err());
        assert!(client
            .resolve_head(&DriveFolder::my_drive(), "data")
            .is_err());
        handle.join().unwrap();
    }

    #[test]
    fn root_resolution_rejects_duplicates_and_shortcuts() {
        let duplicate = response("200 OK", "", &format!("{{\"files\":[{FOLDER},{FOLDER}]}}"));
        let (url, _, handle) = server(vec![Step {
            method: "GET",
            path: "/drive/v3/files?",
            response: duplicate,
            body: None,
        }]);
        assert!(matches!(
            client(&url).resolve_root(&["work"]),
            Err(DriveError::Conflict(_))
        ));
        handle.join().unwrap();
        let shortcut = response(
            "200 OK",
            "",
            r#"{"files":[{"id":"shortcut","name":"work","mimeType":"application/vnd.google-apps.shortcut","parents":["root"],"version":"1","trashed":false}]}"#,
        );
        let (url, _, handle) = server(vec![Step {
            method: "GET",
            path: "/drive/v3/files?",
            response: shortcut,
            body: None,
        }]);
        assert!(matches!(
            client(&url).resolve_root(&["work"]),
            Err(DriveError::Conflict(_))
        ));
        handle.join().unwrap();
    }

    #[test]
    fn incomplete_listing_is_not_treated_as_empty() {
        let page = response("200 OK", "", r#"{"files":[],"incompleteSearch":true}"#);
        let (url, _, handle) = server(vec![Step {
            method: "GET",
            path: "/drive/v3/files?",
            response: page,
            body: None,
        }]);
        assert!(client(&url)
            .list_children(&DriveFolder::my_drive())
            .is_err());
        handle.join().unwrap();
    }

    #[test]
    fn competing_generations_are_reported_as_conflict() {
        let page = response(
            "200 OK",
            "",
            r#"{"files":[{"id":"base","name":"data","mimeType":"application/octet-stream","parents":["root"],"version":"7","size":"1","trashed":false},{"id":"left","name":"data","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"1","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"base","gdhBaseRevision":"7"}},{"id":"right","name":"data","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"1","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"base","gdhBaseRevision":"7"}}]}"#,
        );
        let (url, _, handle) = server(vec![Step {
            method: "GET",
            path: "/drive/v3/files?",
            response: page,
            body: None,
        }]);
        assert!(matches!(
            client(&url).resolve_generation(&DriveFolder::my_drive(), "data"),
            Err(DriveError::Conflict(_))
        ));
        handle.join().unwrap();
    }

    #[test]
    fn ranged_read_checks_revision_and_content_range() {
        let metadata = response("200 OK", "", FILE);
        let partial = response(
            "206 Partial Content",
            "Content-Range: bytes 2-4/6\r\n",
            "cde",
        );
        let page = response("200 OK", "", &format!("{{\"files\":[{FILE}]}}"));
        let (url, _, handle) = server(vec![
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: page,
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files/file?",
                response: metadata.clone(),
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files/file?",
                response: partial,
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files/file?",
                response: metadata,
                body: None,
            },
        ]);
        let client = client(&url);
        let file = client
            .list_children(&DriveFolder::my_drive())
            .unwrap()
            .remove(0);
        assert_eq!(client.read_range(&file, 2, 3).unwrap(), b"cde");
        handle.join().unwrap();
    }

    #[test]
    fn interrupted_upload_queries_session_before_continuing() {
        let empty = response("200 OK", "", r#"{"files":[]}"#);
        let id = response("200 OK", "", r#"{"ids":["newid"]}"#);
        let progress = response("308 Resume Incomplete", "Range: bytes=0-2\r\n", "");
        let done = response("200 OK", "", NEW_FILE);
        let listing = response("200 OK", "", &format!("{{\"files\":[{NEW_FILE}]}}"));
        let content = response(
            "206 Partial Content",
            "Content-Range: bytes 0-5/6\r\n",
            "abcdef",
        );
        let (url, requests, handle) = server(vec![
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: empty.clone(),
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files/generateIds?",
                response: id,
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: empty,
                body: None,
            },
            Step {
                method: "POST",
                path: "/upload/drive/v3/files?",
                response: "SESSION".into(),
                body: None,
            },
            Step {
                method: "PUT",
                path: "/session",
                response: String::new(),
                body: Some("abcdef"),
            },
            Step {
                method: "PUT",
                path: "/session",
                response: progress,
                body: Some(""),
            },
            Step {
                method: "PUT",
                path: "/session",
                response: done.clone(),
                body: Some("def"),
            },
            Step {
                method: "GET",
                path: "/drive/v3/files/newid?",
                response: done.clone(),
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files/newid?",
                response: done.clone(),
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files/newid?",
                response: content,
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files/newid?",
                response: done,
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: listing,
                body: None,
            },
        ]);
        let client = client(&url);
        let pending = client
            .prepare_upload(&DriveFolder::my_drive(), "data", None)
            .unwrap();
        let file = client.commit_upload(&pending, b"abcdef").unwrap();
        assert_eq!(file.id().as_str(), "newid");
        handle.join().unwrap();
        assert_eq!(
            requests
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.starts_with("PUT /session"))
                .count(),
            3
        );
    }
    #[test]
    fn commit_with_unknown_session_never_restarts_creation() {
        let empty = response("200 OK", "", r#"{"files":[]}"#);
        let id = response("200 OK", "", r#"{"ids":["newid"]}"#);
        let missing = response("404 Not Found", "", "");
        let (url, requests, handle) = server(vec![
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: empty.clone(),
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files/generateIds?",
                response: id,
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: empty,
                body: None,
            },
            Step {
                method: "POST",
                path: "/upload/drive/v3/files?",
                response: "SESSION".into(),
                body: None,
            },
            Step {
                method: "PUT",
                path: "/session",
                response: String::new(),
                body: Some("abcdef"),
            },
            Step {
                method: "PUT",
                path: "/session",
                response: missing,
                body: Some(""),
            },
        ]);
        let client = client(&url);
        let pending = client
            .prepare_upload(&DriveFolder::my_drive(), "data", None)
            .unwrap();
        assert!(
            matches!(client.commit_upload(&pending, b"abcdef"), Err(DriveError::Ambiguous(id)) if id.as_str() == "newid")
        );
        handle.join().unwrap();
        assert_eq!(
            requests
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.starts_with("POST "))
                .count(),
            1
        );
    }

    #[test]
    fn duplicate_generation_after_tombstone_is_conflict() {
        let page = response(
            "200 OK",
            "",
            r#"{"files":[{"id":"base","name":"data","mimeType":"application/octet-stream","parents":["root"],"version":"7","size":"1","trashed":false},{"id":"del","name":"data","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"0","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"base","gdhBaseRevision":"7","gdhDeleted":"1"}},{"id":"edit","name":"data","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"1","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"base","gdhBaseRevision":"7"}}]}"#,
        );
        let (url, _, handle) = server(vec![Step {
            method: "GET",
            path: "/drive/v3/files?",
            response: page,
            body: None,
        }]);
        assert!(matches!(
            client(&url).resolve_generation(&DriveFolder::my_drive(), "data"),
            Err(DriveError::Conflict(_))
        ));
        handle.join().unwrap();
    }

    #[test]
    fn successful_upload_with_missing_metadata_is_ambiguous() {
        let empty = response("200 OK", "", r#"{"files":[]}"#);
        let id = response("200 OK", "", r#"{"ids":["newid"]}"#);
        let missing = response("404 Not Found", "", "");
        let done = response("200 OK", "", "");
        let (url, _, handle) = server(vec![
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: empty.clone(),
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files/generateIds?",
                response: id,
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: empty,
                body: None,
            },
            Step {
                method: "POST",
                path: "/upload/drive/v3/files?",
                response: "SESSION".into(),
                body: None,
            },
            Step {
                method: "PUT",
                path: "/session",
                response: done,
                body: Some("abcdef"),
            },
            Step {
                method: "GET",
                path: "/drive/v3/files/newid?",
                response: missing,
                body: None,
            },
        ]);
        let client = client(&url);
        let pending = client
            .prepare_upload(&DriveFolder::my_drive(), "data", None)
            .unwrap();
        assert!(
            matches!(client.commit_upload(&pending, b"abcdef"), Err(DriveError::Ambiguous(id)) if id.as_str() == "newid")
        );
        handle.join().unwrap();
    }

    #[test]
    fn ambiguous_folder_creation_reconciles_reserved_id_without_resending() {
        let empty = response("200 OK", "", r#"{"files":[]}"#);
        let id = response("200 OK", "", r#"{"ids":["newfolder"]}"#);
        let folder = r#"{"id":"newfolder","name":"work","mimeType":"application/vnd.google-apps.folder","parents":["root"],"version":"1","trashed":false}"#;
        let metadata = response("200 OK", "", folder);
        let list = response("200 OK", "", &format!("{{\"files\":[{folder}]}}"));
        let (url, requests, handle) = server(vec![
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: empty.clone(),
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files/generateIds?",
                response: id,
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: empty,
                body: None,
            },
            Step {
                method: "POST",
                path: "/drive/v3/files?",
                response: String::new(),
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files/newfolder?",
                response: metadata,
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: list,
                body: None,
            },
        ]);
        let client = client(&url);
        let pending = client
            .prepare_folder(&DriveFolder::my_drive(), "work")
            .unwrap();
        let pending: PendingFolder =
            serde_json::from_str(&serde_json::to_string(&pending).unwrap()).unwrap();
        assert!(
            matches!(client.commit_folder(&pending), Err(DriveError::Ambiguous(id)) if id.as_str() == "newfolder")
        );
        assert_eq!(
            client.reconcile_folder(&pending).unwrap().id().as_str(),
            "newfolder"
        );
        handle.join().unwrap();
        assert_eq!(
            requests
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.starts_with("POST "))
                .count(),
            1
        );
    }

    #[test]
    fn empty_generation_metadata_is_verified_before_success() {
        let empty = response("200 OK", "", r#"{"files":[]}"#);
        let id = response("200 OK", "", r#"{"ids":["newid"]}"#);
        let file = r#"{"id":"newid","name":"data","mimeType":"application/octet-stream","parents":["root"],"version":"1","size":"0","trashed":false,"appProperties":{"gdhGeneration":"1","gdhBaseId":"-","gdhBaseRevision":"-"}}"#;
        let good = response("200 OK", "", file);
        let changed = response(
            "200 OK",
            "",
            &file.replace("\"version\":\"1\"", "\"version\":\"2\""),
        );
        let (url, _, handle) = server(vec![
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: empty.clone(),
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files/generateIds?",
                response: id,
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files?",
                response: empty,
                body: None,
            },
            Step {
                method: "POST",
                path: "/drive/v3/files?",
                response: good.clone(),
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files/newid?",
                response: good,
                body: None,
            },
            Step {
                method: "GET",
                path: "/drive/v3/files/newid?",
                response: changed,
                body: None,
            },
        ]);
        let client = client(&url);
        let pending = client
            .prepare_upload(&DriveFolder::my_drive(), "data", None)
            .unwrap();
        assert!(
            matches!(client.commit_upload(&pending, b""), Err(DriveError::Ambiguous(id)) if id.as_str() == "newid")
        );
        handle.join().unwrap();
    }
}
