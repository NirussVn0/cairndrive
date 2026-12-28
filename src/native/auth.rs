//! Google Desktop OAuth with PKCE and an atomically persisted private token.
use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fs2::FileExt;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

const AUTHORIZE_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const SCOPE: &str = "https://www.googleapis.com/auth/drive";
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(180);
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE: u64 = 1024 * 1024;

/// Resolve an existing configuration to its private, config-specific OAuth token path.
pub fn token_path(config_path: &Path) -> Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let config =
        fs::canonicalize(config_path).context("resolving configuration path for OAuth token")?;
    let parent = config
        .parent()
        .context("configuration path has no parent")?;
    let digest = Sha256::digest(config.as_os_str().as_bytes());
    let name = format!("token-{digest:x}.json");
    Ok(parent.join("native-oauth").join(name))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Token {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at: u64,
}

impl Token {
    fn validate(&self) -> Result<()> {
        if self.access_token.is_empty() || self.refresh_token.is_empty() {
            bail!("token is missing credentials");
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct TokenStore {
    path: PathBuf,
}

struct TokenLock {
    directory: File,
    parent: File,
    _lock: File,
}

fn open_at(directory: &File, name: &OsStr, flags: libc::c_int, mode: libc::mode_t) -> Result<File> {
    let name = CString::new(name.as_bytes())?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            mode,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn unlink_at(directory: &File, name: &CString) {
    unsafe {
        libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0);
    }
}

impl TokenStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn directory(&self, create: bool) -> Result<(File, File)> {
        let dir = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| anyhow!("token path requires a parent directory"))?;
        let name = dir.file_name().context("token directory requires a name")?;
        let parent_path = dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(parent_path)?;
        if create {
            let name = CString::new(name.as_bytes())?;
            if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(error.into());
                }
            }
        }
        let directory = open_at(&parent, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        let meta = directory.metadata()?;
        if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            bail!("token directory must be owned by the current user and private");
        }
        Ok((directory, parent))
    }

    fn name(&self) -> Result<&OsStr> {
        self.path
            .file_name()
            .ok_or_else(|| anyhow!("token path requires a file name"))
    }

    fn lock(&self) -> Result<TokenLock> {
        let (directory, parent) = self.directory(true)?;
        let digest = Sha256::digest(self.name()?.as_bytes());
        let lock_name = format!(".oauth-{digest:x}.lock");
        let lock = open_at(
            &directory,
            OsStr::new(&lock_name),
            libc::O_RDWR | libc::O_CREAT | libc::O_NONBLOCK,
            0o600,
        )?;
        let meta = lock.metadata()?;
        if !meta.is_file()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o777 != 0o600
            || meta.nlink() != 1
        {
            bail!("OAuth lock must be a private regular file");
        }
        lock.lock_exclusive()?;
        Ok(TokenLock {
            directory,
            parent,
            _lock: lock,
        })
    }

    pub fn load(&self) -> Result<Token> {
        self.load_from(&self.directory(false)?.0)
    }

    fn load_from(&self, directory: &File) -> Result<Token> {
        let file = open_at(
            directory,
            self.name()?,
            libc::O_RDONLY | libc::O_NONBLOCK,
            0,
        )
        .context("unable to open OAuth token")?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o777 != 0o600
            || meta.nlink() != 1
        {
            bail!("OAuth token must be a private regular file");
        }
        let token: Token = serde_json::from_reader(file.take(MAX_RESPONSE))
            .map_err(|_| anyhow!("invalid OAuth token file"))?;
        token.validate()?;
        Ok(token)
    }

    pub fn save(&self, token: &Token) -> Result<()> {
        let lock = self.lock()?;
        self.save_locked(&lock, token)
    }

    fn save_locked(&self, lock: &TokenLock, token: &Token) -> Result<()> {
        // Another process may have created the directory without persisting its entry.
        lock.parent
            .sync_all()
            .context("persisting OAuth token directory entry")?;
        self.save_in(&lock.directory, token, |file, token| {
            serde_json::to_writer(file, token).map_err(|_| anyhow!("failed to encode OAuth token"))
        })
    }

    #[cfg(test)]
    fn save_with(
        &self,
        token: &Token,
        write_token: impl FnOnce(&mut File, &Token) -> Result<()>,
    ) -> Result<()> {
        let lock = self.lock()?;
        lock.parent.sync_all()?;
        self.save_in(&lock.directory, token, write_token)
    }

    fn save_in(
        &self,
        directory: &File,
        token: &Token,
        write_token: impl FnOnce(&mut File, &Token) -> Result<()>,
    ) -> Result<()> {
        token.validate()?;
        let destination = CString::new(self.name()?.as_bytes())?;
        let name = CString::new(format!(".oauth-{}", random_string()))?;
        let mut file = open_at(
            directory,
            OsStr::from_bytes(name.as_bytes()),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )?;
        let result = (|| {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            write_token(&mut file, token)?;
            file.sync_all()?;
            if unsafe {
                libc::renameat(
                    directory.as_raw_fd(),
                    name.as_ptr(),
                    directory.as_raw_fd(),
                    destination.as_ptr(),
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error())
                    .context("failed to publish OAuth token");
            }
            directory
                .sync_all()
                .context("token published but directory sync failed")?;
            Ok(())
        })();
        if result.is_err() {
            unlink_at(directory, &name);
        }
        result
    }
}

pub struct OAuthSession {
    store: TokenStore,
    client_id: String,
    client_secret: String,
    client: reqwest::blocking::Client,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: u64,
}

impl OAuthSession {
    pub fn new(
        store: TokenStore,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Result<Self> {
        let client = reqwest::blocking::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            store,
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            client,
        })
    }

    fn exchange(&self, params: &[(&str, &str)], old_refresh: Option<&str>) -> Result<Token> {
        let response = self
            .client
            .post(TOKEN_URL)
            .form(params)
            .send()
            .map_err(|_| anyhow!("OAuth token request failed"))?;
        if !response.status().is_success() {
            bail!("OAuth token endpoint rejected request");
        }
        let mut body = Vec::new();
        response
            .take(MAX_RESPONSE + 1)
            .read_to_end(&mut body)
            .map_err(|_| anyhow!("failed to read OAuth token response"))?;
        if body.len() as u64 > MAX_RESPONSE {
            bail!("OAuth token response too large");
        }
        let response: TokenResponse =
            serde_json::from_slice(&body).map_err(|_| anyhow!("invalid OAuth token response"))?;
        let token = Token {
            access_token: response.access_token,
            refresh_token: response
                .refresh_token
                .or_else(|| old_refresh.map(str::to_owned))
                .unwrap_or_default(),
            expires_at: now()?
                .checked_add(response.expires_in)
                .ok_or_else(|| anyhow!("invalid OAuth token expiry"))?,
        };
        token.validate()?;
        Ok(token)
    }

    pub fn access_token(&self) -> Result<String> {
        let lock = self.store.lock()?;
        let old = self.store.load_from(&lock.directory)?;
        if old.expires_at > now()?.saturating_add(60) {
            return Ok(old.access_token);
        }
        let token = self.exchange(
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &old.refresh_token),
                ("client_id", &self.client_id),
                ("client_secret", &self.client_secret),
            ],
            Some(&old.refresh_token),
        )?;
        self.store.save_locked(&lock, &token)?;
        Ok(token.access_token)
    }

    /// Calls `show_url` with the consent URL; the caller opens it in the system browser.
    pub fn login(&self, show_url: impl FnOnce(&str) -> Result<()>) -> Result<()> {
        let lock = self.store.lock()?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let redirect = format!("http://127.0.0.1:{}/", listener.local_addr()?.port());
        let state = random_string();
        let verifier = random_string();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut url = Url::parse(AUTHORIZE_URL)?;
        url.query_pairs_mut()
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &redirect)
            .append_pair("response_type", "code")
            .append_pair("scope", SCOPE)
            .append_pair("access_type", "offline")
            .append_pair("prompt", "consent")
            .append_pair("state", &state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        let deadline = Instant::now() + CALLBACK_TIMEOUT;
        show_url(url.as_str())?;
        let code = receive_callback(&listener, Callback::new(state, deadline))?;
        let token = self.exchange(
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", &redirect),
                ("client_id", &self.client_id),
                ("client_secret", &self.client_secret),
                ("code_verifier", &verifier),
            ],
            None,
        )?;
        self.store.save_locked(&lock, &token)
    }
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn random_string() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

struct Callback {
    state: String,
    deadline: Instant,
    consumed: bool,
}
impl Callback {
    fn new(state: String, deadline: Instant) -> Self {
        Self {
            state,
            deadline,
            consumed: false,
        }
    }
    fn accept(&mut self, peer: SocketAddr, target: &str) -> Result<Option<String>> {
        if self.consumed || Instant::now() >= self.deadline || !peer.ip().is_loopback() {
            bail!("invalid OAuth callback");
        }
        if !target.starts_with('/') || target.starts_with("//") {
            bail!("invalid OAuth callback");
        }
        let url = Url::parse(&format!("http://localhost{target}"))?;
        if url.path() != "/" {
            bail!("invalid OAuth callback");
        }
        let mut state = None;
        let mut code = None;
        let mut error = None;
        for (key, value) in url.query_pairs() {
            match key.as_ref() {
                "state" if state.is_none() => state = Some(value.into_owned()),
                "code" if code.is_none() => code = Some(value.into_owned()),
                "state" | "code" => bail!("invalid OAuth callback"),
                "error" if error.is_none() => error = Some(value.into_owned()),
                "error" => bail!("invalid OAuth callback"),
                _ => {}
            }
        }
        if state.as_deref() != Some(&self.state) {
            bail!("invalid OAuth callback");
        }
        if let Some(error) = error {
            if error.is_empty() || code.is_some() {
                bail!("invalid OAuth callback");
            }
            self.consumed = true;
            return Ok(None);
        }
        let code = code
            .filter(|c| !c.is_empty())
            .ok_or_else(|| anyhow!("invalid OAuth callback"))?;
        self.consumed = true;
        Ok(Some(code))
    }
}

fn receive_callback(listener: &TcpListener, mut callback: Callback) -> Result<String> {
    while Instant::now() < callback.deadline {
        let (mut stream, peer) = match listener.accept() {
            Ok(connection) => connection,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let client_deadline = (Instant::now() + Duration::from_secs(1)).min(callback.deadline);
        let mut request = Vec::new();
        while request.len() < 8192 && Instant::now() < client_deadline {
            stream.set_read_timeout(Some(
                client_deadline
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(1)),
            ))?;
            let mut byte = [0];
            match stream.read(&mut byte) {
                Ok(1) => request.push(byte[0]),
                _ => break,
            }
            if request.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let outcome = if request.ends_with(b"\r\n\r\n") {
            std::str::from_utf8(&request)
                .ok()
                .and_then(|s| s.lines().next())
                .and_then(|line| {
                    let mut parts = line.split_whitespace();
                    match (parts.next(), parts.next(), parts.next(), parts.next()) {
                        (Some("GET"), Some(target), Some("HTTP/1.1" | "HTTP/1.0"), None) => {
                            callback.accept(peer, target).ok()
                        }
                        _ => None,
                    }
                })
        } else {
            None
        };
        let (status, body) = match &outcome {
            Some(Some(_)) => (
                "200 OK",
                "Authorization received. You may close this window.",
            ),
            Some(None) => (
                "400 Bad Request",
                "Authorization denied. You may close this window.",
            ),
            None => ("400 Bad Request", "Invalid authorization callback."),
        };
        let _ = stream.set_write_timeout(Some(
            client_deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1)),
        ));
        let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{body}", body.len());
        match outcome {
            Some(Some(code)) => return Ok(code),
            Some(None) => bail!("OAuth authorization denied"),
            None => {}
        }
    }
    bail!("OAuth callback timed out")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn token() -> Token {
        Token {
            access_token: "old".into(),
            refresh_token: "refresh".into(),
            expires_at: 1,
        }
    }

    #[test]
    fn token_paths_isolate_configs_and_resolve_aliases_without_touching_legacy_token() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.toml");
        let second = dir.path().join("second.toml");
        fs::write(&first, "first").unwrap();
        fs::write(&second, "second").unwrap();
        let alias = dir.path().join("alias.toml");
        symlink(&first, &alias).unwrap();
        let first_token = token_path(&first).unwrap();
        assert_eq!(first_token, token_path(&alias).unwrap());
        assert_eq!(first_token, token_path(&first).unwrap());
        assert_ne!(first_token, token_path(&second).unwrap());
        let legacy_dir = dir.path().join("native-oauth");
        fs::create_dir(&legacy_dir).unwrap();
        fs::set_permissions(&legacy_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let legacy = legacy_dir.join("token.json");
        fs::write(&legacy, b"legacy token").unwrap();
        let store = TokenStore::new(first_token);
        store.save(&token()).unwrap();
        assert_eq!(store.load().unwrap().access_token, "old");
        assert!(TokenStore::new(token_path(&second).unwrap())
            .load()
            .is_err());
        assert_eq!(fs::read(legacy).unwrap(), b"legacy token");
    }

    #[test]
    fn callback_rejects_wrong_missing_duplicate_and_expired_state() {
        let mut callback =
            Callback::new("expected".into(), Instant::now() + Duration::from_secs(10));
        let local = "127.0.0.1:1234".parse().unwrap();
        assert!(callback.accept(local, "/?code=x&state=wrong").is_err());
        assert!(callback.accept(local, "/?code=x").is_err());
        assert!(callback
            .accept(local, "/?code=x&state=expected&state=expected")
            .is_err());
        assert_eq!(
            callback
                .accept(local, "/?code=good&state=expected")
                .unwrap()
                .as_deref(),
            Some("good")
        );
        assert!(callback
            .accept(local, "/?code=good&state=expected")
            .is_err());
        let mut expired = Callback::new("expected".into(), Instant::now());
        assert!(expired.accept(local, "/?code=x&state=expected").is_err());
    }

    #[test]
    fn callback_rejects_non_loopback() {
        let mut callback =
            Callback::new("expected".into(), Instant::now() + Duration::from_secs(10));
        assert!(callback
            .accept("192.0.2.1:1234".parse().unwrap(), "/?code=x&state=expected")
            .is_err());
    }

    #[test]
    fn stalled_client_does_not_block_a_valid_callback() {
        use std::net::TcpStream;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            receive_callback(
                &listener,
                Callback::new("expected".into(), Instant::now() + Duration::from_secs(4)),
            )
        });
        let mut stalled = TcpStream::connect(addr).unwrap();
        stalled.write_all(b"GET /?").unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let mut valid = TcpStream::connect(addr).unwrap();
        valid
            .write_all(b"GET /?code=good&state=expected HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        valid
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut response = String::new();
        valid.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
        assert_eq!(server.join().unwrap().unwrap(), "good");
    }

    #[test]
    fn only_valid_state_denial_ends_callback_promptly() {
        use std::net::TcpStream;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            receive_callback(
                &listener,
                Callback::new("expected".into(), Instant::now() + Duration::from_secs(4)),
            )
        });
        for (state, expected_status) in [("wrong", "400"), ("expected", "400")] {
            let mut client = TcpStream::connect(addr).unwrap();
            write!(
                client,
                "GET /?error=access_denied&state={state} HTTP/1.1\r\nHost: localhost\r\n\r\n"
            )
            .unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            assert!(response.starts_with(&format!("HTTP/1.1 {expected_status}")));
        }
        let error = server.join().unwrap().unwrap_err().to_string();
        assert!(error.contains("denied"));
    }

    #[test]
    fn checking_for_a_missing_token_does_not_create_its_directory() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("native-oauth");
        let store = TokenStore::new(directory.join("token.json"));
        assert!(store.load().is_err());
        assert!(!directory.exists());
    }

    #[test]
    fn failed_save_preserves_private_previous_token() {
        let dir = tempfile::tempdir().unwrap();
        let store = TokenStore::new(dir.path().join("private").join("token.json"));
        store.save(&token()).unwrap();
        assert_eq!(
            std::fs::metadata(&store.path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let result = store.save_with(&token(), |file, _| {
            file.write_all(b"partial")?;
            bail!("simulated write failure")
        });
        assert!(result.is_err());
        assert_eq!(store.load().unwrap().access_token, "old");
    }

    #[test]
    fn distinct_tokens_do_not_share_a_lock() {
        let dir = tempfile::tempdir().unwrap();
        let first = TokenStore::new(dir.path().join("private").join("first.json"));
        let second = TokenStore::new(dir.path().join("private").join("second.json"));
        let lock = first.lock().unwrap();
        let (send, recv) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = second.lock();
            send.send(result.is_ok()).unwrap();
        });
        let isolated = recv.recv_timeout(Duration::from_secs(1));
        drop(lock);
        worker.join().unwrap();
        assert!(isolated.unwrap());
    }

    #[test]
    fn publication_stays_in_open_directory_after_path_substitution() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let private = root.path().join("private");
        let moved = root.path().join("moved");
        let attacker = root.path().join("attacker");
        fs::create_dir(&attacker).unwrap();
        let store = TokenStore::new(private.join("token.json"));
        let result = store.save_with(&token(), |file, token| {
            fs::rename(&private, &moved)?;
            symlink(&attacker, &private)?;
            serde_json::to_writer(file, token)?;
            Ok(())
        });
        assert!(!attacker.join("token.json").exists());
        if result.is_ok() {
            assert!(moved.join("token.json").exists());
        }
    }

    #[test]
    fn token_load_rejects_symlink_and_hard_link() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let store = TokenStore::new(root.path().join("private").join("token.json"));
        store.save(&token()).unwrap();
        let target = root.path().join("token-copy");
        fs::rename(&store.path, &target).unwrap();
        symlink(&target, &store.path).unwrap();
        assert!(store.load().is_err());
        fs::remove_file(&store.path).unwrap();
        fs::hard_link(&target, &store.path).unwrap();
        assert!(store.load().is_err());
    }

    #[test]
    fn token_reads_remain_in_locked_directory_after_substitution() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let private = root.path().join("private");
        let moved = root.path().join("moved");
        let attacker = root.path().join("attacker");
        fs::create_dir(&attacker).unwrap();
        let store = TokenStore::new(private.join("token.json"));
        store.save(&token()).unwrap();
        let lock = store.lock().unwrap();
        fs::rename(&private, &moved).unwrap();
        symlink(&attacker, &private).unwrap();
        assert_eq!(
            store.load_from(&lock.directory).unwrap().access_token,
            "old"
        );
        assert!(store.load().is_err());
    }

    #[test]
    fn same_token_lock_serializes_access() {
        let root = tempfile::tempdir().unwrap();
        let store = TokenStore::new(root.path().join("private").join("token.json"));
        let first = store.lock().unwrap();
        let (send, recv) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let lock = store.lock().unwrap();
            send.send(()).unwrap();
            drop(lock);
        });
        assert!(recv.recv_timeout(Duration::from_millis(100)).is_err());
        drop(first);
        recv.recv_timeout(Duration::from_secs(1)).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn lock_symlink_is_rejected() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let store = TokenStore::new(root.path().join("private").join("token.json"));
        drop(store.lock().unwrap());
        let digest = Sha256::digest(b"token.json");
        let lock_path = root
            .path()
            .join("private")
            .join(format!(".oauth-{digest:x}.lock"));
        fs::remove_file(&lock_path).unwrap();
        let target = root.path().join("target");
        fs::write(&target, b"unchanged").unwrap();
        symlink(&target, lock_path).unwrap();
        assert!(store.lock().is_err());
        assert_eq!(fs::read(target).unwrap(), b"unchanged");
    }
}
