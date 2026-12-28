//! Version 1 repository records: Argon2id and XChaCha20-Poly1305.
//!
//! Each snapshot has a random salt and identifier. The immutable manifest is
//! the only publication record; object keys and record headers are AEAD AAD.

use anyhow::{anyhow, bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// A root-scoped store. `create` must never intentionally replace a record.
/// A successful create is complete and durable; an ambiguous upload is an
/// error. Reads and listings must fail on missing/ambiguous records or limits,
/// and a listing must be complete rather than silently truncated.
pub trait ObjectStore {
    fn create(&self, key: &str, data: &[u8]) -> Result<()>;
    fn read(&self, key: &str, max_bytes: usize) -> Result<Vec<u8>>;
    fn list(&self, prefix: &str) -> Result<Vec<String>>;
}

pub const CHUNK_SIZE: usize = 1024 * 1024;
pub(crate) const MAX_MANIFEST: usize = 16 * 1024 * 1024;
pub(crate) const MAX_SNAPSHOT_PAGE: usize = 100;
pub(crate) const MAX_ENTRIES: usize = 16_384;
pub(crate) const MAX_CHUNKS: usize = 65_536;
pub(crate) const MAX_DEPTH: usize = 64;
const MAGIC: &[u8; 8] = b"GDHREP01";
const NONCE_LEN: usize = 24;
const SALT_LEN: usize = 16;
const TAG_LEN: usize = 16;
type Key = Zeroizing<[u8; 32]>;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    pub version: u8,
    pub id: String,
    pub created_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_metadata: Option<EntryMetadata>,
    pub entries: Vec<ManifestEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManifestEntry {
    // Unix filename components are bytes, not necessarily UTF-8.
    pub path: Vec<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<EntryMetadata>,
    pub kind: EntryKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntryMetadata {
    pub mode: u32,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub(crate) enum EntryKind {
    Directory,
    File { size: u64, chunks: Vec<String> },
}

pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| anyhow!("operating system random source failed"))?;
    Ok(bytes)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut result, "{byte:02x}").expect("writing to a string cannot fail");
    }
    result
}

pub(crate) fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn derive_key(password: &[u8], salt: &[u8; SALT_LEN]) -> Result<Key> {
    if password.is_empty() {
        bail!("backup password must not be empty");
    }
    // Fixed in format v1: Argon2id v19, 19 MiB, 2 passes, 1 lane, 32 bytes.
    let params = Params::new(19 * 1024, 2, 1, Some(32))
        .map_err(|_| anyhow!("invalid key derivation parameters"))?;
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, key.as_mut())
        .map_err(|_| anyhow!("key derivation failed"))?;
    Ok(key)
}

fn seal(
    key: &Key,
    name: &str,
    kind: u8,
    salt: Option<&[u8; SALT_LEN]>,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let nonce = random_bytes::<NONCE_LEN>()?;
    let mut header = Vec::with_capacity(MAGIC.len() + 1 + SALT_LEN + NONCE_LEN);
    header.extend_from_slice(MAGIC);
    header.push(kind);
    if let Some(salt) = salt {
        header.extend_from_slice(salt);
    }
    header.extend_from_slice(&nonce);
    let mut aad = header.clone();
    aad.extend_from_slice(name.as_bytes());
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| anyhow!("invalid encryption key"))?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("record encryption failed"))?;
    header.extend_from_slice(&ciphertext);
    Ok(header)
}

fn open_record(
    key: &Key,
    name: &str,
    kind: u8,
    salt_present: bool,
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let header_len = MAGIC.len() + 1 + if salt_present { SALT_LEN } else { 0 } + NONCE_LEN;
    if data.len() < header_len + TAG_LEN
        || &data[..MAGIC.len()] != MAGIC
        || data[MAGIC.len()] != kind
    {
        bail!("invalid or unsupported encrypted record");
    }
    let nonce = &data[header_len - NONCE_LEN..header_len];
    let mut aad = data[..header_len].to_vec();
    aad.extend_from_slice(name.as_bytes());
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| anyhow!("invalid encryption key"))?;
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: &data[header_len..],
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("record authentication failed"))?;
    Ok(Zeroizing::new(plaintext))
}

pub(crate) fn write_object(
    store: &impl ObjectStore,
    key: &Key,
    name: &str,
    bytes: &[u8],
) -> Result<()> {
    if bytes.len() > CHUNK_SIZE {
        bail!("object exceeds chunk limit");
    }
    store
        .create(name, &seal(key, name, b'O', None, bytes)?)
        .with_context(|| format!("uploading encrypted object {name}"))
}

pub(crate) fn read_object(
    store: &impl ObjectStore,
    key: &Key,
    name: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let max = CHUNK_SIZE + MAGIC.len() + 1 + NONCE_LEN + TAG_LEN;
    let bytes = store
        .read(name, max)
        .with_context(|| format!("reading encrypted object {name}"))?;
    if bytes.len() > max {
        bail!("object exceeds chunk limit");
    }
    open_record(key, name, b'O', false, &bytes)
}
/// Publication failed after an attempt to create this snapshot's manifest.
/// The outcome may be unknown; the identifier is safe to report to the user.
#[derive(Debug, thiserror::Error)]
#[error("snapshot {snapshot_id} publication failed; its outcome may be uncertain")]
pub struct SnapshotPublicationError {
    snapshot_id: String,
    #[source]
    source: anyhow::Error,
}

impl SnapshotPublicationError {
    pub fn snapshot_id(&self) -> &str {
        &self.snapshot_id
    }
}

pub(crate) fn publish_manifest(
    store: &impl ObjectStore,
    password: &[u8],
    manifest: &Manifest,
    salt: &[u8; SALT_LEN],
) -> Result<()> {
    if !valid_id(&manifest.id) || !matches!(manifest.version, 1..=3) {
        bail!("invalid snapshot identity or version");
    }
    let bytes = Zeroizing::new(serde_json::to_vec(manifest)?);
    if bytes.len() > MAX_MANIFEST {
        bail!("snapshot manifest exceeds size limit");
    }
    let key = derive_key(password, salt)?;
    let name = format!("manifests/{}", manifest.id);
    let ciphertext = seal(&key, &name, b'M', Some(salt), &bytes)?;
    store.create(&name, &ciphertext).map_err(|source| {
        SnapshotPublicationError {
            snapshot_id: manifest.id.clone(),
            source,
        }
        .into()
    })
}

pub(crate) fn open_manifest(
    store: &impl ObjectStore,
    password: &[u8],
    id: &str,
) -> Result<(Manifest, Key)> {
    if !valid_id(id) {
        bail!("invalid snapshot identifier");
    }
    let name = format!("manifests/{id}");
    let max = MAX_MANIFEST + MAGIC.len() + 1 + SALT_LEN + NONCE_LEN + TAG_LEN;
    let bytes = store
        .read(&name, max)
        .context("reading encrypted snapshot manifest")?;
    if bytes.len() > max
        || bytes.len() < MAGIC.len() + 1 + SALT_LEN + NONCE_LEN + TAG_LEN
        || &bytes[..MAGIC.len()] != MAGIC
        || bytes[MAGIC.len()] != b'M'
    {
        bail!("invalid or unsupported snapshot manifest");
    }
    let salt: &[u8; SALT_LEN] = bytes[MAGIC.len() + 1..MAGIC.len() + 1 + SALT_LEN].try_into()?;
    let key = derive_key(password, salt)?;
    let plaintext = open_record(&key, &name, b'M', true, &bytes)?;
    let manifest: Manifest =
        serde_json::from_slice(&plaintext).context("invalid authenticated snapshot manifest")?;
    if !matches!(manifest.version, 1..=3) || manifest.id != id {
        bail!("snapshot identity or version mismatch");
    }
    Ok((manifest, key))
}

#[cfg(test)]
fn read_manifest(store: &impl ObjectStore, password: &[u8], id: &str) -> Result<Manifest> {
    Ok(open_manifest(store, password, id)?.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{bail, Result};
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MemoryStore(RefCell<BTreeMap<String, Vec<u8>>>);
    impl ObjectStore for MemoryStore {
        fn create(&self, key: &str, data: &[u8]) -> Result<()> {
            let mut records = self.0.borrow_mut();
            if records.contains_key(key) {
                bail!("already exists");
            }
            records.insert(key.to_owned(), data.to_vec());
            Ok(())
        }
        fn read(&self, key: &str, max_bytes: usize) -> Result<Vec<u8>> {
            let records = self.0.borrow();
            let data = records
                .get(key)
                .ok_or_else(|| anyhow::anyhow!("missing object"))?;
            if data.len() > max_bytes {
                bail!("object too large");
            }
            Ok(data.clone())
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            Ok(self
                .0
                .borrow()
                .keys()
                .filter(|key| key.starts_with(prefix))
                .cloned()
                .collect())
        }
    }

    #[test]
    fn records_authenticate_type_identity_password_and_contents() {
        let store = MemoryStore::default();
        let salt = [42; 16];
        let key = derive_key(b"secret", &salt).unwrap();
        write_object(&store, &key, "objects/one", b"plaintext").unwrap();
        assert_eq!(
            &*read_object(&store, &key, "objects/one").unwrap(),
            b"plaintext"
        );
        let bytes = store.0.borrow()["objects/one"].clone();
        assert!(!bytes.windows(9).any(|w| w == b"plaintext"));
        store
            .0
            .borrow_mut()
            .insert("objects/two".into(), bytes.clone());
        assert!(read_object(&store, &key, "objects/two").is_err());
        assert!(read_object(&store, &derive_key(b"wrong", &salt).unwrap(), "objects/one").is_err());
        let mut corrupted = bytes;
        *corrupted.last_mut().unwrap() ^= 1;
        store.0.borrow_mut().insert("objects/one".into(), corrupted);
        assert!(read_object(&store, &key, "objects/one").is_err());
    }

    #[test]
    fn publication_failure_exposes_safe_snapshot_identity() {
        let store = MemoryStore::default();
        let id = "1234567890abcdef1234567890abcdef";
        let manifest = Manifest {
            version: 1,
            id: id.into(),
            created_unix: 123,
            root_metadata: None,
            entries: vec![],
        };
        publish_manifest(&store, b"secret", &manifest, &[1; 16]).unwrap();
        let error = publish_manifest(&store, b"secret", &manifest, &[1; 16]).unwrap_err();
        let publication = error.downcast_ref::<SnapshotPublicationError>().unwrap();
        assert_eq!(publication.snapshot_id(), id);
        assert!(error.to_string().contains(id));
    }

    #[test]
    fn manifest_identity_and_wrong_password_are_authenticated() {
        let store = MemoryStore::default();
        let id = "1234567890abcdef1234567890abcdef";
        let manifest = Manifest {
            version: 1,
            id: id.into(),
            created_unix: 123,
            root_metadata: None,
            entries: vec![],
        };
        publish_manifest(&store, b"secret", &manifest, &[1; 16]).unwrap();
        assert_eq!(read_manifest(&store, b"secret", id).unwrap().id, id);
        assert!(read_manifest(&store, b"bad", id).is_err());
        let bytes = store.0.borrow()[&format!("manifests/{id}")].clone();
        let other = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        store
            .0
            .borrow_mut()
            .insert(format!("manifests/{other}"), bytes);
        assert!(read_manifest(&store, b"secret", other).is_err());
    }
}
