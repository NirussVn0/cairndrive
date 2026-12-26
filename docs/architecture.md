# How Cairndrive stores data

[Quick start](../README.md) · [Setup and recovery](../README.md#connect-my-drive)

Cairndrive manages folders in personal My Drive. A partition is a FUSE mount, not a block device. A backup is an encrypted snapshot in a separate repository, not a mirror of a mount.

## From a command to Drive

| Layer | Responsibility | Boundary |
| --- | --- | --- |
| CLI, Ratatui and Axum | Read one TOML profile and report local state. Generated systemd user units call the same executable. | The loopback dashboard is read-only. Health checks do not contact Drive. |
| OAuth | Obtain consent through the browser, validate the loopback callback and persist a private token per canonical config path. | A different token path does not isolate caches, folders or passwords. |
| Drive runtime | Resolve the backup and partition folder chains and check their identities and ancestry. | A missing or ambiguous sibling folder can block even a single mount. A local lock cannot stop another host. |
| Mount | Stage writes locally and upload file generations. Divide the configured cache budget across partitions. | A successful local write is not proof of a remote commit. Dirty cache data can be plaintext. |
| Backup | Upload encrypted objects, then publish an authenticated manifest. Verify content before completing a restore to a new path. | A journal can recover one pending publication. It cannot guarantee that all clients see the same listing at the same instant. |

## What survives a failure?

**Mount.** Stop writers and run `partition sync NAME`. Success covers previously accepted writes only. On failure, keep the cache, config and keys together. A conflict can prevent restart. Never clear the cache to get past that error.

**Backup.** Keep the journal next to the original config. A prepared record has not been sent. An inflight record might already exist on Drive. [Publication recovery](../README.md#publication-recovery) explains which commands can send a manifest and which can only verify it.

## What blocks general use?

1. **Filesystem operations.** The FUSE adapter rejects `rename` and `rmdir`. An editor that saves by renaming a temporary file can fail even when direct writes work. The in-memory namespace in `src/native/namespace.rs` is compiled only for tests.
2. **Restart safety.** The mount still needs a way to publish one complete directory change, discover the correct version after a crash and recover from Drive with an empty cache. A successful upload alone does not establish that readers can discover the latest version.
3. **Snapshot visibility.** Exact-ID reconciliation prevents blind retries. It does not prove atomic visibility of a new manifest. Treat an unreadable manifest as an error, not an incomplete snapshot to skip.
4. **Live evidence.** A local build, a terminal session and even a kernel FUSE test with a synthetic backend cannot prove My Drive durability. On a separately authorized test account or isolated root, compare bytes after sync and remount, then independently compare a restored snapshot with its source. Review both data safety and the operator workflow before release.
