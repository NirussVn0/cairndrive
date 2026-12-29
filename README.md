# Cairndrive

[![CI](https://github.com/NirussVn0/cairndrive/actions/workflows/ci.yml/badge.svg)](https://github.com/NirussVn0/cairndrive/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-0.1.0-blue?style=flat-square)](https://github.com/NirussVn0/cairndrive/releases/tag/v0.1.0)
[![Rust](https://img.shields.io/badge/rust-stable%20(2021)-orange?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-green?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux-lightgrey?style=flat-square&logo=linux)](#quick-start)

**Google Drive mounts and encrypted snapshots for Linux.** One Rust executable, `cairndrive`, provides a CLI, a terminal interface and a read-only local dashboard. You do not need `rclone` or `restic`.

[Quick start](#quick-start) · [Connect My Drive](#connect-my-drive) · [Recover a backup](#publication-recovery) · [Architecture and release gates](docs/architecture.md)

[![Cairndrive terminal overview showing vault, media and work partitions, mount status and keyboard controls](docs/tui-overview.png)](docs/tui-overview.png)

*Sample profile with no active mounts. Select the image to view it at full resolution.*

> [!WARNING]
> **Experimental storage.** Try the interface offline, then test with disposable files in a separate My Drive folder. The mount cannot rename files or remove directories. Real Drive remount and restore checks are still open. Keep an independent copy of your data.

## Quick start

**Linux x86_64** · [Download v0.1.0](https://github.com/NirussVn0/cairndrive/releases/tag/v0.1.0) · [Installer](https://github.com/NirussVn0/cairndrive/releases/download/v0.1.0/install.sh) · [Changelog](docs/CHANGELOG.md)

Download the installer, review it, then run it as your normal user. It requires Bash, curl, GNU coreutils and tar. It checks the archive against the release SHA-256 and tests the executable before replacing `~/.local/bin/cairndrive`. It does not edit your shell profile, start services or change Google credentials.

```sh
curl -fsSL https://github.com/NirussVn0/cairndrive/releases/download/v0.1.0/install.sh -o install.sh
bash install.sh
export PATH="$HOME/.local/bin:$PATH"
cairndrive --version
```

### Offline installation

Download both the archive and its `.sha256` file from the release. In that directory:

```sh
sha256sum -c cairndrive-0.1.0-linux-x86_64.tar.gz.sha256 &&
  tar -xzf cairndrive-0.1.0-linux-x86_64.tar.gz &&
  bash cairndrive-0.1.0-linux-x86_64/install.sh --offline
export PATH="$HOME/.local/bin:$PATH"
```

Only the host-built Linux x86_64 archive is published for this release. It requires a compatible GNU/Linux system. ARM64 users with the source can build on aarch64 and use the bundled installer offline.

### First launch

```sh
cairndrive init
cairndrive doctor --json
cairndrive tui
```

Run `init` only once. It prints the config path and refuses to replace an existing file. On a new profile, expect `healthy: false` because no Google credentials or token exist yet. The TUI still opens. Press `q` to quit.

For a separate profile, put `--config /absolute/path/to/config.toml` before **every** subcommand, including `init`. Change the storage paths too: a different config file alone does not isolate your data.

**Upgrading from `gdrive-hdd`?** Stop old services and preserve the original profile, cache and journals. Keep using the original file with `cairndrive --config /absolute/path/to/config.toml` so its token and journal paths remain unchanged. New profiles use different default folders. Do not run both versions against the same storage.

## Named backups and terminal settings (source build)

The v0.1.0 download predates these commands. Build from this checkout with `cargo build --locked --release --bin cairndrive` and use `./target/release/cairndrive`. Install the binary at its permanent path before applying a timer. Keep the profile and staging area on private local storage.

1. Run `cairndrive tui` and press **6** or **s**. Press **l** to rename the profile. A label does not move files, change the OAuth account or rename remote folders.
2. Press **n**, enter a permanent job ID, then choose **p** for a Git root, **d** for a directory, **a** for agent files or **h** for Harmer. Inside the editor, **n** edits the job name, **t** sets a local daily time or `off` and **x** removes the selected path. Press **s**, read the review with **j**, then **y** to save. **Esc** cancels.
3. Outside the editor press **p** to preview without Drive writes. Create any missing local mount directories. [Connect My Drive](#connect-my-drive), prepare the [private backup key](#native-backups-and-restore) and make sure the repository is an owned, unshared folder. Press **b** to bind the account, folder and key. Use a new job for a different destination.
4. Press **R** to upload and compare a complete restore before recording success. Press **h** for history, **v** to verify a snapshot or **o** to unpack a named backup into a new directory under a private parent. Use the original CLI restore for unpacked directory snapshots.
5. Press **t** outside the editor to apply a reviewed time after a verified run. **i** reports the actual systemd state. Enabling a persistent timer does not start it immediately. Follow the printed start command only when ready for a possible catch-up run. Changing the selection or time invalidates the earlier approval. Set the time to `off` and apply again to disable. Existing agent automation is not replaced.

Use `cairndrive backup jobs` to list IDs. For a job named `work`:

```sh
cairndrive backup preview work
cairndrive backup bind work
cairndrive backup run --job work
cairndrive backup status work
```

A code job reads current tracked working-tree files, not Git history. **u** opts into nonignored untracked files. Links, submodules, LFS pointers, common credentials and build directories may be skipped. Filters are not a secret scanner. Review the selection before upload. Named jobs use preset filters, not raw `backup.excludes`. Restore with `cairndrive backup restore SNAPSHOT_ID --unpack --destination NEW_PATH`. The numbered project and directory labels follow the order in the preview.

The agent preset selects OMP agent definitions, commands, rules, skills and memories plus shared, Claude and Codex skills. Harmer is a separate opt-in preset. Even a preview performs a local SQLite export and checks the wiki. It requires the supported local Harmer container layout, Docker, the existing `busybox:musl` image, host SQLite CLI and x86_64 glibc loader. Other jobs do not require Docker. A job stages plaintext privately, packs it with zstd, then uses the existing encrypted repository. Keep room for the pack, its restored copy and extracted files. Interrupted runs can leave private staging data; never delete a pending journal.

## What can I do now?

| Goal | Start here | What you need |
| --- | --- | --- |
| Review settings | `cairndrive config show` | An initialized profile. Secrets are redacted. |
| View local status | `cairndrive serve` | Open [127.0.0.1:8787](http://127.0.0.1:8787/) on the same host. |
| Mount a folder | `cairndrive partition mount media` | [Personal OAuth and all configured folders](#connect-my-drive), Linux FUSE, `fusermount3` and mount permission. `media` is **not encrypted**. |
| Check backup inputs | `cairndrive backup run --dry-run` | [Backup configuration](#native-backups-and-restore), a password file and authorized Drive access. This is not an offline check. |

**No OAuth client is bundled.** The TUI has no account setup wizard. Follow the [setup guide](#connect-my-drive) before running storage commands. A healthy local report does not prove remote access.

## Personal Google Drive setup

Use a fresh profile and disposable data. Cairndrive does not migrate older configurations or Restic repositories. It does not support Workspace service accounts. No billing change is required by this procedure.

Commands assume `cairndrive` is on your PATH. For a custom profile, insert `--config /absolute/path/to/config.toml` immediately after the executable in every command. Replace uppercase arguments with your own values.

## Prepare private storage

Run `cairndrive init` if you have not already done so. Note the path it prints, normally `~/.config/cairndrive/config.toml`. Run `cairndrive config show` to review the redacted settings. Edit the original TOML file, not the redacted output.

| Default | Local path | My Drive folder | Remote content |
| --- | --- | --- | --- |
| vault | `~/cairndrive-native/vault` | `cairndrive-native/vault` | Encrypted |
| media | `~/cairndrive-native/media` | `cairndrive-native/media` | Plain |
| work | `~/cairndrive-native/work` | `cairndrive-native/work` | Encrypted |
| backup | Password: `~/.config/cairndrive-native/backup-password` | `cairndrive-native/backup` | Encrypted snapshots |

- Choose unused, non-overlapping paths for each profile. The default cache is `~/.cache/cairndrive-native`, with a 40 GiB budget shared across partitions. Check actual free space. Use encrypted local storage: even encrypted mounts can cache plaintext.
- Create the cache and all mount directories privately, owned by your user. Mount points must be empty and unused. Keep private directories at mode `0700` and secret files, including the TOML profile, at `0600`. Keep them outside the checkout.
- In My Drive, create **every** configured folder, including the backup folder even if you only plan to mount `media`. Use distinct sibling folders, no shortcuts or duplicate names. The runtime resolves all roots together. Never point at existing repositories or share a managed root with another writer.

## Connect My Drive

### 1. Create your own Desktop client

1. [Create a Google Cloud project](https://console.cloud.google.com/projectcreate), select it and [enable the Drive API](https://console.cloud.google.com/apis/library/drive.googleapis.com).
2. In [Google Auth Platform](https://console.cloud.google.com/auth/overview), enter the app name, support and contact emails. Choose **External** for personal Gmail. While testing, add your account under **Audience → Test users**.
3. Under **Data Access**, configure `https://www.googleapis.com/auth/drive`. This grants broad Drive access, not just access to the test folders. Only continue if you accept that permission.
4. Under [Clients](https://console.cloud.google.com/auth/clients), create a **Desktop app** named **Cairndrive**. Download the client JSON to private storage outside the repository. Do not paste its contents into a chat, log or shell command.

For this scope, external apps in **Testing** receive [refresh tokens that expire after seven days](https://developers.google.com/identity/protocols/oauth2#expiration). For longer use, review Google's requirements under **Audience** and decide whether to publish. Publishing is not verification and tokens can still be revoked. Only you should change publication status, grant consent or change account security settings.

### 2. Save credentials

Import the downloaded Desktop client into the selected profile:

```sh
cairndrive auth import < /private/path/desktop-client.json
```

Alternatively, if you already have the ID and a file containing only the secret value, use:

```sh
cairndrive auth set --mode personal-oauth --client-id YOUR_CLIENT_ID \
  --client-secret-stdin < /private/path/client-secret
```

Add `--published` only if the console says **In production**. This flag records local status; it does not publish anything. Use `--published=false` to correct a stale setting.

For each encrypted partition, prepare separate password and salt files. Each must contain one nonempty line ending in a newline. Keep secure offline copies of both values.

```sh
cat /private/path/vault-password /private/path/vault-salt |
  cairndrive partition set-crypt vault --crypt-password-stdin --crypt-salt-stdin
cat /private/path/work-password /private/path/work-salt |
  cairndrive partition set-crypt work --crypt-password-stdin --crypt-salt-stdin
```

Replacing keys with `--replace-credentials` does not re-encrypt files. A different password or salt can make existing files unreadable.

### 3. Authorize and check

Stop older versions using the same credentials first. They may not respect the token lock. Run `cairndrive auth login` and open the printed URL in your browser. Confirm the account and scope yourself. The loopback callback expires after three minutes.

On a remote host, start login there. Find the port in the URL's `redirect_uri`. From the browser machine, replace both instances of `PORT` with that number and establish this tunnel before opening the URL:

```sh
ssh -L 127.0.0.1:PORT:127.0.0.1:PORT user@remote-host
```

Do not share the URL or token. The private token lives beside the profile in `native-oauth/token-<sha256>.json`. Moving or renaming the profile changes the token path. Authorize again rather than copying tokens. Legacy `native-oauth/token.json` files are not migrated.

Run `cairndrive doctor --json`. Read `healthy` and each check, not just the exit code. The command checks configuration, credential presence, token readability, the mount helper and cache. It does **not** test Google access, folder identity or kernel mount permission.

## Test a mount

Check that `/dev/fuse` is accessible and `fusermount3` is installed. Start `cairndrive partition mount media` in the foreground. In another terminal, verify the exact configured path is mounted before writing anything. Otherwise you might write to the underlying local directory and mistake that for a Drive upload.

1. Create a small, uniquely named test file on the mount. Keep its original outside the mount. The default `media` partition stores plain content.
2. Close applications using the mount. Run `cairndrive partition sync media`. If it fails or times out, stop here and preserve the cache. Success covers earlier writes only.
3. With writers still stopped, use `fusermount3 -u /absolute/path/to/media` on the verified mount point. Wait for the foreground command to exit. Do not force or lazily detach the mount.
4. Mount again, verify the mount point and compare the files with `cmp ORIGINAL MOUNTED_COPY`. Repeat the sync and unmount steps when finished. A cached read alone cannot prove recovery after disk loss.

The app refuses automatic unmount and destructive cache pruning. It does not support rename or directory removal. Do not use applications that require these operations.

## Native backups and restore

Set `backup.repo_folder`, `backup.password_file` and at least one absolute directory in `backup.sources`. The default source list is empty. Keep a separate offline copy of the password. The file must be a regular file owned by you, inaccessible to group and others, with a nonempty password of at most 4096 bytes.

- Create every local mount directory, even when unmounted. Preflight resolves them all. Give sources unique directory basenames. Check for nested mounts and aliases yourself: overlap detection is incomplete. Keep sources separate from managed mounts, cache and credentials.
- Use exact snapshot-relative subtrees such as `documents/cache` in `backup.excludes`, not globs. Unmatched exclusions, symlinks and unsupported file types cause errors.
- Included files and directories cannot have extended POSIX access ACLs. Directories cannot have default ACLs. The source filesystem must report ACL status.

```sh
cairndrive backup run --dry-run
cairndrive backup run
cairndrive backup snapshots
cairndrive backup restore SNAPSHOT_ID --destination /absolute/path/to/new-directory
```

The dry run requires the password, authorization and existing Drive folders but does not publish a snapshot. The next command **does** write to Drive. Record the returned ID. Listing returns up to 100 authenticated entries ordered by ID, not time. Continue with `cairndrive backup snapshots --after LAST_ID` until empty. Restart listing to see additions behind the cursor.

The destination **must not exist**. Use an existing parent you own, with no group or other write access and no extended access ACL. Keep permissions stable during restore. Compare the restored tree and bytes with the originals before scheduling anything.

New snapshots retain ordinary Unix permissions and modification times, not ownership, special mode bits, access times or extended attributes. Version 1 restores with private defaults. Version 2 remains listable but cannot restore safely because it lacks source ACL information.

## Publication recovery

Preserve `native-backup-<config hash>` beside the original configuration. Use the same account, profile and repository. Pause automation, including `systemctl --user stop cairndrive-backup.timer` if enabled, and let active jobs finish. Never delete the journal to force a retry or downgrade with pending records.

### Unconfirmed upload

Start with `cairndrive backup reconcile` unless a discard was interrupted. A **prepared** manifest was definitely not sent and may be published now. For an **inflight** manifest the command checks the exact object without resending. Missing or unreadable data leaves the result unresolved. A normal non-dry backup also reconciles first, so it can publish an earlier snapshot even if the new run fails. Listing and restoring are not substitutes for reconciliation.

Use `cairndrive backup retry-inflight` only if you intend to retry the original publication. It checks the reserved ID first. Only a metadata 404 and a fresh matching base allow another upload of the same ciphertext under the [same pre-generated ID](https://developers.google.com/workspace/drive/api/guides/manage-uploads#use-a-pre-generated-id-to-upload-files). A 404 cannot distinguish a failed upload from deletion or lost access. A 409 is not success. Only verified remote content clears the pending upload. Do not retry during concurrent writes, after an intentional deletion or to resolve a discard.

### Conflicting prepared manifest

`cairndrive backup discard-conflict` **permanently loses the local unpublished snapshot**. It applies only to a definitely unsent manifest with a unique, conflicting remote head. It neither deletes the remote object nor repairs the conflict. Inspect the escaped key, reserved ID, conflicting ID and revision in a trusted terminal. Both input and output must be terminals. Type each exact ID separately only if you accept the loss. There is no unattended confirmation.

### Interrupted discard

Keep automation paused. Do not start another backup, reconcile, retry, list or restore while investigating. Run `cairndrive backup finish-discard`. It needs authorization to identify the repository, not the partition folders. It completes interrupted cleanup or makes an empty journal durable without publishing a manifest.

A nonzero `prepared` count means an unsent manifest remains. A nonzero `inflight` count means the outcome is unknown. An empty journal proves neither that a discard occurred nor that the remote conflict was fixed. If cleanup fails, preserve the journal and retry `finish-discard` before resuming automation.

## Before starting services

Keep the executable and config at permanent paths. Stage units in a new directory first:

```sh
units=$(mktemp -d)
cairndrive config render --systemd-dir "$units"
```

Inspect the paths, mount settings and timer. Rendering refuses existing files. If it fails midway, inspect the output and use a fresh directory for the next attempt. To install after review, run `cairndrive config render` and then `systemctl --user daemon-reload`. Do not enable unattended jobs until manual recovery tests pass.

The dashboard is read-only and binds to loopback. Forward its port over SSH for remote access rather than exposing it publicly.

## Project

[Architecture](docs/architecture.md) · [Contributing and building from source](docs/CONTRIBUTING.md) · [Security](SECURITY.md) · [Apache License 2.0](LICENSE)
