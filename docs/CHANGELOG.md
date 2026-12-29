# Changelog

## Unreleased

- Edit profile labels and named backup jobs in the terminal. Review source selection and timer changes before applying them.
- Pack code, directories, agent files and optional Harmer exports. Bind jobs to a private Drive destination and record success only after restore verification.
- Share the cache scan between terminal status and diagnostics. Run scans and backup actions outside the terminal input loop.

## 0.1.0 — Experimental Linux release

- Install the `cairndrive` executable under `~/.local/bin` using the [online or offline installer](../README.md#quick-start). No root access or Rust toolchain is needed for the prebuilt archive.
- Import a Google Desktop client from redirected JSON with `cairndrive auth import`. Each user supplies their own OAuth client and grants consent in a browser.
- Inspect settings in the terminal or read-only dashboard. Mount personal Drive folders and create encrypted snapshots in a separate repository.
- Keep the original profile path when upgrading from `gdrive-hdd`. The application refuses to replace a configured client while a saved token is present.

**Known limits:** `rename` and `rmdir` are unsupported. A successful local health check does not establish remote durability. Keep independent backups and read the [storage limits](architecture.md) before use.
