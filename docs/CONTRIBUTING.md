# Contributing to Cairndrive

Use the [release repository](https://github.com/NirussVn0/cairndrive/issues) for reproducible bugs and feature requests. It distributes binaries and documentation. The steps below require access to the source checkout.

## Report a problem

Include `cairndrive --version`, your Linux distribution, CPU architecture, the command and what you expected to happen. For mount issues, describe when the last successful sync occurred. Never attach credentials, authorization URLs, personal file names, full configurations, caches or backup journals. Report security issues privately to the maintainer.

## Build and test

Use stable Rust with Cargo and a system linker. From the source root:

```sh
cargo build --locked --release --bin cairndrive
./target/release/cairndrive --version
cargo fmt --all -- --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

The kernel mount test needs `/dev/fuse`, `fusermount3` and permission to mount. It uses a synthetic backend, not your Google account:

```sh
cargo test --locked --lib native::mount::tests::fuse_mount_writes_syncs_and_reads_synthetic_drive -- --ignored --exact
```

## Submit changes

Keep changes focused. Describe the behavior, tests and any effect on existing profiles, tokens or stored data. Include a regression test for a changed failure path. Use disposable fixtures, not live Drive content. Read the [storage contracts](architecture.md) before changing write, sync or restore behavior.

## Package a release

On Linux x86_64 or aarch64, run `bash scripts/package-linux.sh`. Test the archive using `bash install.sh --offline` from the extracted directory with a disposable home directory. Check that the installer version matches `Cargo.toml`. Publish only the installer, archive and matching SHA-256 file for the tested platform.

Contributions are licensed under the [Apache License 2.0](../LICENSE).
