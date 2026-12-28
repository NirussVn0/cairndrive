## Summary

<!-- Describe what this change does and why. -->

## Related Issue

<!-- Link any related issue, e.g. Fixes #123. -->

## Checklist

- [ ] Read [`docs/CONTRIBUTING.md`](docs/CONTRIBUTING.md) and [`docs/architecture.md`](docs/architecture.md) (if touching write, sync, or restore behavior)
- [ ] Added or updated regression tests using disposable fixtures (no live Drive credentials)
- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --locked --all-targets -- -D warnings` passes
- [ ] `cargo test --locked` passes
- [ ] Verified no secrets, tokens, or personal paths are included
