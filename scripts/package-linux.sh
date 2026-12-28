#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
case "$(uname -s)/$(uname -m)" in
    Linux/x86_64|Linux/aarch64) ;;
    *) printf 'Build on Linux x86_64 or aarch64.\n' >&2; exit 1 ;;
esac

# Keep the archive label and Cargo output on the actual host target.
export CARGO_TARGET_DIR="$PWD/target"
host=$(rustc -vV | sed -n 's/^host: //p')
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/src"
cargo build --locked --release --target "$host" --bin cairndrive
bin="target/$host/release/cairndrive"
read -r name version < <("$bin" --version)
package="$name-$version-linux-$(uname -m)"
out="$PWD/target/dist"
mkdir -p -- "$out"
work=$(mktemp -d "$out/.package.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
stage="$work/$package"
install -Dm755 -- "$bin" "$stage/cairndrive"
install -Dm644 -- README.md "$stage/README.md"
install -Dm644 -- docs/architecture.md "$stage/docs/architecture.md"
install -Dm755 -- scripts/install.sh "$stage/install.sh"
install -m644 -- docs/tui-overview.png LICENSE docs/CHANGELOG.md docs/CONTRIBUTING.md "$stage/docs/"
tar -C "$work" -czf "$work/$package.tar.gz" "$package"
mv -fT -- "$work/$package.tar.gz" "$out/$package.tar.gz"
(cd "$out" && sha256sum "$package.tar.gz" > "$package.tar.gz.sha256")
install -m755 -- scripts/install.sh "$out/install.sh"
printf '%s\n' "$out/$package.tar.gz"
