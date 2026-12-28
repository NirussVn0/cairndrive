#!/usr/bin/env bash
set -euo pipefail

version=0.1.0
repo=https://github.com/NirussVn0/cairndrive
arch=$(uname -m)
case "$(uname -s)/$arch" in
    Linux/x86_64|Linux/aarch64) ;;
    *) echo 'Cairndrive requires Linux x86_64 or aarch64.' >&2; exit 1 ;;
esac

bindir="$HOME/.local/bin"
mkdir -p -- "$bindir"
work=$(mktemp -d "$bindir/.cairndrive.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
case "${1:-}" in
    --offline)
        dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
        install -m755 -- "$dir/cairndrive" "$work/cairndrive"
        ;;
    '')
        package="cairndrive-$version-linux-$arch"
        archive="$package.tar.gz"
        url="$repo/releases/download/v$version"
        (
            cd -- "$work"
            for file in "$archive" "$archive.sha256"; do
                curl -fsSL --proto '=https' --proto-redir '=https' "$url/$file" -o "$file"
            done
            read -r digest filename < "$archive.sha256"
            [[ $filename == "$archive" && $digest =~ ^[0-9a-f]{64}$ ]] || { echo 'Invalid release checksum.' >&2; exit 1; }
            printf '%s  %s\n' "$digest" "$archive" | sha256sum -c -
            tar -xOzf "$archive" "$package/cairndrive" > cairndrive
            chmod 755 cairndrive
        )
        ;;
    *) echo 'Usage: bash install.sh [--offline]' >&2; exit 2 ;;
esac

[[ $("$work/cairndrive" --version) == "cairndrive $version" ]] || { echo 'Incompatible Cairndrive binary.' >&2; exit 1; }
mv -fT -- "$work/cairndrive" "$bindir/cairndrive"
printf 'Installed Cairndrive %s in %s\n' "$version" "$bindir"
case ":$PATH:" in
    *":$bindir:"*) ;;
    *) echo 'Run: export PATH="$HOME/.local/bin:$PATH"' ;;
esac
echo 'First use: cairndrive init'
echo 'Launch:    cairndrive tui'
