#!/usr/bin/env bash
# Pack a stripped `aliaster` binary and its sha256 manifest.
#
#   scripts/package-release.sh x86_64-unknown-linux-gnu
#   scripts/package-release.sh aarch64-apple-darwin
#
# Cross-compiling aarch64-apple-darwin needs an Apple SDK. This runner is
# Linux, so that target is an operator step on the Mac. The script does not
# create a git tag or a GitHub Release.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${HOME}/.cargo/bin:${PATH}"

host="$(rustc -vV | awk '/^host:/ { print $2 }')"
target="${1:-$host}"
if [ "$target" != "$host" ]; then
  echo "Cannot cross-compile ${target} on ${host} without an Apple SDK or a paid macOS runner." >&2
  echo "On the operator Mac, from this checkout, run:" >&2
  echo "  scripts/package-release.sh aarch64-apple-darwin" >&2
  exit 2
fi

version="$(awk -F'"' '/^version = / { print $2; exit }' crates/aliaster-cli/Cargo.toml)"
if [ -z "$version" ]; then
  echo "aliaster-cli version is missing" >&2
  exit 1
fi

cargo build --release --locked --bin aliaster
bin="$ROOT/target/release/aliaster"
if [ ! -f "$bin" ]; then
  echo "release binary is missing" >&2
  exit 1
fi
if command -v strip >/dev/null 2>&1; then
  # Apple's strip rejects --strip-unneeded, and this script used to fall
  # through to plain strip. -x drops local symbols on Darwin.
  if [ "$(uname -s)" = "Darwin" ]; then
    strip -x "$bin" || strip "$bin"
  else
    case "$target" in
      *-apple-darwin)
        strip -x "$bin" || strip "$bin"
        ;;
      *)
        strip --strip-unneeded "$bin" || strip "$bin"
        ;;
    esac
  fi
fi
size="$(wc -c < "$bin" | tr -d ' ')"
limit=$((15 * 1024 * 1024))
if [ "$size" -ge "$limit" ]; then
  echo "stripped aliaster is ${size} bytes, which is not under 15 MB" >&2
  exit 1
fi

stage="$(mktemp -d)"
cp "$bin" "$stage/aliaster"
chmod 0755 "$stage/aliaster"
name="aliaster-${version}-${target}.tar.gz"
mkdir -p "$ROOT/dist"
archive="$ROOT/dist/$name"
tar -C "$stage" -czf "$archive" aliaster
(
  cd "$ROOT/dist"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$name"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$name"
  else
    echo "sha256sum or shasum is required to write the manifest" >&2
    exit 1
  fi
) > "${archive}.sha256"
rm -rf "$stage"
echo "packed ${archive} (${size} bytes stripped)"
cat "${archive}.sha256"
