#!/bin/sh
# Install the credvane CLI for this runner and print the path of the binary on stdout.
#
# Used by the Buildkite plugin, which carries an identical copy (credvane-buildkite-plugin/lib/install-cli.sh) because
# it is published as its own repository, and repeated inline in the GitLab template. Edit integrations/install-cli.sh
# and copy it; integrations/test/run.sh fails when they differ.
#
# Environment (all optional):
#   CREDVANE_CLI_VERSION       release to install, for example v0.1.0 (default below)
#   CREDVANE_CLI_DOWNLOAD_URL  the directory holding that release's archives and SHA256SUMS (default: the release
#                               on GitHub); point it at a mirror when runners cannot reach it
#   CREDVANE_CLI_SHA256        the expected SHA-256 of this platform's archive; when set, it is checked instead of
#                               the release's SHA256SUMS (pin it so a changed release cannot change the binary)
#   CREDVANE_CLI_DIR           where to install (default: $RUNNER_TEMP or $TMPDIR, under credvane-cli/<version>)
#
# Needs curl or wget, tar (unzip on Windows), and sha256sum or shasum. Messages go to stderr.
set -eu

DEFAULT_VERSION=v0.1.1

fail() {
  echo "credvane install: $*" >&2
  exit 1
}

version="${CREDVANE_CLI_VERSION:-}"
[ -n "$version" ] || version="$DEFAULT_VERSION"
case "$version" in
  v*) ;;
  *) version="v$version" ;;
esac
case "$version" in
  *[!A-Za-z0-9.+-]*) fail "the CLI version \"$version\" is not a release version" ;;
esac

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  MINGW* | MSYS* | CYGWIN* | Windows_NT) os=windows ;;
  *) fail "no CLI release for $(uname -s); install credvane yourself and pass its path" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) fail "no CLI release for $(uname -m); install credvane yourself and pass its path" ;;
esac

exe=credvane
ext=tar.gz
if [ "$os" = windows ]; then
  exe=credvane.exe
  ext=zip
fi
# Releases up to v0.1.0 had the version in the archive's name; later ones do not.
case "$version" in
  v0.0.* | v0.1.0) name="credvane_${version}_${os}_${arch}" ;;
  *) name="credvane_${os}_${arch}" ;;
esac
archive="$name.$ext"

base="${CREDVANE_CLI_DOWNLOAD_URL:-https://github.com/commitwisedev/credvane-cli/releases/download/$version}"
base="${base%/}"
root="${CREDVANE_CLI_DIR:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/credvane-cli/$version}"
bin="$root/$name/$exe"

# Installed already in this job (or on this agent): use it.
if [ -x "$bin" ] && [ -z "${CREDVANE_CLI_SHA256:-}" ]; then
  echo "$bin"
  exit 0
fi

download() { # url file
  if command -v curl > /dev/null 2>&1; then
    curl -fsSL --retry 3 --proto '=https,http' -o "$2" "$1"
  elif command -v wget > /dev/null 2>&1; then
    wget -q -O "$2" "$1"
  else
    fail "needs curl or wget to download the CLI"
  fi
}

sha256() {
  if command -v sha256sum > /dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum > /dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    fail "needs sha256sum or shasum to check the CLI download"
  fi
}

mkdir -p "$root"
work=$(mktemp -d "$root/.download.XXXXXX")
trap 'rm -rf "$work"' EXIT

echo "credvane install: downloading $archive from $base" >&2
download "$base/$archive" "$work/$archive" || fail "could not download $base/$archive"

if [ -n "${CREDVANE_CLI_SHA256:-}" ]; then
  want="$CREDVANE_CLI_SHA256"
else
  download "$base/SHA256SUMS" "$work/SHA256SUMS" || fail "could not download $base/SHA256SUMS"
  grep -Eq '^[0-9a-f]{64} ' "$work/SHA256SUMS" || fail "$base/SHA256SUMS is not a checksum list (a sign-in page? the release must be readable without one, or set a mirror)"
  want=$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1 }' "$work/SHA256SUMS")
  [ -n "$want" ] || fail "SHA256SUMS has no line for $archive"
fi
got=$(sha256 "$work/$archive")
[ "$got" = "$want" ] || fail "$archive has SHA-256 $got, expected $want; not installing it"

if [ "$ext" = zip ]; then
  command -v unzip > /dev/null 2>&1 || fail "needs unzip to unpack the CLI"
  unzip -q "$work/$archive" -d "$work"
else
  tar -xzf "$work/$archive" -C "$work"
fi
[ -f "$work/$name/$exe" ] || fail "$archive has no $name/$exe"
chmod 0755 "$work/$name/$exe"
rm -rf "${root:?}/${name:?}"
mv "$work/$name" "$root/$name"
echo "$bin"
