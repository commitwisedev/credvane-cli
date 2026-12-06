#!/bin/sh
# Build the credvane CLI for every released platform into dist/, with SHA256SUMS.
#
#   ./build.sh                 # version "dev"
#   ./build.sh v0.1.0          # what the release workflow runs for the tag v0.1.0
#   PLATFORMS="linux/amd64" ./build.sh v0.1.0
#
# Static binaries (CGO_ENABLED=0), built with -trimpath so the output does not depend on where it was built.
set -eu

cd "$(dirname "$0")"
version="${1:-dev}"
platforms="${PLATFORMS:-linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64}"
ldflags="-s -w -X credvane.dev/cli/internal/app.version=${version}"

rm -rf dist
mkdir -p dist
for platform in $platforms; do
  os="${platform%/*}"
  arch="${platform#*/}"
  # No version in the name, so .../releases/latest/download/credvane_linux_amd64.tar.gz always fetches the newest
  # release. The version is in the binary (credvane --version) and the release's tag.
  name="credvane_${os}_${arch}"
  exe="credvane"
  [ "$os" = windows ] && exe="credvane.exe"
  mkdir -p "dist/$name"
  echo "building $name"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "$ldflags" -o "dist/$name/$exe" ./cmd/credvane
  cp README.md "dist/$name/"
  if [ "$os" = windows ]; then
    (cd dist && python3 -c 'import sys, zipfile, pathlib
name = sys.argv[1]
with zipfile.ZipFile(name + ".zip", "w", zipfile.ZIP_DEFLATED) as z:
    for p in sorted(pathlib.Path(name).iterdir()):
        z.write(p, f"{name}/{p.name}")' "$name")
  else
    tar -C dist -czf "dist/$name.tar.gz" "$name"
  fi
  rm -rf "dist/$name"
done
(cd dist && sha256sum -- *.tar.gz *.zip 2>/dev/null > SHA256SUMS || true)
cat dist/SHA256SUMS
