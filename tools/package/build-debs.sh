#!/usr/bin/env bash
# Builds Geryon's Debian packages, and the wheel, for this machine's Ubuntu release and
# architecture: geryon_<version>-1~ubuntu<release>_<arch>.deb, python3-geryon_..._<arch>.deb and
# geryon-<version>-cp312-abi3-linux_<arch>.whl, into the output directory.
#
# Usage: tools/package/build-debs.sh [--out DIR] [--build DIR] [--jobs N]
#
# Needs the build dependencies (see .github/workflows/packages.yml), dpkg-dev and file.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
out="$repo/dist"
build="$repo/build/package"
jobs=$(nproc)

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) out=$2; shift 2 ;;
    --build) build=$2; shift 2 ;;
    --jobs) jobs=$2; shift 2 ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

cmake --preset package -S "$repo" -B "$build"
cmake --build "$build" --parallel "$jobs"
rm -f "$build"/*.deb
(cd "$build" && cpack -G DEB)

mkdir -p "$out"
cp "$build"/*.deb "$out"/
cp "$build"/wheel/*.whl "$out"/
ls -l "$out"
