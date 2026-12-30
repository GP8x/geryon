#!/usr/bin/env bash
# Re-extracts the compatibility profile from the installed Ghidra and fails if it differs
# from the committed one. Needs GHIDRA_INSTALL_DIR or an install under /opt.
set -euo pipefail
repo=$1
install=${GHIDRA_INSTALL_DIR:-}
if [[ -z "$install" ]]; then
  install=$(ls -d /opt/ghidra_* 2>/dev/null | sort -V | tail -n1 || true)
fi
[[ -n "$install" ]] || { echo "no Ghidra install found; set GHIDRA_INSTALL_DIR"; exit 1; }
version=$(sed -n 's/^application.version=//p' "$install/Ghidra/application.properties")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"$repo/tools/ghidra-compat/extract.sh" "$install" "$work/profile" >/dev/null
diff -r "$repo/compat/ghidra-$version" "$work/profile"
echo "profile for Ghidra $version is reproducible"
