#!/usr/bin/env bash
# Vendor Ghidra's decompiler/Sleigh C++ sources from a Ghidra install.
#
# Usage: tools/ghidra-compat/vendor-cpp.sh <ghidra-install-dir> [<dest-root>]
#
# Copies <install>/Ghidra/Features/Decompiler/src/decompile/cpp into
# <dest-root>/<version>/cpp (default dest-root: third_party/ghidra-cpp), together with
# Ghidra's LICENSE, a PROVENANCE.md and a MANIFEST.sha256. The copy is kept pristine: our
# changes live in third_party/ghidra-cpp/patches/ and are applied at build time.
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "usage: $0 <ghidra-install-dir> [<dest-root>]" >&2
  exit 2
fi

install_dir=$(realpath "$1")
dest_root=${2:-third_party/ghidra-cpp}
props="$install_dir/Ghidra/application.properties"
src="$install_dir/Ghidra/Features/Decompiler/src/decompile/cpp"

[[ -f "$props" ]] || { echo "error: $props not found; is this a Ghidra install?" >&2; exit 1; }
[[ -d "$src" ]]   || { echo "error: $src not found" >&2; exit 1; }

prop() { sed -n "s/^$1=//p" "$props" | head -n1; }
version=$(prop application.version)
revision=$(prop application.revision.ghidra)
build_date=$(prop application.build.date)
[[ -n "$version" ]] || { echo "error: application.version missing from $props" >&2; exit 1; }

dest="$dest_root/$version"
rm -rf "$dest"
mkdir -p "$dest/cpp"
# Copy regular files only, skipping VCS leftovers such as .gitignore.
find "$src" -maxdepth 1 -type f ! -name '.*' -exec cp -p {} "$dest/cpp/" \;
cp -p "$install_dir/LICENSE" "$dest/LICENSE"

(cd "$dest/cpp" && LC_ALL=C sha256sum -- * | LC_ALL=C sort -k2) > "$dest/MANIFEST.sha256"
file_count=$(find "$dest/cpp" -type f | wc -l)

cat > "$dest/PROVENANCE.md" <<MD
# Ghidra $version C++ sources (vendored)

- **Source:** \`$src\`
- **Ghidra version:** $version (build date $build_date)
- **Ghidra revision:** \`$revision\`
- **Files:** $file_count, checksums in \`MANIFEST.sha256\`
- **License:** Apache License 2.0 (\`LICENSE\`, copied from the Ghidra install)
- **Vendored by:** \`tools/ghidra-compat/vendor-cpp.sh\`

This tree is kept byte-for-byte identical to the release. Geryon's changes live in
\`third_party/ghidra-cpp/patches/\` and are applied to a copy at build time.
MD

echo "vendored Ghidra $version C++ ($file_count files) into $dest"
