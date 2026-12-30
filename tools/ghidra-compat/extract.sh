#!/usr/bin/env bash
# Extracts a Geryon compatibility profile from a Ghidra install.
#
# Usage: tools/ghidra-compat/extract.sh <ghidra-install-dir> [<out-dir>]
#
# Runs java/ExtractProfile.java under the install's own headless analyzer (so its own JVM
# and classes are introspected), then adds the .sla format version read from the install's
# compiled Sleigh files. Default output: compat/ghidra-<version>/.
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "usage: $0 <ghidra-install-dir> [<out-dir>]" >&2
  exit 2
fi

here=$(cd "$(dirname "$0")" && pwd)
install_dir=$(realpath "$1")
props="$install_dir/Ghidra/application.properties"
[[ -f "$props" ]] || { echo "error: $props not found; is this a Ghidra install?" >&2; exit 1; }
version=$(sed -n 's/^application.version=//p' "$props" | head -n1)
out=$(realpath -m "${2:-$here/../../compat/ghidra-$version}")

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/project" "$work/profile"

# A tiny raw x86-64 program gives the script a ProgramDB to introspect.
printf '\x90%.0s' $(seq 16) > "$work/tiny.bin"

echo "extracting profile for Ghidra $version (headless; this takes a minute)..."
if ! "$install_dir/support/analyzeHeadless" "$work/project" geryon_profile \
      -import "$work/tiny.bin" -loader BinaryLoader -processor x86:LE:64:default \
      -noanalysis -scriptPath "$here/java" \
      -postScript ExtractProfile.java "$work/profile" \
      -deleteProject -log "$work/headless.log" >"$work/stdout.log" 2>&1; then
  echo "error: analyzeHeadless failed; last lines of its log:" >&2
  tail -n 30 "$work/stdout.log" >&2
  exit 1
fi
for f in profile schemas marshal_ids enums languages analyzers data_types opinions loaders listing elf; do
  [[ -s "$work/profile/$f.json" ]] || {
    echo "error: $f.json was not produced; see output below" >&2
    tail -n 30 "$work/stdout.log" >&2
    exit 1
  }
done

# .sla format: every compiled Sleigh file must agree.
mapfile -t versions < <(find "$install_dir/Ghidra/Processors" -name '*.sla' -print0 |
  xargs -0 -n1 sh -c 'head -c4 "$0" | tail -c1 | od -An -tu1 | tr -d " "' | sort -u)
if [[ ${#versions[@]} -ne 1 ]]; then
  echo "error: .sla files disagree on format version: ${versions[*]}" >&2
  exit 1
fi
sla_count=$(find "$install_dir/Ghidra/Processors" -name '*.sla' | wc -l)
printf '{\n  "files": %d,\n  "format_version": %d\n}\n' "$sla_count" "${versions[0]}" \
  > "$work/profile/sla.json"

# What the decompiler offers: from the vendored sources, the one part that isn't introspected,
# and checked against the installed binary.
version=$(sed -n 's/^application.version=//p' "$install_dir/Ghidra/application.properties")
decompile=$(find "$install_dir/Ghidra/Features/Decompiler" -type f -name decompile | head -n 1)
python3 -I "$(dirname "$0")/decompiler-catalog.py" "$(dirname "$0")/../../third_party/ghidra-cpp/$version/cpp" \
  "$work/profile/decompiler.json" --check "$decompile"

rm -rf "$out.new"
mkdir -p "$(dirname "$out")"
cp -r "$work/profile" "$out.new"
rm -rf "$out"
mv "$out.new" "$out"
echo "wrote $out"
