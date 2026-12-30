#!/usr/bin/env bash
# geryon-cli patch: a .1337 file applied as one step to a copy of a corpus program, then
# listed and exported again. Skips (77) without the corpus.
set -euo pipefail
cli=$1
corpus=${GERYON_CORPUS_DIR:-$HOME/geryon-corpus}/projects/ghidra-12.2-8ca90770
name=programs-x86_64-linux-gnu-96217183
[[ -f "$corpus/$name.gpr" ]] || { echo "no corpus project $name"; exit 77; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -r "$corpus/$name.gpr" "$corpus/$name.rep" "$work/"
gpr=$work/$name.gpr
program=/$name/O2g/hello
fail() { echo "FAIL: $*"; exit 1; }

[[ -z "$("$cli" patch list "$gpr" "$program")" ]] || fail "patches before any were made"
printf '>hello\r\n00000000000010A0:F3->90\r\n00000000000010A1:0F->90\r\n\r\n00000000000010A3:FA->CC\r\n' > "$work/p.1337"
"$cli" patch apply "$gpr" "$program" "$work/p.1337" --note "two NOPs and a break" >/dev/null
listed=$("$cli" patch list "$gpr" "$program")
[[ $(wc -l <<<"$listed") == 2 ]] || fail "two runs, not: $listed"
grep -q '"address":"001010a0".*"current":"9090".*"note":"two NOPs and a break".*"original":"f30f".*"recorded":true' <<<"$listed" || fail "the first run: $listed"
grep -q '"address":"001010a3".*"current":"cc"' <<<"$listed" || fail "the second run: $listed"
exported=$("$cli" patch export "$gpr" "$program" --format 1337)
expected=$'>hello\n00000000000010A0:F3->90\n00000000000010A1:0F->90\n00000000000010A3:FA->CC'
[[ "$exported" == "$expected" ]] || fail "the .1337 export: $exported"
"$cli" patch export "$gpr" "$program" -o "$work/back.json"
grep -q '"op": "patch"' "$work/back.json" || fail "the ChangeSet export"
# A byte that isn't the file's "old" one is refused, unless forced.
printf '00000000000010A4:00->90\n' > "$work/q.1337"
if "$cli" patch apply "$gpr" "$program" "$work/q.1337" 2>"$work/err"; then fail "a mismatched byte was patched"; fi
grep -q "is 31, not 00" "$work/err" || fail "the refusal: $(cat "$work/err")"
"$cli" patch apply "$gpr" "$program" "$work/q.1337" --force >/dev/null
[[ $("$cli" patch list "$gpr" "$program" --unrecorded-only) == "" ]] || fail "a forced patch is recorded too"
echo "patch list, export and apply: ok"
