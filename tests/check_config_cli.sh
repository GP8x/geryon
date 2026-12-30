#!/usr/bin/env bash
# geryon-cli config get: the title, the place, and each layer that sets the key with its value,
# highest first, then the default, as the settings window's "where it comes from" shows them.
set -euo pipefail
cli=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export XDG_CONFIG_HOME=$work/config GERYON_SYSTEM_CONFIG_DIR=$work/etc
mkdir -p "$XDG_CONFIG_HOME" "$GERYON_SYSTEM_CONFIG_DIR"
fail() { echo "FAIL: $*"; exit 1; }

got=$("$cli" config get listing.hover.delay)
grep -q '^  Delay before a preview (Code views ▸ Listing ▸ Hover previews)$' <<<"$got" || fail "the title and place: $got"
[[ $(tail -1 <<<"$got") =~ ^\ \ default\ +500\ ?ms\ +in\ effect$ ]] || fail "the default alone, in effect: $got"

"$cli" config set listing.hover.delay 600ms --scope system >/dev/null
"$cli" config set listing.hover.delay 800ms >/dev/null
got=$("$cli" config get listing.hover.delay)
stack=$(sed -n '/^  type:/,$p' <<<"$got" | tail -n +2)
[[ $(wc -l <<<"$stack") == 3 ]] || fail "three layers: $stack"
sed -n 1p <<<"$stack" | grep -Eq '^  user +800 ?ms +in effect +.*/config/geryon/settings\.toml$' || fail "you, in effect: $stack"
sed -n 2p <<<"$stack" | grep -Eq '^  system +600 ?ms +under user +.*/etc/settings\.toml$' || fail "the system, under you: $stack"
sed -n 3p <<<"$stack" | grep -Eq '^  default +500 ?ms$' || fail "the default, last: $stack"

json=$("$cli" config get listing.hover.delay --json)
grep -q '"layers"' <<<"$json" || fail "the JSON's layers: $json"
[[ $(grep -c '"in_effect": true' <<<"$json") == 1 ]] || fail "one layer in effect: $json"
echo ok
