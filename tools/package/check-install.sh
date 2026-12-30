#!/usr/bin/env bash
# Installs Geryon's packages on a clean Ubuntu (a container of the release they were built for)
# and runs what they installed: the app's smoke test, geryon-cli, the module with the system's
# Python, then the wheel in a venv.
#
# Usage (as root, in the container): tools/package/check-install.sh DIST_DIR
set -euo pipefail

dist=$(realpath "${1:?the directory with the .deb and .whl files}")
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq "$dist"/*.deb python3-venv > /dev/null

export HOME=$(mktemp -d) QT_QPA_PLATFORM=offscreen LANG=C.UTF-8
geryon-cli --version
geryon --version
geryon --smoke-test
python3 -c "import geryon; print('python3-geryon', geryon.__version__)"
for f in /usr/share/applications/geryon.desktop /usr/share/icons/hicolor/scalable/apps/geryon.svg \
         /usr/share/icons/hicolor/48x48/apps/geryon.png /usr/share/icons/hicolor/512x512/apps/geryon.png \
         /usr/share/geryon/stubs/geryon/__init__.pyi /usr/share/doc/geryon/copyright; do
  test -f "$f" || { echo "missing: $f" >&2; exit 1; }
done
test -d /usr/share/geryon/examples/scripts || { echo "missing: the example scripts" >&2; exit 1; }
if ldd /usr/bin/geryon /usr/bin/geryon-cli | grep "not found"; then exit 1; fi

venv=$(mktemp -d)
python3 -m venv "$venv"
"$venv/bin/pip" install -q "$dist"/geryon-*.whl
"$venv/bin/python" -c "import geryon; print('wheel', geryon.__version__)"
echo "install check passed"
