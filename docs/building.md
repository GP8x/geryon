# Building Geryon

## Requirements

- Linux, x86_64 or arm64. Ubuntu 24.04 LTS or newer is the baseline.
- GCC 13 or newer (C++23), CMake, Ninja and Qt 6.4 or newer.
- Ghidra 12.2 installed, by default in `/opt/ghidra_12.2_PUBLIC` (or set `GHIDRA_INSTALL_DIR`),
  with its native binaries built for your platform. On arm64, run `./gradlew buildNatives` once in
  Ghidra's `support/gradle`, so that they land in `build/os/linux_arm_64/`.
- A JDK that Ghidra supports (25 or newer for 12.2). Geryon itself doesn't need one: only the
  headless-Ghidra fallback and the parity tests do.

## Packages

The toolchain, Qt and the libraries, on Ubuntu:

```bash
sudo apt install build-essential cmake ninja-build pkg-config ccache mold qt6-base-dev qt6-base-private-dev qt6-svg-dev qt6-wayland libqt6sql6-sqlite libxcb1-dev python3-dev python3-venv libcurl4-openssl-dev libsecret-1-dev libssl-dev libexpat1-dev libarchive-dev zlib1g-dev liblzma-dev libpcre2-dev libprotobuf-dev protobuf-compiler libtomlplusplus-dev libcli11-dev nlohmann-json3-dev doctest-dev
```

The `fuzz` preset builds with clang and `gcc13-compat` with GCC 13, and the repository has settings
for `clang-format` and `clang-tidy`:

```bash
sudo apt install clang clang-format clang-tidy g++-13
```

What isn't packaged on 24.04, or is pinned for reproducibility, is vendored under `third_party/`,
each with its license and provenance: Qt Advanced Docking System, nanobind, BinExport's protocol
definition, Ghidra's XML program DTD, and Ghidra 12.2's decompiler and Sleigh C++ sources
(`third_party/ghidra-cpp/`).

## Build

```bash
cmake --preset dev
```

```bash
cmake --build --preset dev
```

The presets in `CMakePresets.json`:

| Preset | What it is |
|---|---|
| `dev` | GCC, debug |
| `release` | Optimized, with debug information |
| `asan` | AddressSanitizer and UndefinedBehaviorSanitizer |
| `ubsan` | UndefinedBehaviorSanitizer |
| `tsan` | ThreadSanitizer |
| `fuzz` | clang, libFuzzer and AddressSanitizer, without the GUI |
| `gcc13-compat` | GCC 13, the Ubuntu 24.04 baseline compiler |

The CMake options:

| Option | Default | What it does |
|---|---|---|
| `GERYON_BUILD_GUI` | `ON` | Build the Qt application (`apps/geryon`) |
| `GERYON_BUILD_TESTS` | `ON` | Build the test suites |
| `GERYON_BUILD_SCRIPTING` | `ON` | Build Python scripting (`libs/script` and the `geryon` module) |
| `GERYON_WERROR` | `OFF` | Treat warnings in Geryon's own code as errors |

Linking with `mold` keeps the link steps' memory low. A debug build of everything takes a lot of
disk, so give the build tree room.

## Tests

```bash
ctest --preset dev
```

The default test presets run everything but the parity tests:

| Label | What it covers |
|---|---|
| `unit` | Each library's tests, the application's widgets offscreen, and the Python wheel |
| `ghidra` | Reading the installed Ghidra: its languages, its archives and its databases |
| `repo` | Checks on the repository: lint, and the generated references being current |
| `env` | The environment Geryon finds (`geryon-cli doctor`) |

The `oracle` label holds the parity tests, which compare Geryon with headless Ghidra on a corpus
of test programs. They need the JDK, a built corpus and Ghidra's golden data. See
[tools/oracle/README.md](../tools/oracle/README.md).

```bash
ctest --preset oracle
```

### The test corpus

The corpus is built from `tests/corpus/corpus.toml` into `~/geryon-corpus` (or
`$GERYON_CORPUS_DIR`) by `tools/corpus/build.py`, and the oracle adds Ghidra projects of its
programs. Unit tests that need them skip their checks when they aren't there. The programs are
compiled for several architectures, so the corpus needs cross toolchains. On an arm64 host:

```bash
sudo apt install gcc-x86-64-linux-gnu g++-x86-64-linux-gnu gcc-i686-linux-gnu g++-i686-linux-gnu gcc-arm-linux-gnueabihf g++-arm-linux-gnueabihf gcc-riscv64-linux-gnu g++-riscv64-linux-gnu gcc-powerpc64le-linux-gnu g++-powerpc64le-linux-gnu gcc-sh4-linux-gnu gcc-hppa-linux-gnu mingw-w64 clang lld llvm nasm upx-ucl
```

On an x86_64 host, swap `gcc-x86-64-linux-gnu` and `g++-x86-64-linux-gnu` for
`gcc-aarch64-linux-gnu` and `g++-aarch64-linux-gnu`, and swap the two targets' `cc` and `cxx` in
`tests/corpus/corpus.toml`. Freestanding targets use the installed clang. Targets whose toolchain
isn't installed are skipped.

```bash
python3 -I tools/corpus/build.py
```

## Debian packages

The `package` preset makes Debian packages for the release and architecture it's built on:
`geryon` (the application and `geryon-cli`, with a desktop entry, the example scripts and the
Python stubs) and `python3-geryon` (the `geryon` module for the system's Python), plus the
`geryon` wheel. A deb installs only on the Ubuntu release it was built for.

```bash
tools/package/build-debs.sh
```

The packages and the wheel land in `dist/`. Besides the build requirements it needs `dpkg-dev`,
`file`, and Qt's SQLite driver and SVG, X11 and Wayland plugins, whose packages the debs then
depend on: `libqt6sql6-sqlite`, `qt6-qpa-plugins`, `qt6-wayland`, and `libqt6svg6` on 24.04 or
`qt6-svg-plugins` on 26.04.
`tools/package/check-install.sh dist`, as root on a clean system of the same release (a
container), installs them and runs what they installed.

The Packages workflow (`.github/workflows/packages.yml`, run by hand or by pushing a `v*` tag)
builds them for Ubuntu 24.04 and 26.04 on amd64 and arm64, then checks each in a clean container.
Neither installs Ghidra: Geryon finds an installed Ghidra 12.2 on its first run.

```bash
sudo apt install ./dist/geryon_*.deb ./dist/python3-geryon_*.deb
```

## Sandboxing

Ghidra's decompiler runs in processes of its own, each confined before it starts. A seccomp
allow-list leaves it no network and no way to start another process. Landlock, where the kernel has
it, leaves it no files but its own binary and the system's libraries. Neither needs user
namespaces, which AppArmor restricts on recent Ubuntu. `geryon-cli doctor` reports what the running
kernel offers, and the `security.sandbox` setting turns the confinement off for debugging.

Geryon's own file parsers aren't confined. The loaders, the debug information readers and the
database reader run in the application and in `geryon-cli`, with your rights. The `fuzz` preset
builds fuzzers for them, but open files you don't trust in a virtual machine.
