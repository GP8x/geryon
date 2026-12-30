<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/wordmark-dark.svg">
    <img src="docs/images/wordmark-light.svg" width="602" alt="Geryon">
  </picture>
</p>

<h3 align="center">A native rewrite of Ghidra's CodeBrowser</h3>

<p align="center">
  Geryon is a C++ / Qt app for Linux that reads/writes Ghidra projects.<br>
  Enhanced with built-in AI tooling and a modern interface.
</p>

<p align="center">
  Most of the porting and rewriting was done by an LLM.
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#install">Install</a> ·
  <a href="#building">Building</a>
</p>

<p align="center">
  <a href="docs/images/window.png">
    <img src="docs/images/window.png" alt="Geryon's window at a function of bash: the function list, the listing, the decompiled C and the call trees">
  </a>
</p>

> [!WARNING]
> **Version 0.1 is an alpha.** Expect bugs. Geryon changes Ghidra projects in place, so work on a
> copy of a project, or keep a backup of it.

Geryon aims for feature parity with Ghidra's CodeBrowser. It requires Ghidra 12.2 to be installed as it leverages it's native decompiler, Sleigh processor specifications and data type archives. Think of Geryon (for the time being at least) as an alternative frontend to Ghidra. Geryon reads/writes the same Ghidra project format so in theory projects can be moved seamlessly between the two. (See the Alpha warning though!)

## <picture><img src="docs/images/blocks-cyan.svg" alt=""></picture><br>Features

- **Read/Write Ghidra projects:** Geryon uses the same project database format so projects are portable between the two applications. A few native Geryon convienience features require storage outside of the Ghidra project but these won't impact usability.
- **Import and analysis:** Most of the loaders and analysis scripts have been ported. ELF, PE, Mach-O, COFF and more, with DWARF and PDB debug information are all supported.
- **Native QT GUI:** Geryon tries to present a GUI that should be familiar to anyone who uses Ghidra frequently but have been refreshed. Many of the original panels are there and things like keyboard shortcuts will be what you are used to.
- **Python scripting:** There is both an embedded Python 3 interpreter and also a full headless mode. Geryon's API has been made to be simple and quick to use. See the [scripting reference](docs/reference/scripting/index.md) and the [cookbook](docs/cookbook.md) (Appologies these are still AI generated - pending a human rewrite as noone likes LLM generated text!).
- **AI and MCP:** AI is a first-class feature in Geryon. There is a built-in MCP server and a whole load of fully integrated AI features. These are very much in early prototype stages. Not everyone will welcome the AI features so there is a single setting to disable everything AI.
- **Ghidra as a fallback:** A few things haven't been ported/rewritten - mostly around more niche architectures. In order for these to work Geryon seamlessly calls Ghidra in the background. This also works for running existing Ghidra Java/Python scripts.

More features and screenshots can be found over at [https://geryon.app](https://geryon.app)

## <picture><img src="docs/images/blocks-amber.svg" alt=""></picture><br>Install

There are packages for Ubuntu 24.04 and 26.04, on x86_64 and arm64.

- **Install Ghidra 12.2.** Download it from
[its release page](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build)
and unpack it in your home folder or in `/opt`. Future releases will need a new [compatibility profile](docs/ghidra-releases.md).
- **On arm64, build Ghidra's native binaries.** If you are one of the rare people who want to use this on arm64 linux then you'll need to build the native Ghidra assets as those are no longer provided by Ghidra.

  ```bash
  sudo apt install openjdk-25-jdk build-essential
  ```

  ```bash
  cd ~/ghidra_12.2_PUBLIC/support/gradle && ./gradlew buildNatives
  ```

- **Install Geryon.** Download the `geryon` package for your Ubuntu release and processor from the latest release page. Then install using apt:

  ```bash
  sudo apt install ./geryon_*.deb
  ```

- **Start it** from the applications menu, or with the `geryon` command. On first launch it will attempt to find Ghidra or ask you for the path if it's installed in a non-expected location.


## <picture><img src="docs/images/blocks-pink.svg" alt=""></picture><br>Building

Geryon needs a C++23 compiler (GCC 13 or newer), Qt 6.4 or newer, CMake, Ninja and an installed
Ghidra 12.2. [docs/building.md](docs/building.md) lists the packages and options.

```bash
cmake --preset dev
```

```bash
cmake --build --preset dev
```

```bash
ctest --preset dev
```

The build makes `geryon` (the application), `geryon-cli` (the command line) and the `geryon`
Python wheel.

## <picture><img src="docs/images/blocks-cyan.svg" alt=""></picture><br>Stack

C++23, Qt 6 Widgets, Qt Advanced Docking System, CPython 3.12 or newer through nanobind, libcurl
and libsecret. Ghidra's decompiler and Sleigh C++ sources are vendored under
`third_party/ghidra-cpp/`.

## <picture><img src="docs/images/blocks-amber.svg" alt=""></picture><br>License

Geryon is licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE)). Much of it is
ported from Ghidra, which has the same license: [NOTICE](NOTICE) credits Ghidra and the other work
Geryon's own code comes from. The code it vendors under `third_party/`, and its icons and fonts
under `resources/`, keep their own licenses, next to each.
