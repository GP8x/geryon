"""What the standards mode's compiler oracles share: each predefined set's compiler on
this machine, and a parser profile's files, options and include paths. Standard library only.
"""

import pathlib

# What clang standing in for MSVC defines of its own, which MSVC (and Geryon's set) hasn't.
CLANG_OWN = ["-U" + m for m in ("__clang__", "__clang_major__", "__clang_minor__", "__clang_patchlevel__", "__clang_version__",
                                "__clang_literal_encoding__", "__clang_wide_literal_encoding__", "__llvm__", "__VERSION__")]
COMPILERS = {
    "gcc-x86_64-linux": ["x86_64-linux-gnu-gcc", "-std=gnu17"],
    "gcc-i686-linux": ["i686-linux-gnu-gcc", "-std=gnu17"],
    "gcc-aarch64-linux": ["aarch64-linux-gnu-gcc", "-std=gnu17"],
    "gcc-x86_64-mingw": ["x86_64-w64-mingw32-gcc", "-std=gnu17"],
    "gcc-i686-mingw": ["i686-w64-mingw32-gcc", "-std=gnu17"],
    "msvc-x86_64": ["clang", "--target=x86_64-pc-windows-msvc", "-fms-compatibility-version=19.29", "-std=c17"] + CLANG_OWN,
    "msvc-i686": ["clang", "--target=i686-pc-windows-msvc", "-fms-compatibility-version=19.29", "-std=c17"] + CLANG_OWN,
    "clang-x86_64-macos": ["clang", "--target=x86_64-apple-macosx10.9", "-std=c17"],
    "clang-i386-macos": ["clang", "--target=i386-apple-macosx10.5", "-std=c17"],
}


def profile_path(name: str) -> pathlib.Path:
    """A profile's path, or a shipped profile's of that name in the newest Ghidra install."""
    prf = pathlib.Path(name)
    if not prf.exists():
        installs = sorted(pathlib.Path("/opt").glob("ghidra_*"))
        prf = installs[-1] / "Ghidra/Features/Base/data/parserprofiles" / (name + ".prf")
    return prf


def read_profile(path: pathlib.Path, maps: list[tuple[str, str]]) -> tuple[list[str], list[str], list[str]]:
    lines = path.read_text(errors="replace").splitlines()
    sections, i = [], 0
    for _ in range(3):
        sec = []
        while i < len(lines):
            line = lines[i].strip()
            i += 1
            if not line:
                break
            sec.append(line)
        sections.append(sec)

    def remap(p):
        for a, b in maps:
            if p.startswith(a):
                return b + p[len(a):]
        return p
    # The options' -I paths are include paths too (the Visual Studio and Mac profiles give theirs so).
    options = [o for o in sections[1] if not o.startswith("-I")]
    includes = [remap(p) for p in sections[2]] + [remap(o[2:]) for o in sections[1] if o.startswith("-I")]
    return [remap(f) for f in sections[0]], options, includes


def compiler_args(options: list[str]) -> list[str]:
    """A profile's -D, -U and -I options as a compiler takes them."""
    return [o.replace('"', "") for o in options if o.startswith(("-D", "-U", "-I"))]


def found(f: str, includes: list[str]) -> bool:
    """Whether a listed file is there: as given where absolute, else in an include path."""
    path = pathlib.Path(f)
    return path.exists() if path.is_absolute() else any((pathlib.Path(i) / f).exists() for i in includes)
