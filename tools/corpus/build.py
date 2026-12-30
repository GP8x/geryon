#!/usr/bin/env python3
"""Builds the parity-test corpus from tests/corpus/corpus.toml.

Usage:
  build.py [--corpus-dir DIR] [--jobs N] [--only GLOB] [--list] [--force]

Outputs <corpus>/bin/<group>/<target>/<variant>/<name> and <corpus>/manifest.json.
The corpus directory is --corpus-dir, else $GERYON_CORPUS_DIR, else ~/geryon-corpus
(not a hidden directory: Ghidra rejects project paths containing '.'-prefixed elements).

Builds are incremental: each output is keyed by its commands, source contents and tool
version, and is rebuilt only when the key changes. Targets whose toolchain isn't installed
are recorded as skipped, so a partial install still yields a usable corpus. Run with
`python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import fnmatch
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tomllib

REPO = pathlib.Path(__file__).resolve().parents[2]
CORPUS_TOML = REPO / "tests" / "corpus" / "corpus.toml"
SRC = REPO / "tests" / "corpus" / "src"
MALFORM = REPO / "tools" / "corpus" / "malform.py"
RELOCS = REPO / "tools" / "corpus" / "make-relocs.py"
ADDTO = REPO / "tools" / "corpus" / "make-addto.py"
DBG = REPO / "tools" / "corpus" / "make-dbg.py"
PIN = REPO / "tools" / "corpus" / "pin.py"
GOPE = REPO / "tools" / "corpus" / "make-gope.py"
ARM64X = REPO / "tools" / "corpus" / "make-arm64x.py"
EXTDEBUG = REPO / "tools" / "corpus" / "make-extdebug.py"
DWARFVARIANT = REPO / "tools" / "corpus" / "make-dwarfvariant.py"
PDBVARIANT = REPO / "tools" / "corpus" / "make-pdbvariant.py"
DOTNET = REPO / "tools" / "corpus" / "make-dotnet.py"
DYLD = REPO / "tools" / "corpus" / "make-dyld.py"
MAKE_XML = REPO / "tools" / "corpus" / "make-xml.py"
MAKE_XML_SIGNATURES = REPO / "tools" / "corpus" / "make-xml-signatures.py"
XML_SIGNATURES = REPO / "tools" / "corpus" / "data" / "xml-signatures.json"
EXPORT_XML = REPO / "tools" / "oracle" / "java" / "OracleExportXml.java"
MANIFEST_FORMAT = 1

CORE_VARIANTS = {
    "O0g": (["-O0", "-g"], False, False),   # cflags, strip, static
    "O2g": (["-O2", "-g"], False, False),
    "O2s": (["-O2"], True, False),
}


def corpus_dir(arg: str | None) -> pathlib.Path:
    """--corpus-dir, else $GERYON_CORPUS_DIR, else ~/geryon-corpus.

    Ghidra refuses project paths with any element starting with '.', and the corpus holds
    Ghidra projects, so hidden locations such as ~/.cache are rejected up front.
    """
    if arg:
        path = pathlib.Path(arg).expanduser().resolve()
    elif env := os.environ.get("GERYON_CORPUS_DIR"):
        path = pathlib.Path(env).expanduser().resolve()
    else:
        path = pathlib.Path.home() / "geryon-corpus"
    if hidden := [part for part in path.parts if part.startswith(".")]:
        raise SystemExit(f"corpus directory {path} contains '{hidden[0]}': Ghidra rejects project "
                         "paths with elements starting with '.'; choose another location")
    return path


@dataclasses.dataclass
class Job:
    id: str                      # group/target/variant/name
    group: str
    target: str
    variant: str
    name: str
    output: pathlib.Path         # relative to <corpus>/bin
    steps: list[list[str]]       # commands, run in order; "{out}" etc. substituted
    inputs: list[pathlib.Path]   # files whose contents feed the key
    tools: list[str]             # executables whose versions feed the key
    fmt: str                     # elf, pe, macho, java-class, jar, dos-com, dos-mz, ...
    phase: int = 1               # phase-2 jobs consume phase-1 outputs
    extra_outputs: list[pathlib.Path] = dataclasses.field(default_factory=list)
    oracle: bool = True          # whether make-golden.py should analyze it
    import_hints: dict = dataclasses.field(default_factory=dict)
    experimental: bool = False
    # When set, the job's real products are the files matching this glob next to `output`
    # (e.g. a jar's .class files); each becomes its own manifest entry of `expand_format`.
    expand: str | None = None
    expand_format: str = ""
    # With `expand`: suffixes of files beside each product that are its companions (an XML
    # export's .bytes), kept as its extra files rather than entries of their own.
    expand_companions: list[str] = dataclasses.field(default_factory=list)
    # Phase-2 inputs produced by other jobs: when one is missing (its toolchain isn't
    # installed), the job is skipped rather than failed.
    requires: list[pathlib.Path] = dataclasses.field(default_factory=list)
    key: str = ""


class Builder:
    def __init__(self, cfg: dict, root: pathlib.Path):
        self.cfg = cfg
        self.root = root
        self.bin = root / "bin"
        self.jobs: list[Job] = []
        self.skipped: list[dict] = []
        self._versions: dict[str, str] = {}

    # --- helpers ------------------------------------------------------------------------

    def version(self, tool: str) -> str:
        if tool not in self._versions:
            path = shutil.which(tool)
            if not path:
                self._versions[tool] = ""
            else:
                try:
                    out = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=30)
                    text = (out.stdout or out.stderr).strip().splitlines()
                    self._versions[tool] = text[0] if text else path
                except (OSError, subprocess.TimeoutExpired):
                    self._versions[tool] = path
        return self._versions[tool]

    def have(self, *tools: str) -> str | None:
        """None if every tool is installed, else the first missing one."""
        for t in tools:
            if not shutil.which(t):
                return t
        return None

    def skip(self, job_id: str, reason: str) -> None:
        self.skipped.append({"id": job_id, "reason": reason})

    @staticmethod
    def determinism(job_id: str) -> list[str]:
        # Sources are recorded as corpus/..., the per-job work directory as ".".
        return [f"-ffile-prefix-map={SRC}=corpus", "-ffile-prefix-map={tmp}=.", f"-frandom-seed={job_id}"]

    # --- job generation -----------------------------------------------------------------

    def hosted_variants(self, target: dict, program: str) -> dict[str, tuple[list[str], bool, bool]]:
        variants = dict(CORE_VARIANTS)
        static_ok = program in self.cfg["variants"].get("static_programs", [])
        if target.get("matrix") == "full":
            v = self.cfg["variants"]
            for opt in v["full_opt"]:
                for dbg in v["full_debug"]:
                    for link in v["full_link"]:
                        if link == "static" and not static_ok:
                            continue
                        name = f"{opt}{dbg}" + ("-static" if link == "static" else "")
                        if name in variants:
                            continue
                        flags = [f"-{opt}"] + (["-g"] if dbg == "g" else [])
                        variants[name] = (flags, dbg == "s", link == "static")
        return variants

    def add_hosted(self, target: dict) -> None:
        name, kind = target["name"], target["kind"]
        caps = set(target.get("caps", []))
        windows = kind == "mingw"
        for prog in self.cfg["program"]:
            needs = set(prog.get("needs", []))
            if not needs <= caps or not builds_for(prog, name):
                continue
            sources = [SRC / s for s in prog["sources"]]
            cxx = any(s.suffix == ".cpp" for s in sources)
            compiler = target.get("cxx") if cxx else target["cc"]
            for variant, (vflags, strip, static) in self.hosted_variants(target, prog['name']).items():
                job_id = f"programs/{name}/{variant}/{prog['name']}"
                if not compiler:
                    self.skip(job_id, f"no C++ compiler configured for {name}")
                    continue
                if missing := self.have(compiler):
                    self.skip(job_id, f"toolchain not installed: {missing}")
                    continue
                exe = prog["name"] + (".exe" if windows else "")
                out = pathlib.Path("programs", name, variant, exe)
                cmd = [compiler, "-std=gnu++17" if cxx else "-std=gnu11", f"-I{SRC}",
                       *self.determinism(job_id), *vflags, *target.get("cflags", [])]
                cmd += [str(s) for s in sources] + [str(SRC / "corpus_rt.c")]
                if strip:
                    cmd.append("-s")
                if static:
                    cmd.append("-static")
                if windows and cxx:
                    cmd += ["-static-libgcc", "-static-libstdc++"]
                cmd += [f"-l{lib}" for lib in prog.get("libs", [])]
                cmd += ["-o", "{out}"]
                # The manifest name is the file name: it becomes the Ghidra program name.
                self.jobs.append(Job(job_id, "programs", name, variant, exe, out, [cmd],
                                     sources + [SRC / "corpus_rt.c", SRC / "corpus.h"], [compiler],
                                     "pe" if windows else "elf"))

    def freestanding_programs(self, target: str) -> list[dict]:
        """The programs that build with no runtime for a target: C only, needing nothing of it."""
        return [p for p in self.cfg["program"] if not p.get("needs") and not p.get("no_runtime")
                and all(s.endswith(".c") for s in p["sources"]) and builds_for(p, target)]

    def add_freestanding(self, target: dict) -> None:
        name, triple = target["name"], target["triple"]
        extra = target.get("cflags", [])
        experimental = bool(target.get("experimental"))
        missing = self.have("clang")
        for prog in self.freestanding_programs(name):
            sources = [SRC / s for s in prog["sources"]]
            base = ["clang", f"--target={triple}", *extra, "-ffreestanding", "-fno-builtin",
                    "-DGERYON_FREESTANDING", f"-I{SRC}"]
            for variant, opt in (("O0g", "-O0"), ("O2g", "-O2")):
                job_id = f"programs/{name}/{variant}/{prog['name']}.o"
                if missing:
                    self.skip(job_id, f"toolchain not installed: {missing}")
                    continue
                cmd = [*base, *self.determinism(job_id), opt, "-g", "-c", *map(str, sources), "-o", "{out}"]
                self.jobs.append(Job(job_id, "programs", name, variant, prog["name"] + ".o",
                                     pathlib.Path("programs", name, variant, prog["name"] + ".o"), [cmd],
                                     sources + [SRC / "corpus.h"], ["clang"], "elf-relocatable",
                                     experimental=experimental))
            if not target.get("link", True):
                continue  # lld can't link for it
            job_id = f"programs/{name}/O2g-exe/{prog['name']}"
            if missing or self.have("ld.lld"):
                self.skip(job_id, f"toolchain not installed: {missing or 'ld.lld'}")
                continue
            cmd = [*base, *self.determinism(job_id), "-O2", "-g", "-nostdlib", "-fuse-ld=lld",
                   "-Wl,-e,_start", "-Wl,--unresolved-symbols=ignore-all", *map(str, sources),
                   str(SRC / "corpus_rt.c"), "-o", "{out}"]
            # An executable needs lld support for the target; where it has none the job is
            # recorded as skipped (experimental=True turns failures into skips).
            self.jobs.append(Job(job_id, "programs", name, "O2g-exe", prog["name"],
                                 pathlib.Path("programs", name, "O2g-exe", prog["name"]), [cmd],
                                 sources + [SRC / "corpus_rt.c", SRC / "corpus.h"], ["clang", "ld.lld"],
                                 "elf", experimental=True))

    def add_pe_pdb(self) -> None:
        spec = self.cfg.get("pe_pdb")
        if not spec:
            return
        src = SRC / spec["source"]
        for triple in spec["targets"]:
            machine = "x86" if triple.startswith("i686") else "x64"
            for variant in spec["variants"]:
                vflags = CORE_VARIANTS[variant][0]
                job_id = f"pe-pdb/{triple}/{variant}/pe_pdb.exe"
                if missing := self.have("clang", "lld-link"):
                    self.skip(job_id, f"toolchain not installed: {missing}")
                    continue
                out = pathlib.Path("pe-pdb", triple, variant, "pe_pdb.exe")
                compile_ = ["clang", f"--target={triple}", *vflags, "-gcodeview", "-ffreestanding",
                            "-fno-builtin", "-fno-stack-protector", "-mno-stack-arg-probe",
                            *self.determinism(job_id), "-c", str(src), "-o", "{tmp}/pe_pdb.obj"]
                link = ["lld-link", f"/machine:{machine}", f"/entry:{spec['entry']}", "/subsystem:console",
                        "/nodefaultlib", "/debug", "/Brepro", "/pdb:{out_noext}.pdb", "/out:{out}",
                        "{tmp}/pe_pdb.obj"]
                self.jobs.append(Job(job_id, "pe-pdb", triple, variant, "pe_pdb.exe", out, [compile_, link],
                                     [src], ["clang", "lld-link"], "pe",
                                     extra_outputs=[out.with_suffix(".pdb")]))
        # The C++ program: RTTI and exceptions for the MSVC ABI, the runtime it needs stubbed.
        cpp = SRC / spec["cpp_source"] if "cpp_source" in spec else None
        for triple in spec.get("cpp_targets", []) if cpp else []:
            machine = {"i686": "x86", "x86_64": "x64", "aarch64": "arm64"}[triple.split("-")[0]]
            for variant in spec["variants"]:
                vflags = CORE_VARIANTS[variant][0]
                job_id = f"pe-pdb/{triple}/{variant}/pe_pdb_cpp.exe"
                if missing := self.have("clang", "lld-link"):
                    self.skip(job_id, f"toolchain not installed: {missing}")
                    continue
                out = pathlib.Path("pe-pdb", triple, variant, "pe_pdb_cpp.exe")
                compile_ = ["clang", f"--target={triple}", *vflags, "-gcodeview", "-ffreestanding", "-fno-builtin",
                            "-fno-stack-protector", "-mno-stack-arg-probe", "-fexceptions", "-fcxx-exceptions", "-frtti",
                            *self.determinism(job_id), "-c", str(cpp), "-o", "{tmp}/pe_pdb_cpp.obj"]
                link = ["lld-link", f"/machine:{machine}", f"/entry:{spec['entry']}", "/subsystem:console",
                        "/nodefaultlib", "/debug", "/Brepro", "/pdb:{out_noext}.pdb", "/out:{out}",
                        "{tmp}/pe_pdb_cpp.obj"]
                self.jobs.append(Job(job_id, "pe-pdb", triple, variant, "pe_pdb_cpp.exe", out, [compile_, link],
                                     [cpp], ["clang", "lld-link"], "pe",
                                     extra_outputs=[out.with_suffix(".pdb")]))
        # The other PDB cases, from make-pdbvariant.py: a DLL, the CodeView record's age or GUID
        # not its PDB's, a PDB yaml2pdb wrote, and MinGW's lld with --pdb. Each in a directory of its
        # own, at -O0 -g.
        vflags = CORE_VARIANTS["O0g"][0]
        cases = [(variant, triple) for variant in spec.get("pdb_variants", []) for triple in spec.get("variant_targets", [])]
        cases += [("mingw", triple) for triple in spec.get("mingw_targets", [])]
        for variant, triple in cases:
            dll = variant == "dll"
            source = SRC / (spec["dll_source"] if dll else spec["source"])
            name = "pe_pdb_dll.dll" if dll else "pe_pdb.exe"
            job_id = f"pe-pdb/{triple}/{variant}/{name}"
            tools = ["clang", "lld-link", "llvm-pdbutil"] if variant == "yaml" else ["clang", "ld.lld" if variant == "mingw" else "lld-link"]
            if missing := self.have(*tools):
                self.skip(job_id, f"toolchain not installed: {missing}")
                continue
            out = pathlib.Path("pe-pdb", triple, variant, name)
            cmd = ["python3", "-I", str(PDBVARIANT), variant, "{out}", str(source), f"--target={triple}",
                   f"--entry={spec['dll_entry'] if dll else spec['entry']}", "--work={tmp}"]
            cmd += [f"--flag={f}" for f in [*vflags, *self.determinism(job_id)]]
            self.jobs.append(Job(job_id, "pe-pdb", triple, variant, name, out, [cmd], [PDBVARIANT, source], tools, "pe",
                                 extra_outputs=[out.with_suffix(".pdb")]))

    def add_macho(self) -> None:
        spec = self.cfg.get("macho")
        if not spec:
            return
        progs = {p["name"]: p for p in self.cfg["program"]}
        for triple in spec["targets"]:
            missing = self.have("clang", "ld64.lld")
            objs = []
            for pname in spec["programs"]:
                src = SRC / progs[pname]["sources"][0]
                job_id = f"macho/{triple}/O2g/{pname}.o"
                if missing:
                    self.skip(job_id, f"toolchain not installed: {missing}")
                    continue
                out = pathlib.Path("macho", triple, "O2g", pname + ".o")
                objs.append(out)
                cmd = ["clang", f"--target={triple}", "-O2", "-g", "-ffreestanding", "-fno-builtin",
                       "-DGERYON_FREESTANDING", f"-I{SRC}", *self.determinism(job_id), "-c", str(src),
                       "-o", "{out}"]
                self.jobs.append(Job(job_id, "macho", triple, "O2g", pname + ".o", out, [cmd],
                                     [src, SRC / "corpus.h"], ["clang"], "macho-object"))
            job_id = f"macho/{triple}/O2g/libcorpus.dylib"
            if missing:
                self.skip(job_id, f"toolchain not installed: {missing}")
                continue
            # Each program defines corpus_main, so the dylib is built from the first one only.
            srcs = [str(SRC / progs[spec["programs"][0]]["sources"][0]), str(SRC / "corpus_rt.c")]
            cmd = ["clang", f"--target={triple}", "-O2", "-g", "-ffreestanding", "-fno-builtin",
                   "-DGERYON_FREESTANDING", f"-I{SRC}", *self.determinism(job_id), "-nostdlib",
                   # -Wl,-S: Mach-O would otherwise record the driver's randomly named temporary
                   # objects in debug stabs (N_OSO), making the dylib irreproducible.
                   "-fuse-ld=lld", "-dynamiclib", "-Wl,-undefined,dynamic_lookup", "-Wl,-S",
                   # Its LC_ID_DYLIB would otherwise be the output's absolute path.
                   "-Wl,-install_name,@rpath/libcorpus.dylib", *srcs, "-o", "{out}"]
            self.jobs.append(Job(job_id, "macho", triple, "O2g", "libcorpus.dylib",
                                 pathlib.Path("macho", triple, "O2g", "libcorpus.dylib"), [cmd],
                                 [pathlib.Path(s) for s in srcs] + [SRC / "corpus.h"], ["clang", "ld64.lld"],
                                 "macho-dylib", experimental=True))
        # A universal (fat) dylib from the per-arch dylibs.
        job_id = "macho/universal/O2g/libcorpus.dylib"
        if missing := self.have("llvm-lipo", "ld64.lld"):
            self.skip(job_id, f"toolchain not installed: {missing}")
        else:
            thin = [str(self.bin / "macho" / t / "O2g" / "libcorpus.dylib") for t in spec["targets"]]
            cmd = ["llvm-lipo", "-create", *thin, "-output", "{out}"]
            self.jobs.append(Job(job_id, "macho", "universal", "O2g", "libcorpus.dylib",
                                 pathlib.Path("macho", "universal", "O2g", "libcorpus.dylib"), [cmd],
                                 [pathlib.Path(t) for t in thin], ["llvm-lipo"], "macho-fat", phase=2,
                                 experimental=True, requires=[pathlib.Path(t) for t in thin]))

    def add_macho_executables(self) -> None:
        """Freestanding Mach-O executables, linked by ld64.lld with dyld info and with chained
        fixups."""
        spec = self.cfg.get("macho")
        if not spec:
            return
        progs = {p["name"]: p for p in self.cfg["program"]}
        for triple in spec["targets"]:
            arch = triple.split("-")[0]
            version = triple.rsplit("macos", 1)[1] + ".0"
            for mode, flag in (("info", "-no_fixup_chains"), ("chained", "-fixup_chains")):
                for pname in spec.get("executables", []):
                    src = SRC / progs[pname]["sources"][0]
                    job_id = f"macho/{triple}/O2-{mode}/{pname}"
                    if missing := self.have("clang", "ld64.lld"):
                        self.skip(job_id, f"toolchain not installed: {missing}")
                        continue
                    cc = ["clang", f"--target={triple}", "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                          "-DGERYON_FREESTANDING", f"-I{SRC}", *self.determinism(job_id), "-c"]
                    # What the program leaves undefined is looked up when it's loaded (flat binds).
                    steps = [[*cc, str(src), "-o", "prog.o"], [*cc, str(SRC / "corpus_rt.c"), "-o", "corpus_rt.o"],
                             ["ld64.lld", "-arch", arch, "-platform_version", "macos", version, version, flag,
                              "-e", "__start", "-undefined", "dynamic_lookup", "-o", pname, "prog.o", "corpus_rt.o"],
                             ["cp", pname, "{out}"]]
                    self.jobs.append(Job(job_id, "macho", triple, f"O2-{mode}", pname,
                                         pathlib.Path("macho", triple, f"O2-{mode}", pname), steps,
                                         [src, SRC / "corpus_rt.c", SRC / "corpus.h"], ["clang", "ld64.lld"],
                                         "macho-executable", experimental=True))

    def add_macho_dyld(self) -> None:
        """An app and the dylib it binds to, against a stub libSystem, for the dyld info tables and
        chained fixups. The dylib goes in a folder of its own, so the app doesn't link to
        it in an import that holds both."""
        spec = self.cfg.get("macho_dyld")
        if not spec:
            return
        src = SRC / "macho"
        stub = src / "libSystem.tbd"
        for build in spec["builds"]:
            arch, fixups, minimum = build["arch"], build["fixups"], build["min"]
            triple = f"{arch}-apple-macos{minimum}"
            flag = "-fixup_chains" if fixups == "chained" else "-no_fixup_chains"
            ld = ["ld64.lld", "-arch", arch, "-platform_version", "macos", minimum, minimum, flag]
            for what in ("lib", "app"):
                name = "libplib.dylib" if what == "lib" else "app"
                variant = f"O1-{fixups}" + ("-lib" if what == "lib" else "")
                job_id = f"macho/{triple}/{variant}/{name}"
                if missing := self.have("clang", "ld64.lld"):
                    self.skip(job_id, f"toolchain not installed: {missing}")
                    continue
                cc = ["clang", f"--target={triple}", "-O1", *self.determinism(job_id), "-c"]
                steps = [[*cc, str(src / "plib.c"), "-o", "plib.o"],
                         [*ld, "-dylib", "-install_name", "@rpath/libplib.dylib", "-o", "libplib.dylib", "plib.o", str(stub)]]
                if what == "app":
                    steps += [[*cc, str(src / "app.c"), "-o", "app.o"],
                              [*ld, "-rpath", "@executable_path", "-o", "app", "app.o", "libplib.dylib", str(stub)]]
                steps.append(["cp", name, "{out}"])
                self.jobs.append(Job(job_id, "macho", triple, variant, name, pathlib.Path("macho", triple, variant, name),
                                     steps, [src / "plib.c", src / "app.c", stub], ["clang", "ld64.lld"],
                                     "macho-dylib" if what == "lib" else "macho-executable"))

    def add_dyld(self) -> None:
        """Synthetic dyld shared caches, from make-dyld.py: plib.c's dylib and qlib.c's
        framework, named as system libraries (the framework's image under Versions/A), moved into a
        cache of each shape, and an app that links to both imported with the cache as its library
        search path. The cache isn't imported itself: it's
        only a search path (import-check.py --fs lists it against Ghidra's file system)."""
        spec = self.cfg.get("dyld")
        if not spec:
            return
        src = SRC / "macho"
        stub = src / "libSystem.tbd"
        for c in spec["caches"]:
            arch, shape, minimum = c["arch"], c["shape"], c["min"]
            triple = f"{arch}-apple-macos{minimum}"
            cache = f"dyld_shared_cache_{arch}"
            cc = ["clang", f"--target={triple}", "-O1", "-c"]
            ld = ["ld64.lld", "-arch", arch, "-platform_version", "macos", minimum, minimum, "-no_fixup_chains"]
            libs = [[*cc, str(src / "plib.c"), "-o", "plib.o"], [*cc, str(src / "qlib.c"), "-o", "qlib.o"],
                    [*ld, "-dylib", "-install_name", "/usr/lib/libplib.dylib", "-o", "libplib.dylib", "plib.o", str(stub)],
                    [*ld, "-dylib", "-install_name", "/System/Library/Frameworks/Q.framework/Q", "-o", "libqlib.dylib", "qlib.o", "libplib.dylib", str(stub)]]
            inputs = [src / "plib.c", src / "qlib.c", src / "app.c", stub]
            folder = pathlib.Path("dyld", triple, shape)
            cache_id = f"dyld/{triple}/{shape}/{cache}"
            if missing := self.have("clang", "ld64.lld"):
                for job_id in (cache_id, f"dyld/{triple}/{shape}/app"):
                    self.skip(job_id, f"toolchain not installed: {missing}")
                continue
            # The framework's image under its version, as the app doesn't name it (MachoLoader's lookup).
            make = ["python3", "-I", str(DYLD), "{out}", shape, "libplib.dylib=/usr/lib/libplib.dylib",
                    "libqlib.dylib=/System/Library/Frameworks/Q.framework/Versions/A/Q"]
            extra = [folder / f"{cache}.{x}" for x in c.get("siblings", [])]
            self.jobs.append(Job(cache_id, "dyld", triple, shape, cache, folder / cache, [*libs, make], [*inputs, DYLD],
                                 ["clang", "ld64.lld"], "dyld-cache", extra_outputs=extra, oracle=False))
            app = [[*cc, str(src / "app.c"), "-o", "app.o"],
                   [*ld, "-o", "app", "app.o", "libplib.dylib", "libqlib.dylib", str(stub)], ["cp", "app", "{out}"]]
            self.jobs.append(Job(f"dyld/{triple}/{shape}/app", "dyld", triple, shape, "app", folder / "app", [*libs, *app], inputs,
                                 ["clang", "ld64.lld"], "macho-executable", oracle=False,
                                 import_hints={"search_paths": "{bin}/" + str(folder / cache),
                                               "loader_args": {"-loader-loadLibraries": "true"}}))

    def add_xml(self) -> None:
        """Ghidra's XML exports of corpus programs, from make-xml.py: each sample imported
        only and analyzed, then exported with File > Export > XML's defaults, its .bytes beside it.
        One job, running Ghidra once per variant and set of import hints."""
        spec = self.cfg.get("xml")
        if not spec:
            return
        if spec.get("generated"):
            # What the exporter never writes: TYPEINFO_CMT signatures over CParser's accept and
            # reject rules (make-xml-signatures.py), no Ghidra needed to make them.
            out = pathlib.Path("xml", "generated", "signatures", "signatures.done")
            steps = [["python3", "-I", str(MAKE_XML_SIGNATURES), "{out_dir}"],
                     ["python3", "-I", "-c", "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text('')", "{out}"]]
            self.jobs.append(Job("xml/generated/signatures/signatures.done", "xml", "generated", "signatures", "signatures.done", out, steps,
                                 [MAKE_XML_SIGNATURES, XML_SIGNATURES], [], "stamp", oracle=False, expand="*.xml", expand_format="xml",
                                 expand_companions=[".bytes"], import_hints={"noanalysis": True}))
        by_id = {j.id: j for j in self.jobs}
        samples, inputs = [], [MAKE_XML, EXPORT_XML]
        for sid in spec["samples"]:
            j = by_id.get(sid)
            if j is None:
                self.skip(f"xml/{sid}", "sample not in the corpus")
                continue
            samples.append({"id": sid, "path": str(self.bin / j.output), "hints": j.import_hints})
            inputs.append(self.bin / j.output)
        if not samples:
            return
        properties = pathlib.Path(os.environ.get("GHIDRA_INSTALL_DIR", "/opt/ghidra_12.2_PUBLIC")) / "Ghidra" / "application.properties"
        if properties.is_file():
            inputs.append(properties)  # a new Ghidra writes new exports
        out = pathlib.Path("xml", "ghidra", "exports", "exports.done")
        steps = [["python3", "-I", "-c", "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text(sys.argv[2])", "{tmp}/samples.json", json.dumps(samples)],
                 ["python3", "-I", str(MAKE_XML), "{out_dir}", "{tmp}/samples.json"],
                 ["python3", "-I", "-c", "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text('')", "{out}"]]
        self.jobs.append(Job("xml/ghidra/exports/exports.done", "xml", "ghidra", "exports", "exports.done", out, steps, inputs, [], "stamp",
                             phase=2, oracle=False, expand="*/*.xml", expand_format="xml", expand_companions=[".bytes"],
                             import_hints={"noanalysis": True},  # each XML's import is what's checked
                             requires=[self.bin / pathlib.Path(s["path"]).relative_to(self.bin) for s in samples]))

    def add_coff(self) -> None:
        """COFF objects for both of Ghidra's COFF loaders: mingw's, which CoffLoader takes,
        and clang's MSVC ones, whose .debug$S makes them MS COFF."""
        spec = self.cfg.get("coff")
        if not spec:
            return
        targets = {t["name"]: t for t in self.cfg["target"]}

        def job(target: str, variant: str, name: str, cc: list[str], source: pathlib.Path, tool: str, fmt: str) -> None:
            job_id = f"coff/{target}/{variant}/{name}"
            if missing := self.have(tool):
                self.skip(job_id, f"toolchain not installed: {missing}")
                return
            # Built where it's named as itself: CodeView records the object's path.
            compile_ = [*cc, f"-I{SRC}", *self.determinism(job_id), *CORE_VARIANTS[variant][0], "-c", str(source), "-o", name]
            self.jobs.append(Job(job_id, "coff", target, variant, name, pathlib.Path("coff", target, variant, name),
                                 [compile_, ["cp", name, "{out}"]], [source, SRC / "corpus.h"], [tool], fmt))

        for tname in spec.get("gnu_targets", []):
            t = targets[tname]
            caps = set(t.get("caps", []))
            for prog in self.cfg["program"]:
                if not set(prog.get("needs", [])) <= caps or prog.get("no_runtime") or len(prog["sources"]) != 1 or not builds_for(prog, tname):
                    continue
                source = SRC / prog["sources"][0]
                cxx = source.suffix == ".cpp"
                cc = t["cxx"] if cxx else t["cc"]
                for variant in spec["variants"]:
                    job(tname, variant, prog["name"] + ".o", [cc, "-std=gnu++17" if cxx else "-std=gnu11"], source, cc,
                        "coff-object")
        for triple in spec.get("msvc_triples", []):
            for prog in self.freestanding_programs(triple):
                if len(prog["sources"]) != 1:
                    continue
                for variant in spec["variants"]:
                    job(triple, variant, prog["name"] + ".obj", ["clang", f"--target={triple}", *spec.get("msvc_cflags", [])],
                        SRC / prog["sources"][0], "clang", "ms-coff-object")

    def add_archives(self) -> None:
        """Archives of the COFF objects, as llvm-lib and the ar tools write them; each is
        imported as its members (analyzeHeadless -recursive), so the oracle reads it that way."""
        spec = self.cfg.get("archives")
        if not spec:
            return
        variant = spec["variant"]
        for a in spec.get("make", []):
            names = [p + a["ext"] for p in spec["programs"]]
            objs = [self.bin / "coff" / a["objects"] / variant / n for n in names]
            job_id = f"archive/{a['objects']}/{variant}/{a['name']}"
            if missing := self.have(a["tool"][0]):
                self.skip(job_id, f"toolchain not installed: {missing}")
                continue
            # Members named as themselves, from where the tool runs.
            steps = [["cp", str(o), n] for o, n in zip(objs, names)]
            steps += [[x.replace("{name}", a["name"]) for x in a["tool"]] + names, ["cp", a["name"], "{out}"]]
            self.jobs.append(Job(job_id, "archive", a["objects"], variant, a["name"],
                                 pathlib.Path("archive", a["objects"], variant, a["name"]), steps, objs, [a["tool"][0]],
                                 a["format"], phase=2, requires=objs, oracle=False,
                                 import_hints={"recursive": True, "depth": a.get("depth", 1)}))

    def add_images(self) -> None:
        """Raw binaries, Intel HEX and S-records of freestanding executables, each needing
        its loader and language named, as Ghidra's do."""
        spec = self.cfg.get("images")
        if not spec:
            return
        variant = spec["variant"]
        for t in spec["targets"]:
            for pname in spec["programs"]:
                src = self.bin / "programs" / t["target"] / variant / pname
                for k in spec["kinds"]:
                    shifts = [("", None)] + ([] if k["kind"] == "binary" else [(f"-{n}", s) for n, s in t.get("shifts", {}).items()])
                    for suffix, shift in shifts:
                        name = pname + k["ext"]
                        v = variant + suffix
                        job_id = f"{k['kind']}/{t['target']}/{v}/{name}"
                        if missing := self.have("llvm-objcopy"):
                            self.skip(job_id, f"toolchain not installed: {missing}")
                            continue
                        steps = [["llvm-objcopy", "-O", k["kind"], *(["--change-section-lma", shift] if shift else []), str(src), name],
                                 ["cp", name, "{out}"]]
                        self.jobs.append(Job(job_id, k["kind"], t["target"], v, name, pathlib.Path(k["kind"], t["target"], v, name),
                                             steps, [src], ["llvm-objcopy"], k["format"], phase=2, requires=[src],
                                             import_hints={"loader": k["loader"], "processor": t["language"]}))

    def add_addto(self) -> None:
        """Files Add To Program loads into a corpus program: a DLL and a program built here,
        the DEF ld writes of the DLL and the MAP lld-link writes of the program, and make-addto.py's
        edge cases; each added file's import hints name the program it's added to, and ld's and
        lld-link's are added to the program analyzed too."""
        spec = self.cfg.get("addto")
        if not spec:
            return
        src = SRC / "addto"
        for d in spec["dlls"]:
            target = d["target"]
            base_id = f"addto/{target}/O1g/addto.dll"
            if missing := self.have(f"{target}-gcc"):
                self.skip(base_id, f"toolchain not installed: {missing}")
                continue
            gcc = [f"{target}-gcc", "-O1", "-g", *self.determinism(base_id), "-shared", "lib.c", "lib.def", "-Wl,--no-insert-timestamp"]
            copy = ["cp", str(src / "lib.c"), str(src / "lib.def"), "."]
            self.jobs.append(Job(base_id, "addto", target, "O1g", "addto.dll", pathlib.Path("addto", target, "O1g", "addto.dll"),
                                 [copy, [*gcc, "-o", "{out}"]], [src / "lib.c", src / "lib.def"], [f"{target}-gcc"], "pe"))
            # The DEF ld writes as it links the same DLL.
            def_id = f"addto/{target}/ld/addto.def"
            self.jobs.append(Job(def_id, "addto", target, "ld", "addto.def", pathlib.Path("addto", target, "ld", "addto.def"),
                                 [copy, [*gcc, "-o", "addto.dll", "-Wl,--output-def,{out}"]], [src / "lib.c", src / "lib.def"],
                                 [f"{target}-gcc"], "def", oracle=False, import_hints={"add_to": base_id, "analyzed": True}))
            for case in d.get("defs", []):
                cid = f"addto/{target}/def/{case}.def"
                self.jobs.append(Job(cid, "addto", target, "def", f"{case}.def", pathlib.Path("addto", target, "def", f"{case}.def"),
                                     [["python3", "-I", str(ADDTO), "def", case, "{out}"]], [ADDTO], [], "def", oracle=False,
                                     import_hints={"add_to": base_id}))
        for e in spec["programs"]:
            triple, machine = e["triple"], e["machine"]
            base_id = f"addto/{triple}/O0g/app.exe"
            if missing := self.have("clang", "lld-link"):
                self.skip(base_id, f"toolchain not installed: {missing}")
                continue
            compile_ = ["clang", f"--target={triple}", "-O0", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-mno-stack-arg-probe",
                        *self.determinism(base_id), "-c", str(src / "app.c"), "-o", "app.obj"]
            link = ["lld-link", f"/machine:{machine}", "/entry:entry", "/subsystem:console", "/nodefaultlib", "/Brepro"]
            self.jobs.append(Job(base_id, "addto", triple, "O0g", "app.exe", pathlib.Path("addto", triple, "O0g", "app.exe"),
                                 [compile_, [*link, "/out:{out}", "app.obj"]], [src / "app.c"], ["clang", "lld-link"], "pe"))
            map_id = f"addto/{triple}/lld/app.map"
            self.jobs.append(Job(map_id, "addto", triple, "lld", "app.map", pathlib.Path("addto", triple, "lld", "app.map"),
                                 [compile_, [*link, "/out:app.exe", "/map:{out}", "app.obj"]], [src / "app.c"], ["clang", "lld-link"], "map",
                                 oracle=False, import_hints={"add_to": base_id, "analyzed": True}))
            for case in e.get("maps", []):
                cid = f"addto/{triple}/map/{case}.map"
                cmd = ["python3", "-I", str(ADDTO), "map", case, "{out}", "--base", e["base"], "--bits", str(e["bits"])]
                self.jobs.append(Job(cid, "addto", triple, "map", f"{case}.map", pathlib.Path("addto", triple, "map", f"{case}.map"),
                                     [cmd], [ADDTO], [], "map", oracle=False, import_hints={"add_to": base_id}))
        for n in spec.get("elsewhere", []):
            # A file added to a program that isn't a PE: the loaders refuse it.
            cid = f"addto/{n['name']}"
            self.jobs.append(Job(cid, "addto", "elsewhere", n["kind"], pathlib.Path(n["name"]).name, pathlib.Path(cid),
                                 [["python3", "-I", str(ADDTO), n["kind"], n["case"], "{out}"]], [ADDTO], [], n["kind"], oracle=False,
                                 import_hints={"add_to": n["add_to"]}))

    def add_dbg(self) -> None:
        """Separate debug files, from make-dbg.py: for each of the Add To Program family's
        programs, a .dbg per case, added to it; and header-only ones naming each machine."""
        spec = self.cfg.get("dbg")
        if not spec:
            return
        for e in spec["parents"]:
            parent = pathlib.Path(e["parent"])
            parent_id = str(parent)
            for case in e["cases"]:
                cid = f"dbg/{e['name']}/{case}/app.dbg"
                cmd = ["python3", "-I", str(DBG), str(self.bin / parent), "{out}", case]
                self.jobs.append(Job(cid, "dbg", e["name"], case, "app.dbg", pathlib.Path(cid), [cmd], [DBG], [], "dbg", phase=2,
                                     requires=[self.bin / parent], oracle=False, import_hints={"add_to": parent_id}))
            for m in e.get("machines", []):
                cid = f"dbg/{e['name']}/machine-{m}/app.dbg"
                cmd = ["python3", "-I", str(DBG), str(self.bin / parent), "{out}", "header", "--machine", str(m)]
                self.jobs.append(Job(cid, "dbg", e["name"], f"machine-{m}", "app.dbg", pathlib.Path(cid), [cmd], [DBG], [], "dbg", phase=2,
                                     requires=[self.bin / parent], oracle=False, import_hints={"add_to": parent_id}))

    def add_dwarf_variants(self) -> None:
        """DWARF as other compilers and options write it, from make-dwarfvariant.py: each
        variant of each program on each target; `names` with clang, the rest with GCC. A split
        build's .dwp is kept beside it."""
        spec = self.cfg.get("dwarf_variants")
        if not spec:
            return
        programs = {p["name"]: p for p in self.cfg["program"]}
        for t in spec["targets"]:
            for pname in spec["programs"]:
                prog = programs[pname]
                sources = [SRC / s for s in prog["sources"]]
                cxx = any(s.suffix == ".cpp" for s in sources)
                for variant in spec["variants"]:
                    if variant in t.get("skip_variants", []):
                        continue
                    job_id = f"dwarf-variants/{t['name']}/{variant}/{pname}"
                    if variant == "names":
                        compiler = "clang++" if cxx else "clang"
                        target_flags = [f"--target={t['name']}"]
                    else:
                        compiler = t["cxx"] if cxx else t["cc"]
                        target_flags = []
                    if missing := self.have(compiler, "llvm-dwp", t.get("tools", "") + "objcopy"):
                        self.skip(job_id, f"toolchain not installed: {missing}")
                        continue
                    out = pathlib.Path("dwarf-variants", t["name"], variant, pname)
                    flags = [*target_flags, "-std=gnu++17" if cxx else "-std=gnu11", f"-I{SRC}", *self.determinism(job_id)]
                    cmd = ["python3", "-I", str(DWARFVARIANT), variant, "{out}", "--cc", compiler, "--tools", t.get("tools", "")]
                    cmd += [f"--flag={f}" for f in flags]
                    cmd += [str(x) for x in sources] + [str(SRC / "corpus_rt.c")]
                    extra = [out.with_name(pname + ".dwp")] if variant == "split" else []
                    self.jobs.append(Job(job_id, "dwarf-variants", t["name"], variant, pname, out, [cmd],
                                         [DWARFVARIANT, *sources, SRC / "corpus_rt.c", SRC / "corpus.h"], [compiler], "elf",
                                         extra_outputs=extra))

    def add_extdebug(self) -> None:
        """Programs whose DWARF is in an external debug file, from make-extdebug.py: each
        case on each target, the debug file in bin/extdebug/debug's build-id or debug-link tree
        (each program's build-id is fixed, so its path is known), where the oracle points both
        Ghidra's and Geryon's debug file search."""
        spec = self.cfg.get("extdebug")
        if not spec:
            return
        programs = {p["name"]: p for p in self.cfg["program"]}
        for t in spec["targets"]:
            for pname in spec["programs"]:
                prog = programs[pname]
                sources = [SRC / s for s in prog["sources"]]
                cxx = any(s.suffix == ".cpp" for s in sources)
                compiler = t["cxx"] if cxx else t["cc"]
                for case in spec["cases"]:
                    job_id = f"extdebug/{t['name']}/{case}/{pname}"
                    if missing := self.have(compiler, t.get("tools", "") + "objcopy", "xz"):
                        self.skip(job_id, f"toolchain not installed: {missing}")
                        continue
                    build_id = hashlib.sha1(job_id.encode()).hexdigest()
                    out = pathlib.Path("extdebug", t["name"], case, pname)
                    if case in ("buildid", "both", "shortid"):
                        hex_id = build_id[:16] if case == "shortid" else build_id
                        debug = pathlib.Path("extdebug", "debug", "build-id", hex_id[:2], hex_id[2:] + ".debug")
                    else:
                        debug = pathlib.Path("extdebug", "debug", "debuglink", t["name"], case, pname + ".debug")
                    flags = ["-std=gnu++17" if cxx else "-std=gnu11", f"-I{SRC}", *self.determinism(job_id)]
                    cmd = ["python3", "-I", str(EXTDEBUG), case, "{out}", str(self.bin / debug), "--cc", compiler,
                           "--tools", t.get("tools", ""), "--build-id", build_id]
                    cmd += [f"--flag={f}" for f in flags]
                    cmd += [str(x) for x in sources] + [str(SRC / "corpus_rt.c")]
                    self.jobs.append(Job(job_id, "extdebug", t["name"], case, pname, out, [cmd],
                                         [EXTDEBUG, *sources, SRC / "corpus_rt.c", SRC / "corpus.h"], [compiler], "elf",
                                         extra_outputs=[debug]))

    def add_winres(self) -> None:
        """Windows resources and the calls that load them, for WindowsResourceReference: each
        program's .rc compiled by the target's windres, with the icon, cursor, bitmap and sound
        media.py writes, and linked with its C at each variant as a GUI program."""
        spec = self.cfg.get("winres")
        if not spec:
            return
        media = SRC / spec["media"]
        headers = [SRC / h for h in spec.get("headers", [])]
        for triple in spec["targets"]:
            cc, windres = f"{triple}-gcc", f"{triple}-windres"
            for prog in spec["programs"]:
                sources = [SRC / s for s in prog["sources"]]
                rc = SRC / prog["rc"]
                name = prog["name"] + ".exe"
                for variant, flags in spec["variants"].items():
                    job_id = f"winres/{triple}/{variant}/{name}"
                    if missing := self.have(cc, windres):
                        self.skip(job_id, f"toolchain not installed: {missing}")
                        continue
                    steps = [["python3", "-I", str(media), "."],
                             [windres, str(rc), "-O", "coff", "-o", "resources.o"],
                             [cc, "-std=gnu11", *self.determinism(job_id), *flags, "-mwindows", *map(str, sources), "resources.o",
                              *[f"-l{lib}" for lib in spec.get("libs", [])], "-o", "{out}"]]
                    self.jobs.append(Job(job_id, "winres", triple, variant, name, pathlib.Path("winres", triple, variant, name), steps,
                                         [media, rc, *sources, *headers], [cc, windres], "pe"))

    def add_objc(self) -> None:
        """Objective-C, for the Objective-C analyzers: with no Apple SDK, programs of root
        classes that bind to a stub libobjc. The Objective-C 2 sources each an object at each object
        variant, and the executable's sources linked by ld64.lld at each executable variant (its
        flags to clang and to the linker); the fragile runtime's source on its own targets, as
        objects and executables, the variants named "-marker" built with -DOBJC1_MARKER."""
        spec = self.cfg.get("objc")
        if not spec:
            return
        headers = [SRC / h for h in spec.get("headers", [])]
        stub = SRC / spec["stub"]
        sources = [SRC / s for s in spec["sources"]]

        def compile_(job_id: str, triple: str, flags: list[str], src: pathlib.Path, out: str) -> list[str]:
            return ["clang", f"--target={triple}", *flags, *self.determinism(job_id), "-c", str(src), "-o", out]

        def link(arch: str, version: str, flags: list[str], objs: list[str], out: str) -> list[str]:
            return ["ld64.lld", "-arch", arch, "-platform_version", "macos", version, version, *flags, "-e", "_start",
                    "-o", out, *objs, str(stub)]

        def objects(group: dict, triple: str, srcs: list[pathlib.Path], extra: list[str]) -> None:
            for variant, v in group.get("objects", {}).items():
                # A variant's flags, or its flags and the sources it's built from.
                flags = v["flags"] if isinstance(v, dict) else v
                for src in [SRC / s for s in v["sources"]] if isinstance(v, dict) else srcs:
                    name = src.stem + ".o"
                    job_id = f"objc/{triple}/{variant}/{name}"
                    if missing := self.have("clang"):
                        self.skip(job_id, f"toolchain not installed: {missing}")
                        continue
                    marker = ["-DOBJC1_MARKER"] if variant.endswith("-marker") else []
                    self.jobs.append(Job(job_id, "objc", triple, variant, name, pathlib.Path("objc", triple, variant, name),
                                         [compile_(job_id, triple, [*extra, *flags, *marker], src, "{out}")], [src, *headers], ["clang"],
                                         "macho-object"))

        def executables(group: dict, triple: str, srcs: list[pathlib.Path], extra: list[str], name: str) -> None:
            arch = triple.split("-")[0]
            version = triple.rsplit("macos", 1)[1] + (".0" if "." not in triple.rsplit("macos", 1)[1] else "")
            for variant, v in group.get("executables", {}).items():
                job_id = f"objc/{triple}/{variant}/{name}"
                if missing := self.have("clang", "ld64.lld"):
                    self.skip(job_id, f"toolchain not installed: {missing}")
                    continue
                marker = ["-DOBJC1_MARKER"] if variant.endswith("-marker") else []
                objs = [s.stem + ".o" for s in srcs]
                steps = [compile_(job_id, triple, [*extra, *v["cflags"], *marker], s, o) for s, o in zip(srcs, objs)]
                steps += [link(arch, version, v["ldflags"], objs, name), ["cp", name, "{out}"]]
                self.jobs.append(Job(job_id, "objc", triple, variant, name, pathlib.Path("objc", triple, variant, name), steps,
                                     [*srcs, *headers, stub], ["clang", "ld64.lld"], "macho-executable"))

        exe_sources = [SRC / s for s in spec.get("exe_sources", spec["sources"])]
        for triple in spec["targets"]:
            objects(spec, triple, sources, [])
            executables(spec, triple, exe_sources, [], spec["program"])
        some = {"objects": {k: v for k, v in spec.get("objects", {}).items() if k in spec.get("object_target_variants", [])}}
        for triple in spec.get("object_targets", []):
            objects(some, triple, sources, [])
        fragile = spec.get("fragile")
        if fragile:
            src = [SRC / fragile["source"]]
            runtime = [f"-fobjc-runtime={fragile['runtime']}"]
            for triple in fragile["targets"]:
                objects(fragile, triple, src, runtime)
            for triple in fragile.get("executable_targets", []):
                executables(fragile, triple, src, runtime, src[0].stem)

    def add_pseudoreloc(self) -> None:
        """MinGW runtime pseudo-relocations, for MinGW Relocations: programs that use a DLL's
        data through auto-import, each linked at each variant against the DLL built from the
        family's library source in the job's work directory (not a corpus file); ld's v1 list as
        well where the target's ld still writes it, as ld lays it out and with the family's linker
        script maker's dword before it (a variant that links with -T v1.ld)."""
        spec = self.cfg.get("pseudoreloc")
        if not spec:
            return
        script_maker = SRC / spec["v1_script"]
        for triple in spec["targets"]:
            ld = f"{triple}-ld"
            for prog in spec["programs"]:
                # A program's own library where it names one; C++ built by g++.
                library = SRC / prog.get("library", spec["library"])
                sources = [SRC / s for s in prog["sources"]]
                cpp = any(s.suffix == ".cpp" for s in [library, *sources])
                cc = f"{triple}-g++" if cpp else f"{triple}-gcc"
                name = prog["name"] + ".exe"
                variants = dict(spec["variants"])
                if prog.get("v1") and triple in spec.get("v1_targets", []):
                    variants.update(spec["v1_variants"])
                for variant, flags in variants.items():
                    job_id = f"pseudoreloc/{triple}/{variant}/{name}"
                    if missing := self.have(cc):
                        self.skip(job_id, f"toolchain not installed: {missing}")
                        continue
                    compile_flags = [f for f in flags if not f.startswith("-Wl,")]
                    steps = [[cc, *self.determinism(job_id), *compile_flags, "-shared", str(library), "-o", "psrlib.dll"],
                             [cc, "-std=gnu++17" if cpp else "-std=gnu11", *self.determinism(job_id), *flags, *map(str, sources), "psrlib.dll",
                              *prog.get("ldflags", []), "-o", "{out}"]]
                    inputs, tools = [library, *sources], [cc]
                    if "-Wl,-T,v1.ld" in flags:
                        steps.insert(0, ["python3", "-I", str(script_maker), ld, "v1.ld"])
                        inputs.append(script_maker)
                        tools.append(ld)
                    self.jobs.append(Job(job_id, "pseudoreloc", triple, variant, name, pathlib.Path("pseudoreloc", triple, variant, name), steps,
                                         inputs, tools, "pe"))

    def add_gope(self) -> None:
        """Go PE samples, from make-gope.py: a MinGW program per case given Go's build id
        and build info where Go's linker puts them. Imported only: with a Go version and no Go
        runtime behind it, Ghidra's GolangSymbolAnalyzer overflows the stack."""
        spec = self.cfg.get("gope")
        if not spec:
            return
        for e in spec["parents"]:
            parent = self.bin / e["parent"]
            name = pathlib.Path(e["parent"]).name
            for case in spec["cases"]:
                cid = f"gope/{e['name']}/{case}/{name}"
                cmd = ["python3", "-I", str(GOPE), str(parent), "{out}", case]
                self.jobs.append(Job(cid, "gope", e["name"], case, name, pathlib.Path(cid), [cmd], [GOPE], [], "pe", phase=2,
                                     requires=[parent], import_hints={"noanalysis": True}))

    def add_arm64x(self) -> None:
        """ARM64X and ARM64EC DLLs as lld-link makes them, from make-arm64x.py: CHPE metadata
        and, for ARM64X, the dynamic value relocation table's ARM64X relocations."""
        spec = self.cfg.get("arm64x")
        if not spec:
            return
        src = SRC / spec["source_dir"]
        inputs = [ARM64X, *(src / n for n in ("native.c", "ec.c", "lc-arm64.s", "lc-arm64ec.s"))]
        for kind in spec["kinds"]:
            for variant, flags in spec["variants"].items():
                job_id = f"arm64x/{kind}/{variant}/{kind}.dll"
                if missing := self.have("clang", "llvm-mc", "lld-link"):
                    self.skip(job_id, f"toolchain not installed: {missing}")
                    continue
                cmd = ["python3", "-I", str(ARM64X), kind, "{out}", str(src), "--work={tmp}", *(f"--flag={f}" for f in [*flags, *self.determinism(job_id)])]
                self.jobs.append(Job(job_id, "arm64x", kind, variant, f"{kind}.dll", pathlib.Path(job_id), [cmd], inputs, ["clang", "llvm-mc", "lld-link"], "pe"))

    def add_dotnet(self) -> None:
        """.NET assemblies, from make-dotnet.py: one per CLI path a real assembly takes."""
        spec = self.cfg.get("dotnet")
        if not spec:
            return
        for case in spec["cases"]:
            cid = f"dotnet/synthetic/{case}/demo.exe"
            self.jobs.append(Job(cid, "dotnet", "synthetic", case, "demo.exe", pathlib.Path(cid),
                                 [["python3", "-I", str(DOTNET), "{out}", case]], [DOTNET], [], "pe"))

    def add_relocs(self) -> None:
        """An ELF relocatable per relocation handler variant with every type it knows, from
        make-relocs.py, plain and with the GOT and small-data symbols defined."""
        spec = self.cfg.get("relocs")
        if not spec:
            return
        for v in spec["variants"]:
            variant = v.get("variant", v["name"])
            hints = {"processor": v["processor"]} if v.get("processor") else {}
            for flavor in spec["flavors"]:
                name = f"{v['name']}.o"
                job_id = f"relocs/{v['name']}/{flavor}/{name}"
                cmd = ["python3", "-I", str(RELOCS), "--variant", variant, "--flavor", flavor, "{out}"]
                self.jobs.append(Job(job_id, "relocs", v["name"], flavor, name, pathlib.Path("relocs", v["name"], flavor, name),
                                     [cmd], [RELOCS], [], "elf-relocatable", import_hints=hints))

    def add_variadic(self) -> None:
        """printf and scanf calls with every kind of format string, for the Variadic Function
        Signature Override analyzer: each program at each of a target's variants, with the corpus
        runtime."""
        spec = self.cfg.get("variadic")
        if not spec:
            return
        for t in spec["targets"]:
            windows = t.get("windows", False)
            for prog in spec["programs"]:
                sources = [SRC / s for s in prog["sources"]]
                name = prog["name"] + (".exe" if windows else "")
                for variant in t["variants"]:
                    job_id = f"variadic/{t['name']}/{variant}/{name}"
                    if missing := self.have(t["cc"]):
                        self.skip(job_id, f"toolchain not installed: {missing}")
                        continue
                    cmd = [t["cc"], *spec.get("cflags", []), f"-I{SRC}", *self.determinism(job_id), *spec["variants"][variant],
                           *map(str, sources), str(SRC / "corpus_rt.c"), "-o", "{out}"]
                    self.jobs.append(Job(job_id, "variadic", t["name"], variant, name, pathlib.Path("variadic", t["name"], variant, name), [cmd],
                                         [*sources, SRC / "corpus_rt.c", SRC / "corpus.h"], [t["cc"]], "pe" if windows else "elf"))

    def add_itanium(self) -> None:
        """Itanium C++ ABI builds the hosted matrix doesn't make: each program for
        each build, its own compiler and flags, with the corpus runtime. A program that needs RTTI
        is left out of a build without it."""
        spec = self.cfg.get("itanium")
        if not spec:
            return
        for b in spec["builds"]:
            windows = b.get("windows", False)
            for prog in spec["programs"]:
                if prog.get("rtti_only") and not b.get("rtti", True):
                    continue
                sources = [SRC / s for s in prog["sources"]]
                name = prog["name"] + (".exe" if windows else "")
                job_id = f"itanium/{b['target']}/{b['variant']}/{name}"
                if missing := self.have(b["cxx"]):
                    self.skip(job_id, f"toolchain not installed: {missing}")
                    continue
                cmd = [b["cxx"], "-std=gnu++17", f"-I{SRC}", *self.determinism(job_id), *b["flags"],
                       *map(str, sources), str(SRC / "corpus_rt.c"), "-o", "{out}"]
                self.jobs.append(Job(job_id, "itanium", b["target"], b["variant"], name, pathlib.Path("itanium", b["target"], b["variant"], name),
                                     [cmd], [*sources, SRC / "corpus_rt.c", SRC / "corpus.h"], [b["cxx"]], "pe" if windows else "elf"))

    def add_java(self) -> None:
        spec = self.cfg.get("java")
        if not spec:
            return
        sources = [SRC / s for s in spec["sources"]]
        for variant in spec["variants"]:
            job_id = f"java/jvm/{variant}/classes.jar"
            if missing := self.have("javac", "jar"):
                self.skip(job_id, f"toolchain not installed: {missing}")
                continue
            dbg = "-g" if variant == "g" else "-g:none"
            out = pathlib.Path("java", "jvm", variant, "classes.jar")
            steps = [["javac", dbg, "--release", "21", "-d", "{tmp}/classes", *map(str, sources)],
                     ["jar", "--create", "--file", "{out}", "--date", "2026-01-01T00:00:00Z",
                      "-C", "{tmp}/classes", "."],
                     ["python3", "-I", "-c",
                      "import pathlib,shutil,sys;"
                      "d=pathlib.Path(sys.argv[2]);[shutil.copy2(f,d/f.name) for f in pathlib.Path(sys.argv[1]).glob('*.class')]",
                      "{tmp}/classes", "{out_dir}"]]
            # The jar is kept for container work; its classes are what the oracle reads.
            self.jobs.append(Job(job_id, "java", "jvm", variant, "classes.jar", out, steps, sources,
                                 ["javac"], "jar", oracle=False, expand="*.class",
                                 expand_format="java-class"))

    def add_dex(self) -> None:
        # Nothing here builds Dalvik: this assembles a class, for what only that language does.
        script = REPO / "tools" / "corpus" / "make-dex.py"
        out = pathlib.Path("dex", "dalvik", "hand", "hello.dex")
        self.jobs.append(Job("dex/dalvik/hand/hello.dex", "dex", "dalvik", "hand", "hello.dex", out,
                             [["python3", "-I", str(script), "{out}"]], [script], [], "dex"))

    def add_dos(self) -> None:
        spec = self.cfg.get("dos")
        if not spec:
            return
        for kind, ext, fmt in (("com", ".com", "dos-com"), ("mz", ".exe", "dos-mz")):
            for s in spec.get(kind, []):
                src = SRC / s
                name = src.name.split(".")[0] + ext
                job_id = f"dos/x86-16/flat/{name}"
                if missing := self.have("nasm"):
                    self.skip(job_id, f"toolchain not installed: {missing}")
                    continue
                cmd = ["nasm", "-f", "bin", str(src), "-o", "{out}"]
                hints = {"loader": "ComLoader"} if kind == "com" else {}
                self.jobs.append(Job(job_id, "dos", "x86-16", "flat", name,
                                     pathlib.Path("dos", "x86-16", "flat", name), [cmd], [src], ["nasm"], fmt,
                                     import_hints=hints))

    def add_embedded(self) -> None:
        """Embedded programs for the processor analyzers: PIC programs gpasm assembles to Intel
        HEX, an HCS12 program m68hc11-as and -ld link, and make-embedded.py's NDS32 and PIC-24 ELF
        files. Each is imported in the language named (HEX files have none of their own)."""
        spec = self.cfg.get("embedded")
        if not spec:
            return
        for p in spec.get("pic", []):
            src = SRC / "embedded" / p["source"]
            name = src.stem + ".hex"
            job_id = f"embedded/{p['target']}/hex/{name}"
            if missing := self.have("gpasm"):
                self.skip(job_id, f"toolchain not installed: {missing}")
                continue
            # gpasm writes its .cod and .lst beside the HEX file: in the work folder.
            steps = [["gpasm", "-w", "2", "-a", "inhx32", "-I", str(src.parent), "-o", "{tmp}/" + name, str(src)], ["cp", "{tmp}/" + name, "{out}"]]
            self.jobs.append(Job(job_id, "embedded", p["target"], "hex", name, pathlib.Path(job_id), steps, [src], ["gpasm"], "intel-hex",
                                 import_hints={"loader": "IntelHexLoader", "processor": p["language"]}))
        for h in spec.get("hcs12", []):
            src = SRC / "embedded" / h["source"]
            name = src.stem + ".elf"
            job_id = f"embedded/{h['target']}/elf/{name}"
            if missing := self.have("m68hc11-as", "m68hc11-ld"):
                self.skip(job_id, f"toolchain not installed: {missing}")
                continue
            obj = "{tmp}/" + src.stem + ".o"
            steps = [["m68hc11-as", h["cpu"], "-o", obj, str(src)],
                     ["m68hc11-ld", "-m", "m68hc12elf", "-Ttext", h["text"], "-e", "_start", "-o", "{out}", obj]]
            self.jobs.append(Job(job_id, "embedded", h["target"], "elf", name, pathlib.Path(job_id), steps, [src],
                                 ["m68hc11-as", "m68hc11-ld"], "elf", import_hints={"processor": h["language"]}))
        script = REPO / "tools" / "corpus" / "make-embedded.py"
        for c in spec.get("elf", []):
            name = c["case"] + ".elf"
            job_id = f"embedded/{c['target']}/elf/{name}"
            self.jobs.append(Job(job_id, "embedded", c["target"], "elf", name, pathlib.Path(job_id),
                                 [["python3", "-I", str(script), c["case"], "{out}"]], [script], [], "elf",
                                 import_hints={"processor": c["language"]}))

    def add_devicetree(self) -> None:
        """Device trees for the device-tree analyzers, each a Raw Binary import in the DATA
        big-endian language: dtc's of the sources at each header version, FDTs back to back and a
        DT table image (make-devicetree.py), and the host's own (qemu's)."""
        spec = self.cfg.get("devicetree")
        if not spec:
            return
        hints = {"loader": "BinaryLoader", "processor": spec["language"]}
        script = REPO / "tools" / "corpus" / "make-devicetree.py"
        for d in spec.get("dtc", []):
            src = SRC / "devicetree" / d["source"]
            job_id = f"devicetree/dtc/{d['variant']}/{d['name']}"
            if missing := self.have("dtc"):
                self.skip(job_id, f"toolchain not installed: {missing}")
                continue
            cmd = ["dtc", "-q", *d.get("flags", []), "-I", "dts", "-O", "dtb", "-o", "{out}", str(src)]
            # Before version 16 a long property's value is 8-aligned: Ghidra's FDT markup loops for
            # ever at the padding, so those have no golden.
            self.jobs.append(Job(job_id, "devicetree", "dtc", d["variant"], d["name"], pathlib.Path(job_id), [cmd], [src], ["dtc"], "raw",
                                 oracle=d.get("oracle", True), import_hints=hints))
        for m in spec.get("made", []):
            job_id = f"devicetree/made/{m['variant']}/{m['name']}"
            if missing := self.have("dtc"):
                self.skip(job_id, f"toolchain not installed: {missing}")
                continue
            steps, blobs, inputs = [], [], [script]
            for i, b in enumerate(m["sources"]):
                src = SRC / "devicetree" / b
                inputs.append(src)
                blob = "{tmp}/" + f"{i}.dtb"
                steps.append(["dtc", "-q", "-@", "-I", "dts", "-O", "dtb", "-o", blob, str(src)])
                blobs.append(blob)
            steps.append(["python3", "-I", str(script), m["kind"], "{out}", *blobs])
            self.jobs.append(Job(job_id, "devicetree", "made", m["variant"], m["name"], pathlib.Path(job_id), steps, inputs, ["dtc"], "raw",
                                 import_hints=hints))
        for h in spec.get("host", []):
            src = pathlib.Path(h)
            job_id = f"devicetree/host/qemu/{src.name}"
            if not src.is_file():
                self.skip(job_id, f"{src} not found")
                continue
            self.jobs.append(Job(job_id, "devicetree", "host", "qemu", src.name, pathlib.Path(job_id), [["cp", str(src), "{out}"]], [src], [], "raw",
                                 import_hints=hints))

    def add_golang(self) -> None:
        """Go programs with DWARF, for GolangDWARFFunctionFixup: the host's Go, static,
        reproducible (-trimpath, no build id), a fresh build cache in the work folder."""
        spec = self.cfg.get("golang")
        if not spec:
            return
        for src_name in spec["sources"]:
            src = SRC / "golang" / src_name
            for arch in spec["arches"]:
                name = f"{src.stem}"
                job_id = f"golang/linux-{arch}/dwarf/{name}"
                if missing := self.have("go"):
                    self.skip(job_id, f"toolchain not installed: {missing}")
                    continue
                cmd = ["env", f"GOOS=linux", f"GOARCH={arch}", "CGO_ENABLED=0", "GOCACHE={tmp}/gocache", "GOTOOLCHAIN=local", "GOFLAGS=",
                       "go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-buildid=", "-o", "{out}", str(src)]
                self.jobs.append(Job(job_id, "golang", f"linux-{arch}", "dwarf", name, pathlib.Path(job_id), [cmd], [src], ["go"], "elf"))

    def add_jni(self) -> None:
        """JNI natives, for the JNI helper: natives.c as a library per target and variant
        (built against the JDK's jni.h, nothing of it kept), and two containers holding the library
        with what its classes are: a jar (javac's classes, the x86-64 library) and an APK stand-in
        (make-jni.py's DEX of the classes, the x86-64 and AArch64 libraries). Imported, and analyzed
        by the oracles with Ghidra's analyzers alone; the containers aren't programs."""
        spec = self.cfg.get("jni")
        if not spec:
            return
        script = REPO / "tools" / "corpus" / "make-jni.py"
        src, java = SRC / spec["source"], SRC / spec["java"]
        include = pathlib.Path(spec["jdk_include"])
        win32 = src.parent / "win32" / "jni_md.h"

        def compile_(triple: str, job_id: str, flags: list[str], out: str) -> list[str]:
            windows = "mingw" in triple
            md = ["-I", str(win32.parent)] if windows else ["-I", str(include / "linux"), "-fPIC"]
            extra = ["-Wl,--no-insert-timestamp"] if windows else []
            return [f"{triple}-gcc", *self.determinism(job_id), *flags, "-shared", *md, "-I", str(include), str(src), *extra, "-o", out]

        if not (include / "jni.h").is_file():
            self.skip("jni", f"{include / 'jni.h'} not found")
            return
        for triple in spec["targets"]:
            windows = "mingw" in triple
            name = "natives.dll" if windows else "libnatives.so"
            for variant, flags in spec["variants"].items():
                job_id = f"jni/{triple}/{variant}/{name}"
                if missing := self.have(f"{triple}-gcc"):
                    self.skip(job_id, f"toolchain not installed: {missing}")
                    continue
                self.jobs.append(Job(job_id, "jni", triple, variant, name, pathlib.Path(job_id), [compile_(triple, job_id, flags, "{out}")],
                                     [src, win32] if windows else [src], [f"{triple}-gcc"], "pe" if windows else "elf"))
        stripped = spec["variants"]["O2s"]
        job_id = "jni/jar/O2s/natives.jar"
        if missing := self.have("javac", "jar", "x86_64-linux-gnu-gcc"):
            self.skip(job_id, f"toolchain not installed: {missing}")
        else:
            steps = [["javac", "-g:none", "--release", "21", "-d", "{tmp}/classes", str(java)],
                     ["mkdir", "-p", "{tmp}/classes/com/sun/jna/linux-x86-64"],
                     compile_("x86_64-linux-gnu", job_id, stripped, "{tmp}/classes/com/sun/jna/linux-x86-64/libnatives.so"),
                     ["jar", "--create", "--file", "{out}", "--date", "2026-01-01T00:00:00Z", "-C", "{tmp}/classes", "."]]
            self.jobs.append(Job(job_id, "jni", "jar", "O2s", "natives.jar", pathlib.Path(job_id), steps, [src, java], ["javac", "x86_64-linux-gnu-gcc"],
                                 "jar", oracle=False))
        # The DEX alone too, for the reader's tests.
        self.jobs.append(Job("jni/dex/hand/natives.dex", "jni", "dex", "hand", "natives.dex", pathlib.Path("jni/dex/hand/natives.dex"),
                             [["python3", "-I", str(script), "dex", "{out}"]], [script], [], "dex", oracle=False))
        job_id = "jni/apk/O2s/natives.apk"
        if missing := self.have("x86_64-linux-gnu-gcc", "aarch64-linux-gnu-gcc"):
            self.skip(job_id, f"toolchain not installed: {missing}")
        else:
            steps = [compile_("x86_64-linux-gnu", job_id, stripped, "{tmp}/x86_64.so"),
                     compile_("aarch64-linux-gnu", job_id, stripped, "{tmp}/arm64-v8a.so"),
                     ["python3", "-I", str(script), "dex", "{tmp}/classes.dex"],
                     ["python3", "-I", str(script), "zip", "{out}", "classes.dex={tmp}/classes.dex", "lib/x86_64/libnatives.so={tmp}/x86_64.so",
                      "lib/arm64-v8a/libnatives.so={tmp}/arm64-v8a.so"]]
            self.jobs.append(Job(job_id, "jni", "apk", "O2s", "natives.apk", pathlib.Path(job_id), steps, [src, script],
                                 ["x86_64-linux-gnu-gcc", "aarch64-linux-gnu-gcc"], "zip", oracle=False))

    def add_upx(self) -> None:
        spec = self.cfg.get("upx")
        if not spec:
            return
        for target in spec["targets"]:
            windows = "mingw" in target
            for pname in spec["programs"]:
                exe = pname + (".exe" if windows else "")
                job_id = f"upx/{target}/{spec['variant']}/{exe}"
                if missing := self.have("upx"):
                    self.skip(job_id, f"toolchain not installed: {missing}")
                    continue
                src = self.bin / "programs" / target / spec["variant"] / exe
                cmd = ["upx", "-q", "--best", "--no-progress", str(src), "-o", "{out}"]
                self.jobs.append(Job(job_id, "upx", target, spec["variant"], exe,
                                     pathlib.Path("upx", target, spec["variant"], exe), [cmd], [src],
                                     ["upx"], "pe" if windows else "elf", phase=2, experimental=True,
                                     requires=[src]))

    def add_malformed(self) -> None:
        spec = self.cfg.get("malformed")
        if not spec:
            return
        for rel in spec["inputs"]:
            src = self.bin / rel
            target = pathlib.Path(rel).parts[1]
            base = pathlib.Path(rel).name
            job_id = f"malformed/{target}/variants/{base}"
            cmd = ["python3", "-I", str(MALFORM), str(src), "{out_dir}", "--stamp", "{out}"]
            # One job writes several variants; its own output is just a stamp file.
            self.jobs.append(Job(job_id, "malformed", target, "variants", base,
                                 pathlib.Path("malformed", target, "variants", base + ".done"), [cmd],
                                 [MALFORM, src], [], "stamp", phase=2, oracle=False,
                                 expand=base + ".*", expand_format="malformed", requires=[src]))

    def add_raw_headers(self) -> None:
        """Raw Binary imports of files with headers, for the header annotation analyzers: each
        input a copy of a corpus file under its format, imported with BinaryLoader in the language
        given; and make-applesingle.py's AppleSingle and AppleDouble files. A copy has 16 zero bytes
        added at its end, as goldens are kept by the file's sha256 and the file's own import has
        the original's."""
        spec = self.cfg.get("raw_headers")
        if not spec:
            return
        formats = {"programs": "elf", "system": "elf", "pe-pdb": "pe", "addto": "pe", "macho": "macho", "coff": "coff", "archive": "archive"}
        for i in spec["inputs"]:
            rel = pathlib.PurePosixPath(i["path"])
            src = self.bin / rel
            fmt = "pe" if rel.name.endswith((".exe", ".dll")) else formats[rel.parts[0]]
            variant = rel.parts[1] + "-" + rel.parts[2]
            job_id = f"raw_headers/{fmt}/{variant}/{rel.name}"
            self.jobs.append(Job(job_id, "raw_headers", fmt, variant, rel.name, pathlib.Path("raw_headers", fmt, variant, rel.name),
                                 [["cp", str(src), "{out}"], ["truncate", "-s", "+16", "{out}"]], [src], ["truncate"], "raw", phase=2, requires=[src],
                                 import_hints={"loader": "BinaryLoader", "processor": i["language"]}))
        apple = spec.get("apple")
        if apple:
            script = REPO / apple["script"]
            for case in apple["cases"]:
                job_id = f"raw_headers/apple/{apple['variant']}/{case}"
                self.jobs.append(Job(job_id, "raw_headers", "apple", apple["variant"], case, pathlib.Path("raw_headers", "apple", apple["variant"], case),
                                     [["python3", "-I", str(script), case, "{out}"]], [script], [], "raw",
                                     import_hints={"loader": "BinaryLoader", "processor": apple["language"]}))

    def add_system(self) -> None:
        spec = self.cfg.get("system")
        if not spec:
            return
        multiarch = subprocess.run(["gcc", "-print-multiarch"], capture_output=True, text=True).stdout.strip()
        paths = [pathlib.Path(p) for p in spec.get("paths", [])]
        for lib in spec.get("libraries", []):
            paths.append(pathlib.Path("/lib") / multiarch / lib)
        for p in paths:
            real = p.resolve()
            job_id = f"system/{multiarch}/native/{p.name}"
            if not real.is_file():
                self.skip(job_id, f"{p} not found")
                continue
            self.jobs.append(Job(job_id, "system", multiarch, "native", p.name,
                                 pathlib.Path("system", multiarch, "native", p.name),
                                 [["cp", "--preserve=timestamps", str(real), "{out}"]], [real], [], "elf"))

    def add_hostpe(self) -> None:
        """PE files installed on this machine, pinned by sha256: each copied, or taken out
        of its archive, by pin.py, which fails the job if the bytes changed. One that's gone is
        skipped."""
        spec = self.cfg.get("hostpe")
        if not spec:
            return
        for f in spec["file"]:
            root, variant, name = f["id"].split("/")
            job_id = f"hostpe/{f['id']}"
            src = pathlib.Path(spec["roots"][root]) / f["path"]
            if not src.is_file():
                self.skip(job_id, f"{src} not found")
                continue
            cmd = ["python3", "-I", str(PIN), str(src), "{out}", f["sha256"]] + (["--member", f["member"]] if f.get("member") else [])
            self.jobs.append(Job(job_id, "hostpe", root, variant, name, pathlib.Path("hostpe", root, variant, name), [cmd],
                                 [PIN, src], [], "pe", import_hints=f.get("hints", {})))

    def add_hostelf(self) -> None:
        """ELF files installed on this machine, pinned by sha256 as hostpe's are; a
        library's debug file, pinned too, goes into bin/hostelf/debug's build-id tree."""
        spec = self.cfg.get("hostelf")
        if not spec:
            return
        for f in spec["file"]:
            root, variant, name = f["id"].split("/")
            job_id = f"hostelf/{f['id']}"
            src = pathlib.Path(spec["roots"][root]) / f["path"]
            if not src.is_file():
                self.skip(job_id, f"{src} not found")
                continue
            steps = [["python3", "-I", str(PIN), str(src), "{out}", f["sha256"]]]
            inputs = [PIN, src]
            extra = []
            if debug := f.get("debug"):
                hex_id = debug["build_id"]
                debug_src = pathlib.Path("/usr/lib/debug/.build-id", hex_id[:2], hex_id[2:] + ".debug")
                if not debug_src.is_file():
                    self.skip(job_id, f"{debug_src} not found")
                    continue
                out = pathlib.Path("hostelf", "debug", "build-id", hex_id[:2], hex_id[2:] + ".debug")
                steps.append(["mkdir", "-p", str((self.bin / out).parent)])
                steps.append(["python3", "-I", str(PIN), str(debug_src), str(self.bin / out), debug["sha256"]])
                inputs.append(debug_src)
                extra.append(out)
            self.jobs.append(Job(job_id, "hostelf", root, variant, name, pathlib.Path("hostelf", root, variant, name), steps,
                                 inputs, [], "elf", extra_outputs=extra))

    def add_winpe(self) -> None:
        """The Windows set: every file the user copied into <corpus>/<dir>, as
        <arch>/<folder>/<name>; tests/corpus/windows.md lists them. None there, no jobs."""
        spec = self.cfg.get("winpe")
        if not spec:
            return
        root = self.root / spec["dir"]
        for src in sorted(root.glob("*/*/*")) if root.is_dir() else []:
            if not src.is_file():
                continue
            arch, folder, name = src.relative_to(root).parts
            job_id = f"winpe/{arch}/{folder}/{name}"
            hints = {"noanalysis": True} if name.lower() in {n.lower() for n in spec.get("noanalysis", [])} else {}
            self.jobs.append(Job(job_id, "winpe", arch, folder, name, pathlib.Path("winpe", arch, folder, name),
                                 [["cp", "--preserve=timestamps", str(src), "{out}"]], [src], [], "pe", import_hints=hints))

    def add_bench(self) -> None:
        """The listing's benchmark program: C sources written by gen/bench.py, each
        file compiled, then linked; one job per target."""
        spec = self.cfg.get("bench")
        if not spec:
            return
        targets = {t["name"]: t for t in self.cfg["target"]}
        gen = SRC / "gen" / "bench.py"
        n, files, seed, variant = spec["functions"], spec["files"], spec["seed"], spec["variant"]
        for name in spec["targets"]:
            cc = targets[name]["cc"]
            exe = f"bench{n // 1000}k"
            job_id = f"bench/{name}/{variant}/{exe}"
            if missing := self.have(cc):
                self.skip(job_id, f"toolchain not installed: {missing}")
                continue
            steps = [["python3", "-I", str(gen), "--functions", str(n), "--files", str(files), "--seed", str(seed),
                      "--out", "{tmp}"]]
            objs = []
            for unit in [f"bench_{f:03d}" for f in range(files)] + ["bench_main"]:
                steps.append([cc, "-std=gnu11", spec.get("opt", "-O2"), *self.determinism(job_id), "-c",
                              f"{{tmp}}/{unit}.c", "-o", f"{{tmp}}/{unit}.o"])
                objs.append(f"{{tmp}}/{unit}.o")
            steps.append([cc, *objs, "-o", "{out}"])
            self.jobs.append(Job(job_id, "bench", name, variant, exe, pathlib.Path("bench", name, variant, exe), steps,
                                 [gen], [cc], "elf"))

    def add_graphs(self) -> None:
        """The graph benchmark: functions of thousands of basic blocks written by
        gen/bigcfg.py, for the graph performance target; one job per target."""
        spec = self.cfg.get("graphs")
        if not spec:
            return
        targets = {t["name"]: t for t in self.cfg["target"]}
        gen = SRC / "gen" / "bigcfg.py"
        variant = spec["variant"]
        for name in spec["targets"]:
            cc = targets[name]["cc"]
            job_id = f"graphs/{name}/{variant}/bigcfg"
            if missing := self.have(cc):
                self.skip(job_id, f"toolchain not installed: {missing}")
                continue
            functions = [arg for f in spec["functions"] for arg in ("--function", f)]
            steps = [["python3", "-I", str(gen), *functions, "--seed", str(spec["seed"]), "--out", "{tmp}/bigcfg.c"],
                     [cc, "-std=gnu11", spec.get("opt", "-O1"), *self.determinism(job_id), "{tmp}/bigcfg.c", "-o", "{out}"]]
            self.jobs.append(Job(job_id, "graphs", name, variant, "bigcfg", pathlib.Path("graphs", name, variant, "bigcfg"), steps,
                                 [gen], [cc], "elf"))

    def generate(self) -> None:
        for target in self.cfg["target"]:
            if target["kind"] in ("gcc", "mingw"):
                self.add_hosted(target)
            elif target["kind"] == "clang-freestanding":
                self.add_freestanding(target)
            else:
                raise SystemExit(f"unknown target kind {target['kind']!r} for {target['name']}")
        self.add_pe_pdb()
        self.add_variadic()
        self.add_itanium()
        self.add_macho()
        self.add_macho_executables()
        self.add_macho_dyld()
        self.add_dyld()
        self.add_coff()
        self.add_archives()
        self.add_images()
        self.add_addto()
        self.add_dbg()
        self.add_gope()
        self.add_arm64x()
        self.add_extdebug()
        self.add_dwarf_variants()
        self.add_winres()
        self.add_pseudoreloc()
        self.add_objc()
        self.add_dotnet()
        self.add_relocs()
        self.add_java()
        self.add_dex()
        self.add_dos()
        self.add_embedded()
        self.add_devicetree()
        self.add_golang()
        self.add_jni()
        self.add_upx()
        self.add_malformed()
        self.add_raw_headers()
        self.add_system()
        self.add_hostpe()
        self.add_hostelf()
        self.add_winpe()
        self.add_bench()
        self.add_graphs()
        self.add_xml()

    # --- running ------------------------------------------------------------------------

    def compute_key(self, job: Job) -> str:
        h = hashlib.sha256()
        h.update(json.dumps(job.steps).encode())
        for p in job.inputs:
            h.update(p.read_bytes() if p.is_file() else b"<missing>")
        for t in job.tools:
            h.update(self.version(t).encode())
        return h.hexdigest()

    def run(self, job: Job) -> tuple[str, str]:
        out = self.bin / job.output
        out.parent.mkdir(parents=True, exist_ok=True)
        # A fixed work directory per job, not a random temp dir: compilers record the working
        # directory (DWARF DW_AT_comp_dir, PDB object paths), so it must be the same on every
        # build for the output to be byte-for-byte reproducible.
        work = self.root / "work" / hashlib.sha256(job.id.encode()).hexdigest()[:16]
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True)
        try:
            subst = {"{out}": str(out), "{out_noext}": str(out.with_suffix("")), "{out_dir}": str(out.parent),
                     "{tmp}": str(work)}
            env = dict(os.environ, SOURCE_DATE_EPOCH="1767225600", LC_ALL="C", TZ="UTC")
            for step in job.steps:
                cmd = [_substitute(arg, subst) for arg in step]
                proc = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=work)
                if proc.returncode != 0:
                    detail = (proc.stderr or proc.stdout).strip().splitlines()
                    first = next((l for l in detail if "error" in l.lower()), detail[0] if detail else "")
                    return "failed", f"{cmd[0]} exited {proc.returncode}: {first.strip()}"
        finally:
            shutil.rmtree(work, ignore_errors=True)
        return "ok", ""


def builds_for(prog: dict, target: str) -> bool:
    """A program with `targets` builds only for those."""
    return not prog.get("targets") or target in prog["targets"]


def _substitute(arg: str, subst: dict[str, str]) -> str:
    for k, v in subst.items():
        arg = arg.replace(k, v)
    return arg


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 2)
    ap.add_argument("--only", help="glob over job ids, e.g. 'programs/x86_64-linux-gnu/*'")
    ap.add_argument("--list", action="store_true", help="list jobs and exit")
    ap.add_argument("--force", action="store_true", help="rebuild even if up to date")
    args = ap.parse_args()

    with open(CORPUS_TOML, "rb") as f:
        cfg = tomllib.load(f)
    if cfg.get("format") != 1:
        raise SystemExit(f"{CORPUS_TOML}: unsupported format {cfg.get('format')}")
    # [hostpe]'s files list goes on in the files it names: the Python wheels' PE files.
    for extra in cfg.get("hostpe", {}).get("more_files", []):
        with open(CORPUS_TOML.parent / extra, "rb") as f:
            cfg["hostpe"].setdefault("file", []).extend(tomllib.load(f).get("hostpe", {}).get("file", []))

    root = corpus_dir(args.corpus_dir)
    b = Builder(cfg, root)
    b.generate()
    jobs = [j for j in b.jobs if not args.only or fnmatch.fnmatch(j.id, args.only)]

    if args.list:
        for j in jobs:
            print(j.id)
        for s in b.skipped:
            print(f"{s['id']}  (skipped: {s['reason']})")
        return 0

    manifest_path = root / "manifest.json"
    old = {}
    if manifest_path.is_file():
        old = {e["id"]: e for e in json.loads(manifest_path.read_text()).get("jobs", [])}

    results: dict[str, dict] = {}
    # A partial build (--only) keeps every other job's existing record, so the manifest
    # always describes the whole corpus.
    selected = {j.id for j in jobs}
    for j in b.jobs:
        if j.id not in selected and j.id in old:
            results[j.id] = old[j.id]
    failures = []
    built = reused = 0
    for phase in (1, 2):
        todo = []
        for j in (j for j in jobs if j.phase == phase):
            if missing := next((r for r in j.requires if not r.is_file()), None):
                b.skip(j.id, f"input not built: {missing.relative_to(b.bin) if missing.is_relative_to(b.bin) else missing}")
                continue
            j.key = b.compute_key(j)
            prev = old.get(j.id)
            if not args.force and prev and prev.get("key") == j.key and (b.bin / j.output).is_file():
                results[j.id] = prev
                reused += 1
            else:
                todo.append(j)
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            for j, (status, detail) in zip(todo, pool.map(b.run, todo)):
                if status == "ok":
                    built += 1
                    results[j.id] = None  # filled below
                elif j.experimental:
                    b.skip(j.id, f"toolchain limitation: {detail}")
                else:
                    failures.append((j.id, detail))
        for j in todo:
            if j.id in results and results[j.id] is None:
                out = b.bin / j.output
                results[j.id] = {
                    "id": j.id, "group": j.group, "target": j.target, "variant": j.variant,
                    "name": j.name, "path": str(j.output), "format": j.fmt, "key": j.key,
                    "sha256": sha256_file(out), "size": out.stat().st_size, "oracle": j.oracle,
                    "import_hints": j.import_hints,
                    "extra_files": [str(p) for p in j.extra_outputs if (b.bin / p).is_file()],
                    "tools": {t: b.version(t) for t in j.tools},
                    "expand": j.expand, "expand_format": j.expand_format, "expand_companions": j.expand_companions,
                }

    # Jobs with `expand` contribute one manifest entry per produced file.
    binaries = []
    by_id = {j.id: j for j in b.jobs}
    for entry in results.values():
        job = by_id.get(entry["id"])
        pattern = job.expand if job else entry.get("expand")
        if entry["format"] != "stamp":
            binaries.append(entry)
        if not pattern:
            continue
        out_dir = (b.bin / entry["path"]).parent
        for f in sorted(out_dir.glob(pattern)):
            if f.name == pathlib.Path(entry["path"]).name or f.suffix == ".done":
                continue
            rel = f.relative_to(b.bin)
            companions = [f.with_suffix(sfx) for sfx in (job.expand_companions if job else entry.get("expand_companions", []))]
            binaries.append({**entry, "id": str(rel), "path": str(rel), "name": f.name,
                             "format": job.expand_format if job else entry.get("expand_format"),
                             "sha256": sha256_file(f), "size": f.stat().st_size, "oracle": True,
                             "parent": entry["id"],
                             "extra_files": [str(c.relative_to(b.bin)) for c in companions if c.is_file()]})

    manifest = {
        "format": MANIFEST_FORMAT,
        "corpus_toml_sha256": sha256_file(CORPUS_TOML),
        "jobs": sorted(results.values(), key=lambda e: e["id"]),
        "binaries": sorted(binaries, key=lambda e: e["id"]),
        "skipped": sorted(b.skipped, key=lambda s: s["id"]),
        "failed": [{"id": i, "reason": r} for i, r in sorted(failures)],
    }
    root.mkdir(parents=True, exist_ok=True)
    tmp = manifest_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    tmp.replace(manifest_path)

    print(f"corpus: {len(binaries)} binaries in {root} ({built} built, {reused} up to date, "
          f"{len(b.skipped)} skipped, {len(failures)} failed)")
    for i, r in failures:
        print(f"FAILED {i}: {r}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
