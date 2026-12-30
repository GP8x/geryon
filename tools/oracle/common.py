"""Helpers shared by the oracle runners: where the corpus, Ghidra, Java and geryon-cli are.

Imported by tools/oracle/{db,project}/*.py (which put this directory on sys.path and turn off
bytecode caching). Standard library only.
"""

import hashlib
import os
import pathlib
import shutil
import subprocess

REPO = pathlib.Path(__file__).resolve().parents[2]


def corpus_dir(arg: str | None) -> pathlib.Path:
    path = pathlib.Path(arg or os.environ.get("GERYON_CORPUS_DIR") or pathlib.Path.home() / "geryon-corpus")
    return path.expanduser().resolve()


def ghidra_install(arg: str | None) -> pathlib.Path:
    for cand in (arg, os.environ.get("GHIDRA_INSTALL_DIR")):
        if cand:
            return pathlib.Path(cand).expanduser().resolve()
    installs = sorted(pathlib.Path("/opt").glob("ghidra_*"),
                      key=lambda p: [int(x) if x.isdigit() else x for x in p.name.replace("_", ".").split(".")])
    if not installs:
        raise SystemExit("no Ghidra install found; pass --ghidra or set GHIDRA_INSTALL_DIR")
    return installs[-1].resolve()


def ghidra_version(install: pathlib.Path) -> str:
    for line in (install / "Ghidra" / "application.properties").read_text().splitlines():
        if line.startswith("application.version="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f"{install}: no application.version")


def java_tool(name: str) -> str:
    if home := os.environ.get("JAVA_HOME"):
        return str(pathlib.Path(home) / "bin" / name)
    if found := shutil.which(name):
        return found
    raise SystemExit(f"{name} not found; set JAVA_HOME")


def default_cli() -> pathlib.Path:
    """The most recently built geryon-cli of the release and dev presets (a stale build of
    the other preset would otherwise be measured)."""
    built = [cli for preset in ("release", "dev")
             if (cli := REPO / "build" / preset / "apps" / "geryon-cli" / "geryon-cli").exists()]
    if not built:
        raise SystemExit("geryon-cli not built; pass --cli")
    return max(built, key=lambda p: p.stat().st_mtime)


def work_root(arg: str | None, name: str) -> pathlib.Path:
    """Scratch space on disk (not tmpfs): $XDG_CACHE_HOME/geryon/<name>, or --work."""
    cache = pathlib.Path(os.environ.get("XDG_CACHE_HOME") or pathlib.Path.home() / ".cache")
    root = pathlib.Path(arg) if arg else cache / "geryon" / name
    root.mkdir(parents=True, exist_ok=True)
    return root


def compile_java(sources: list[pathlib.Path], classpath: list[str], work: pathlib.Path) -> str:
    """Compiles once per (sources, classpath) into work/classes-<key>; returns the classpath."""
    h = hashlib.sha256()
    for s in sources:
        h.update(s.read_bytes())
    h.update("\0".join(classpath).encode())
    classes = work / f"classes-{h.hexdigest()[:16]}"
    if not classes.exists():
        tmp = work / f"{classes.name}.tmp"
        shutil.rmtree(tmp, ignore_errors=True)
        tmp.mkdir(parents=True)
        subprocess.run([java_tool("javac"), "-nowarn", "-d", str(tmp), "-cp", ":".join(classpath),
                        *map(str, sources)], check=True)
        tmp.rename(classes)
    return ":".join([str(classes), *classpath])


def same_file(a: pathlib.Path, b: pathlib.Path) -> bool:
    if a.stat().st_size != b.stat().st_size:
        return False
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while True:
            ca, cb = fa.read(1 << 20), fb.read(1 << 20)
            if ca != cb:
                return False
            if not ca:
                return True


def first_difference(a: pathlib.Path, b: pathlib.Path) -> dict:
    with open(a, "rb") as fa, open(b, "rb") as fb:
        n = 0
        while True:
            la, lb = fa.readline(), fb.readline()
            n += 1
            if la != lb:
                return {"line": n, "java": la[:400].decode(errors="replace").rstrip(),
                        "geryon": lb[:400].decode(errors="replace").rstrip()}
            if not la:
                return {"line": n}
