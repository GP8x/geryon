#!/usr/bin/env python3
"""Checks an import's save against Ghidra's where a fresh project never meets it.

import-check.py imports into fresh projects with -overwrite, so a name already there, -overwrite
replacing a file, a file beside a folder of its name and a save through a folder link are never
met there. Each scenario here prepares one project (geryon-cli's import and mkdir, Ghidra's own
folder links through GeryonMakeLink.java), copies it for each side, runs analyzeHeadless -import
and geryon-cli import the same way, and compares the projects' layouts (folders, files and their
content types, link files and where they point) and how each import ended: saved, refused, or a
save that failed. Geryon's deliberate differences are expected, and said.

Usage:
  import-scenarios.py [--cli PATH] [--ghidra DIR] [--only NAME] [--keep]
"""
from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import sys
import tarfile

sys.dont_write_bytecode = True  # no __pycache__ in the source tree
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import REPO, corpus_dir, default_cli, ghidra_install  # noqa: E402

ORACLE_JAVA = REPO / "tools" / "oracle" / "java"
EMPTY_SREC = "S00600004844521B\nS9030000FC\n"  # a header and an end: no memory at all

# Each scenario: what the project holds first, then one import, and what each side should end with.
# "prep" steps: ("import", sample, folder, name), ("mkdir", folder), ("link", link, target, broken).
SCENARIOS = [
    {"name": "taken", "doc": "a name the project has, no -overwrite: refused, nothing changed",
     "prep": [("import", "elf", "/", "x")], "act": {"sample": "elf", "folder": "/", "name": "x"}},
    {"name": "overwrite", "doc": "-overwrite replaces the file there",
     "prep": [("import", "elf", "/", "x")], "act": {"sample": "elf", "folder": "/", "name": "x", "overwrite": True}},
    {"name": "overwrite-no-memory", "doc": "-overwrite with a primary that has no memory",
     "prep": [("import", "elf", "/", "x")], "act": {"sample": "empty", "folder": "/", "name": "x", "overwrite": True},
     "differs": "Ghidra deletes the old file in its conflict check, before 'No memory blocks' refuses the "
                "import; Geryon deletes it at the save, so the old file stays"},
    {"name": "beside-folder", "doc": "a file named like a folder there",
     "prep": [("mkdir", "/y")], "act": {"sample": "elf", "folder": "/", "name": "y"}},
    {"name": "folder-link", "doc": "a folder through an internal folder link: saved where it points",
     "prep": [("import", "elf", "/", "seed"), ("link", "/lnk", "/real", False)], "act": {"sample": "elf", "folder": "/lnk", "name": "z"}},
    {"name": "member-fsrl", "doc": "an archive's members imported with -recursive: each stores its FSRL, the archive's MD5 in it",
     "prep": [], "act": {"sample": "archive", "folder": "/", "name": "libcorpus.a", "recursive": True}, "fsrl": True},
    {"name": "container-libraries", "doc": "a tar.gz holding a program and its library, -recursive with libraries loaded: '.' is the "
                                           "member's folder in the container, and the walk then meets the library as a member",
     "prep": [], "act": {"sample": "libtgz", "folder": "/", "name": "app.tgz", "recursive": True,
                         "args": ["-loader-loadLibraries", "true"]}, "fsrl": True},
    {"name": "container-libraries-program-first", "doc": "the same, the program first in the tar: the same files, links and FSRLs "
                                                         "whichever member's import comes first",
     "prep": [], "act": {"sample": "libtgz-prog-first", "folder": "/", "name": "app.tgz", "recursive": True,
                         "args": ["-loader-loadLibraries", "true"]}, "fsrl": True},
    {"name": "broken-link", "doc": "a folder through a broken folder link: 'Save failed for', no folder made beside it",
     "prep": [("import", "elf", "/", "seed"), ("link", "/broken", "/gone", False), ("link", "/dangling", "/gone2", True)],
     "act": {"sample": "elf", "folder": "/dangling/in", "name": "w"}},
]


def layout(cli: pathlib.Path, gpr: pathlib.Path) -> list[str]:
    """A project's folders, files and links, sorted, as import-check's layout records."""
    run = subprocess.run([str(cli), "project", "ls", "--dump", str(gpr)], capture_output=True, text=True)
    if run.returncode != 0:
        raise SystemExit(f"can't list {gpr}: {run.stderr.strip()[-300:]}")
    out = set()
    for line in run.stdout.splitlines():
        r = json.loads(line)
        if r.get("fs") != "idata" or r["t"] not in ("fsfolder", "item"):
            continue
        record = {"kind": r["t"], "path": r["path"], "content_type": r.get("content_type")}
        if r.get("kind") == "link":
            record["link"] = r.get("text")
        out.add(json.dumps(record, sort_keys=True))
    return sorted(out)


def sample_file(samples: dict[str, pathlib.Path], work: pathlib.Path, sample: str, name: str) -> pathlib.Path:
    """The sample as a file of `name`: analyzeHeadless names a program for its file."""
    d = work / "files" / name / sample
    d.mkdir(parents=True, exist_ok=True)
    f = d / name
    if not f.exists():
        shutil.copyfile(samples[sample], f)
    return f


def loader_flags(sample: str, ghidra: bool) -> list[str]:
    if sample != "empty":
        return []
    return ["-loader", "MotorolaHexLoader", "-processor", "x86:LE:32:default"] if ghidra else \
        ["--loader", "Motorola Hex", "--language", "x86:LE:32:default"]


def headless(install: pathlib.Path, project: pathlib.Path, folder: str, args: list[str], log: pathlib.Path) -> subprocess.CompletedProcess:
    where = "imports" + ("" if folder == "/" else folder)
    cmd = [str(install / "support" / "analyzeHeadless"), str(project), where, *args, "-log", str(log)]
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def prepare(cli: pathlib.Path, install: pathlib.Path, samples: dict, work: pathlib.Path, steps: list) -> pathlib.Path:
    base = work / "base"
    shutil.rmtree(base, ignore_errors=True)
    base.mkdir(parents=True)
    gpr = base / "imports.gpr"
    run = subprocess.run([str(cli), "project", "create", str(base), "imports"], capture_output=True, text=True)
    if run.returncode != 0:
        raise SystemExit(f"can't make the project: {run.stderr.strip()[-300:]}")
    seed = None
    for step in steps:
        if step[0] == "import":
            _, sample, folder, name = step
            f = sample_file(samples, work, sample, name)
            run = subprocess.run([str(cli), "import", str(gpr), str(f), "--folder", folder, *loader_flags(sample, False)],
                                 capture_output=True, text=True)
            if run.returncode != 0:
                raise SystemExit(f"prep import failed: {run.stderr.strip()[-300:]}")
            seed = seed or (folder.rstrip("/") + "/" + name)
        elif step[0] == "mkdir":
            run = subprocess.run([str(cli), "project", "mkdir", str(gpr), step[1]], capture_output=True, text=True)
            if run.returncode != 0:
                raise SystemExit(f"prep mkdir failed: {run.stderr.strip()[-300:]}")
        elif step[0] == "link":
            _, link, target, broken = step
            if seed is None:
                raise SystemExit("a link step needs a program in the project first")
            run = subprocess.run([str(install / "support" / "analyzeHeadless"), str(base), "imports", "-process", seed.lstrip("/"),
                                  "-readOnly", "-noanalysis", "-scriptPath", str(ORACLE_JAVA), "-preScript", "GeryonMakeLink.java",
                                  f"link={link}", f"target={target}", *(["broken"] if broken else []), "-log", str(work / "link.log")],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if "GERYON-MAKE-LINK done" not in run.stdout:
                raise SystemExit(f"Ghidra didn't make the link {link}:\n{run.stdout[-2000:]}")
    return base


def ghidra_outcome(text: str) -> str:
    if "Found conflicting program file in project" in text:
        return "refused"
    if "No memory blocks were defined" in text:
        return "no memory"
    if "Save failed for" in text:
        return "save failed"
    if "Import succeeded" in text:
        return "saved"
    return "failed"


def geryon_outcome(run: subprocess.CompletedProcess) -> str:
    text = run.stdout + run.stderr
    if "Found conflicting program file in project" in text:
        return "refused"
    if "No memory blocks were defined" in text:
        return "no memory"
    if "save failed for" in text:
        return "save failed"
    return "saved" if run.returncode == 0 else "failed"


def run_scenario(cli: pathlib.Path, install: pathlib.Path, samples: dict, work: pathlib.Path, s: dict) -> dict:
    base = prepare(cli, install, samples, work, s["prep"])
    act = s["act"]
    f = sample_file(samples, work, act["sample"], act["name"])
    sides = {}
    for side in ("ghidra", "geryon"):
        project = work / side
        shutil.rmtree(project, ignore_errors=True)
        shutil.copytree(base, project)
        if side == "ghidra":
            args = ["-import", str(f), "-noanalysis", *(["-overwrite"] if act.get("overwrite") else []), *(["-recursive"] if act.get("recursive") else []),
                    *loader_flags(act["sample"], True), *act.get("args", [])]
            run = headless(install, project, act["folder"], args, work / "ghidra.log")
            outcome = ghidra_outcome(run.stdout)
            detail = "\n".join(line for line in run.stdout.splitlines() if "REPORT" in line or "ERROR" in line)[-1500:]
        else:
            cmd = [str(cli), "import", str(project / "imports.gpr"), str(f), "--folder", act["folder"],
                   *(["--overwrite"] if act.get("overwrite") else []), *(["--recursive"] if act.get("recursive") else []),
                   *loader_flags(act["sample"], False), *[a for pair in zip(act.get("args", [])[::2], act.get("args", [])[1::2]) for a in ("--arg", f"{pair[0]}={pair[1]}")]]
            run = subprocess.run(cmd, capture_output=True, text=True)
            outcome = geryon_outcome(run)
            detail = (run.stdout + run.stderr)[-1500:]
        sides[side] = {"outcome": outcome, "layout": layout(cli, project / "imports.gpr"), "detail": detail}
        if s.get("fsrl"):
            # Every program's stored FSRL as Ghidra reads it, Geryon's project read by Ghidra too.
            read = subprocess.run([str(install / "support" / "analyzeHeadless"), str(project), "imports", "-process", "-recursive",
                                   "-readOnly", "-noanalysis", "-scriptPath", str(ORACLE_JAVA), "-preScript", "GeryonPrintFsrl.java",
                                   "-log", str(work / "fsrl.log")], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            found = sorted(line.split("GERYON-FSRL ", 1)[1] for line in read.stdout.splitlines() if "GERYON-FSRL " in line)
            if not found:
                raise SystemExit(f"Ghidra read no FSRL from the {side} project:\n{read.stdout[-2000:]}")
            sides[side]["layout"] = sides[side]["layout"] + [f"fsrl {line}" for line in found]
    same = sides["ghidra"]["outcome"] == sides["geryon"]["outcome"] and sides["ghidra"]["layout"] == sides["geryon"]["layout"]
    return {"name": s["name"], "doc": s["doc"], "same": same, "expected_difference": s.get("differs"), **sides}


def program_and_library(work: pathlib.Path, program_first: bool = False) -> pathlib.Path:
    """A tar.gz of a program and the shared library it links to, side by side, built here; the
    library first, or the program (whose import then loads the library from the container)."""
    d = work / ("libtgz-prog-first" if program_first else "libtgz") / "app"
    d.mkdir(parents=True)
    (d.parent / "foo.c").write_text("int foo(void) { return 42; }\n")
    (d.parent / "prog.c").write_text("int foo(void);\nint main(void) { return foo(); }\n")
    subprocess.run(["gcc", "-shared", "-fPIC", "-o", str(d / "libfoo.so"), str(d.parent / "foo.c")], check=True)
    subprocess.run(["gcc", "-o", str(d / "prog"), str(d.parent / "prog.c"), "-L", str(d), "-lfoo"], check=True)
    out = d.parent / "app.tgz"
    with tarfile.open(out, "w:gz") as t:
        for name in (["prog", "libfoo.so"] if program_first else ["libfoo.so", "prog"]):
            t.add(d / name, arcname="app/" + name)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cli")
    ap.add_argument("--ghidra")
    ap.add_argument("--corpus-dir")
    ap.add_argument("--only", help="one scenario by name")
    ap.add_argument("--keep", action="store_true", help="keep the work folder")
    ap.add_argument("--verbose", action="store_true", help="show each side's layout, equal or not")
    args = ap.parse_args()
    cli = pathlib.Path(args.cli).resolve() if args.cli else default_cli()
    install = ghidra_install(args.ghidra)
    work = corpus_dir(args.corpus_dir) / "work" / "import-scenarios"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    empty = work / "empty.srec"
    empty.write_text(EMPTY_SREC)
    samples = {"elf": install / "Ghidra/Features/Decompiler/os/linux_x86_64/sleigh", "empty": empty,
               "archive": corpus_dir(args.corpus_dir) / "bin/archive/x86_64-w64-mingw32/O2g/libcorpus.a",
               "libtgz": program_and_library(work), "libtgz-prog-first": program_and_library(work, True)}
    for name in ("elf", "archive", "libtgz", "libtgz-prog-first"):
        if not samples[name].is_file():
            raise SystemExit(f"no sample {name} at {samples[name]}")
    failed = 0
    for s in SCENARIOS:
        if args.only and s["name"] != args.only:
            continue
        r = run_scenario(cli, install, samples, work, s)
        if args.verbose:
            for side in ("ghidra", "geryon"):
                print(f"  {side} ({r[side]['outcome']}):")
                for line in r[side]["layout"]:
                    print(f"    {line}")
        if r["same"]:
            verdict = "equal"
        elif r["expected_difference"]:
            verdict = "differs as expected"
        else:
            verdict = "DIFFERS"
            failed += 1
        print(f"{r['name']}: {verdict} (Ghidra {r['ghidra']['outcome']}, Geryon {r['geryon']['outcome']}): {r['doc']}")
        if not r["same"]:
            if r["expected_difference"]:
                print(f"  {r['expected_difference']}")
            for side in ("ghidra", "geryon"):
                print(f"  {side} layout:")
                for line in r[side]["layout"]:
                    print(f"    {line}")
            if verdict == "DIFFERS":
                for side in ("ghidra", "geryon"):
                    print(f"  {side} said:\n    " + r[side]["detail"].replace("\n", "\n    "))
    if not args.keep:
        shutil.rmtree(work, ignore_errors=True)
    print("all scenarios equal or as expected" if failed == 0 else f"{failed} scenario(s) differ")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
