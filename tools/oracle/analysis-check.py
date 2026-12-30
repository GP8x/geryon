#!/usr/bin/env python3
"""Compares Geryon's analysis with Ghidra's, with the same analyzers on both sides.

Usage:
  analysis-check.py --analyzers "A,B" [--only GLOB] [--limit N] [--cli PATH] [--jobs N]
                    [--examples N] [--kind KIND ...] [--corpus-dir DIR] [--keep-dumps DIR] [--report FILE] [--pdb]
                    [--debug-files PROVIDERS]

For the corpus binaries --only picks, imports each once without analysis (a project per golden
batch, kept under <corpus>/work/analysis/raw). Ghidra analyzes a copy with only the named
analyzers on and dumps it (kept under work/analysis/golden/<key>, where the key is the list of
analyzers). Geryon analyzes another copy with `geryon-cli analyze --only` and dumps that. The two
dumps are compared record kind by record kind, as compare.py does, and the times added up.

With --native-import, Geryon analyzes its own import of each binary instead, made with the same
loader and processor hints at the path Ghidra's has, a batch at a time into one project in the
order Ghidra's import took them: a native import followed by native analysis, against Ghidra's
import followed by the same analyzers.
With --debug-files (Ghidra's ExternalDebugFiles.providers, ';' between them: "build-id://DIR;
debuglink://DIR"), DWARF looks for external debug files there on both sides: Ghidra's preference
set for the run's JVM, Geryon's analyze --debug-file-search. The `extdebug` family's are under
<corpus>/bin/extdebug/debug. It goes into the golden key.
With --fid-added and --fid-inactive (Ghidra's FID.USER.ADDED and FID.INACTIVE, ';' between paths,
$GHIDRA_HOME starting one as Ghidra writes it), Function ID uses those databases on both sides:
Ghidra's preferences set for the run's JVM, Geryon's analyze --function-id-added and
--function-id-inactive. They go into the golden key.
With --load-pdb [CONTROL] (with --pdb), each program's PDB is applied as Load PDB applies it
instead of analyzing: Ghidra's by java/GeryonLoadPdb.java (LoadPdbTask's worker, its changes then
analyzed by the analyzers named) in a -noanalysis pass, Geryon's by `analyze --only … --load-pdb`.
A file Geryon's load refuses is listed as refused, and the program as it was compared with Ghidra's.
With --script recover-classes, after analysis each side recovers C++ classes: Ghidra by
the oracle's copy of RecoverClassesFromRTTIScript (recover-classes-script.py: run to run the same,
its slips fixed, the Function ID cleanup off) in a session of its own once the analysis is
saved, as a person runs it, Geryon by `analyze --one-shot "C++ Class Recovery"` under the permissive overwrite policy (analysis over imported items, as Ghidra's script
writes: GERYON_SYSTEM_CONFIG_DIR, never the user's settings). Give it the program's default
analyzers, the RTTI analyzer and Decompiler Parameter ID among them: Ghidra's script turns Decompiler
Parameter ID on and analyzes again what it changed, where Geryon analyzes only the functions its fixup
made. Where the analysis ran Decompiler Parameter ID already that comes to the same, but for
functions whose answer changes each time it runs: an x64 function that saves both the integer and the
float argument registers moves from RCX..R9 towards XMM0..XMM3 (custom storage) pass by pass, so
Ghidra's has the later answer. A function whose code falls through into the next function's (an
AArch64 PE's one-instruction `svc #3`) is decompiled on into that code: Ghidra decompiles two at a
time (-max-cpu 2), committing each as it finishes, so its answer for it depends on which of the next
function's callees were committed first, by timing (a Windows ARM64 DLL's: the later answer for its
`svc #3` functions, the earlier for one whose body ends in a store); Geryon's waits for none and is
the same each run. Geryon's analysis before it runs under the same permissive policy, so the
overwrite policy's kept imported names (an exported vftable's demangled label) don't show here: the
plain checks show them. Geryon's own records of the classes aren't Ghidra's: compare.py sets them aside.
Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import fnmatch
import gzip
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, ghidra_install  # noqa: E402
from compare import compare_records, load_dump  # noqa: E402
from cab import cab_bytes  # noqa: E402

HEADLESS_HEAP = "2G"
JAVA = pathlib.Path(__file__).resolve().parent / "java"
SKIPPED_KINDS = {"option", "prop", "program", "pcode"}


def headless(install: pathlib.Path, where: pathlib.Path, project: str, *args: str, log: pathlib.Path) -> int:
    script_path = str(JAVA) + (f";{SCRIPT_DIR}" if SCRIPT_DIR is not None else "")
    cmd = [str(install / "support" / "analyzeHeadless"), str(where), project, *args,
           "-scriptPath", script_path, "-max-cpu", "2", "-log", str(log.with_suffix(".log")),
           "-scriptlog", str(log.with_suffix(".script.log"))]
    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM=HEADLESS_HEAP)
    if DEVELOPER:
        env["GHIDRA_HEADLESS_JAVA_OPTIONS"] = "-Dghidra.pdb.developerMode=true"
    with open(log.with_suffix(".out"), "w") as out:
        return subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT, env=env).returncode


def ensure_raw(batch: str, entries: list[dict], corpus: pathlib.Path, root: pathlib.Path, install: pathlib.Path) -> None:
    raw = root / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    done = raw / f"{batch}.done"
    if done.exists():
        return
    staging = root / "staging" / batch
    shutil.rmtree(staging, ignore_errors=True)
    extras = False
    links = []
    for e in entries:
        link = staging / e["variant"] / e["name"]
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(corpus / "bin" / e["path"])
        links.append(link)
        for extra in e.get("extra_files", []):
            extras = True
            (link.parent / pathlib.Path(extra).name).symlink_to(corpus / "bin" / extra)
    hints = entries[0].get("import_hints") or {}
    args = ["-import", *map(str, links)] if extras else ["-import", str(staging), "-recursive"]
    args += ["-noanalysis", "-overwrite"]
    if loader := hints.get("loader"):
        args += ["-loader", loader]
    if processor := hints.get("processor"):
        args += ["-processor", processor]
    project = f"{batch}/{entries[0]['variant']}" if extras else batch
    rc = headless(install, raw, project, *args, log=raw / batch)
    if rc != 0:
        raise RuntimeError(f"importing {batch}: exit {rc}, see {raw / batch}.out")
    shutil.rmtree(staging, ignore_errors=True)
    done.write_text("ok\n")


# With --pdb: each program's PDB from the corpus (its companion file), by sha256, with its batch and
# its path in the batch's project, given to PDB Universal on both sides as its "PDB File" option.
PDB_FILES: dict[str, tuple[str, str, str]] = {}
# With --pdb-store: a local symbol store (level 1) holding every corpus PDB under its own GUID and
# age, Ghidra's and Geryon's symbol storage, with no servers: each side finds a program's PDB, or
# doesn't, by the program's PDB information.
PDB_STORE = ""
# With --pdb-compressed: Geryon's store, the same PDBs as symstore /compress leaves them (each a
# `.pd_` CAB, MSZIP and stored in turn), which it unpacks into its cache; Ghidra's is the
# plain one, so its goldens are --pdb-store's.
PDB_STORE_NATIVE = ""
# With --developer-options: Ghidra's JVM runs with ghidra.pdb.developerMode and Geryon's
# analyze with --developer-options. --option: analyzer options set on both sides first.
DEVELOPER = False
OPTIONS: list[str] = []
# With --fid-added and --fid-inactive (FidFileManager's preferences, ';' between paths): Function
# ID's databases on both sides, Ghidra's preferences for the run's JVM and Geryon's analyze
# --function-id-added and --function-id-inactive. None: each side's own settings.
FID: dict[str, str] = {}
# With --load-pdb: PdbApplicatorControl's name, and Load PDB in place of analysis on both sides.
LOAD_PDB = ""
# With --then: an analyzer run once more after analysis on both sides (Analysis > One Shot).
THEN = ""
# With --script: a script after analysis on both sides ("recover-classes"), the oracle's copy of
# Ghidra's in SCRIPT_DIR, Geryon's settings for it in SCRIPT_SETTINGS (a system settings directory).
SCRIPT = ""
SCRIPT_DIR: pathlib.Path | None = None
SCRIPT_SETTINGS: pathlib.Path | None = None
# C++ Class Recovery's options for what it does beyond Ghidra's script, off in script mode.
BEYOND_GHIDRA = ["Lay out virtual inheritance", "Keep classes with library bases"]
PERMISSIVE = """# analysis-check --script recover-classes: the permissive policy, analysis over imported items, as Ghidra's script writes.
[analysis.overwrite]
analysis = ["analysis", "imported"]
"""


def make_pdb_store(store: pathlib.Path, corpus: pathlib.Path, entries, cli: pathlib.Path, compressed: bool = False) -> str:
    """A level 1 LocalSymbolStore (pingme.txt and 000admin) of the entries' PDBs, each at
    <name>/<GUID><age>/<name> by its own PDB stream (the GUID's digits upper case, the age in hex),
    made afresh. A PDB the reader can't name is left out. `compressed`: each a CAB at
    <name>/<GUID><age>/<name less its last character>_, MSZIP and stored in turn."""
    if store.exists():
        if not (store / "pingme.txt").is_file():
            raise SystemExit(f"{store} exists and isn't a symbol store this made")
        shutil.rmtree(store)
    (store / "000admin").mkdir(parents=True)
    (store / "pingme.txt").write_text("")
    placed: dict[pathlib.Path, pathlib.Path] = {}
    with tempfile.TemporaryDirectory() as tmp:
        for e in entries:
            for extra in e.get("extra_files", []):
                if not extra.lower().endswith(".pdb"):
                    continue
                pdb = corpus / "bin" / extra
                dump = pathlib.Path(tmp) / "pdb.jsonl"
                subprocess.run([str(cli), "pdb", str(pdb), "-o", str(dump)], capture_output=True)
                header = next((json.loads(line) for line in dump.read_text(errors="replace").splitlines() if '"t":"header"' in line), None) if dump.exists() else None
                if header is None:
                    continue
                unique = header["guid"].replace("-", "").upper() if header.get("guid") else f"{header['signature'] & 0xffffffff:08X}"
                where = store / pdb.name / f"{unique}{header['age']:x}" / pdb.name
                if where in placed and placed[where].read_bytes() != pdb.read_bytes():
                    print(f"warning: {pdb} and {placed[where]} share {where.relative_to(store)}")
                where.parent.mkdir(parents=True, exist_ok=True)
                if compressed:
                    method = "mszip" if len(placed) % 2 == 0 else "none"
                    where.with_name(where.name[:-1] + "_").write_bytes(cab_bytes(pdb.read_bytes(), pdb.name, method))
                else:
                    shutil.copy(pdb, where)
                placed[where] = pdb
    print(f"symbol store {store}: {len(placed)} PDBs", flush=True)
    return str(store)


def ensure_golden(batch: str, key: str, names: list[str], root: pathlib.Path, install: pathlib.Path, debug_files: str = "") -> pathlib.Path:
    golden = root / "golden" / key
    golden.mkdir(parents=True, exist_ok=True)
    done = golden / f"{batch}.done"
    if done.exists():
        return golden
    work = root / "golden-work" / key
    shutil.rmtree(work / f"{batch}.rep", ignore_errors=True)
    work.mkdir(parents=True, exist_ok=True)
    shutil.copytree(root / "raw" / f"{batch}.rep", work / f"{batch}.rep")
    shutil.copy(root / "raw" / f"{batch}.gpr", work / f"{batch}.gpr")
    on = golden / "analyzers.txt"
    on.write_text("\n".join(names) + "\n")
    start = time.monotonic()
    pre = ["-preScript", "OracleAnalyzers.java", f"on={on}"] + ([f"debugfiles={debug_files}"] if debug_files else [])
    if PDB_FILES:
        mapping = work / f"{batch}.pdbfiles"
        # Only this batch's programs: another batch's may have the same path in its project.
        mapping.write_text("".join(f"{program}\t{pdb}\n" for pdb, b, program in PDB_FILES.values() if b == batch))
        if not LOAD_PDB:  # Load PDB doesn't set the analyzer's PDB File option
            pre.append(f"pdbfiles={mapping}")
    if PDB_STORE:
        pre.append(f"pdbstore={PDB_STORE}")
    pre += [f"fid{which}={paths}" for which, paths in FID.items()]
    if OPTIONS:
        options_file = work / f"{batch}.options"
        options_file.write_text("".join(f"{o}\n" for o in OPTIONS))
        pre.append(f"options={options_file}")
    if LOAD_PDB:
        # Load PDB in place of analysis: the worker, and what it changed analyzed after it.
        mapping = work / f"{batch}.pdbfiles"
        pre += ["-preScript", "GeryonLoadPdb.java", f"pdbfiles={mapping}", f"control={LOAD_PDB}", "-noanalysis"]
    if THEN:
        pre += ["-postScript", "OracleOneShot.java", f"analyzer={THEN}"]
    rc = headless(install, work, batch, "-process", "-recursive", *pre, log=golden / batch)
    if rc != 0:
        raise RuntimeError(f"analyzing {batch}: exit {rc}, see {golden / batch}.out")
    if SCRIPT == "recover-classes":
        # The script on the analyzed program as saved, in a session of its own: its fixup analyzes
        # again what changed since the program was opened (Program.getChanges), which in the
        # analysis's own session would be everything the analysis did.
        rc = headless(install, work, batch, "-process", "-recursive", "-noanalysis", "-preScript", "OracleAnalyzers.java", f"on={on}",
                      "-postScript", "GeryonRecoverClassesFromRTTIScript.java", log=golden / f"{batch}-script")
        if rc != 0:
            raise RuntimeError(f"recovering classes in {batch}: exit {rc}, see {golden}/{batch}-script.out")
    seconds = time.monotonic() - start
    rc = headless(install, work, batch, "-process", "-recursive", "-readOnly", "-noanalysis",
                  "-postScript", "OracleDump.java", "phase=reopen", f"out={golden}", log=golden / f"{batch}.reopen")
    if rc != 0:
        raise RuntimeError(f"dumping {batch}: exit {rc}, see {golden / batch}.reopen.out")
    (golden / f"{batch}.seconds").write_text(f"{seconds:.1f}\n")
    shutil.rmtree(work / f"{batch}.rep", ignore_errors=True)
    (work / f"{batch}.gpr").unlink(missing_ok=True)
    done.write_text("ok\n")
    return golden


def native_batch(cli: pathlib.Path, batch: str, entries: list[dict], index: dict, corpus: pathlib.Path, root: pathlib.Path) -> dict[str, str]:
    """Geryon's own imports of a batch, made as Ghidra's raw import made them: into one project, in the
    order its log shows (a directory import takes files as the directory lists them), so each program
    finds in its folder the libraries Ghidra's found. Kept in <root>/native-batches until the batch's
    programs are checked; gives each import's error, by sha256."""
    base = root / "native-batches"
    base.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(base / f"{batch}.rep", ignore_errors=True)
    (base / f"{batch}.gpr").unlink(missing_ok=True)
    log = root / "raw" / f"{batch}.log"
    order = [urllib.parse.unquote(m.group(1)) for m in re.finditer(r"IMPORTING: file://([^?\s]+)", log.read_text(errors="replace"))] if log.is_file() else []
    staging = root / "staging" / batch
    position = {path: i for i, path in reversed(list(enumerate(order)))}
    ordered = sorted(entries, key=lambda e: position.get(str(staging / e["variant"] / e["name"]), len(order)))
    errors: dict[str, str] = {}
    project = base / f"{batch}.gpr"
    for e in ordered:
        folder, name = index[e["sha256"]]["program"].rsplit("/", 1)
        hints = e.get("import_hints") or {}
        cmd = [str(cli), "import", str(project), str(corpus / "bin" / e["path"]), "--create", "--folder", folder or "/", "--name", name]
        if hints.get("loader"):
            cmd += ["--loader", hints["loader"]]
        if hints.get("processor"):
            cmd += ["--language", hints["processor"]]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            errors[e["sha256"]] = f"exit {proc.returncode}: {proc.stderr.strip()[-400:]}"
    return errors


def check_one(cli: pathlib.Path, root: pathlib.Path, golden: pathlib.Path, batch: str, entry: dict, program: str, names: list[str],
              kinds: list[str] | None, examples: int, native: bool = False, keep: pathlib.Path | None = None, debug_files: str = "") -> dict:
    """`native`: the program is Geryon's own import of the binary (native_batch's), not a copy of Ghidra's.
    `keep`: a directory Geryon's dump is copied to, as <sha256>.jsonl."""
    result = {"id": entry["id"], "sha256": entry["sha256"], "kinds": {}, "errors": [], "truncated": False, "exit": 0, "seconds": 0.0}
    with tempfile.TemporaryDirectory(dir=root / "native") as tmp:
        work = pathlib.Path(tmp)
        source = root / ("native-batches" if native else "raw")
        shutil.copytree(source / f"{batch}.rep", work / f"{batch}.rep")
        shutil.copy(source / f"{batch}.gpr", work / f"{batch}.gpr")
        project = work / f"{batch}.gpr"
        path = "/" + batch + program
        for attempt in (path, program):
            start = time.monotonic()
            search = [f"--debug-file-search={p}" for p in debug_files.split(";") if p]
            if entry["sha256"] in PDB_FILES:
                if LOAD_PDB:
                    control = {"ALL": "all", "DATA_TYPES_ONLY": "types", "PUBLIC_SYMBOLS_ONLY": "publics"}[LOAD_PDB]
                    search += [f"--load-pdb={PDB_FILES[entry['sha256']][0]}", f"--pdb-control={control}"]
                else:
                    search.append(f"--pdb-file={PDB_FILES[entry['sha256']][0]}")
            search += ["--developer-options"] if DEVELOPER else []
            search += [f"--option={o}" for o in OPTIONS]
            for which, paths in FID.items():
                given = [f"--function-id-{which}={x}" for x in paths.split(";") if x.strip()]
                search += given or [f"--function-id-{which}"]
            if PDB_STORE:
                search += [f"--pdb-symbol-storage={PDB_STORE_NATIVE or PDB_STORE}", "--pdb-symbol-search"]
            # Script mode analyzes under the script's permissive policy as well: Ghidra's side has no
            # other, and the plain checks keep the overwrite policy's differences in view.
            policy = dict(os.environ, GERYON_SYSTEM_CONFIG_DIR=str(SCRIPT_SETTINGS)) if SCRIPT else None
            proc = subprocess.run([str(cli), "analyze", str(project), attempt, "--only", ",".join(names), "--save", *search],
                                  capture_output=True, text=True, env=policy)
            if "folder not found" in proc.stderr or "no file" in proc.stderr:
                continue
            path = attempt
            if THEN and proc.returncode == 0:
                # Analysis > One Shot of it, the same analyzers on.
                proc = subprocess.run([str(cli), "analyze", str(project), attempt, "--only", ",".join(names), "--one-shot", THEN, "--save", *search],
                                      capture_output=True, text=True)
            if SCRIPT == "recover-classes" and proc.returncode == 0:
                # C++ Class Recovery, under the permissive policy as Ghidra's script writes.
                env = dict(os.environ, GERYON_SYSTEM_CONFIG_DIR=str(SCRIPT_SETTINGS))
                # What Geryon does beyond Ghidra's script is off, so the two can be compared.
                proc = subprocess.run([str(cli), "analyze", str(project), attempt, "--only", ",".join(names), "--one-shot", "C++ Class Recovery",
                                       *[f"--option=C++ Class Recovery.{o}=false" for o in BEYOND_GHIDRA], "--save", *search],
                                      capture_output=True, text=True, env=env)
            result["seconds"] = time.monotonic() - start
            result["report"] = proc.stdout
            break
        result["exit"] = proc.returncode
        result["stderr"] = proc.stderr.strip()[-400:]
        if LOAD_PDB and proc.returncode != 0 and "the PDB couldn't be applied" in proc.stderr:
            # Load PDB refused the file (LoadPdbTask's error) and nothing was saved: the program as
            # it was is set beside Ghidra's, whose worker must have changed nothing either.
            result["exit"] = 0
            result["refused"] = result["stderr"]
        if result["exit"] != 0:
            return result
        dump = work / "dump.jsonl"
        proc = subprocess.run([str(cli), "dump", str(project), path, "-o", str(dump), "--phase", "reopen"], capture_output=True, text=True)
        if proc.returncode != 0 and not dump.exists():
            result["exit"] = proc.returncode
            result["stderr"] = proc.stderr.strip()[-400:]
            return result
        if keep is not None:
            shutil.copy(dump, keep / f"{entry['sha256']}.jsonl")
        mine, cut = load_dump(dump)
        result["truncated"] = cut
        result["errors"] = [r for r in mine if r["t"] == "error"]
        # Which symbol id what gets depends on the order of things that don't otherwise matter.
        compare_records(result, mine, golden / entry["sha256"], "reopen", kinds, examples, ("id", "date"))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--analyzers", required=True, help="the analyzers to leave on, by comma")
    parser.add_argument("--only", default="programs/*", help="which corpus ids")
    parser.add_argument("--limit", type=int, default=0, help="at most this many programs, the smallest first")
    parser.add_argument("--cli", default=None)
    parser.add_argument("--corpus-dir", default=None)
    parser.add_argument("--ghidra", default=None)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--examples", type=int, default=3)
    parser.add_argument("--kind", action="append", default=None)
    parser.add_argument("--native-import", action="store_true", help="analyze Geryon's own import of each binary")
    parser.add_argument("--keep-dumps", default=None, help="a directory to keep Geryon's dumps in, as <sha256>.jsonl")
    parser.add_argument("--debug-files", default="", help="where DWARF looks for external debug files, in Ghidra's names, ';' between them")
    parser.add_argument("--report", default=None, help="write each differing program's kinds, counts and first examples as JSON lines")
    parser.add_argument("--pdb", action="store_true", help="give PDB Universal each program's PDB from the corpus (its \"PDB File\" option)")
    parser.add_argument("--load-pdb", nargs="?", const="ALL", default="", choices=["ALL", "DATA_TYPES_ONLY", "PUBLIC_SYMBOLS_ONLY"],
                        help="with --pdb: apply each program's PDB as Load PDB does, with this Control, in place of analysis")
    parser.add_argument("--developer-options", action="store_true",
                        help="Ghidra's development-mode analyzer options on both sides (ghidra.pdb.developerMode)")
    parser.add_argument("--option", action="append", default=[], metavar="NAME=VALUE",
                        help="set an analyzer option on both sides first, \"Analyzer.Option=value\" (repeatable)")
    parser.add_argument("--pdb-store", default=None, metavar="DIR",
                        help="make DIR a local symbol store of the corpus PDBs, and point both sides' symbol storage at it (no servers)")
    parser.add_argument("--script", default="", choices=["", "recover-classes"],
                        help="after analysis, recover C++ classes on both sides: Ghidra's script, Geryon's C++ Class Recovery")
    parser.add_argument("--then", default="", metavar="ANALYZER",
                        help="after analysis, run this analyzer once more on both sides, as Analysis > One Shot does")
    parser.add_argument("--pdb-compressed", action="store_true",
                        help="with --pdb-store: Geryon's store holds each PDB compressed (a .pd_ CAB, DIR-compressed), Ghidra's the plain one")
    parser.add_argument("--fid-added", default=None, metavar="PATHS",
                        help="Function ID databases added on both sides (Ghidra's FID.USER.ADDED, ';' between them)")
    parser.add_argument("--fid-inactive", default=None, metavar="PATHS",
                        help="Function ID databases not used on both sides (Ghidra's FID.INACTIVE, ';' between them)")
    args = parser.parse_args()
    for which, paths in (("added", args.fid_added), ("inactive", args.fid_inactive)):
        if paths is not None:
            FID[which] = paths
    corpus = corpus_dir(args.corpus_dir)
    install = ghidra_install(args.ghidra)
    cli = pathlib.Path(args.cli) if args.cli else default_cli()
    names = sorted(n.strip() for n in args.analyzers.split(",") if n.strip())
    # dump=2: OracleDump writes namespace records now, so goldens made before are remade.
    key = hashlib.sha1(("\n".join(names) + "\nthreads=1\ndump=2" + (f"\ndebugfiles={args.debug_files}" if args.debug_files else "") +
                        ("\npdb" if args.pdb else "") + ("\npdbstore" if args.pdb_store else "") + ("\ndeveloper" if args.developer_options else "") +
                        (f"\nloadpdb={args.load_pdb}" if args.load_pdb else "") + (f"\nthen={args.then}" if args.then else "") +
                        # :4 the reference script with Ghidra's slips fixed (:3 its purecall and atexit per run)
                        (f"\nscript={args.script}:4" if args.script else "") +
                        "".join(f"\noption={o}" for o in args.option) + "".join(f"\nfid{w}={x}" for w, x in FID.items()) +
                        # A Ghidra other than the default (a private patched copy, the oracle for
                        # what 12.2 leaves broken) keeps its goldens apart.
                        (f"\nghidra={install}" if args.ghidra else "")).encode()).hexdigest()[:12]
    root = corpus / "work" / "analysis"
    (root / "native").mkdir(parents=True, exist_ok=True)
    keep = pathlib.Path(args.keep_dumps) if args.keep_dumps else None
    if keep is not None:
        keep.mkdir(parents=True, exist_ok=True)

    manifest = json.loads((corpus / "manifest.json").read_text())
    entries = {b["sha256"]: b for b in manifest["binaries"] if b.get("oracle") and not (b.get("import_hints") or {}).get("noanalysis")}
    golden_dir = sorted((corpus / "golden").glob("ghidra-*"))[-1]
    index = json.loads((golden_dir / "index.json").read_text())["binaries"]
    batches: dict[str, list[dict]] = collections.defaultdict(list)
    for sha, e in entries.items():
        i = index.get(sha)
        if i and i["status"] == "ok":
            batches[i["batch"]].append(e)
    if args.pdb:
        for sha, e in entries.items():
            pdbs = [x for x in e.get("extra_files", []) if x.lower().endswith(".pdb")]
            if pdbs and sha in index:
                program = index[sha]["program"]
                PDB_FILES[sha] = (str(corpus / "bin" / pdbs[0]), index[sha]["batch"], program)
    global DEVELOPER, OPTIONS, PDB_STORE, PDB_STORE_NATIVE, LOAD_PDB, THEN, SCRIPT, SCRIPT_DIR, SCRIPT_SETTINGS
    DEVELOPER, OPTIONS = args.developer_options, list(args.option)
    if args.load_pdb and not args.pdb:
        parser.error("--load-pdb loads each program's PDB from the corpus: give --pdb too")
    LOAD_PDB = args.load_pdb
    THEN = args.then
    if args.script == "recover-classes":
        # The oracle's copy of Ghidra's script, made for this install; Geryon's permissive settings.
        SCRIPT = args.script
        SCRIPT_DIR = root / "scripts" / "recover-classes"
        made = subprocess.run([sys.executable, "-I", str(pathlib.Path(__file__).resolve().parent / "recover-classes-script.py"), str(SCRIPT_DIR),
                               "--ghidra", str(install)], capture_output=True, text=True)
        if made.returncode != 0:
            raise SystemExit(f"recover-classes-script.py: {made.stderr.strip()[-400:]}")
        SCRIPT_SETTINGS = root / "scripts" / "recover-classes-settings"
        SCRIPT_SETTINGS.mkdir(parents=True, exist_ok=True)
        (SCRIPT_SETTINGS / "settings.toml").write_text(PERMISSIVE)
    if args.pdb_store:
        if args.pdb:
            parser.error("--pdb and --pdb-store each give PDB Universal its PDB: choose one")
        PDB_STORE = make_pdb_store(pathlib.Path(args.pdb_store).resolve(), corpus, entries.values(), cli)
        if args.pdb_compressed:
            PDB_STORE_NATIVE = make_pdb_store(pathlib.Path(args.pdb_store + "-compressed").resolve(), corpus, entries.values(), cli, compressed=True)
    elif args.pdb_compressed:
        parser.error("--pdb-compressed compresses --pdb-store's PDBs: give --pdb-store too")
    selected = [e for e in entries.values() if fnmatch.fnmatch(e["id"], args.only) and index.get(e["sha256"], {}).get("status") == "ok"]
    selected.sort(key=lambda e: (e["size"], e["id"]))
    if args.limit:
        selected = selected[: args.limit]
    wanted = sorted({index[e["sha256"]]["batch"] for e in selected})
    print(f"{len(selected)} programs in {len(wanted)} batches, key {key}", flush=True)
    golden = root / "golden" / key
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        for f in [pool.submit(ensure_raw, b, batches[b], corpus, root, install) for b in wanted]:
            f.result()
        for f in [pool.submit(ensure_golden, b, key, names, root, install, args.debug_files) for b in wanted]:
            f.result()
        if not args.native_import:
            futures = [pool.submit(check_one, cli, root, golden, index[e["sha256"]]["batch"], e, index[e["sha256"]]["program"], names, args.kind, args.examples,
                                   False, keep, args.debug_files)
                       for e in selected]
            results = [f.result() for f in futures]
        else:
            # A batch at a time: its native project made, its programs checked from copies, then dropped.
            results = []
            for b in wanted:
                errors = native_batch(cli, b, batches[b], index, corpus, root)
                members = [e for e in selected if index[e["sha256"]]["batch"] == b]
                for e in members:
                    if e["sha256"] in errors:
                        results.append({"id": e["id"], "sha256": e["sha256"], "kinds": {}, "errors": [], "truncated": False, "exit": 1,
                                        "seconds": 0.0, "stderr": errors[e["sha256"]]})
                futures = [pool.submit(check_one, cli, root, golden, b, e, index[e["sha256"]]["program"], names, args.kind, args.examples, True, keep,
                                       args.debug_files)
                           for e in members if e["sha256"] not in errors]
                results += [f.result() for f in futures]
                shutil.rmtree(root / "native-batches" / f"{b}.rep", ignore_errors=True)
                (root / "native-batches" / f"{b}.gpr").unlink(missing_ok=True)

    per_kind = collections.defaultdict(lambda: {"binaries": 0, "equal": 0, "records": 0, "missing": 0, "extra": 0, "examples": []})
    failed = [r for r in results if r["exit"] != 0]
    for r in results:
        for kind, k in r["kinds"].items():
            if kind in SKIPPED_KINDS:
                continue
            s = per_kind[kind]
            s["binaries"] += 1
            s["records"] += k["golden"]
            s["equal"] += 1 if k["equal"] else 0
            s["missing"] += k.get("missing", 0)
            s["extra"] += k.get("extra", 0)
            if not k["equal"] and len(s["examples"]) < args.examples:
                s["examples"].append({"id": r["id"], "missing": k.get("example_missing"), "extra": k.get("example_extra")})
    print(f"\n{'kind':12} {'binaries equal':>16} {'golden records':>15} {'missing':>8} {'extra':>8} {'recall':>7} {'precision':>9}")
    for kind in sorted(per_kind):
        s = per_kind[kind]
        have = s["records"] - s["missing"]
        recall = 100.0 * have / s["records"] if s["records"] else 100.0
        precision = 100.0 * have / (have + s["extra"]) if have + s["extra"] else 100.0
        print(f"{kind:12} {s['equal']:>7}/{s['binaries']:<8} {s['records']:>15} {s['missing']:>8} {s['extra']:>8} {recall:>6.2f}% {precision:>8.2f}%")
    for kind in sorted(per_kind):
        for ex in per_kind[kind]["examples"]:
            print(f"\n  {kind} in {ex['id']}:\n    missing {json.dumps(ex['missing'])[:260]}\n    extra   {json.dumps(ex['extra'])[:260]}")
    differ = [r["id"] for r in results if r["exit"] == 0 and any(not k["equal"] for kind, k in r["kinds"].items() if kind not in SKIPPED_KINDS)]
    if args.report:
        with open(args.report, "w") as out:
            for r in results:
                kinds = {kind: {"missing": k.get("missing", 0), "extra": k.get("extra", 0), "example_missing": k.get("example_missing"),
                                "example_extra": k.get("example_extra")}
                         for kind, k in r["kinds"].items() if kind not in SKIPPED_KINDS and not k["equal"]}
                if kinds or r["exit"] != 0:
                    out.write(json.dumps({"id": r["id"], "exit": r["exit"], "kinds": kinds}) + "\n")
    if differ:
        print(f"\n{len(differ)} programs differ: " + ", ".join(differ[:40]))
    for r in failed[:8]:
        print(f"\n  FAILED {r['id']}: exit {r['exit']}: {r.get('stderr', '')}")
    for r in results:
        if r.get("refused"):
            print(f"\n  refused {r['id']}: {r['refused'].splitlines()[-1] if r['refused'] else ''}")
    print(f"\n{len(results) - len(failed)} of {len(results)} programs ran, {sum(r['seconds'] for r in results):.1f} s in Geryon")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
