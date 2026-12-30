#!/usr/bin/env python3
"""Compares native imports with Ghidra's import snapshots.

Usage:
  import-check.py [--corpus-dir DIR] [--cli PATH] [--ghidra DIR] [--only GLOB] [--kind KIND ...]
                  [--jobs N] [--examples N] [--report FILE]
  import-check.py --file PATH ... [--loader L] [--processor P] [--arg A=V ...] [same options]
  import-check.py --file PATH ... --recursive [--depth N] [same options]
  import-check.py --file PATH ... --layout [--library-search-paths P] --arg -loader-loadLibraries=true [same options]
  import-check.py --file PATH ... --layout --load-libraries [--library-depth N] [--library-search-paths P] [same options]
  import-check.py (--specs | --fs) [--file PATH ... | --only GLOB] [--examples N]

Corpus binaries (--only, else every one with an import snapshot) are imported natively as
make-golden.py imported them, with its loader and processor hints and the program named as
built, into scratch projects under <corpus>/work/import-check. Each is dumped with
`geryon-cli dump --phase import` and compared, record kind by record kind, with
<golden>/<sha256>/import.jsonl.gz, as compare.py compares analyzed programs.

Files outside the corpus (--file) get their snapshot from Ghidra first: one analyzeHeadless run
imports them all with the loader, processor and loader arguments given, and OracleDump.java
writes the snapshots, kept by sha256 under <corpus>/work/import-check/golden.

With --recursive or --layout (for imports that load libraries), each file is
imported as analyzeHeadless -import [-recursive [depth]] imports it, Ghidra's into a project of
its own: the project's folders and programs are kept as <golden>/<sha256>/layout.jsonl and
compared as the "layout" kind, and each program Geryon makes is compared with the snapshot of the
program Ghidra made from the same bytes in the same import (<golden>/<sha256>/programs/<its sha256>:
a library's program can hold what the import's last load left it). The pre-script dumps what an
import makes first; a read-only -process pass dumps the libraries it loaded too.

With --load-libraries, each file is imported without its libraries, then Load Libraries
loads them for the program: Ghidra's in a -process pass running java/GeryonLoadLibraries.java (the
dialog's OK, Only Load Libraries), Geryon's with `geryon-cli import --libraries-for`; the layout and
every program, the primary as Load Libraries left it, are compared as --layout compares them.

With --embedded NAMES, a minidump's modules so named ('|' between them) are marked up as
the PEs they are: Ghidra's by java/OracleDumpModules.java, a -preScript before the snapshot, doing
what the GUI's Analyze Embedded Executables does for the modules its dialog returns; Geryon's by
its Embedded Executables option (-loader-embeddedExecutables).

With --reopen, the native imports are made into a project a batch at a time instead, each in a
folder of its own (a shared group's together, as above), and Ghidra reopens them all read-only: its
dump of each is compared with the snapshot, and every WARN and ERROR line its log has for a program
is reported and counts against it.

--specs compares the loaders and load specs each file gets instead, and --fs what
the file systems that open each file find in it: every file, with its size and SHA-256.

Prints, per kind, how many programs match and how many records differ, with examples, and exits
1 unless everything matched. Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import fnmatch
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import threading
import urllib.parse

sys.dont_write_bytecode = True  # no __pycache__ in the source tree
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import REPO, corpus_dir, default_cli, ghidra_install  # noqa: E402
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("compare", pathlib.Path(__file__).resolve().parent / "compare.py")
compare = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(compare)

ORACLE_JAVA = REPO / "tools" / "oracle" / "java"

# Groups whose snapshots Ghidra took with the rest of their batch already in the project: the
# system batch's are from a second make-golden run, whose project held the first run's imports
# (its -log shows "(previously imported)"), so its programs link to libc.so.6 and libz.so.1.
SHARED_GROUPS = {"system"}


def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def contents_key(path: pathlib.Path) -> str:
    """What a file that's read with its siblings is (a split dyld cache's base): its path,
    its bytes and the bytes of every "<name>.*" beside it."""
    siblings = sorted((s.name, sha256(s)) for s in path.parent.glob(path.name + ".*") if s.is_file())
    return hashlib.sha256(json.dumps([str(path), sha256(path), siblings]).encode()).hexdigest()


def snapshot_dir(golden: pathlib.Path, hints: dict, args_: list[str]) -> pathlib.Path:
    """Where the snapshots of files imported with these hints are kept: a file's depends on them,
    and on what a search path that's a file holds (a dyld cache it loads libraries from)."""
    key = [hints.get("loader"), hints.get("processor"), sorted(args_)]
    if hints.get("recursive"):
        key.append({"recursive": hints.get("depth")})
    if hints.get("load_libraries"):
        key.append({"load_libraries": hints.get("library_depth")})
    if hints.get("embedded"):
        key.append({"embedded": hints["embedded"]})
    if hints.get("search_paths") is not None:
        files = [pathlib.Path(p) for p in hints["search_paths"].split(";") if pathlib.Path(p).is_file()]
        key.append({"search_paths": hints["search_paths"], "files": [contents_key(f) for f in files]})
    return golden / hashlib.sha256(json.dumps(key).encode()).hexdigest()[:16]


def headless_flags(hints: dict, args_: list[str]) -> list[str]:
    """analyzeHeadless's arguments for the hints and loader arguments."""
    cmd = ["-librarySearchPaths", hints["search_paths"]] if hints.get("search_paths") is not None else []
    if hints.get("loader"):
        cmd += ["-loader", hints["loader"]]
    if hints.get("processor"):
        cmd += ["-processor", hints["processor"]]
    for a in args_:
        name, _, value = a.partition("=")
        cmd += [name, value]
    return cmd


def layout_records(listing: str) -> list[str]:
    """A project's folders and programs from `geryon-cli project ls --dump`, sorted."""
    out = set()
    for line in listing.splitlines():
        r = json.loads(line)
        if r.get("fs") != "idata" or r["t"] not in ("fsfolder", "item"):
            continue
        record = {"t": "layout", "kind": r["t"], "path": r["path"], "content_type": r.get("content_type")}
        if r.get("kind") == "link":
            record["link"] = r.get("text")  # where a link file points
        out.add(json.dumps(record, sort_keys=True))
    return sorted(out)


def import_programs(golden: pathlib.Path, f: pathlib.Path) -> pathlib.Path:
    """Where the snapshots of every program an import of f made are kept, by sha256: an import's
    own, as what a library's program holds can depend on the import that loaded it (the PE
    loader's comment maps carry the last load's COFF comments into the next)."""
    return golden / sha256(f) / "programs"


STAMP = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d ")


def log_size(path: pathlib.Path) -> int:
    """Where a run's lines start in a log file that runs append to."""
    return path.stat().st_size if path.is_file() else 0


def headless_logs(path: pathlib.Path, start: int) -> dict[str, str]:
    """Each import's MessageLog as analyzeHeadless echoes it (ProgramLoader's "Additional info:"
    and the log's toString), by the FSRL of what it imported ("file:///path", a container's
    file's "file:///path|type://member"), from `start` on."""
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    with path.open("rb") as f:
        f.seek(start)
        lines = f.read().decode("utf-8", "replace").split("\n")
    current = None
    i = 0
    while i < len(lines):
        m = re.search(r"\(HeadlessAnalyzer\) IMPORTING: file://(\S+)", lines[i])
        if m:
            # By the FSRL without its parts' MD5s, as geryon-cli names its sources.
            current = "file://" + re.sub(r"\?MD5=[0-9a-f]+", "", urllib.parse.unquote(m.group(1)))
        if lines[i].endswith("(ProgramLoader) Additional info:"):
            block = []
            i += 1
            while i < len(lines) and not STAMP.match(lines[i]):
                block.append(lines[i])
                i += 1
            # The text, then the layout's two spaces before its newline.
            if block and block[-1] == "":
                block.pop()
            if block and block[-1] == "  ":
                block.pop()
            if current is not None:
                out[current] = "\n".join(block) + "\n"
            continue
        i += 1
    return out


def write_logs(golden: pathlib.Path, files: list[pathlib.Path], logs: dict[str, str]) -> None:
    """Keeps each file's log beside its snapshot (log.json): an import Ghidra echoed nothing for
    had no messages."""
    for f in files:
        d = golden / sha256(f)
        if (d / "import.jsonl.gz").is_file():
            (d / "log.json").write_text(json.dumps({"text": logs.get("file://" + str(f), ""), "path": str(f)}) + "\n")


def log_records(text: str) -> list[dict]:
    """A MessageLog's toString as records, a line each, in order. Exports files go to Geryon's own
    directory by default (import.exports_files), so where one was made isn't compared, and
    nor are the Java stack frames of an exception appendException wrote."""
    text = re.sub(r"(Created exports file: )\S*/(symbols/)", r"\1<dir>/\2", text)
    lines = text.split("\n")[:-1] if text else []
    return [{"t": "log", "text": line} for line in lines if not re.match(r"\t(at |\.\.\. \d+ more$)", line)]


def compare_kind(result: dict, kind: str, mine: list[dict], theirs: list[dict]) -> None:
    """One kind's records, as compare_records sets a kind's result."""
    k = {"geryon": len(mine), "golden": len(theirs), "allowed": 0, "equal": mine == theirs}
    if mine != theirs:
        ca = collections.Counter(json.dumps(r, sort_keys=True) for r in mine)
        cb = collections.Counter(json.dumps(r, sort_keys=True) for r in theirs)
        k["missing"] = sum((cb - ca).values())
        k["extra"] = sum((ca - cb).values())
        k["example_missing"] = next(iter(cb - ca), None)
        k["example_extra"] = next(iter(ca - cb), None)
        k["order_only"] = k["missing"] == 0 and k["extra"] == 0
    result["kinds"][kind] = k


def compare_log(result: dict, kinds: list[str] | None, mine_log: pathlib.Path, golden: pathlib.Path, source: str) -> None:
    """The "log" kind: the native import's MessageLog against the one Ghidra echoed, where the
    snapshot kept it."""
    if kinds and "log" not in kinds or not (golden / "log.json").is_file():
        return
    kept = json.loads((golden / "log.json").read_text())
    theirs = kept["text"]
    if kept.get("path") and kept["path"] != source:
        # The snapshot of the same bytes at another path: what's said of the file, at this one.
        theirs = theirs.replace("file://" + kept["path"] + "?", "file://" + source + "?")
    mine = ""
    if mine_log.is_file():
        for line in mine_log.read_text().splitlines():
            r = json.loads(line)
            if r.get("source") == source:
                mine = r["text"]  # what ProgramLoader echoed: an import whose save failed has it too
    compare_kind(result, "log", log_records(mine), log_records(theirs))


class CorpusLogs:
    """The corpus snapshots' import logs, from make-golden's batch logs (logs/<batch>.log): a
    file's, by the batch and program its index entry names, as said of the file it imported from
    the batch's staging folder."""

    def __init__(self, corpus: pathlib.Path, golden_root: pathlib.Path):
        self.corpus, self.golden_root = corpus, golden_root
        index = golden_root / "index.json"
        self.index = json.loads(index.read_text())["binaries"] if index.is_file() else {}
        self.batches: dict[str, dict[str, str] | None] = {}
        self.lock = threading.Lock()

    def text(self, sha: str, native: pathlib.Path, where: str) -> str | None:
        """The log, with the staged file and its project path (make-golden's batch folder) said as
        the native import's file and program path `where`."""
        entry = self.index.get(sha)
        if not entry or not entry.get("batch") or not entry.get("program"):
            return None
        batch = entry["batch"]
        with self.lock:
            if batch not in self.batches:
                log = self.golden_root / "logs" / f"{batch}.log"
                self.batches[batch] = headless_logs(log, 0) if log.is_file() else None
            logs = self.batches[batch]
        if logs is None:
            return None
        staged = str(self.corpus / "staging" / batch) + entry["program"]
        if "file://" + staged not in logs:
            staged = str(native)  # a batch imported from bin/ itself
        text = logs.get("file://" + staged, "").replace("file://" + staged + "?", "file://" + str(native) + "?")
        # make-golden's project is named for the batch, and has a folder of that name: import-check's
        # are "imports", the programs at its root or in a shared batch's variant folders.
        text = text.replace("[/" + batch + entry["program"] + "]", "[" + where + "]")
        # A batch with companion files (a PDB, a .dwp, a debug file) imports into its variant's
        # folder alone, the batch's name no part of the path.
        text = text.replace("[" + entry["program"] + "]", "[" + where + "]")
        text = text.replace(batch + ":/" + batch + "/", "imports:/")
        return re.sub(r"(?<=[\s\[])/" + re.escape(batch) + "/", "/", text)


def ghidra_recursive_snapshots(install: pathlib.Path, cli: pathlib.Path, files: list[pathlib.Path], hints: dict,
                               args_: list[str], golden: pathlib.Path, work: pathlib.Path) -> None:
    """Has Ghidra import each file not done yet with -recursive, in a project of its own, dumping
    every program it makes, and keeps the project's layout."""
    for f in files:
        layout = golden / sha256(f) / "layout.jsonl"
        programs = import_programs(golden, f)
        if layout.is_file() and programs.is_dir() and (layout.parent / "logs.json").is_file():
            continue
        project = work / "ghidra"
        shutil.rmtree(project, ignore_errors=True)
        project.mkdir(parents=True)
        headless = str(install / "support" / "analyzeHeadless")
        cmd = [headless, str(project), "snapshots", "-import", str(f)]
        if hints.get("recursive"):
            cmd.append("-recursive")
            if hints.get("depth") is not None:
                cmd.append(str(hints["depth"]))
        first = work / "ghidra-imported"
        shutil.rmtree(first, ignore_errors=True)
        start = log_size(work / "ghidra.log")
        cmd += ["-noanalysis", "-overwrite", "-scriptPath", str(ORACLE_JAVA), "-preScript", "OracleDump.java", "phase=import",
                f"out={first}", "-log", str(work / "ghidra.log")] + headless_flags(hints, args_)
        run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        logs = headless_logs(work / "ghidra.log", start)
        if hints.get("load_libraries") and run.returncode == 0:
            # File > Load Libraries on what the import made, which the run then saves.
            loaded = subprocess.run([headless, str(project), "snapshots", "-process", "-noanalysis", "-scriptPath", str(ORACLE_JAVA),
                                     "-preScript", "GeryonLoadLibraries.java", *([f"depth={hints['library_depth']}"] if hints.get("library_depth") else []),
                                     "-log", str(work / "ghidra-load-libraries.log")]
                                    + (["-librarySearchPaths", hints["search_paths"]] if hints.get("search_paths") is not None else []),
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if loaded.returncode != 0 or "GERYON-LOAD-LIBRARIES done" not in loaded.stdout:
                raise SystemExit(f"Ghidra's Load Libraries failed for {f}:\n{loaded.stdout[-3000:]}")
        # What the pre-script didn't see (libraries an import loaded), from the saved programs.
        extra = work / "ghidra-processed"
        shutil.rmtree(extra, ignore_errors=True)
        processed = subprocess.run([headless, str(project), "snapshots", "-process", "-recursive", "-readOnly", "-noanalysis", "-scriptPath",
                                    str(ORACLE_JAVA), "-preScript", "OracleDump.java", "phase=import", f"out={extra}", "-log",
                                    str(work / "ghidra-process.log")], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        shutil.rmtree(programs, ignore_errors=True)
        programs.mkdir(parents=True)
        # After Load Libraries, the primary is as the processed pass found it, not as it was imported.
        passes = [first, extra] if not hints.get("load_libraries") else [extra, first]
        for d in [x for p in passes for x in (p.iterdir() if p.is_dir() else [])]:
            if not (programs / d.name / "import.jsonl.gz").is_file():
                shutil.copytree(d, programs / d.name, dirs_exist_ok=True)
        if (programs / sha256(f)).is_dir():  # the file's own, where a plain import's is kept
            shutil.copytree(programs / sha256(f), golden / sha256(f), dirs_exist_ok=True)
        shutil.rmtree(first, ignore_errors=True)
        shutil.rmtree(extra, ignore_errors=True)
        listing = subprocess.run([str(cli), "project", "ls", "--dump", str(project / "snapshots.gpr")], capture_output=True, text=True)
        shutil.rmtree(project, ignore_errors=True)
        # An import that saved no program leaves nothing to process, though the folders its saves
        # made before failing are in the layout.
        none_saved = "No program files found within specified project folder" in processed.stdout
        if run.returncode != 0 or (processed.returncode != 0 and not none_saved) or listing.returncode != 0:
            raise SystemExit(f"Ghidra didn't import {f}:\n{run.stdout[-3000:]}{processed.stdout[-1500:]}{listing.stderr[-500:]}")
        layout.parent.mkdir(parents=True, exist_ok=True)
        layout.write_text("".join(r + "\n" for r in layout_records(listing.stdout)))
        (layout.parent / "logs.json").write_text(json.dumps(logs, sort_keys=True) + "\n")


def ghidra_snapshots(install: pathlib.Path, files: list[pathlib.Path], hints: dict, args_: list[str],
                     golden: pathlib.Path, work: pathlib.Path) -> None:
    """Has Ghidra import the files whose snapshots aren't kept yet, and dump each."""
    todo = [f for f in files if not (golden / sha256(f) / "import.jsonl.gz").is_file() or not (golden / sha256(f) / "log.json").is_file()]
    if not todo:
        return
    log = work / "ghidra.log"
    start = log_size(log)
    project = work / "ghidra"
    shutil.rmtree(project, ignore_errors=True)
    project.mkdir(parents=True)
    cmd = [str(install / "support" / "analyzeHeadless"), str(project), "snapshots", "-import", *map(str, todo),
           "-noanalysis", "-overwrite", "-scriptPath", str(ORACLE_JAVA)]
    if hints.get("embedded"):
        # A minidump's modules marked up as the GUI's Analyze Embedded Executables would.
        cmd += ["-preScript", "OracleDumpModules.java", f"modules={hints['embedded']}"]
    cmd += ["-preScript", "OracleDump.java", "phase=import", f"out={golden}", "-log", str(work / "ghidra.log")]
    cmd += headless_flags(hints, args_)
    run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    shutil.rmtree(project, ignore_errors=True)
    missing = [f for f in todo if not (golden / sha256(f) / "import.jsonl.gz").is_file()]
    if run.returncode != 0 or missing:
        raise SystemExit(f"Ghidra didn't import {', '.join(map(str, missing)) or 'everything'}:\n{run.stdout[-3000:]}")
    write_logs(golden, todo, headless_logs(log, start))


def addto_dir(golden: pathlib.Path, hints: dict, args_: list[str], add: dict) -> pathlib.Path:
    """Where an Add To Program pair's snapshot is kept: by the base's import and what's added how."""
    key = [hints.get("loader"), hints.get("processor"), sorted(args_), sha256(add["file"]), add.get("loader"),
           add.get("args", []), add.get("options", [])]
    if add.get("analyzers"):
        key.append({"analyzed": sorted(add["analyzers"])})
    return golden / "addto" / hashlib.sha256(json.dumps(key).encode()).hexdigest()[:16]


def ghidra_addto_snapshots(install: pathlib.Path, jobs: list[dict], work: pathlib.Path) -> None:
    """Has Ghidra import each pair's base and load the added file into it as Add To Program does
    (OracleAddTo.java), then dump it with its label history, a run a pair."""
    for j in jobs:
        d = j["golden"]
        phase = "analyzed" if j["add"].get("analyzers") else "import"
        if (d / f"{phase}.jsonl.gz").is_file() and (d / "addto.json").is_file():
            continue
        out = j["golden_root"]
        project = work / "ghidra"
        shutil.rmtree(project, ignore_errors=True)
        project.mkdir(parents=True)
        add = j["add"]
        addto = ["OracleAddTo.java", f"file={add['file']}", f"out={out}"]
        addto += [f"loader={add['loader']}"] if add.get("loader") else []
        addto += [f"arg={a}" for a in add.get("args", [])] + [f"option={o}" for o in add.get("options", [])]
        cmd = [str(install / "support" / "analyzeHeadless"), str(project), "snapshots", "-import", str(j["file"]), "-overwrite",
               "-scriptPath", str(ORACLE_JAVA)]
        if add.get("analyzers"):
            # Analyzed first, with only these analyzers (OracleAnalyzers), then added to and dumped.
            on = work / "addto-analyzers.txt"
            on.write_text("\n".join(add["analyzers"]) + "\n")
            cmd += ["-preScript", "OracleAnalyzers.java", f"on={on}", "-postScript", *addto,
                    "-postScript", "OracleDump.java", "phase=analyzed", f"out={out}", "labelhist=1"]
        else:
            cmd += ["-noanalysis", "-preScript", *addto, "-preScript", "OracleDump.java", "phase=import", f"out={out}", "labelhist=1"]
        cmd += ["-log", str(work / "ghidra.log")] + headless_flags(j["hints"], j["args"])
        run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        shutil.rmtree(project, ignore_errors=True)
        if run.returncode != 0 or not (d / f"{phase}.jsonl.gz").is_file() or not (d / "addto.json").is_file():
            raise SystemExit(f"Ghidra didn't add {add['file']} to {j['file']}:\n{run.stdout[-3000:]}")


def spec_records(r: dict) -> list[dict]:
    """A file's loaders and their specs, in order, as records."""
    return [{"t": "spec", "loader": l["name"], **s} for l in r.get("loaders", []) for s in l["specs"]]


def ghidra_per_file(install: pathlib.Path, files: list[pathlib.Path], work: pathlib.Path, what: str, script: str, key=sha256) -> pathlib.Path:
    """Has an oracle script that reads files itself (OracleLoadSpecs.java, OracleFs.java) write its
    record of each file not done yet, and keeps them by `key` (the file's sha256) under
    <work>/golden/<what>."""
    kept = work / "golden" / what
    kept.mkdir(parents=True, exist_ok=True)
    todo = [f for f in files if not (kept / f"{key(f)}.json").is_file()]
    if not todo:
        return kept
    project = work / "ghidra"
    shutil.rmtree(project, ignore_errors=True)
    project.mkdir(parents=True)
    listed = work / f"{what}-files.txt"
    listed.write_text("".join(f"{f}\n" for f in todo))
    out = work / f"{what}-out"
    shutil.rmtree(out, ignore_errors=True)
    # The script runs in an import of a file of its own, as raw bytes in a language headless
    # needs to be given; it reads every file listed itself.
    host = work / "specs-host.bin"
    host.write_bytes(bytes(16))
    cmd = [str(install / "support" / "analyzeHeadless"), str(project), what, "-import", str(host), "-noanalysis", "-loader", "BinaryLoader",
           "-processor", "x86:LE:32:default", "-scriptPath", str(ORACLE_JAVA), "-preScript", script, f"files={listed}", f"out={out}", "-log", str(work / "ghidra.log")]
    run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    shutil.rmtree(project, ignore_errors=True)
    if run.returncode != 0 or not (out / f"{what}.jsonl").is_file():
        raise SystemExit(f"Ghidra didn't write {what}:\n{run.stdout[-3000:]}")
    for line in (out / f"{what}.jsonl").read_text().splitlines():
        r = json.loads(line)
        (kept / f"{key(pathlib.Path(r['file']))}.json").write_text(json.dumps(r) + "\n")
    missing = [f for f in todo if not (kept / f"{key(f)}.json").is_file()]
    if missing:
        raise SystemExit(f"Ghidra wrote no {what} record for {', '.join(map(str, missing))}:\n{run.stdout[-3000:]}")
    return kept


def fs_records(r: dict | None) -> list[dict]:
    """What a file system found in a file, as records, its FSRLs without their MD5s; a record of
    its own for a file with none (which never compares equal)."""
    if r is None:
        return [{"t": "fs", "missing": True}]
    out = [{"t": "fs", "type": r.get("type"), "error": r.get("error")}]
    for e in r.get("entries", []):
        out.append({"t": "fs", **e, "fsrl": re.sub(r"\?MD5=[0-9a-f]+", "", e["fsrl"])})
    return out


def check_fs(cli: pathlib.Path, install: pathlib.Path, files: list[pathlib.Path], work: pathlib.Path, examples: int) -> int:
    """--fs: what the file systems that open each file find in it, Ghidra's (OracleFs.java)
    against `geryon-cli fs --json`, every file with its size and SHA-256, in listing order."""
    # A split cache's listing depends on its siblings and its place, as well as its own bytes.
    kept = ghidra_per_file(install, files, work, "fs", "OracleFs.java", key=contents_key)
    proc = subprocess.run([str(cli), "fs", *map(str, files), "--json"], capture_output=True, text=True)
    mine = {json.loads(l)["file"]: json.loads(l) for l in proc.stdout.splitlines() if l.startswith("{")}
    if proc.returncode != 0:
        print(f"  geryon-cli fs exited {proc.returncode}: {proc.stderr[-500:]}")
    equal = 0
    shown = 0
    for f in files:
        theirs = fs_records(json.loads((kept / f"{contents_key(f)}.json").read_text()))
        ours = fs_records(mine.get(str(f)))
        if theirs == ours:
            equal += 1
            continue
        if shown < examples:
            shown += 1
            ct = collections.Counter(json.dumps(r, sort_keys=True) for r in theirs)
            co = collections.Counter(json.dumps(r, sort_keys=True) for r in ours)
            print(f"  {f}:\n    missing {next(iter(ct - co), '(order)')}\n    extra   {next(iter(co - ct), '(order)')}")
    print(f"\nfile systems equal for {equal} of {len(files)} files")
    return 0 if equal == len(files) and proc.returncode == 0 else 1


def check_specs(cli: pathlib.Path, install: pathlib.Path, files: list[pathlib.Path], work: pathlib.Path, examples: int) -> int:
    """--specs: the loaders and load specs each file gets, Ghidra's (OracleLoadSpecs.java,
    kept by sha256 under <work>/golden/specs) against `geryon-cli import --list-specs --json`."""
    kept = ghidra_per_file(install, files, work, "specs", "OracleLoadSpecs.java")
    proc = subprocess.run([str(cli), "import", str(work / "unused.gpr"), *map(str, files), "--list-specs", "--json"], capture_output=True, text=True)
    mine = {json.loads(l)["file"]: json.loads(l) for l in proc.stdout.splitlines() if l.startswith("{")}
    equal = 0
    shown = 0
    for f in files:
        theirs = spec_records(json.loads((kept / f"{sha256(f)}.json").read_text()))
        ours = spec_records(mine.get(str(f), {}))
        if theirs == ours:
            equal += 1
            continue
        if shown < examples:
            shown += 1
            ct = collections.Counter(json.dumps(r, sort_keys=True) for r in theirs)
            co = collections.Counter(json.dumps(r, sort_keys=True) for r in ours)
            print(f"  {f}:\n    missing {next(iter(ct - co), '(order)')}\n    extra   {next(iter(co - ct), '(order)')}")
    print(f"\nload specs equal for {equal} of {len(files)} files")
    return 0 if equal == len(files) else 1


def addto_records(r: dict) -> list[dict]:
    """What an Add To Program came to, as records: the loaders offered, the one used, whether it
    loaded and, if not, why."""
    out = [{"t": "addto", "offered": r.get("offered", [])}]
    if r.get("loader"):
        out.append({"t": "addto", "loader": r["loader"]})
    out.append({"t": "addto", "outcome": "loaded" if r.get("ok") else "failed"})
    if not r.get("ok") and r.get("message") is not None:
        out.append({"t": "addto", "message": r["message"]})
    return out


def add_one(cli: pathlib.Path, work: pathlib.Path, job: dict, kinds: list[str] | None, examples: int) -> dict:
    """Imports a pair's base natively, loads the added file into it with `import --into`, dumps it
    and compares it, its Add To Program outcome and its log with Ghidra's."""
    project = work / f"p{threading.get_ident()}"
    shutil.rmtree(project, ignore_errors=True)
    project.mkdir(parents=True)
    gpr = project / "imports.gpr"
    result = {"id": job["id"], "kinds": {}, "errors": [], "exit": 0, "stderr": "", "truncated": False}
    cmd = [str(cli), "import", str(gpr), str(job["file"]), "--overwrite", "--name", job["name"], "--create"]
    if job["hints"].get("loader"):
        cmd += ["--loader", job["hints"]["loader"]]
    if job["hints"].get("processor"):
        cmd += ["--language", job["hints"]["processor"]]
    for a in job["args"]:
        cmd += ["--arg", a]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        result.update(exit=proc.returncode, stderr=proc.stderr.strip()[-300:])
        return result
    add = job["add"]
    phase = "analyzed" if add.get("analyzers") else "import"
    if add.get("analyzers"):
        proc = subprocess.run([str(cli), "analyze", str(gpr), "/" + job["name"], "--only", ",".join(add["analyzers"]), "--save"],
                              capture_output=True, text=True)
        if proc.returncode != 0:
            result.update(exit=proc.returncode, stderr="analyze: " + proc.stderr.strip()[-300:])
            return result
    mine_log = project / "addto.jsonl"
    cmd = [str(cli), "import", str(gpr), str(add["file"]), "--into", "/" + job["name"], "--log", str(mine_log)]
    cmd += ["--loader", add["loader"]] if add.get("loader") else []
    for a in add.get("args", []):
        cmd += ["--arg", a]
    for o in add.get("options", []):
        cmd += ["--option", o]
    subprocess.run(cmd, capture_output=True, text=True)  # a failed load is an outcome, compared below
    mine_add = json.loads(mine_log.read_text().splitlines()[0]) if mine_log.is_file() and mine_log.read_text().strip() else {}
    dumped = project / f"{threading.get_ident()}.jsonl"
    proc = subprocess.run([str(cli), "dump", str(gpr), "/" + job["name"], "-o", str(dumped), "--phase", phase, "--label-history"],
                          capture_output=True, text=True)
    result.update(exit=proc.returncode, stderr=proc.stderr.strip()[-300:])
    mine, cut = compare.load_dump(dumped)
    dumped.unlink(missing_ok=True)
    result["truncated"] = cut
    result["errors"] = [r for r in mine if r["t"] == "error"]
    # On an analyzed base: Ghidra's in-session snapshot has no p-code (OraclePcode reads it on a
    # reopen), and the stack variables' history keys follow the order analysis made them in.
    drop = (lambda r: r["t"] == "pcode" or (r["t"] == "labelhist" and r["a"].startswith("VARIABLE:"))) if phase == "analyzed" else None
    compare.compare_records(result, mine, job["golden"], phase, kinds, examples, drop=drop)
    theirs = json.loads((job["golden"] / "addto.json").read_text())
    theirs_outcome = {**theirs, "ok": theirs.get("outcome") == "loaded"}
    # The native error leads with the file's name where Java's IOException doesn't.
    message = mine_add.get("error")
    if message is not None and message.startswith(pathlib.Path(add["file"]).name + ": "):
        message = message[len(pathlib.Path(add["file"]).name) + 2:]
    mine_outcome = {"offered": mine_add.get("offered", []), "loader": mine_add.get("loader") or theirs.get("loader"),
                    "ok": bool(mine_add.get("ok")), "message": message}
    if not kinds or "addto" in kinds:
        compare_kind(result, "addto", addto_records(mine_outcome), addto_records(theirs_outcome))
    if not kinds or "log" in kinds:
        # Pairs whose added files are the same bytes share a snapshot, so Ghidra's log names the
        # file it was taken with.
        theirs_log = theirs.get("log", "")
        if theirs.get("file"):
            theirs_log = theirs_log.replace(theirs["file"], str(add["file"]))
        compare_kind(result, "log", log_records(mine_add.get("text", "")), log_records(theirs_log))
    return result


def shared_project(cli: pathlib.Path, work: pathlib.Path, key: str, members: list[dict]) -> pathlib.Path:
    """A project holding a whole batch, each in its variant's folder, for programs whose snapshot
    Ghidra took with the rest of their batch already in the project."""
    base = work / f"shared-{key}"
    shutil.rmtree(base, ignore_errors=True)
    base.mkdir(parents=True)
    for i, b in enumerate(members):
        cmd = [str(cli), "import", str(base / "imports.gpr"), str(b["file"]), "--overwrite", "--name", b["name"],
               "--folder", "/" + b["variant"]] + (["--create"] if i == 0 else [])
        run = subprocess.run(cmd, capture_output=True, text=True)
        if run.returncode != 0:
            raise SystemExit(f"couldn't import {b['id']} into the shared project: {run.stderr.strip()[-300:]}")
    return base


def import_one(cli: pathlib.Path, work: pathlib.Path, job: dict, kinds: list[str] | None, examples: int) -> dict:
    """Imports one binary natively into a project of this thread's, dumps it and compares it."""
    project = work / f"p{threading.get_ident()}"
    shutil.rmtree(project, ignore_errors=True)
    if job.get("shared"):
        shutil.copytree(job["shared"], project)
    project.mkdir(parents=True, exist_ok=True)
    gpr = project / "imports.gpr"
    result = {"id": job["id"], "kinds": {}, "errors": [], "exit": 0, "stderr": "", "truncated": False}
    cmd = [str(cli), "import", str(gpr), str(job["file"]), "--overwrite", "--name", job["name"]]
    cmd += ["--folder", job["folder"]] if job.get("shared") else ["--create"]
    if job["hints"].get("loader"):
        cmd += ["--loader", job["hints"]["loader"]]
    if job["hints"].get("processor"):
        cmd += ["--language", job["hints"]["processor"]]
    for a in job["args"]:
        cmd += ["--arg", a]
    if job["hints"].get("embedded"):
        cmd += ["--arg", f"-loader-embeddedExecutables={job['hints']['embedded']}"]
    mine_log = project / "log.jsonl"
    cmd += ["--log", str(mine_log)]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        result["exit"] = proc.returncode
        result["stderr"] = proc.stderr.strip()[-300:]
        return result
    dumped = project / f"{threading.get_ident()}.jsonl"
    where = (job["folder"] + "/" if job.get("shared") else "/") + job["name"]
    proc = subprocess.run([str(cli), "dump", str(gpr), where, "-o", str(dumped), "--phase", "import"],
                          capture_output=True, text=True)
    result["exit"] = proc.returncode
    result["stderr"] = proc.stderr.strip()[-300:]
    mine, cut = compare.load_dump(dumped)
    dumped.unlink(missing_ok=True)
    result["truncated"] = cut
    result["errors"] = [r for r in mine if r["t"] == "error"]
    compare.compare_records(result, mine, job["golden"], "import", kinds, examples)
    if job.get("corpus_logs") is not None:
        theirs = job["corpus_logs"].text(job["golden"].name, job["file"], where)
        if theirs is not None and (not kinds or "log" in kinds):
            mine_text = ""
            for line in mine_log.read_text().splitlines() if mine_log.is_file() else []:
                mine_text = json.loads(line)["text"]
            compare_kind(result, "log", log_records(mine_text), log_records(theirs))
    else:
        compare_log(result, kinds, mine_log, job["golden"], str(job["file"]))
    return result


def native_import_cmd(cli: pathlib.Path, gpr: pathlib.Path, job: dict, folder: str, create: bool) -> list[str]:
    """geryon-cli import as the corpus run makes each job's import, into `folder` of `gpr`."""
    cmd = [str(cli), "import", str(gpr), str(job["file"]), "--overwrite", "--folder", folder]
    if job["hints"].get("layout"):
        if job["hints"].get("recursive"):
            cmd.append("--recursive")
            if job["hints"].get("depth") is not None:
                cmd += ["--depth", str(job["hints"]["depth"])]
        if job["hints"].get("search_paths") is not None:
            cmd += ["--library-search-paths", job["hints"]["search_paths"]]
    else:
        cmd += ["--name", job["name"]]
    if create:
        cmd.append("--create")
    if job["hints"].get("loader"):
        cmd += ["--loader", job["hints"]["loader"]]
    if job["hints"].get("processor"):
        cmd += ["--language", job["hints"]["processor"]]
    for a in job["args"]:
        cmd += ["--arg", a]
    if job["hints"].get("embedded"):
        cmd += ["--arg", f"-loader-embeddedExecutables={job['hints']['embedded']}"]
    return cmd


def ghidra_log_problems(log: pathlib.Path) -> dict[str, list[str]]:
    """The WARN and ERROR lines of a -process run's log, by the project path being processed."""
    out: dict[str, list[str]] = collections.defaultdict(list)
    current = ""
    for line in log.read_text(errors="replace").splitlines() if log.is_file() else []:
        if "project file: " in line and "REPORT: Processing " in line:  # "Processing read-only project file: /0/x"
            current = line.split("project file: ", 1)[1].strip()
            continue
        parts = line.split(None, 3)
        if len(parts) >= 3 and parts[2] in ("WARN", "ERROR"):
            out[current].append(line[line.index(parts[2]):].strip())
    return out


def reopen_all(cli: pathlib.Path, work: pathlib.Path, jobs: list[dict], install: pathlib.Path, kinds: list[str] | None,
               examples: int, batch: int) -> list[dict]:
    """Imports the jobs natively, a batch to a project, and has Ghidra reopen each project
    read-only; what it dumps of each program is compared with its snapshot."""
    results: list[dict] = []
    headless = str(install / "support" / "analyzeHeadless")
    for start in range(0, len(jobs), batch):
        chunk = jobs[start:start + batch]
        base = work / "reopen"
        shutil.rmtree(base, ignore_errors=True)
        base.mkdir(parents=True)
        gpr = base / "imports.gpr"
        made: dict[str, str] = {}  # job id -> its folder, for the plain ones
        imported: dict[str, dict] = {}
        shared_done: set[str] = set()
        first = True
        for i, j in enumerate(chunk):
            result = {"id": j["id"], "kinds": {}, "errors": [], "exit": 0, "stderr": "", "truncated": False}
            if j.get("shared"):
                # The shared group's programs, together in its variant's folder.
                key = j["shared"].name
                folder = f"/{key}{j['folder']}"
                if key not in shared_done:
                    shared_done.add(key)
                    members = [m for m in jobs if m.get("shared") == j["shared"]]
                    # Twice, as the group's snapshots came from a second run over a project that
                    # held the first's: each then finds the libraries the others are.
                    for m in members + members:
                        run = subprocess.run(native_import_cmd(cli, gpr, m, f"/{key}{m['folder']}", first), capture_output=True, text=True)
                        first = False
                        if run.returncode != 0:
                            result.update(exit=run.returncode, stderr=run.stderr.strip()[-300:])
            else:
                folder = f"/{i}"
                run = subprocess.run(native_import_cmd(cli, gpr, j, folder, first), capture_output=True, text=True)
                first = False
                # A container's member no loader takes fails it as Ghidra's does: its snapshots say
                # what's right, as in import_recursive.
                if run.returncode != 0 and not j["hints"].get("layout"):
                    result.update(exit=run.returncode, stderr=run.stderr.strip()[-300:])
            made[j["id"]] = folder
            imported[j["id"]] = result
        out = base / "dumps"
        log = base / "ghidra.log"
        # An XML import's Executable SHA256 is the exported program's: its dump goes by the sha of
        # its own file, as make-golden's names= has it, not over that program's.
        names = base / "imports.names"
        names.write_text("".join(f"{j['name']}\t{sha256(j['file'])}\n" for j in chunk if j.get("format") == "xml"))
        run = subprocess.run([headless, str(base), "imports", "-process", "-recursive", "-readOnly", "-noanalysis", "-scriptPath",
                              str(ORACLE_JAVA), "-preScript", "OracleDump.java", "phase=import", f"out={out}", f"names={names}", "-log", str(log)],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        problems = ghidra_log_problems(log)
        claimed: set[str] = set()
        none_found = "No program files found within specified project folder" in run.stdout
        for j in chunk:
            result = imported[j["id"]]
            # Nothing to reopen, where Ghidra's own import saved no program either (one that failed
            # at its save): its layout lists none.
            ghidra_saved_none = bool(j["hints"].get("layout")) and j.get("layout") is not None and not any(
                json.loads(r).get("kind") == "item" and json.loads(r).get("content_type") == "Program" for r in j["layout"].read_text().splitlines())
            if result["exit"] == 0 and run.returncode != 0 and not (none_found and ghidra_saved_none):
                result.update(exit=run.returncode, stderr=f"Ghidra's reopen exited {run.returncode}: {run.stdout.strip()[-300:]}")
            if result["exit"] == 0:
                folder = made[j["id"]]
                if j["hints"].get("layout"):
                    shas = []  # its members, each with the snapshot Ghidra took of it
                    for d in sorted(out.iterdir()) if out.is_dir() else []:
                        if d.name not in claimed and (j["golden_root"] / d.name / "import.jsonl.gz").is_file():
                            shas.append(d.name)
                else:
                    shas = [sha256(j["file"])]
                for sha in shas:
                    claimed.add(sha)
                    dump = out / sha / "import.jsonl.gz"
                    if not dump.is_file():
                        result.update(exit=1, stderr=f"Ghidra didn't reopen {sha[:12]}")
                        continue
                    mine = compare.load(dump, compare.gzip.open)
                    golden = j["golden_root"] / sha if j["hints"].get("layout") else j["golden"]
                    # Opened to be processed, a program has the analyzers' options registered,
                    # which the snapshot, taken as it was imported, doesn't: not the import's.
                    snapshot = {(r["list"], r["name"]) for r in compare.load(golden / "import.jsonl.gz", compare.gzip.open) if r["t"] == "option"}
                    mine = [r for r in mine if not (r["t"] == "option" and r["list"] == "Analyzers" and (r["list"], r["name"]) not in snapshot)]
                    compare.compare_records(result, mine, golden, "import", kinds, examples)
                said = [p for path, lines in problems.items() if path == folder or path.startswith(folder + "/") for p in lines]
                if said:
                    result["errors"] = said
            results.append(result)
        print(f"  reopened {start + len(chunk)} of {len(jobs)}", flush=True)
    return results


def import_recursive(cli: pathlib.Path, work: pathlib.Path, job: dict, kinds: list[str] | None, examples: int) -> list[dict]:
    """Imports one file natively with --recursive, compares the project's layout with Ghidra's,
    and each program with the snapshot of Ghidra's from the same bytes."""
    project = work / f"p{threading.get_ident()}"
    shutil.rmtree(project, ignore_errors=True)
    project.mkdir(parents=True)
    gpr = project / "imports.gpr"
    cmd = [str(cli), "import", str(gpr), str(job["file"]), "--overwrite", "--create"]
    if job["hints"].get("recursive"):
        cmd.append("--recursive")
        if job["hints"].get("depth") is not None:
            cmd += ["--depth", str(job["hints"]["depth"])]
    if job["hints"].get("search_paths") is not None:
        cmd += ["--library-search-paths", job["hints"]["search_paths"]]
    if job["hints"].get("loader"):
        cmd += ["--loader", job["hints"]["loader"]]
    if job["hints"].get("processor"):
        cmd += ["--language", job["hints"]["processor"]]
    for a in job["args"]:
        cmd += ["--arg", a]
    if job["hints"].get("embedded"):
        cmd += ["--arg", f"-loader-embeddedExecutables={job['hints']['embedded']}"]
    mine_log = project / "log.jsonl"
    cmd += ["--log", str(mine_log)]
    # A file Ghidra can't import either fails here too: the layout says whether that's right.
    subprocess.run(cmd, capture_output=True, text=True)
    if job["hints"].get("load_libraries"):
        # Load Libraries for the program the import made (the first program in its listing).
        first = subprocess.run([str(cli), "project", "ls", "--dump", str(gpr)], capture_output=True, text=True)
        made = [r["path"] for r in map(json.loads, layout_records(first.stdout)) if r["kind"] == "item" and r["content_type"] == "Program"]
        if made:
            more = [str(cli), "import", str(gpr), "--libraries-for", made[0]]
            if job["hints"].get("search_paths") is not None:
                more += ["--library-search-paths", job["hints"]["search_paths"]]
            if job["hints"].get("library_depth"):
                more += ["--option", f"Recursive Library Load Depth={job['hints']['library_depth']}"]
            subprocess.run(more, capture_output=True, text=True)
    listing = subprocess.run([str(cli), "project", "ls", "--dump", str(gpr)], capture_output=True, text=True)
    layout = {"id": job["id"], "kinds": {}, "errors": [], "exit": listing.returncode, "stderr": listing.stderr.strip()[-300:], "truncated": False}
    if listing.returncode != 0:
        return [layout]
    mine = layout_records(listing.stdout)
    theirs = job["layout"].read_text().splitlines()
    missing, extra = sorted(set(theirs) - set(mine)), sorted(set(mine) - set(theirs))
    layout["kinds"]["layout"] = {"golden": len(theirs), "equal": not missing and not extra, "allowed": 0, "missing": len(missing),
                                 "extra": len(extra), "example_missing": missing[0] if missing else None,
                                 "example_extra": extra[0] if extra else None}
    # Every import's log, by what it imported.
    logs_file = job["layout"].parent / "logs.json"
    if (not kinds or "log" in kinds) and logs_file.is_file():
        theirs_logs = json.loads(logs_file.read_text())
        mine_logs: dict[str, str] = {}
        if mine_log.is_file():
            for line in mine_log.read_text().splitlines():
                r = json.loads(line)
                source = r["source"] if r["source"].startswith("file://") else "file://" + r["source"]
                # By the FSRL decoded, as Ghidra's are keyed (headless_logs).
                mine_logs[urllib.parse.unquote(source)] = r["text"]
        as_records = lambda logs: [{**rec, "source": s} for s in sorted(logs) for rec in log_records(logs[s])]  # noqa: E731
        compare_kind(layout, "log", as_records(mine_logs), as_records(theirs_logs))
    results = [layout]
    for r in map(json.loads, mine):
        if r["kind"] != "item" or r["content_type"] != "Program":
            continue
        result = {"id": f"{job['id']}:{r['path']}", "kinds": {}, "errors": [], "exit": 0, "stderr": "", "truncated": False}
        dumped = project / f"{threading.get_ident()}.jsonl"
        proc = subprocess.run([str(cli), "dump", str(gpr), r["path"], "-o", str(dumped), "--phase", "import"], capture_output=True, text=True)
        result["exit"], result["stderr"] = proc.returncode, proc.stderr.strip()[-300:]
        records, cut = compare.load_dump(dumped)
        dumped.unlink(missing_ok=True)
        result["truncated"] = cut
        result["errors"] = [x for x in records if x["t"] == "error"]
        sha = next((x["sha256"] for x in records if x["t"] == "program"), None)
        golden = job["golden_root"] / str(sha)
        if not (golden / "import.jsonl.gz").is_file():
            result["exit"], result["stderr"] = 1, f"no snapshot of Ghidra's for {r['path']} ({sha})"
        else:
            compare.compare_records(result, records, golden, "import", kinds, examples)
        results.append(result)
    shutil.rmtree(project, ignore_errors=True)
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--cli")
    ap.add_argument("--ghidra")
    ap.add_argument("--only", help="glob over corpus ids")
    ap.add_argument("--file", action="append", default=[], help="a file outside the corpus")
    ap.add_argument("--loader", help="with --file: Ghidra's -loader")
    ap.add_argument("--processor", help="with --file: Ghidra's -processor")
    ap.add_argument("--arg", action="append", default=[], help="with --file: a loader argument, -loader-baseAddr=0x1000")
    ap.add_argument("--recursive", action="store_true", help="with --file: import as -recursive does, what's in archives too")
    ap.add_argument("--depth", type=int, help="with --recursive: how many containers deep")
    ap.add_argument("--layout", action="store_true", help="with --file: compare every program the import makes, and the project's layout")
    ap.add_argument("--library-search-paths", help="with --file: -librarySearchPaths, \"path;path\"")
    ap.add_argument("--embedded", help="with --file: a minidump's modules to mark up as their PEs, names joined by '|' (Ghidra's "
                    "Analyze Embedded Executables, run headless by OracleDumpModules.java)")
    ap.add_argument("--load-libraries", action="store_true", help="with --layout: import without libraries, then Load Libraries")
    ap.add_argument("--library-depth", type=int, help="with --load-libraries: the Recursive Library Load Depth")
    ap.add_argument("--add", action="append", default=[], help="with --file: Add To Program, this file loaded into each --file")
    ap.add_argument("--add-loader", help="with --add: the loader, by Ghidra's name; the first offered if none")
    ap.add_argument("--add-arg", action="append", default=[], help="with --add: a loader argument, -loader-baseAddr=0x1000")
    ap.add_argument("--add-option", action="append", default=[], help="with --add: a loader option by name, \"Base Address=ram:0x100\"")
    ap.add_argument("--analyzers", help="with --add, and for the corpus's analyzed pairs: a file of analyzers, one to a line, "
                                         "the base analyzed with only those before the add")
    ap.add_argument("--specs", action="store_true", help="compare the loaders and load specs each file gets, not its import")
    ap.add_argument("--fs", action="store_true", help="compare what the file systems that open each file find in it, not its import")
    ap.add_argument("--kind", action="append", help="compare only these kinds (default: all)")
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--examples", type=int, default=3)
    ap.add_argument("--report")
    ap.add_argument("--reopen", action="store_true", help="have Ghidra reopen the native imports read-only")
    ap.add_argument("--batch", type=int, default=200, help="with --reopen: programs to a project")
    args = ap.parse_args()

    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli).resolve() if args.cli else default_cli()
    work = corpus / "work" / "import-check"
    work.mkdir(parents=True, exist_ok=True)
    jobs = []
    if args.specs or args.fs:
        manifest = json.loads((corpus / "manifest.json").read_text())["binaries"]
        # A split dyld cache's other files (its extra files) are listed too: each is refused.
        files = [pathlib.Path(f).resolve() for f in args.file] or [corpus / "bin" / p for b in manifest
                                                                      if args.only and fnmatch.fnmatch(b["id"], args.only)
                                                                      for p in [b["path"], *b.get("extra_files", [])]]
        if not files:
            raise SystemExit("nothing to check: give --file or an --only that matches corpus entries")
        return (check_fs if args.fs else check_specs)(cli, ghidra_install(args.ghidra), files, work, args.examples)
    if args.file:
        files = [pathlib.Path(f).resolve() for f in args.file]
        hints = {"loader": args.loader, "processor": args.processor}
        if args.recursive:
            hints.update({"recursive": True, "depth": args.depth})
        if args.recursive or args.layout:
            hints["layout"] = True
        if args.library_search_paths is not None:
            hints["search_paths"] = args.library_search_paths
        if args.load_libraries:
            hints.update({"layout": True, "load_libraries": True, "library_depth": args.library_depth})
        if args.embedded:
            hints["embedded"] = args.embedded
        golden = snapshot_dir(work / "golden", hints, args.arg)
        if args.add:
            for f in files:
                for a in args.add:
                    add = {"file": pathlib.Path(a).resolve(), "loader": args.add_loader, "args": args.add_arg, "options": args.add_option,
                           "analyzers": [n.strip() for n in pathlib.Path(args.analyzers).read_text().splitlines() if n.strip()] if args.analyzers else []}
                    out = addto_dir(work / "golden", hints, args.arg, add)
                    jobs.append({"id": f"{f}+{add['file'].name}", "file": f, "name": f.name, "hints": hints, "args": args.arg,
                                 "add": add, "golden": out / sha256(f), "golden_root": out})
            ghidra_addto_snapshots(ghidra_install(args.ghidra), jobs, work)
        elif hints.get("layout"):
            ghidra_recursive_snapshots(ghidra_install(args.ghidra), cli, files, hints, args.arg, golden, work)
        else:
            ghidra_snapshots(ghidra_install(args.ghidra), files, hints, args.arg, golden, work)
        for f in files if not args.add else []:
            jobs.append({"id": str(f), "file": f, "name": f.name, "hints": hints, "args": args.arg,
                         "golden": golden / sha256(f), "golden_root": import_programs(golden, f), "layout": golden / sha256(f) / "layout.jsonl"})
    else:
        golden_root = sorted((corpus / "golden").glob("ghidra-*"))[-1]
        corpus_logs = CorpusLogs(corpus, golden_root)
        manifest = json.loads((corpus / "manifest.json").read_text())["binaries"]
        by_id = {b["id"]: b for b in manifest}
        shared: dict[str, pathlib.Path] = {}
        addto_jobs: list[dict] = []
        for b in manifest:
            if args.only and not fnmatch.fnmatch(b["id"], args.only):
                continue
            if (b.get("import_hints") or {}).get("add_to"):
                # A file Add To Program loads into another corpus program: the pair is
                # snapshotted here, as --file --add does, beside make-golden's.
                base = by_id.get(b["import_hints"]["add_to"])
                if base is None:
                    continue
                base_hints = dict(base.get("import_hints") or {})
                base_args = [f"{k}={v}" for k, v in (base_hints.get("loader_args") or {}).items()]
                add = {"file": corpus / "bin" / b["path"], "loader": b["import_hints"].get("add_loader"), "args": [], "options": []}
                variants = [add]
                if b["import_hints"].get("analyzed") and args.analyzers:
                    # Analyzed bases: the same file added after the analyzers named.
                    analyzers = [n.strip() for n in pathlib.Path(args.analyzers).read_text().splitlines() if n.strip()]
                    variants.append({**add, "analyzers": analyzers})
                for v in variants:
                    out = addto_dir(golden_root, base_hints, base_args, v)
                    job = {"id": b["id"] + (" (analyzed)" if v.get("analyzers") else ""), "file": corpus / "bin" / base["path"], "name": base["name"],
                           "hints": base_hints, "args": base_args, "add": v, "golden": out / base["sha256"], "golden_root": out}
                    jobs.append(job)
                    addto_jobs.append(job)
                continue
            if b["group"] == "bench" and not args.only:
                continue
            hints = dict(b.get("import_hints") or {})
            loader_args = [f"{k}={v}" for k, v in (hints.get("loader_args") or {}).items()]
            if hints.get("search_paths") is not None:  # a corpus file's, "{bin}/..."
                hints["search_paths"] = hints["search_paths"].replace("{bin}", str(corpus / "bin"))
            if hints.get("recursive") or hints.get("search_paths") is not None:
                # An import that makes several programs (an archive's members): Ghidra's
                # recursive import is snapshotted here, as --file --recursive does, kept beside
                # make-golden's (its prune leaves these names alone), and compared with the layout.
                hints["layout"] = True
                gdir = snapshot_dir(golden_root / "recursive", hints, loader_args)
                f = corpus / "bin" / b["path"]
                ghidra_recursive_snapshots(ghidra_install(args.ghidra), cli, [f], hints, loader_args, gdir, work)
                jobs.append({"id": b["id"], "file": f, "name": b["name"], "hints": hints, "args": loader_args,
                             "golden": gdir / b["sha256"], "golden_root": import_programs(gdir, f), "layout": gdir / b["sha256"] / "layout.jsonl"})
                continue
            g = golden_root / b["sha256"]
            if not (g / "import.jsonl.gz").is_file():
                continue
            job = {"id": b["id"], "file": corpus / "bin" / b["path"], "name": b["name"], "hints": hints, "corpus_logs": corpus_logs,
                   "args": loader_args, "golden": g, "format": b["format"]}
            if b["group"] in SHARED_GROUPS:
                key = f"{b['group']}-{b['target']}"
                if key not in shared:
                    members = [{**m, "file": corpus / "bin" / m["path"]} for m in manifest
                               if m["group"] == b["group"] and m["target"] == b["target"]]
                    shared[key] = shared_project(cli, work, key, members)
                job.update({"shared": shared[key], "folder": "/" + b["variant"]})
            jobs.append(job)
        if addto_jobs:
            ghidra_addto_snapshots(ghidra_install(args.ghidra), addto_jobs, work)
    print(f"importing {len(jobs)} programs with {cli}")
    if args.reopen:
        # Add To Program's pairs have no reopen yet: the base's own import is reopened as a program.
        jobs = [j for j in jobs if not j.get("add")]
        for j in jobs:
            j.setdefault("golden_root", j["golden"].parent)
        results = reopen_all(cli, work, jobs, ghidra_install(args.ghidra), args.kind, args.examples, args.batch)
    else:
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            def run(j: dict) -> list[dict]:
                if j.get("add"):
                    return [add_one(cli, work, j, args.kind, args.examples)]
                if j["hints"].get("layout"):
                    return import_recursive(cli, work, j, args.kind, args.examples)
                return [import_one(cli, work, j, args.kind, args.examples)]
            results = [r for rs in pool.map(run, jobs) for r in rs]
    for p in [*work.glob("p*"), *work.glob("shared-*")]:
        shutil.rmtree(p, ignore_errors=True)

    per_kind = collections.defaultdict(lambda: {"binaries": 0, "equal": 0, "order_only": 0, "records": 0,
                                                "missing": 0, "extra": 0, "allowed": 0, "examples": []})
    failed = [r for r in results if r["exit"] != 0 or r["truncated"]]
    for r in results:
        for kind, k in r["kinds"].items():
            s = per_kind[kind]
            s["binaries"] += 1
            s["records"] += k["golden"]
            s["allowed"] += k["allowed"]
            if k["equal"]:
                s["equal"] += 1
            else:
                s["order_only"] += 1 if k.get("order_only") else 0
                s["missing"] += k.get("missing", 0)
                s["extra"] += k.get("extra", 0)
                if len(s["examples"]) < args.examples:
                    s["examples"].append({"id": r["id"], "missing": k.get("example_missing"), "extra": k.get("example_extra")})
    print(f"\n{'kind':12} {'binaries equal':>16} {'golden records':>15} {'missing':>8} {'extra':>8} {'allowed':>8}")
    for kind in sorted(per_kind):
        s = per_kind[kind]
        print(f"{kind:12} {s['equal']:>7}/{s['binaries']:<8} {s['records']:>15} {s['missing']:>8} {s['extra']:>8} "
              f"{s['allowed']:>8}" + ("  (some differ only in order)" if s["order_only"] else ""))
    for kind in sorted(per_kind):
        for ex in per_kind[kind]["examples"]:
            print(f"\n  {kind} in {ex['id']}:\n    missing {(ex['missing'] or '')[:300]}\n    extra   {(ex['extra'] or '')[:300]}")
    if failed:
        print(f"\n{len(failed)} programs failed to import or dump, e.g. {failed[0]['id']}: {failed[0]['stderr']}")
        for r in failed[1:20]:
            print(f"  also {r['id']}: {r['stderr'][:160]}")
    with_errors = [r for r in results if r["errors"]]
    if with_errors:
        what = "programs drew warnings or errors from Ghidra's reopen" if args.reopen else "dumps have error records"
        print(f"{len(with_errors)} {what}, e.g. {with_errors[0]['id']}: {with_errors[0]['errors'][0]}")
    print(f"\n{len(results) - len(failed)} of {len(results)} programs imported and dumped")
    if args.report:
        pathlib.Path(args.report).write_text(json.dumps({"kinds": per_kind, "results": results}, indent=1) + "\n")
    ok = not failed and not with_errors and all(s["equal"] == s["binaries"] for s in per_kind.values())
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
