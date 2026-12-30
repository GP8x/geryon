#!/usr/bin/env python3
"""Generates Ghidra golden data for the parity-test corpus.

Usage:
  make-golden.py [--corpus-dir DIR] [--ghidra DIR] [--jobs N] [--batch N] [--heap SIZE]
                 [--only GLOB] [--no-decompile] [--retry-failed] [--force] [--prune] [--report]
                 [--reopen]

For every binary in <corpus>/manifest.json marked for the oracle, runs headless Ghidra to
import it, dump the import-only snapshot, auto-analyze it, dump the analyzed program and
decompile every function (tools/oracle/java/). A second, read-only run then reopens the saved
programs and dumps them again: that "reopen" snapshot is what Ghidra shows for the file
itself, without what the analysis session still held in memory, so file readers are compared
with it. Results go to
  <corpus>/golden/ghidra-<version>-<rev>/<sha256>/{import,analyzed,decomp,reopen}.jsonl.gz
and the Ghidra projects are kept under <corpus>/projects/ghidra-<version>-<rev>/, because
they are the test inputs of the database, project and program readers.
<corpus>/golden/.../index.json maps each binary to its status, project and program path.

Work is keyed by (binary SHA-256, Ghidra version + revision, analysis key), so a rerun only
analyzes what is new or changed. The analysis key covers what shapes the saved programs (the
analysis command and the in-batch decompile script); the dump scripts that read the saved
programs back have a key of their own. --reopen redoes the reopen snapshot, the
p-code and the listing of entries whose dump key is stale, from the existing projects, without analyzing
anything again. Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import fnmatch
import gzip
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import threading
import time

REPO = pathlib.Path(__file__).resolve().parents[2]
ORACLE_JAVA = REPO / "tools" / "oracle" / "java"
INDEX_FORMAT = 2
# Bumped when the analysis command changes in a way that changes the saved programs.
ANALYSIS_VERSION = 1
ANALYSIS_SCRIPTS = ["OracleDecompile.java"]
DUMP_SCRIPTS = ["OracleDump.java", "OraclePcode.java", "OracleListing.java"]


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


def ghidra_install(arg: str | None) -> pathlib.Path:
    for cand in (arg, os.environ.get("GHIDRA_INSTALL_DIR")):
        if cand:
            return pathlib.Path(cand).expanduser().resolve()
    installs = sorted(pathlib.Path("/opt").glob("ghidra_*"), key=lambda p: [
        int(x) if x.isdigit() else x for x in p.name.replace("_", ".").split(".")])
    if not installs:
        raise SystemExit("no Ghidra install found; pass --ghidra or set GHIDRA_INSTALL_DIR")
    return installs[-1].resolve()


def read_props(install: pathlib.Path) -> dict[str, str]:
    props = {}
    for line in (install / "Ghidra" / "application.properties").read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()
    return props


def scripts_hash(names: list[str], extra: str = "") -> str:
    h = hashlib.sha256(extra.encode())
    for name in sorted(names):
        h.update(name.encode())
        h.update((ORACLE_JAVA / name).read_bytes())
    return h.hexdigest()


def analysis_hash() -> str:
    """What shapes the analyzed programs: the analysis command's version and in-batch scripts."""
    return scripts_hash(ANALYSIS_SCRIPTS, f"analysis-v{ANALYSIS_VERSION}")


def dump_hash() -> str:
    """What the reopen pass writes: the dump scripts."""
    return scripts_hash(DUMP_SCRIPTS)


class Index:
    """index.json: sha256 -> status entry. Thread-safe; saved after every batch."""

    def __init__(self, path: pathlib.Path):
        self.path = path
        self.lock = threading.Lock()
        self.data = {"format": INDEX_FORMAT, "binaries": {}}
        if path.is_file():
            self.data = json.loads(path.read_text())
        if self.data.get("format", 1) < 2:
            # Format 1 keyed every entry by one hash of all oracle scripts. The analyses
            # those entries hold stay valid (the analysis inputs haven't changed since);
            # their dumps are stale, so --reopen redoes them.
            for e in self.data["binaries"].values():
                old = e.pop("oracle", None)
                e.setdefault("analysis", analysis_hash())
                e.setdefault("dump", old)
            self.data["format"] = INDEX_FORMAT
            print("index.json: upgraded to format 2 (analyses kept, dumps marked stale)")

    def get(self, sha: str) -> dict | None:
        return self.data["binaries"].get(sha)

    def update(self, entries: dict[str, dict]) -> None:
        with self.lock:
            self.data["binaries"].update(entries)
            tmp = self.path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(self.data, indent=1, sort_keys=True) + "\n")
            tmp.replace(self.path)


def names_file(ctx, project: str) -> pathlib.Path:
    """The batch's "program name\tsha256" lines, beside its project (one per batch, whichever
    variant folder the project is)."""
    return ctx["projects"] / (project.split("/")[0] + ".names")


def reopen_project(name: str, args, ctx, listing: bool = True) -> int:
    """Reopens every program of one project read-only and dumps it (phase "reopen"), and its
    listing unless it's an import-only project (whose listing is every byte undefined)."""
    projects, golden, logs = ctx["projects"], ctx["golden"], ctx["logs"]
    cmd = [str(ctx["install"] / "support" / "analyzeHeadless"), str(projects), name,
           "-process", "-recursive", "-readOnly", "-noanalysis",
           "-scriptPath", str(ORACLE_JAVA),
           "-postScript", "OracleDump.java", "phase=reopen", f"out={golden}", f"names={names_file(ctx, name)}",
           "-postScript", "OraclePcode.java", f"out={golden}", f"names={names_file(ctx, name)}"]
    if listing:
        cmd += ["-postScript", "OracleListing.java", f"out={golden}", f"names={names_file(ctx, name)}"]
    cmd += ["-max-cpu", str(ctx["cpus_per_job"]), "-log", str(logs / f"{name}.reopen.log"),
           "-scriptlog", str(logs / f"{name}.reopen.script.log")]
    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM=args.heap)
    with open(logs / f"{name}.reopen.out", "w") as out:
        return subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT, env=env).returncode


REOPEN_OUTPUTS = ["reopen", "pcode", "listing"]


def reopen_outputs(analyze: bool) -> list[str]:
    """What a reopen writes: an import-only program (hinted noanalysis) has no listing."""
    return REOPEN_OUTPUTS if analyze else [p for p in REOPEN_OUTPUTS if p != "listing"]


def reopen_all(index: Index, args, ctx) -> int:
    """--reopen: redoes the reopen snapshot and p-code of entries that lack them or whose dump
    key is stale."""
    golden = ctx["golden"]
    dkey = dump_hash()
    todo: dict[str, list[str]] = {}
    for sha, e in sorted(index.data["binaries"].items()):
        if e["status"] != "ok" or (args.only and not any(fnmatch.fnmatch(i, args.only) for i in e["ids"])):
            continue
        outputs = reopen_outputs(sha not in ctx["noanalysis"])
        have = all((golden / sha / f"{p}.jsonl.gz").is_file() for p in outputs)
        if args.force or not have or e.get("dump") != dkey:
            for p in outputs:  # so a failed pass can't leave stale files looking current
                (golden / sha / f"{p}.jsonl.gz").unlink(missing_ok=True)
            todo.setdefault(pathlib.Path(e["project"]).stem, []).append(sha)
    print(f"reopening {sum(map(len, todo.values()))} programs in {len(todo)} projects, {args.jobs} at a time")
    start = time.monotonic()
    missing = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = {pool.submit(reopen_project, name, args, ctx, not all(sha in ctx["noanalysis"] for sha in todo[name])): name for name in todo}
        for i, fut in enumerate(concurrent.futures.as_completed(futures), 1):
            name = futures[fut]
            lost = [sha for sha in todo[name]
                    if not all((golden / sha / f"{p}.jsonl.gz").is_file() for p in reopen_outputs(sha not in ctx["noanalysis"]))]
            missing += len(lost)
            index.update({sha: dict(index.get(sha), dump=dkey) for sha in todo[name] if sha not in lost})
            print(f"  {name}: exit {fut.result()}, {len(todo[name]) - len(lost)}/{len(todo[name])} reopened "
                  f"[{i}/{len(todo)}, {round(time.monotonic() - start)}s]", flush=True)
    print(f"reopen: {missing} programs without a snapshot in {round(time.monotonic() - start)}s")
    return 1 if missing else 0


def run_batch(name: str, binaries: list[dict], args, ctx) -> dict[str, dict]:
    """Imports, dumps, analyzes and decompiles one batch in one headless Ghidra run."""
    corpus, golden, projects, logs = ctx["corpus"], ctx["golden"], ctx["projects"], ctx["logs"]
    staging = ctx["staging"] / name
    shutil.rmtree(staging, ignore_errors=True)
    # Symlinks give the project one folder per variant, with programs named as built.
    # Companion files (e.g. a PDB) are linked alongside, where Ghidra's analyzers look.
    links = []
    for b in binaries:
        link = staging / b["variant"] / b["name"]
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(corpus / "bin" / b["path"])
        links.append(link)
        for extra in b.get("extra_files", []):
            (link.parent / pathlib.Path(extra).name).symlink_to(corpus / "bin" / extra)

    # Each program's snapshot is named by its file's sha256, given by name: an XML import's
    # Executable SHA256 is the exported program's, not the file's.
    names = names_file(ctx, name)
    # Only those: a member of an archive can share a name with a file of the batch.
    names.write_text("".join(f"{b['name']}\t{b['sha256']}\n" for b in binaries if b["format"] == "xml"))
    hints = binaries[0].get("import_hints") or {}
    if any(b.get("extra_files") for b in binaries):
        # Import only the listed programs (a recursive import would load the PDB as a raw
        # binary). Such batches hold one variant, which becomes the project folder.
        project = f"{name}/{binaries[0]['variant']}"
        import_args = ["-import", *map(str, links)]
    else:
        project = name
        import_args = ["-import", str(staging), "-recursive"]
    # A program too big to analyze here (hinted noanalysis) is imported and reopened only.
    analyze = not hints.get("noanalysis")
    cmd = [str(ctx["install"] / "support" / "analyzeHeadless"), str(projects), project,
           *import_args, "-overwrite",
           "-scriptPath", str(ORACLE_JAVA),
           "-preScript", "OracleDump.java", "phase=import", f"out={golden}", f"names={names}"]
    if analyze:
        cmd += ["-postScript", "OracleDump.java", "phase=analyzed", f"out={golden}", f"names={names}"]
    else:
        cmd += ["-noanalysis"]
    # One whose decompile Ghidra can't finish here (hinted nodecompile) has no decompile snapshot.
    decompile = analyze and not args.no_decompile and not hints.get("nodecompile")
    if decompile:
        cmd += ["-postScript", "OracleDecompile.java", f"out={golden}", f"timeout={args.decompile_timeout}"]
    if loader := hints.get("loader"):
        cmd += ["-loader", loader]
    if processor := hints.get("processor"):
        cmd += ["-processor", processor]
    cmd += ["-max-cpu", str(ctx["cpus_per_job"]), "-log", str(logs / f"{name}.log"),
            "-scriptlog", str(logs / f"{name}.script.log")]

    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM=args.heap)
    start, began = time.monotonic(), time.time()
    with open(logs / f"{name}.out", "w") as out:
        rc = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT, env=env).returncode
    if rc == 0:
        rc = reopen_project(name, args, ctx, listing=analyze)
    seconds = round(time.monotonic() - start, 1)
    shutil.rmtree(staging, ignore_errors=True)

    wanted = ["import", *reopen_outputs(analyze)] + (["analyzed"] if analyze else []) + (["decomp"] if decompile else [])
    results = {}
    for b in binaries:
        out_dir = golden / b["sha256"]
        missing = [p for p in wanted if not (out_dir / f"{p}.jsonl.gz").is_file()]
        results[b["sha256"]] = {
            "status": "failed" if missing else "ok",
            "reason": f"no {', '.join(missing)} output (headless exit {rc}); see logs/{name}.log" if missing else "",
            "analysis": ctx["analysis"],
            "dump": ctx["dump"],
            "ids": sorted({b["id"], *b.get("dupes", [])}),
            "project": str((projects / f"{name}.gpr").relative_to(corpus)),
            "program": f"/{b['variant']}/{b['name']}",
            "batch": name,
            "batch_seconds": seconds,
        }
    # A snapshot named by a sha256 that isn't its file's (an XML import's, the exported program's,
    # where names= misses it) lands on that binary's and would pass for its own: the binary is
    # marked failed, for --retry-failed --only to redo.
    for meta in golden.glob("*/import.meta.json"):
        sha = meta.parent.name
        if sha in results or sha not in ctx["names"] or meta.stat().st_mtime < began:
            continue
        program = json.loads(meta.read_text()).get("program")
        if program in ctx["names"][sha]:
            continue
        print(f"  {name}: {program}'s snapshots were written over {', '.join(sorted(ctx['names'][sha]))}'s ({sha[:12]})", flush=True)
        if (e := ctx["index"].get(sha)) is not None:
            results[sha] = dict(e, status="failed", reason=f"its snapshots were written over by {program}'s in {name}")
    return results


def first_record(path: pathlib.Path) -> dict | None:
    try:
        with gzip.open(path, "rt", encoding="utf-8") as f:
            return json.loads(f.readline())
    except (OSError, ValueError):
        return None


def prune(index: Index, manifest: dict, golden: pathlib.Path, projects: pathlib.Path) -> None:
    """Drops golden data and projects that no manifest binary refers to any more."""
    live = {b["sha256"] for b in manifest["binaries"]}
    stale = [sha for sha in index.data["binaries"] if sha not in live]
    for sha in stale:
        shutil.rmtree(golden / sha, ignore_errors=True)
    with index.lock:
        for sha in stale:
            del index.data["binaries"][sha]
    index.update({})
    used = {pathlib.Path(e["project"]).stem for e in index.data["binaries"].values()}
    removed = 0
    for gpr in projects.glob("*.gpr"):
        if gpr.stem not in used:
            gpr.unlink()
            shutil.rmtree(projects / f"{gpr.stem}.rep", ignore_errors=True)
            removed += 1
    for d in golden.iterdir():  # golden dirs without an index entry (interrupted runs)
        if len(d.name) == 64 and d.name not in index.data["binaries"] and d.name not in live:
            shutil.rmtree(d, ignore_errors=True)
    print(f"pruned {len(stale)} stale golden entries and {removed} unused projects")


def report(index: Index, golden: pathlib.Path) -> int:
    langs: dict[str, int] = {}
    formats: dict[str, int] = {}
    status: dict[str, int] = {}
    for sha, e in index.data["binaries"].items():
        status[e["status"]] = status.get(e["status"], 0) + 1
        if e["status"] != "ok":
            continue
        prog = first_record(golden / sha / "analyzed.jsonl.gz") or {}
        proc = prog.get("language", "?").split(":")[0]
        langs[proc] = langs.get(proc, 0) + 1
        fmt = prog.get("format", "?")
        if "Portable Executable" in fmt:
            fmt += " (64-bit)" if prog.get("pointer_size") == 8 else " (32-bit)"
        formats[fmt] = formats.get(fmt, 0) + 1
    print("status:", ", ".join(f"{k} {v}" for k, v in sorted(status.items())))
    print(f"processors ({len(langs)}):")
    for k, v in sorted(langs.items(), key=lambda kv: -kv[1]):
        print(f"  {k:<16} {v}")
    print("formats:")
    for k, v in sorted(formats.items(), key=lambda kv: -kv[1]):
        print(f"  {k:<48} {v}")
    pe_flavors = [f for f in formats if f.startswith("Portable Executable")]
    exit_ok = len(langs) >= 12 and any("64-bit" in f for f in pe_flavors) and any("32-bit" in f for f in pe_flavors)
    print(f"Coverage (>= 12 processors and both PE flavors): {'met' if exit_ok else 'not met'}")
    return 0 if exit_ok else 1


def heap_bytes(heap: str) -> int:
    """A -Xmx-style size ("2G", "1536M") in bytes."""
    units = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30}
    heap = heap.strip().upper()
    return int(heap[:-1]) * units[heap[-1]] if heap and heap[-1] in units else int(heap)


def memory_safe_jobs(requested: int, heap: str) -> int:
    """Caps parallel headless runs to what fits in available memory. Each run's JVM takes its
    heap plus about 1 GiB outside it, and 1.5 GiB is left for the desktop; too many runs make
    the kernel's OOM killer take the desktop session down with them."""
    try:
        meminfo = pathlib.Path("/proc/meminfo").read_text()
        available = int(next(l for l in meminfo.splitlines() if l.startswith("MemAvailable:")).split()[1]) * 1024
    except (OSError, StopIteration, ValueError):
        return requested
    per_job = heap_bytes(heap) + (1 << 30)
    allowed = max(1, (available - (3 << 29)) // per_job)
    if requested > allowed:
        print(f"note: --jobs {requested} needs about {requested * per_job >> 30} GiB; "
              f"{available >> 30} GiB is available, so running {allowed} at a time")
        return int(allowed)
    return requested


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--ghidra")
    ap.add_argument("--jobs", type=int, default=2, help="headless Ghidra runs in parallel (default 2)")
    ap.add_argument("--batch", type=int, default=40, help="binaries per headless run (default 40)")
    ap.add_argument("--heap", default="2G", help="Java heap per headless run (default 2G)")
    ap.add_argument("--decompile-timeout", type=int, default=60, help="seconds per function (default 60)")
    ap.add_argument("--only", help="glob over manifest ids")
    ap.add_argument("--no-decompile", action="store_true")
    ap.add_argument("--retry-failed", action="store_true")
    ap.add_argument("--force", action="store_true", help="redo selected binaries even if up to date")
    ap.add_argument("--report", action="store_true", help="summarize existing golden data and exit")
    ap.add_argument("--reopen", action="store_true",
                    help="only add missing reopen snapshots from the existing projects")
    ap.add_argument("--prune", action="store_true",
                    help="first remove golden data and projects no manifest binary refers to")
    args = ap.parse_args()
    args.jobs = memory_safe_jobs(max(1, args.jobs), args.heap)

    corpus = corpus_dir(args.corpus_dir)
    manifest = json.loads((corpus / "manifest.json").read_text())
    install = ghidra_install(args.ghidra)
    props = read_props(install)
    tag = f"ghidra-{props['application.version']}-{props.get('application.revision.ghidra', 'unknown')[:8]}"
    golden = corpus / "golden" / tag
    projects = corpus / "projects" / tag
    logs = golden / "logs"
    for d in (golden, projects, logs):
        d.mkdir(parents=True, exist_ok=True)
    index = Index(golden / "index.json")
    noanalysis = {b["sha256"] for b in manifest["binaries"] if (b.get("import_hints") or {}).get("noanalysis")}
    if args.report:
        return report(index, golden)

    if args.prune:
        prune(index, manifest, golden, projects)
    if args.reopen:
        return reopen_all(index, args, {"golden": golden, "projects": projects, "logs": logs, "install": install,
                                        "cpus_per_job": max(1, (os.cpu_count() or 2) // max(1, args.jobs)),
                                        "noanalysis": noanalysis})
    akey, dkey = analysis_hash(), dump_hash()
    # One analysis per distinct binary; identical files share their golden data.
    by_sha: dict[str, dict] = {}
    for b in manifest["binaries"]:
        if not b.get("oracle") or (args.only and not fnmatch.fnmatch(b["id"], args.only)):
            continue
        if b["sha256"] in by_sha:
            by_sha[b["sha256"]].setdefault("dupes", []).append(b["id"])
        else:
            by_sha[b["sha256"]] = dict(b)

    pending = []
    for sha, b in by_sha.items():
        e = index.get(sha)
        if not args.force and e and e.get("analysis") == akey and (e["status"] == "ok" or not args.retry_failed):
            continue
        pending.append(b)
    if not pending:
        stale = sum(1 for sha in by_sha if (index.get(sha) or {}).get("dump") != dkey)
        print(f"golden data up to date for {len(by_sha)} binaries ({tag})" +
              (f"; {stale} have stale dumps (run --reopen)" if stale else ""))
        return 0

    groups: dict[tuple, list[dict]] = {}
    for b in sorted(pending, key=lambda x: x["id"]):
        key = (b["group"], b["target"], json.dumps(b.get("import_hints") or {}, sort_keys=True),
               b["variant"] if b.get("extra_files") else "")
        groups.setdefault(key, []).append(b)
    batches = []
    for (group, target, _, _), items in groups.items():
        for i in range(0, len(items), args.batch):
            chunk = items[i:i + args.batch]
            digest = hashlib.sha256("".join(x["sha256"] for x in chunk).encode()).hexdigest()[:8]
            batches.append((f"{group}-{target}-{digest}", chunk))

    names: dict[str, set[str]] = {}
    for b in manifest["binaries"]:
        names.setdefault(b["sha256"], set()).add(b["name"])
    ctx = {"corpus": corpus, "golden": golden, "projects": projects, "logs": logs,
           "staging": corpus / "staging", "install": install, "analysis": akey, "dump": dkey,
           "cpus_per_job": max(1, (os.cpu_count() or 2) // max(1, args.jobs)), "names": names, "index": index}
    print(f"{len(pending)} binaries in {len(batches)} batches, {args.jobs} at a time ({tag})")
    start = time.monotonic()
    done = failed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = {pool.submit(run_batch, name, chunk, args, ctx): name for name, chunk in batches}
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            index.update(res)
            ok = sum(1 for r in res.values() if r["status"] == "ok")
            done += ok
            failed += len(res) - ok
            print(f"  {futures[fut]}: {ok}/{len(res)} ok, {next(iter(res.values()))['batch_seconds']}s "
                  f"[{done + failed}/{len(pending)}, {round(time.monotonic() - start)}s]", flush=True)
    shutil.rmtree(ctx["staging"], ignore_errors=True)
    print(f"golden: {done} ok, {failed} failed in {round(time.monotonic() - start)}s -> {golden}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
