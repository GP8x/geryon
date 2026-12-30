"""The evidence view's check: Geryon's search for a type's uses against Ghidra's Find Uses.

For each program named, on two copies of its project, `geryon-cli evidence --pick N` chooses
structures, unions and enums with users and runs the evidence view's search on them; then Ghidra's
DecompilerDataTypeReferenceFinder runs on the same types (OracleEvidence.java through
analyzeHeadless). Two things must hold for each type:

- the functions searched are Ghidra's filterFunctions set, thunks and externals left out;
- each reference Ghidra's decompiler search finds to a member (the function and the line of C) is
  among Geryon's accesses to that member (one whose line doesn't name the member after `.` or
  `->` isn't counted: Ghidra matches by the name alone, and finds a variable of that name) (Geryon finds more: loads and stores through casts and
  pointer arithmetic, members of a variable's own type, the callees the pointer is passed to).

    python3 -I tools/oracle/types/evidence-check.py --program pe-pdb-x86_64-pc-windows-msvc-13efcc1c:/O2g/pe_pdb.exe

A program is PROJECT:PATH, the project a .gpr stem in the corpus's ghidra-12.2 projects folder.
Headless Ghidra runs with private configuration and cache folders under the work directory.
Standard library only.
"""

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import default_cli, ghidra_install, work_root  # noqa: E402

ORACLE_JAVA = pathlib.Path(__file__).resolve().parents[1] / "java"


def corpus_projects() -> pathlib.Path:
    root = os.environ.get("GERYON_CORPUS_DIR") or str(pathlib.Path.home() / "geryon-corpus")
    return pathlib.Path(root) / "projects" / "ghidra-12.2-8ca90770"


def copy_project(stem: str, to: pathlib.Path) -> pathlib.Path:
    source = corpus_projects() / f"{stem}.gpr"
    if not source.exists():
        raise SystemExit(f"no project {source}")
    shutil.rmtree(to, ignore_errors=True)
    to.mkdir(parents=True)
    shutil.copy2(source, to / source.name)
    shutil.copytree(source.with_suffix(".rep"), to / f"{stem}.rep", symlinks=True)
    return to / source.name


def read_ours(path: pathlib.Path) -> dict:
    types = {}
    for text in path.read_text().splitlines():
        if not text.strip():
            continue
        o = json.loads(text)
        t = types.setdefault(o["type"], {"functions": set(), "accesses": [], "kind": None})
        if "functions" in o:
            t["functions"] = {e for e, _ in o["functions"]}
            t["kind"] = o["kind"]
        elif "accesses" in o:
            for a in o["accesses"]:
                t["accesses"].append((o["entry"], a))
    return types


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--program", nargs="+", required=True, help="PROJECT:PATH, a corpus project's program")
    ap.add_argument("--pick", type=int, default=20, help="Types of each program (default 20)")
    ap.add_argument("--max-functions", type=int, default=30, help="Types with more functions than this are passed over (default 30)")
    ap.add_argument("--fields", type=int, default=12, help="A composite's members looked for by Ghidra (default 12)")
    ap.add_argument("--ghidra", help="Ghidra install (default: GHIDRA_INSTALL_DIR or the newest /opt/ghidra_*)")
    ap.add_argument("--cli", type=pathlib.Path, help="geryon-cli (default: the newest build)")
    ap.add_argument("--work", help="Scratch directory (default: ~/.cache/geryon/types-evidence-check)")
    ap.add_argument("--show", type=int, default=5, help="Differences shown for each program (default 5)")
    ap.add_argument("--keep", action="store_true", help="Keep the project copies")
    args = ap.parse_args()
    install = ghidra_install(args.ghidra)
    cli = args.cli or default_cli()
    work = work_root(args.work, "types-evidence-check")
    total_types = bad_sets = total_refs = missed = 0
    for spec in args.program:
        stem, path = spec.split(":", 1)
        tag = path.strip("/").replace("/", "_")
        base = work / tag
        base.mkdir(parents=True, exist_ok=True)
        geryon_gpr = copy_project(stem, base / "geryon")
        ghidra_gpr = copy_project(stem, base / "ghidra")
        ours, theirs, names = base / "geryon.jsonl", base / "ghidra.jsonl", base / "types.txt"
        ours.unlink(missing_ok=True)
        theirs.unlink(missing_ok=True)
        cmd = [str(cli), "evidence", str(geryon_gpr), path, "--pick", str(args.pick), "--max-functions", str(args.max_functions), "--ghidra-options",
               "-o", str(ours)]
        run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if run.returncode != 0:
            raise SystemExit(f"geryon-cli failed:\n{run.stdout[-3000:]}")
        print(f"{spec}: geryon {run.stdout.strip().splitlines()[-1] if run.stdout.strip() else ''}")
        a = read_ours(ours)
        names.write_text("".join(f"{t}\n" for t in a))
        folder, name = path.rsplit("/", 1)
        env = dict(os.environ, XDG_CONFIG_HOME=str(base / "xdg" / "config"), XDG_CACHE_HOME=str(base / "xdg" / "cache"))
        java = subprocess.run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
                               str(install / "support" / "analyzeHeadless"), str(ghidra_gpr.parent), stem + folder, "-process", name, "-noanalysis",
                               "-readOnly", "-scriptPath", str(ORACLE_JAVA), "-postScript", "OracleEvidence.java", f"out={theirs}", f"types={names}",
                               f"fields={args.fields}", "-log", str(base / "ghidra.log")], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
        (base / "ghidra.out").write_text(java.stdout)
        if java.returncode != 0 or not theirs.exists() or "SCRIPT ERROR" in java.stdout:
            raise SystemExit(f"OracleEvidence didn't run: see {base / 'ghidra.out'}")
        shown = 0
        for text in theirs.read_text().splitlines():
            g = json.loads(text)
            t = g["type"]
            total_types += 1
            mine = a.get(t)
            if mine is None or "error" in g:
                bad_sets += 1
                print(f"  {t}: {g.get('error', 'not searched by Geryon')}")
                continue
            want = set(g["functions"])
            if want != mine["functions"]:
                bad_sets += 1
                if shown < args.show:
                    shown += 1
                    print(f"  {t}: functions differ: Ghidra only {sorted(hex(x) for x in want - mine['functions'])}, "
                          f"Geryon only {sorted(hex(x) for x in mine['functions'] - want)}")
            for off, length, ordinal, entry, address, line, field, text in g["refs"]:
                # Ghidra matches a member by its name alone: a variable of the same name on a
                # line (`big b;` for the member b) isn't a use of it.
                if field and text is not None and f".{field}" not in text and f"->{field}" not in text:
                    continue
                total_refs += 1
                hit = False
                for e, acc in mine["accesses"]:
                    if e != entry or acc["line"] != line or acc["depth"] != 0:
                        continue
                    if mine["kind"] == "union":
                        hit = acc["member"] in (-1, ordinal)
                    else:
                        hit = off <= acc["off"] < off + max(1, length)
                    if hit:
                        break
                if not hit:
                    missed += 1
                    if shown < args.show:
                        shown += 1
                        print(f"  {t}: Ghidra's reference to the member at {off} in {hex(entry)} line {line} ({hex(address)}) isn't among Geryon's")
        print(f"{spec}: {len(a)} types, {bad_sets} function sets differ, {missed} of {total_refs} references missed so far")
        if not args.keep:
            shutil.rmtree(base / "geryon", ignore_errors=True)
            shutil.rmtree(base / "ghidra", ignore_errors=True)
    print(f"{total_types} types, {bad_sets} function sets differ, {total_refs} references, {missed} missed")
    return 1 if bad_sets or missed else 0


if __name__ == "__main__":
    sys.exit(main())
