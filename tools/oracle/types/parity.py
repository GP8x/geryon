#!/usr/bin/env python3
"""The type oracle: data type archives as Ghidra holds them, beside Geryon's dump.

Runs tools/oracle/java/OracleTypes.java in one headless Ghidra session over the archives given
(default: every .gdt in the Ghidra install), runs `geryon-cli types dump` on each, and compares
the two as JSON records keyed by their kind and path: the archive and its data organization, every
category, every type. Prints, per archive, the records only one side has and the fields that
differ (with an example each); exits 1 if anything differs.

    python3 -I tools/oracle/types/parity.py
    python3 -I tools/oracle/types/parity.py path/to/a.gdt --show 5
    python3 -I tools/oracle/types/parity.py --new

With --new it checks the archive writer instead: Ghidra's createFileArchive and
`geryon-cli types new` each make the same empty archives, without an architecture and with a few,
which must be equal record for record (`geryon-cli db dump`, its creation time and the database's
ids aside); then Ghidra opens Geryon's and both dump them. Project archives the same way: Ghidra's
new DataTypeArchiveDB in a project of its own, Geryon's in another, which Ghidra then opens.

Headless Ghidra runs with private configuration and cache folders under the work directory.
Standard library only.
"""

import argparse
import collections
import json
import os
import pathlib
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import REPO, default_cli, ghidra_install, work_root  # noqa: E402

ORACLE_JAVA = REPO / "tools" / "oracle" / "java"


# The empty archives --new makes: a name, and the architecture's language and compiler spec.
NEW = [("plain", None, None), ("x86_64_gcc", "x86:LE:64:default", "gcc"), ("x86_32_windows", "x86:LE:32:default", "windows"),
       ("arm_be", "ARM:BE:32:v8", "default")]


def oracle(install: pathlib.Path, archives: list[pathlib.Path], work: pathlib.Path, create: list[str] | None = None) -> pathlib.Path:
    """Ghidra's dumps, one <stem>.jsonl an archive, in work/ghidra; first the archives `create`
    names, a line each, made by createFileArchive."""
    out = work / "ghidra"
    shutil.rmtree(out, ignore_errors=True)
    project = work / "project"
    shutil.rmtree(project, ignore_errors=True)
    project.mkdir(parents=True)
    listed = work / "archives.txt"
    listed.write_text("".join(f"{a}\n" for a in archives))
    # The script runs in an import of a file of its own, which it doesn't look at.
    host = work / "host.bin"
    host.write_bytes(bytes(16))
    env = dict(os.environ, XDG_CONFIG_HOME=str(work / "xdg" / "config"), XDG_CACHE_HOME=str(work / "xdg" / "cache"))
    made = []
    if create:
        (work / "create.txt").write_text("".join(f"{line}\n" for line in create))
        made = [f"create={work / 'create.txt'}"]
    cmd = [str(install / "support" / "analyzeHeadless"), str(project), "types", "-import", str(host), "-noanalysis",
           "-loader", "BinaryLoader", "-processor", "x86:LE:32:default", "-scriptPath", str(ORACLE_JAVA),
           "-preScript", "OracleTypes.java", *made, f"files={listed}", f"out={out}", "-deleteProject",
           "-log", str(work / "ghidra.log")]
    run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    shutil.rmtree(project, ignore_errors=True)
    missing = [a for a in archives if not (out / f"{a.stem}.jsonl").is_file()]
    if run.returncode != 0 or missing:
        raise SystemExit(f"Ghidra didn't dump {', '.join(map(str, missing)) or 'everything'}:\n{run.stdout[-3000:]}")
    return out


def geryon(cli: pathlib.Path, archives: list[pathlib.Path], work: pathlib.Path) -> tuple[pathlib.Path, dict]:
    out = work / "geryon"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    errors = {}
    for a in archives:
        run = subprocess.run([str(cli), "types", "dump", str(a), "-o", str(out / f"{a.stem}.jsonl")],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if run.returncode != 0:
            errors[a.stem] = run.stdout.strip()[-500:]
    return out, errors


def records(path: pathlib.Path) -> dict:
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            out[(r["t"], r.get("path"))] = r
    return out


def compare(ghidra: dict, ours: dict, show: int) -> list[str]:
    lines = []
    only_g = sorted(ghidra.keys() - ours.keys(), key=str)
    only_y = sorted(ours.keys() - ghidra.keys(), key=str)
    if only_g:
        lines.append(f"  {len(only_g)} only in Ghidra's, e.g. {', '.join(str(k) for k in only_g[:show])}")
    if only_y:
        lines.append(f"  {len(only_y)} only in Geryon's, e.g. {', '.join(str(k) for k in only_y[:show])}")
    fields = collections.Counter()
    examples = {}
    for k in ghidra.keys() & ours.keys():
        g, y = ghidra[k], ours[k]
        if g == y:
            continue
        for f in sorted(set(g) | set(y)):
            if g.get(f) != y.get(f):
                fields[(k[0], f)] += 1
                examples.setdefault((k[0], f), []).append((k[1], g.get(f), y.get(f)))
    for (kind, f), n in fields.most_common():
        lines.append(f"  {n} {kind} records differ in {f!r}")
        for path, g, y in examples[(kind, f)][:show]:
            lines.append(f"      {path}\n        Ghidra: {json.dumps(g)[:300]}\n        Geryon: {json.dumps(y)[:300]}")
    return lines


def db_records(cli: pathlib.Path, archive: pathlib.Path, in_project: str | None = None) -> list[str]:
    """`geryon-cli db dump` of an archive (a .gdt, or a project's file), without what differs
    between any two made alike: the database's ids and parameters, the archive's own sync time and
    a project archive's creation date."""
    run = subprocess.run([str(cli), "db", "dump", str(archive), *([in_project] if in_project else [])], stdout=subprocess.PIPE, text=True,
                         check=True)
    out = []
    archive_ids = None
    for line in run.stdout.splitlines():
        r = json.loads(line)
        if r["t"] == "db":
            r = {"t": "db", "buffer_size": r["buffer_size"]}
        elif r["t"] == "table" and r["name"] == "Data Type Archive IDs" and r.get("index_column", -1) < 0:
            archive_ids = r["num"]
        elif r["t"] == "rec" and r["table"] == archive_ids and r["key"] == 0:
            r["v"][3] = "<sync time>"
        elif r["t"] == "rec" and r.get("key") == "Data Type Archive Information.Date Created":
            r["v"][0] = "<date created>"
        out.append(json.dumps(r, sort_keys=True))
    return out


def check_new(install: pathlib.Path, cli: pathlib.Path, work: pathlib.Path, show: int) -> int:
    theirs_dir, ours_dir = work / "new-ghidra", work / "new-geryon"
    for d in (theirs_dir, ours_dir):
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True)
    create, ours = [], []
    for name, language, compiler in NEW:
        create.append(" ".join(x for x in (str(theirs_dir / f"{name}.gdt"), language, compiler) if x))
        arch = ["--language", language, "--compiler", compiler] if language else []
        run = subprocess.run([str(cli), "types", "new", str(ours_dir / f"{name}.gdt"), *arch], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
        if run.returncode != 0:
            raise SystemExit(f"geryon-cli types new {name}: {run.stdout.strip()}")
        ours.append(ours_dir / f"{name}.gdt")
    # Ghidra makes its own, then dumps Geryon's.
    dumped = oracle(install, ours, work, create)
    ours_dumped, errors = geryon(cli, ours, work)
    differing = 0
    for (name, language, compiler), archive in zip(NEW, ours):
        what = f"{name} ({language} {compiler})" if language else name
        problems = []
        g, y = db_records(cli, theirs_dir / f"{name}.gdt"), db_records(cli, archive)
        if g != y:
            import difflib
            diff = [d for d in difflib.unified_diff(g, y, "Ghidra's", "Geryon's", lineterm="", n=0) if not d.startswith("@@")]
            problems.append("  the databases differ:\n" + "\n".join(f"    {d[:300]}" for d in diff[:2 * show + 2]))
        if name in errors:
            problems.append(f"  geryon-cli types dump failed: {errors[name]}")
        else:
            problems += compare(records(dumped / f"{name}.jsonl"), records(ours_dumped / f"{name}.jsonl"), show)
        print(f"{what}: {'DIFFERENT' if problems else 'equal'}")
        if problems:
            differing += 1
            print("\n".join(problems))
    print(f"{len(NEW) - differing} of {len(NEW)} new archives equal")
    return 1 if differing else 0


def headless(install: pathlib.Path, location: pathlib.Path, name: str, work: pathlib.Path, args: list[str], log: str) -> None:
    """OracleTypes in a project kept after the run (made if it isn't there), with args."""
    host = work / "host.bin"
    host.write_bytes(bytes(16))
    empty = work / "none.txt"
    empty.write_text("")
    env = dict(os.environ, XDG_CONFIG_HOME=str(work / "xdg" / "config"), XDG_CACHE_HOME=str(work / "xdg" / "cache"))
    cmd = [str(install / "support" / "analyzeHeadless"), str(location), name, "-import", str(host), "-overwrite", "-noanalysis", "-loader",
           "BinaryLoader", "-processor", "x86:LE:32:default", "-scriptPath", str(ORACLE_JAVA), "-preScript", "OracleTypes.java", *args,
           f"files={empty}", "-log", str(work / log)]
    run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    if run.returncode != 0 or "SCRIPT ERROR" in run.stdout:
        raise SystemExit(f"Ghidra failed:\n{run.stdout[-3000:]}")


def check_new_project(install: pathlib.Path, cli: pathlib.Path, work: pathlib.Path, show: int) -> int:
    """Project archives: Ghidra's new DataTypeArchiveDB and `geryon-cli types new` in a
    project, record for record; then Ghidra opens Geryon's and both dump them."""
    theirs, ours = work / "project-ghidra", work / "project-geryon"
    for d in (theirs, ours):
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True)
    made = work / "projectnew.txt"
    made.write_text("".join(" ".join(x for x in (name, language, compiler) if x) + "\n" for name, language, compiler in NEW))
    headless(install, theirs, "g", work, [f"projectnew={made}", f"out={work / 'project-out'}"], "ghidra-project.log")
    run = subprocess.run([str(cli), "project", "create", str(ours), "y"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if run.returncode != 0:
        raise SystemExit(f"geryon-cli project create: {run.stdout.strip()}")
    for name, language, compiler in NEW:
        arch = ["--language", language, "--compiler", compiler] if language else []
        run = subprocess.run([str(cli), "types", "new", str(ours / "y.gpr"), "/" + name, *arch], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True)
        if run.returncode != 0:
            raise SystemExit(f"geryon-cli types new {name}: {run.stdout.strip()}")
    # Ghidra opens Geryon's and dumps them.
    listed = work / "projectfiles.txt"
    listed.write_text("".join(f"/{name} {name}\n" for name, _, _ in NEW))
    dumped = work / "project-dumps"
    shutil.rmtree(dumped, ignore_errors=True)
    headless(install, ours, "y", work, [f"projectfiles={listed}", f"out={dumped}"], "ghidra-project-read.log")
    differing = 0
    for name, language, compiler in NEW:
        what = f"project {name} ({language} {compiler})" if language else f"project {name}"
        problems = []
        g, y = db_records(cli, theirs / "g.gpr", "/" + name), db_records(cli, ours / "y.gpr", "/" + name)
        if g != y:
            import difflib
            diff = [d for d in difflib.unified_diff(g, y, "Ghidra's", "Geryon's", lineterm="", n=0) if not d.startswith("@@")]
            problems.append("  the databases differ:\n" + "\n".join(f"    {d[:300]}" for d in diff[:2 * show + 2]))
        mine = work / f"project-{name}.geryon.jsonl"
        run = subprocess.run([str(cli), "types", "dump", str(ours / "y.gpr"), "/" + name, "-o", str(mine)], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
        if run.returncode != 0:
            problems.append(f"  geryon-cli types dump failed: {run.stdout.strip()[-500:]}")
        else:
            problems += compare(records(dumped / f"{name}.jsonl"), records(mine), show)
        print(f"{what}: {'DIFFERENT' if problems else 'equal'}")
        if problems:
            differing += 1
            print("\n".join(problems))
    print(f"{len(NEW) - differing} of {len(NEW)} new project archives equal")
    return 1 if differing else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("archives", nargs="*", type=pathlib.Path, help="Archives (.gdt); default: every one in the Ghidra install")
    ap.add_argument("--ghidra", help="Ghidra install (default: GHIDRA_INSTALL_DIR or the newest /opt/ghidra_*)")
    ap.add_argument("--cli", type=pathlib.Path, help="geryon-cli (default: the newest build)")
    ap.add_argument("--work", help="Scratch directory (default: ~/.cache/geryon/types-oracle)")
    ap.add_argument("--show", type=int, default=3, help="Examples a difference (default 3)")
    ap.add_argument("--new", action="store_true", help="Check the archive writer: new archives made by both, then read by Ghidra")
    args = ap.parse_args()

    install = ghidra_install(args.ghidra)
    if args.new:
        cli, work = args.cli or default_cli(), work_root(args.work, "types-oracle")
        files = check_new(install, cli, work, args.show)
        projects = check_new_project(install, cli, work, args.show)
        return 1 if files or projects else 0
    archives = [a.resolve() for a in args.archives] or sorted(install.rglob("*.gdt"))
    stems = collections.Counter(a.stem for a in archives)
    if dup := [s for s, n in stems.items() if n > 1]:
        raise SystemExit(f"two archives share a name: {', '.join(dup)}")
    work = work_root(args.work, "types-oracle")
    cli = args.cli or default_cli()

    theirs = oracle(install, archives, work)
    ours, errors = geryon(cli, archives, work)
    differing = 0
    for a in archives:
        if a.stem in errors:
            print(f"{a.stem}: geryon-cli failed: {errors[a.stem]}")
            differing += 1
            continue
        g, y = records(theirs / f"{a.stem}.jsonl"), records(ours / f"{a.stem}.jsonl")
        lines = compare(g, y, args.show)
        types = sum(1 for k in g if k[0] == "type")
        if lines:
            differing += 1
            print(f"{a.stem}: {types} types, DIFFERENT")
            print("\n".join(lines))
        else:
            print(f"{a.stem}: {types} types, equal")
    print(f"{len(archives) - differing} of {len(archives)} archives equal")
    return 1 if differing else 0


if __name__ == "__main__":
    sys.exit(main())
