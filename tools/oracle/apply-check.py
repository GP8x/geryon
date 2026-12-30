#!/usr/bin/env python3
"""Checks Function Comparison's applies against Ghidra's.

Usage:
  apply-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--count N]
                 [--applies N] [--seed N] [--keep] [--program PATH]

Takes programs of corpus projects in pairs, one the source and one the target, makes a random list
of applies of the source's functions to the target's (a function's name, its signature with
skeleton types, its signature with its types whole: FunctionUtility.applyNameAndNamespace and
applySignature), half of them between functions of the same name, and applies the list to one copy
of the project with `geryon-cli edit --from-program` and to another with Ghidra's own
FunctionUtility (OracleApply.java), each item rolled back where it fails. Ghidra then dumps the
target in both copies (OracleDump.java), and the dumps must be equal, and the same items must have
failed. The corpus itself is never touched: the copies live under <corpus>/work.

Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import collections
import fnmatch
import json
import pathlib
import random
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True  # no __pycache__ in the source tree
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, ghidra_install, ghidra_version  # noqa: E402

EDIT_CHECK = pathlib.Path(__file__).resolve().parent / "edit-check.py"
WHATS = ("name", "signature", "signature_types")


def load_edit_check():
    """edit-check.py's helpers: run, records, dump_with_ghidra, load_dump, SCRIPTS."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("edit_check", EDIT_CHECK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ec = load_edit_check()


def programs_of(cli: pathlib.Path, project: pathlib.Path) -> list[str]:
    listing = ec.run([str(cli), "project", "ls", str(project)], "project ls")
    out, folder = [], "/"
    for line in listing.splitlines():
        if line.startswith("/"):
            folder = line.strip()
        elif line.strip().endswith("Program"):
            out.append(folder.rstrip("/") + "/" + line.split()[0])
    return out


def functions_of(cli: pathlib.Path, project: pathlib.Path, program: str) -> list[dict]:
    out = ec.run([str(cli), "dump", str(project), program, "--kind", "function"], "dump")
    return [r for r in (json.loads(line) for line in out.splitlines() if line.startswith("{")) if r.get("t") == "function" and not r["external"]]


def apply_list(rng: random.Random, target: list[dict], source: list[dict], count: int, source_path: str) -> list[dict]:
    by_name = collections.defaultdict(list)
    for f in source:
        by_name[f["name"]].append(f)
    # A thunk of an external function lives in <EXTERNAL>, where Ghidra won't move a function of
    # memory: a few of them, for the refusal.
    inside = [f for f in source if not f["path"].startswith("<EXTERNAL>::")] or source
    ops = []
    for n in range(1, count + 1):
        dest = rng.choice(target)
        same = by_name.get(dest["name"])
        other = rng.choice(same) if same and rng.random() < 0.5 else rng.choice(source if rng.random() < 0.1 else inside)
        ops.append({"n": n, "op": "function_apply", "entry": dest["entry"], "what": rng.choice(WHATS), "other": other["entry"], "from": source_path})
    return ops


def variable_list(rng: random.Random, cli: pathlib.Path, base: pathlib.Path, where: list[str], target: list[dict], source: list[dict],
                  count: int, source_path: str, first: int) -> tuple[list[dict], list[dict]]:
    """Variable applies (the Decompiler Diff View's token applies) between function pairs, as
    Geryon's items and as OracleApply's ops: the pairs Pinning matched mostly, any two now and then."""
    if count == 0:
        return [], []
    by_name = {f["name"]: f for f in source if not f["thunk_of"]}
    bodies = [f for f in target if not f["thunk_of"]]
    pairs = []
    for _ in range(max(2, count // 4)):
        if not bodies:
            break
        dest = rng.choice(bodies)
        other = by_name.get(dest["name"]) if rng.random() < 0.8 else None
        other = other or rng.choice([f for f in source if not f["thunk_of"]] or source)
        pairs.append((dest, other))
    pairs_file = base / "variable-pairs.txt"
    pairs_file.write_text("".join(f"{a['entry']} {b['entry']}\n" for a, b in pairs))
    listed = subprocess.run([str(cli), "compare", "variables", *where, "--pairs", str(pairs_file)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if listed.returncode != 0:
        # Not silently none: what `compare variables` couldn't do (a pair it had no functions
        # for, a decompile that failed) is said, and the rest still used.
        complaints = [line for line in listed.stderr.splitlines() if line.strip()]
        print(f"  compare variables exited {listed.returncode}: {len(complaints)} complaints, the first: {complaints[0] if complaints else ''}")
    found = [json.loads(line) for line in listed.stdout.splitlines() if line.startswith("{")]
    found = [r for r in found if r["a_vars"] and r["b_vars"]]
    items, ops = [], []
    n = first
    while found and len(items) < count:
        r = rng.choice(found)
        if r["pins"] and rng.random() < 0.8:
            i, j = rng.choice(r["pins"])
        else:
            i, j = rng.randrange(len(r["a_vars"])), rng.randrange(len(r["b_vars"]))
        here, there = r["a_vars"][i], r["b_vars"][j]
        what = rng.choice(("name", "type", "skeleton"))
        if what == "name" and (here["global"] is None) != (there["global"] is None):
            what = "type"
        item = {"n": n, "op": "high_apply", "entry": r["a"]}
        op = {"n": n, "op": "high_apply", "entry": r["a"], "other": r["b"], "what": what}
        if here["global"]:
            item["global"] = op["global"] = here["global"]
        else:
            item["name"] = here["name"]
        op["name"] = here["name"]
        if there["global"]:
            op["other_global"] = there["global"]
        op["other_name"] = there["name"]
        if what == "name":
            item["new_name"] = there["name"]
        else:
            item["type"] = there["type"]
            item["from"] = source_path
            if what == "skeleton":
                item["skeleton"] = True
        item["source"] = "imported"
        items.append(item)
        ops.append(op)
        n += 1
    return items, ops


def check_pair(args, install, cli, project: pathlib.Path, target: str, source: tuple[pathlib.Path, str], rng: random.Random, work: pathlib.Path) -> int:
    name = project.stem
    base = work / args.copies
    shutil.rmtree(base, ignore_errors=True)
    copies = {}
    for side in ("geryon", "ghidra"):
        copy = base / side / name
        copy.mkdir(parents=True)
        shutil.copy2(project, copy / project.name)
        shutil.copytree(project.with_suffix(".rep"), copy / f"{name}.rep", symlinks=True)
        copies[side] = copy
    gpr = {side: copy / project.name for side, copy in copies.items()}
    source_project, source_program = source
    folder, program = target.rsplit("/", 1)
    if source_project == project:
        geryon_from, ghidra_from = [str(gpr["geryon"]), source_program], source_program
        source_functions = functions_of(cli, gpr["geryon"], source_program)
    else:
        # Another project's program: packed as a GZF, which Geryon reads as it is and Ghidra
        # imports into its copy of the project, unanalyzed.
        stem = source_program.rsplit("/", 1)[1]
        gzf = base / f"{stem}.gzf"
        ec.run([str(cli), "export", str(source_project), source_program, "--format", "gzf", "-o", str(gzf)], "geryon-cli export")
        ec.run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
                str(install / "support" / "analyzeHeadless"), str(copies["ghidra"]), name + "/xsrc", "-import", str(gzf), "-noanalysis",
                "-log", str(base / "import.log")], "the GZF import")
        geryon_from, ghidra_from = [str(gzf)], f"/xsrc/{stem}"
        source_functions = functions_of(cli, gzf, "")
    target_functions = functions_of(cli, gpr["geryon"], target)
    # What `compare variables` reads: the target, and the source in the same project or its GZF.
    where = [str(gpr["geryon"]), target, source_program] if source_project == project else [str(gpr["geryon"]), target, "", "--b-target", geryon_from[0]]
    items, java = variable_list(rng, cli, base, where, target_functions, source_functions, args.variables, geryon_from[-1], 1)
    ops = apply_list(rng, target_functions, source_functions, args.applies, geryon_from[-1])
    for o in ops:
        o["n"] += len(items)
    items += ops
    java += ops
    ops_file, java_file = base / "applies.jsonl", base / "applies-java.jsonl"
    ops_file.write_text("".join(json.dumps(o) + "\n" for o in items))
    java_file.write_text("".join(json.dumps(o) + "\n" for o in java))
    ops = java
    print(f"{target} from {source_project.stem}{source_program}: {len(ops)} applies ({len(ops) - args.applies} of variables)", flush=True)
    native_out = ec.run([str(cli), "edit", "--keep-going", "--check-model", "--from-program", *geryon_from,
                         str(gpr["geryon"]), target, str(ops_file)], "geryon-cli edit")
    (base / "geryon.out").write_text(native_out)
    ghidra_out = ec.run(["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0",
                         str(install / "support" / "analyzeHeadless"), str(copies["ghidra"]), name + folder, "-process", program,
                         "-noanalysis", "-scriptPath", str(ec.SCRIPTS), "-postScript", "OracleApply.java", f"ops={java_file}", f"from={ghidra_from}",
                         "-log", str(base / "apply.log")], "OracleApply")
    (base / "ghidra.out").write_text(ghidra_out)
    if "SCRIPT ERROR" in ghidra_out or "ERROR REPORT" in ghidra_out:
        raise SystemExit("OracleApply didn't run: see ghidra.out in " + str(base))
    failed = {side: {int(n): m for n, m in re.findall(r"failed (\d+) (.*)", text)} for side, text in (("geryon", native_out), ("ghidra", ghidra_out))}
    dumps = {}
    for side, copy in copies.items():
        out = base / f"dump-{side}"
        out.mkdir()
        ec.dump_with_ghidra(install, copy, name, target, out)
        dumps[side] = ec.load_dump(out)
    if set(failed["geryon"]) != set(failed["ghidra"]):
        for n in sorted(set(failed["geryon"]) ^ set(failed["ghidra"]))[:5]:
            side = "geryon" if n in failed["geryon"] else "ghidra"
            print(f"apply {n} failed only on {side}: {failed[side][n][:200]}\n  {json.dumps(ops[n - 1])}")
        args.keep = True
        raise SystemExit(f"{target}: different applies failed; files kept in {base}")
    a, b = dumps["geryon"], dumps["ghidra"]
    if a != b:
        shown = 0
        for x, y in zip(a, b):
            if x != y:
                # The fields that differ, each whole: a long record cut short can hide them.
                print(f"{x.get('t')} {x.get('entry') or x.get('a') or x.get('name') or ''}:")
                for key in sorted(set(x) | set(y)):
                    if x.get(key) != y.get(key):
                        print(f"  {key}: geryon {json.dumps(x.get(key))[:600]}")
                        print(f"  {' ' * len(key)}  ghidra {json.dumps(y.get(key))[:600]}")
                shown += 1
                if shown == 3:
                    break
        print(f"records: {len(a)} and {len(b)}")
        args.keep = True
        raise SystemExit(f"{target}: the two copies differ; files kept in {base}")
    print(f"{name}{target}: {len(ops)} applies equal ({len(failed['geryon'])} refused by both), {len(a)} records", flush=True)
    if failed["geryon"]:
        reasons = collections.Counter(re.sub(r"[0-9a-fx]{4,}", "#", m)[:60] for m in failed["geryon"].values())
        print("  refused:", reasons.most_common(4), flush=True)
    return len(ops)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus-dir")
    parser.add_argument("--ghidra")
    parser.add_argument("--cli")
    parser.add_argument("--only", default="programs-x86_64-*")
    parser.add_argument("--count", type=int, default=4, help="program pairs")
    parser.add_argument("--per-project", type=int, default=1, help="pairs a project at most")
    parser.add_argument("--cross", type=float, default=0.3, help="how often the source is another project's program")
    parser.add_argument("--applies", type=int, default=60, help="function applies a pair")
    parser.add_argument("--variables", type=int, default=40, help="variable applies a pair")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--program", help="only this target program")
    parser.add_argument("--copies", default="copies", help="the working folder's name, so runs needn't wait for each other")
    args = parser.parse_args()
    install = ghidra_install(args.ghidra)
    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli) if args.cli else default_cli()
    work = corpus / "work" / "apply-check"
    work.mkdir(parents=True, exist_ok=True)
    projects = sorted(p for d in (corpus / "projects").glob(f"ghidra-{ghidra_version(install)}-*") for p in d.glob("*.gpr") if fnmatch.fnmatch(p.stem, args.only))
    if not projects:
        raise SystemExit("no projects")
    rng = random.Random(args.seed)
    rng.shuffle(projects)
    listed = {}
    total = done = 0
    for project in projects:
        if done == args.count:
            break
        programs = listed.setdefault(project, programs_of(cli, project))
        if len(programs) < 2:
            continue
        targets = [p for p in programs if p == args.program] if args.program else list(programs)
        rng.shuffle(targets)
        for target in targets[: args.per_project]:
            if done == args.count:
                break
            # Another project's program now and then (another language, as often as not); else its
            # own build at another level, where there's one, or another program.
            if rng.random() < args.cross and len(projects) > 1:
                other = rng.choice([p for p in projects if p != project])
                others = listed.setdefault(other, programs_of(cli, other))
                if others:
                    total += check_pair(args, install, cli, project, target, (other, rng.choice(others)), rng, work)
                    done += 1
                    continue
            stem = target.rsplit("/", 1)[1]
            alike = [p for p in programs if p != target and p.rsplit("/", 1)[1] == stem]
            source = rng.choice(alike) if alike and rng.random() < 0.7 else rng.choice([p for p in programs if p != target])
            total += check_pair(args, install, cli, project, target, (project, source), rng, work)
            done += 1
    if not args.keep:
        shutil.rmtree(work / args.copies, ignore_errors=True)
    print(f"{done} programs ran, {total} applies: Geryon's applies are Ghidra's")
    return 0


if __name__ == "__main__":
    sys.exit(main())
