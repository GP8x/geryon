#!/usr/bin/env python3
"""Checks the program match's precision and recall.

Usage:
  match-check.py [--corpus-dir DIR] [--ghidra DIR] [--cli PATH] [--only GLOB] [--count N]
                 [--threshold F] [--seed N] [--show N]

Takes corpus projects with a program built three ways: with names at one level (Xg), stripped at
another (Ys), and with names at that other level (Yg, the same build as Ys but for its symbols,
so its functions are at Ys's addresses). `geryon-cli match` pairs Xg's functions with Ys's, and
Yg says which of Ys's functions each truly is: a pair is right where Xg's name is Yg's name at
the Ys function's entry. Pairs whose truth can't be told (a default name on either side) aren't
counted. Precision is of the confident pairs (confidence at least --threshold, by default the
match.confident setting's 0.8); recall is the confident right pairs over the Xg functions whose
name Yg has once. The target is a precision of at least 99%.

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
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, ghidra_install, ghidra_version  # noqa: E402

# Names that tell nothing of which function it is: default ones, and a section's name a function
# was given.
DEFAULT = re.compile(r"^((FUN|thunk_FUN|LAB|SUB|UNK|DAT)_|\.)")
# The linker's stub group in front of a PLT stub's name differs from build to build.
STUB_GROUP = re.compile(r"^[0-9a-f]{8}\.")


def run(cmd: list[str]) -> str:
    done = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    if done.returncode != 0:
        raise SystemExit(f"{' '.join(cmd[:3])} failed: {done.stderr[-2000:]}")
    return done.stdout


def programs_of(cli: pathlib.Path, project: pathlib.Path) -> dict[str, set[str]]:
    """Each folder's programs, by folder name."""
    out: dict[str, set[str]] = collections.defaultdict(set)
    folder = "/"
    for line in run([str(cli), "project", "ls", str(project)]).splitlines():
        if line.startswith("/"):
            folder = line.strip()
        elif line.strip().endswith("Program"):
            out[folder].add(line.split()[0])
    return out


def names_of(cli: pathlib.Path, project: pathlib.Path, program: str) -> dict[str, str]:
    """A program's functions: entry to name."""
    out = {}
    for line in run([str(cli), "dump", str(project), program, "--kind", "function"]).splitlines():
        if line.startswith("{"):
            f = json.loads(line)
            if not f.get("external"):
                out[f["entry"]] = f["name"]
    return out


def target_of(project: pathlib.Path) -> str:
    """What a corpus project's programs were built for: its name without the hash."""
    return project.stem.rsplit("-", 1)[0]


def triples(cli: pathlib.Path, projects: list[pathlib.Path]):
    """(Xg, Ys, Yg) as (project, program) each: Ys and Yg one build of a program at level Y, in
    one project, and Xg the program built with names at another level X, in any project of the
    same target."""
    listed = {p: programs_of(cli, p) for p in projects}
    levels = collections.defaultdict(list)  # (target, level, kind) -> [(project, folder)]
    for p, folders in listed.items():
        for folder in folders:
            m = re.search(r"/(O[0-9sz])([gs])$", folder)
            if m:
                levels[(target_of(p), m.group(1), m.group(2))].append((p, folder))
    for (target, level_y, kind), stripped in sorted(levels.items()):
        if kind != "s":
            continue
        for project, ys in stripped:
            yg = next((f for p, f in levels.get((target, level_y, "g"), []) if p == project), None)
            if yg is None:
                continue
            for (t, level_x, kind_x), named in sorted(levels.items()):
                if t != target or kind_x != "g" or level_x == level_y:
                    continue
                for px, xg in named:
                    for program in sorted(listed[project][ys] & listed[project][yg] & listed[px][xg]):
                        yield (px, f"{xg}/{program}"), (project, f"{ys}/{program}"), (project, f"{yg}/{program}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus-dir")
    parser.add_argument("--ghidra")
    parser.add_argument("--cli")
    parser.add_argument("--only", default="programs-*")
    parser.add_argument("--count", type=int, default=40, help="program triples at most")
    parser.add_argument("--threshold", type=float, default=0.8)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--show", type=int, default=5, help="wrong confident pairs to show")
    args = parser.parse_args()
    install = ghidra_install(args.ghidra)
    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli) if args.cli else default_cli()
    projects = sorted(p for d in (corpus / "projects").glob(f"ghidra-{ghidra_version(install)}-*") for p in d.glob("*.gpr") if fnmatch.fnmatch(p.stem, args.only))
    found = list(triples(cli, projects))
    random.Random(args.seed).shuffle(found)
    found = found[: args.count]
    if not found:
        raise SystemExit("no triples")
    totals = collections.Counter()
    by_matcher = collections.defaultdict(collections.Counter)
    wrong = []
    ran = 0
    for (px, xg), (project, ys), (_, yg) in found:
        truth = names_of(cli, project, yg)
        stripped = names_of(cli, project, ys)
        # Ys and Yg one build: their functions at the same addresses.
        if not stripped or len(set(stripped) & set(truth)) < 0.8 * len(stripped):
            print(f"{project.stem}: {ys} and {yg} aren't one build; left out")
            continue
        ran += 1
        mine = names_of(cli, px, xg)
        once = collections.Counter(truth.values())
        knowable = {n for n in mine.values() if not DEFAULT.match(n) and once[n] == 1}
        right = 0
        for line in run([str(cli), "match", str(px), xg, ys, "--b-target", str(project), "--json"]).splitlines():
            r = json.loads(line)
            if r["t"] != "pair":
                continue
            name, true_name = r["a_name"], truth.get(r["b"])
            if true_name is None or DEFAULT.match(name) or DEFAULT.match(true_name):
                continue
            ok = STUB_GROUP.sub("", name) == STUB_GROUP.sub("", true_name)
            confident = r["confidence"] >= args.threshold
            by_matcher[r["by"]]["confident" if confident else "unsure"] += 1
            by_matcher[r["by"]][("right" if ok else "wrong") + ("" if confident else "_unsure")] += 1
            if confident:
                totals["confident"] += 1
                totals["right" if ok else "wrong"] += 1
                right += ok
                if not ok:
                    wrong.append((target_of(project), xg, ys, r, true_name))
            else:
                totals["unsure"] += 1
                totals["unsure_right" if ok else "unsure_wrong"] += 1
        totals["knowable"] += len(knowable)
        totals["recalled"] += min(right, len(knowable))
        print(f"{target_of(project)}: {xg} / {ys}: {right} of {len(knowable)} named right", flush=True)
    precision = totals["right"] / totals["confident"] if totals["confident"] else 1.0
    recall = totals["recalled"] / totals["knowable"] if totals["knowable"] else 1.0
    print(f"\n{ran} triples: {totals['confident']} confident pairs, {totals['wrong']} wrong: precision {precision:.4f}; recall {recall:.4f}; "
          f"{totals['unsure']} not confident ({totals['unsure_right']} right, {totals['unsure_wrong']} wrong)")
    for matcher, c in sorted(by_matcher.items()):
        print(f"  {matcher}: {dict(c)}")
    for project, xg, ys, r, true_name in wrong[: args.show]:
        print(f"  wrong: {project} {xg} -> {ys}: {r['a_name']} at {r['b']}, truly {true_name}, by {r['by']} ({r['confidence']:.2f}, {r['similarity']:.2f})")
    print("precision is at least 0.99" if precision >= 0.99 else "precision is below 0.99")
    return 0 if precision >= 0.99 else 1


if __name__ == "__main__":
    sys.exit(main())
