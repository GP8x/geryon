#!/usr/bin/env python3
"""Compares `geryon-cli dump` with the golden data, record kind by record kind.

Usage:
  compare.py [--corpus-dir DIR] [--cli PATH] [--only GLOB] [--kind KIND ...] [--jobs N]
             [--examples N] [--report FILE]

For every corpus binary the oracle analyzed, dumps its program from the Ghidra project with
geryon-cli and compares each record kind Geryon writes with <golden>/<sha256>/reopen.jsonl.gz:
what Ghidra shows when it opens the saved program (make-golden.py --reopen). Where that
snapshot is missing, the analyzed one stands in; it was dumped in the analysis session and can
still hold that session's in-memory state (e.g. stale entries in the sorted data type list).
A kind matches for a binary when both sides hold the same records in the same order, after
the allow-list below. Prints, per kind, how many binaries match and how many records
differ, with examples. Run with `python3 -I`; only the standard library is used.

Memory: layouts are compared record by record from the two files, so they take the same
memory for any program; every other kind is held in Python objects, about ten times its JSON,
for each job. So the benchmark program (12M records) is compared only when --only names
it, and then only with --kind layout. Dumps are written to scratch on disk, never to /tmp,
which can be RAM.

Allow-list (each entry is a reviewed, documented difference):
  runtime-options   golden "option" records Geryon doesn't write: options Ghidra registers
                    at run time (analyzers, loader-dependent getters) and never stores, so
                    no reader of the file can know them.
  comment-grouping  an address's comment history where one side's versions are the other's
                    with some run together: getCommentHistory makes a version of the changes
                    made in one millisecond, so how many there are is down to timing. The
                    newest text must be the same, and the other versions in the same order;
                    or, for a comment only ever added to, every version on both sides a state
                    it passed through (each the start of the next newer one).
  geryon-maps       Geryon's own property maps ("Geryon Classes", "Geryon Class Roles",
                    "Geryon Overwritten", "Geryon Provenance" …): what Geryon keeps in the program
                    of what it learned, which Ghidra never writes; set aside on its side.
  elf-info-order    the ids of the ELF loader's ElfComment[n] and gnu.build.attribute_ labels,
                    when the same labels have the same ids between them: StandardElfInfoProducer
                    runs its readers in Map.of's order, which is random for each JVM, and those
                    are the two that make labels.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import fnmatch
import gzip
import json
import pathlib
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, work_root  # noqa: E402


LAYOUT_PREFIX = '{"t":"layout"'


def load(path: pathlib.Path, opener=open) -> list[dict]:
    with opener(path, "rt", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def load_dump(path: pathlib.Path) -> tuple[list[dict], bool]:
    """Geryon's records, and whether the dump stopped mid-record (a crash)."""
    records = []
    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line.strip() or line.startswith(LAYOUT_PREFIX):  # compare_layouts reads those
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                return records, True
    return records, False


ELF_INFO_LABELS = ("ElfComment[", "gnu.build.attribute_")


def is_subsequence(short: list, long: list) -> bool:
    it = iter(long)
    return all(any(x == y for y in it) for x in short)


def appended_states(first: list, second: list) -> bool:
    """Both lists (newest first) are states of one comment that was only added to: together, each
    version is the start of the next newer one."""
    for versions in (first, second):
        if any(len(a) <= len(b) for a, b in zip(versions, versions[1:])):
            return False
    states = sorted(set(first) | set(second), key=len, reverse=True)
    return all(newer.startswith(older) for newer, older in zip(states, states[1:]))


def allowed(kind: str, golden: list[dict], mine: list[dict]) -> tuple[list[dict], int]:
    """Golden records after the allow-list, and how many it set aside (or took as Geryon's)."""
    if kind == "option":
        have = {(r["list"], r["name"]) for r in mine}
        kept = [r for r in golden if (r["list"], r["name"]) in have]
        return kept, len(golden) - len(kept)
    if kind == "comhist":
        # comment-grouping: where the versions differ only in how they were run together,
        # Geryon's stand in for the golden ones.
        def groups(records: list[dict]) -> dict:
            out: dict = collections.defaultdict(list)
            for r in records:
                out[(r["a"], r["kind"])].append(r)
            return out
        theirs, ours = groups(golden), groups(mine)
        taken: dict = {}
        for key, versions in theirs.items():
            other = ours.get(key)
            if other is None:
                continue
            t = [r["text"] for r in sorted(versions, key=lambda r: r["i"])]
            o = [r["text"] for r in sorted(other, key=lambda r: r["i"])]
            if t != o and t[0] == o[0] and (is_subsequence(t, o) or is_subsequence(o, t) or appended_states(t, o)):
                taken[key] = other
        if not taken:
            return golden, 0
        out, done = [], set()
        for r in golden:
            key = (r["a"], r["kind"])
            if key not in taken:
                out.append(r)
            elif key not in done:
                done.add(key)
                out.extend(taken[key])
        return out, sum(len(theirs[k]) for k in taken)
    if kind == "symbol":
        # elf-info-order: the two readers' labels, the same but for their ids, which are the
        # same ids between them.
        def strip(r: dict) -> str:
            return json.dumps({k: v for k, v in r.items() if k != "id"}, sort_keys=True)
        theirs = [r for r in golden if r.get("name", "").startswith(ELF_INFO_LABELS) and not r.get("external")]
        ours = [r for r in mine if r.get("name", "").startswith(ELF_INFO_LABELS) and not r.get("external")]
        if not theirs or theirs == ours:
            return golden, 0
        if collections.Counter(map(strip, theirs)) != collections.Counter(map(strip, ours)):
            return golden, 0
        if sorted(r["id"] for r in theirs) != sorted(r["id"] for r in ours):
            return golden, 0
        pending: dict = collections.defaultdict(list)
        for r in ours:
            pending[strip(r)].append(r)
        out, moved = [], 0
        for r in golden:
            if r in theirs:
                mine_r = pending[strip(r)].pop(0)
                moved += mine_r["id"] != r["id"]
                out.append(mine_r)
            else:
                out.append(r)
        return out, moved
    return golden, 0


def new_field_stats() -> dict:
    stats: dict[str, dict] = collections.defaultdict(lambda: {"golden": 0, "equal": 0, "extra": 0, "examples": []})
    _ = stats["(rows)"]
    return stats


def compare_fields(stats: dict, a: str, theirs: list, ours: list, examples: int) -> None:
    """One address's layouts, field by field: per field name, how many golden fields Geryon
    has with the same placement and text (the n-th field of a name to the n-th), how many it
    adds, and the first difference. "(rows)" counts layouts whose row numbering differs."""
    rows = stats["(rows)"]
    rows["golden"] += 1
    if [(f[0], f[1]) for f in theirs] == [(f[0], f[1]) for f in ours]:
        rows["equal"] += 1
    elif len(rows["examples"]) < examples:
        rows["examples"].append({"a": a, "golden": [f[:2] for f in theirs], "geryon": [f[:2] for f in ours]})
    by_name = collections.defaultdict(list)
    for f in ours:
        by_name[f[0]].append(f)
    counts = collections.Counter()
    for f in theirs:
        s = stats[f[0]]
        s["golden"] += 1
        i = counts[f[0]]
        counts[f[0]] += 1
        mine_f = by_name[f[0]][i] if i < len(by_name[f[0]]) else None
        if mine_f is not None and mine_f[2:] == f[2:]:
            s["equal"] += 1
        elif len(s["examples"]) < examples:
            s["examples"].append({"a": a, "golden": f[2:], "geryon": mine_f[2:] if mine_f else None})
    for name, fs in by_name.items():
        if len(fs) > counts[name]:
            stats[name]["extra"] += len(fs) - counts[name]
            if len(stats[name]["examples"]) < examples:
                stats[name]["examples"].append({"a": a, "golden": None, "geryon": fs[counts[name]][2:]})


def compare_layouts(mine_path: pathlib.Path, golden_path: pathlib.Path, examples: int,
                    text_only: bool = False, skip: frozenset[str] = frozenset()) -> tuple[dict, bool, list]:
    """Geryon's layouts against the golden ones, a record at a time: both files come in
    address order, so only records out of step wait for their partner, and the memory taken
    doesn't grow with the program. Returns the kind's result, whether the dump was cut short
    (a crash), and its error records. `text_only` leaves rows and positions out, for layouts
    whose formats were edited (fields-check.py), and fields named in `skip` go unexamined."""
    stats = new_field_stats()
    k = {"geryon": 0, "golden": 0, "allowed": 0, "equal": True, "missing": 0, "extra": 0, "order_only": False,
         "example_missing": None, "example_extra": None}
    errors: list[dict] = []
    truncated = False
    waiting_golden: dict[str, list] = {}
    waiting_mine: dict[str, list] = {}

    def pair(a: str, theirs: list, ours: list) -> None:
        if text_only:
            # A separator's dots follow the width of '.' in the font, which is Java's.
            plain = lambda fields: [[f[0], 0, 0, 0, "" if f[0] == "Separator" else f[4]]  # noqa: E731
                                    for f in fields if f[0] not in skip]
            theirs, ours = plain(theirs), plain(ours)
        compare_fields(stats, a, theirs, ours, examples)
        if theirs != ours:
            k["equal"] = False
            k["missing"] += 1
            k["extra"] += 1
            if k["example_missing"] is None:
                k["example_missing"] = json.dumps({"a": a, "f": theirs, "t": "layout"}, sort_keys=True)
                k["example_extra"] = json.dumps({"a": a, "f": ours, "t": "layout"}, sort_keys=True)

    def next_mine(f) -> dict | None:
        nonlocal truncated
        for line in f:
            if not line.strip():
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                truncated = True
                return None
            if r.get("t") == "error":
                errors.append(r)
            elif r.get("t") == "layout":
                return r
        return None

    with gzip.open(golden_path, "rt", encoding="utf-8") as g, mine_path.open(encoding="utf-8", errors="replace") as m:
        golden_left = mine_left = True
        while golden_left or mine_left:
            theirs = None
            if golden_left:
                while (line := next(g, None)) is not None and (not line.strip() or line.startswith('{"t":"palette"')):
                    pass
                golden_left = line is not None
                theirs = json.loads(line) if golden_left else None
            ours = next_mine(m) if mine_left else None
            mine_left = mine_left and ours is not None
            k["golden"] += theirs is not None
            k["geryon"] += ours is not None
            if theirs is not None and ours is not None and theirs["a"] == ours["a"]:
                pair(theirs["a"], theirs["f"], ours["f"])
                continue
            # Out of step: each waits for the other side's record of its address.
            if theirs is not None or ours is not None:
                k["equal"] = False
            if theirs is not None:
                if theirs["a"] in waiting_mine:
                    pair(theirs["a"], theirs["f"], waiting_mine.pop(theirs["a"]))
                else:
                    waiting_golden[theirs["a"]] = theirs["f"]
            if ours is not None:
                if ours["a"] in waiting_golden:
                    pair(ours["a"], waiting_golden.pop(ours["a"]), ours["f"])
                else:
                    waiting_mine[ours["a"]] = ours["f"]
    for a, f in waiting_golden.items():
        compare_fields(stats, a, f, [], examples)
        k["missing"] += 1
        k["example_missing"] = k["example_missing"] or json.dumps({"a": a, "f": f, "t": "layout"}, sort_keys=True)
    for a, f in waiting_mine.items():
        for field in f:
            stats[field[0]]["extra"] += 1
        k["extra"] += 1
        k["example_extra"] = k["example_extra"] or json.dumps({"a": a, "f": f, "t": "layout"}, sort_keys=True)
    k["order_only"] = not k["equal"] and k["missing"] == 0 and k["extra"] == 0
    k["fields"] = dict(stats)
    return k, truncated, errors


def compare_one(cli: pathlib.Path, corpus: pathlib.Path, golden_root: pathlib.Path, sha: str, entry: dict,
                kinds: list[str] | None, examples: int = 3) -> dict:
    project = corpus / entry["project"]
    snapshot = golden_root / sha / "reopen.jsonl.gz"
    phase = "reopen" if snapshot.is_file() else "analyzed"
    listing = golden_root / sha / "listing.jsonl.gz"
    layouts = bool(kinds) and "layout" in kinds and listing.is_file()
    others = None if kinds is None else [k for k in kinds if k != "layout"]
    result = {"sha256": sha, "id": entry["ids"][0], "phase": phase, "truncated": False, "kinds": {}, "errors": []}
    work = work_root(None, "compare")
    # Batch imports land in a folder named after the project; explicit imports (programs
    # with companion files, such as PE+PDB) at the program path itself.
    for program in ("/" + project.stem + entry["program"], entry["program"]):
        with tempfile.NamedTemporaryFile(suffix=".jsonl", dir=work) as tmp:
            cmd = [str(cli), "dump", str(project), program, "-o", tmp.name, "--phase", phase]
            for k in kinds or []:
                cmd += ["--kind", k]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            dumped = pathlib.Path(tmp.name)
            wrote = dumped.stat().st_size > 0
            if proc.returncode != 0 and not wrote and "folder not found" in proc.stderr:
                continue  # the other path
            result["exit"] = proc.returncode
            result["stderr"] = proc.stderr.strip()[-300:]
            if layouts:
                result["kinds"]["layout"], cut, errors = compare_layouts(dumped, listing, examples)
                result["truncated"] = result["truncated"] or cut
                result["errors"] += errors
            if others != []:  # every kind Geryon writes (None), or those asked for
                mine, cut = load_dump(dumped)
                result["truncated"] = result["truncated"] or cut
                result["errors"] += [r for r in mine if r["t"] == "error"]
                compare_records(result, mine, golden_root / sha, phase, others, examples)
            break
    else:
        result["exit"] = proc.returncode
        result["stderr"] = proc.stderr.strip()[-300:]
    return result


def compare_records(result: dict, mine: list[dict], golden_dir: pathlib.Path, phase: str, kinds: list[str] | None,
                    examples: int, ignore: tuple[str, ...] = (), drop=None) -> None:
    """The record kinds held in memory, as lists of the same records in the same order, without
    the fields in `ignore`, and without the records `drop` takes on either side."""
    golden = load(golden_dir / f"{phase}.jsonl.gz", gzip.open)
    # geryon-maps: Geryon's own property maps.
    mine = [r for r in mine if not (r.get("t") == "prop" and str(r.get("map", "")).startswith("Geryon "))]
    if drop is not None:
        mine = [r for r in mine if not drop(r)]
        golden = [r for r in golden if not drop(r)]
    for r in (*mine, *golden):
        for field in ignore:
            r.pop(field, None)
    # Raw p-code has a file of its own (OraclePcode.java).
    pcode = golden_dir / "pcode.jsonl.gz"
    if phase == "import":
        # Ghidra's import snapshot has no p-code of its own: OraclePcode runs on the reopened one.
        mine = [r for r in mine if r["t"] != "pcode"]
    elif pcode.is_file() and (kinds is None or "pcode" in kinds):
        golden += load(pcode, gzip.open)
    # Every kind either side has here; main() keeps those Geryon writes somewhere, so a kind
    # Geryon leaves out of one program still counts against it.
    present = ({r["t"] for r in mine} | {r["t"] for r in golden}) - {"error"}
    for kind in sorted(kinds or present):
        a = [r for r in mine if r["t"] == kind]
        b, set_aside = allowed(kind, [r for r in golden if r["t"] == kind], a)
        if kind == "function" and b and "signature_source" not in b[0]:
            # Older goldens have no signature_source.
            a = [{k: v for k, v in r.items() if k != "signature_source"} for r in a]
        if kind == "namespace" and not b:
            # Older goldens have no namespace records (the global one is in every dump now).
            continue
        if kind == "comhist":
            if not b and any(r["t"] == "comment" for r in golden):
                # A golden made before comment history was dumped; Ghidra records it for every comment.
                continue
            # When a comment was made is never the same twice.
            a = [{k: v for k, v in r.items() if k != "date"} for r in a]
            b = [{k: v for k, v in r.items() if k != "date"} for r in b]
        if kind == "labelhist":
            # Nor when a label was (the Add To Program snapshots).
            a = [{k: v for k, v in r.items() if k != "date"} for r in a]
            b = [{k: v for k, v in r.items() if k != "date"} for r in b]
        k = {"geryon": len(a), "golden": len(b), "allowed": set_aside, "equal": a == b}
        if a != b:
            ca = collections.Counter(json.dumps(r, sort_keys=True) for r in a)
            cb = collections.Counter(json.dumps(r, sort_keys=True) for r in b)
            k["missing"] = sum((cb - ca).values())
            k["extra"] = sum((ca - cb).values())
            k["example_missing"] = next(iter(cb - ca), None)
            k["example_extra"] = next(iter(ca - cb), None)
            k["order_only"] = k["missing"] == 0 and k["extra"] == 0
        result["kinds"][kind] = k


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--cli")
    ap.add_argument("--only", help="glob over corpus ids")
    ap.add_argument("--kind", action="append", help="compare only these kinds (default: all Geryon writes)")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--examples", type=int, default=3)
    ap.add_argument("--report")
    args = ap.parse_args()

    corpus = corpus_dir(args.corpus_dir)
    cli = pathlib.Path(args.cli).resolve() if args.cli else default_cli()
    golden_root = sorted((corpus / "golden").glob("ghidra-*"))[-1]
    index = json.loads((golden_root / "index.json").read_text())["binaries"]
    is_bench = lambda e: all(i.startswith("bench/") for i in e["ids"])  # noqa: E731
    todo = [(sha, e) for sha, e in sorted(index.items()) if e.get("status") == "ok"
            and (golden_root / sha / "analyzed.jsonl.gz").exists()
            and (any(fnmatch.fnmatch(i, args.only) for i in e["ids"]) if args.only else not is_bench(e))
            and ("layout" not in (args.kind or ()) or (golden_root / sha / "listing.jsonl.gz").exists())]
    if any(is_bench(e) for _, e in todo) and args.kind != ["layout"]:
        ap.error("the benchmark program is compared by layout only (--kind layout): its other records "
                 "would take more memory than this machine has")
    print(f"comparing {len(todo)} programs with {golden_root.name} using {cli}")
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        results = list(pool.map(lambda t: compare_one(cli, corpus, golden_root, t[0], t[1], args.kind, args.examples), todo))
    stale = sum(1 for r in results if r["phase"] != "reopen")
    if stale:
        print(f"{stale} programs have no reopen snapshot and were compared with the analyzed one")

    per_kind = collections.defaultdict(lambda: {"binaries": 0, "equal": 0, "order_only": 0, "records": 0,
                                                "missing": 0, "extra": 0, "allowed": 0, "examples": []})
    failed = [r for r in results if r["exit"] != 0 and (not r["kinds"] or r["truncated"])]
    implemented = set(args.kind or ()) or {kind for r in results for kind, k in r["kinds"].items() if k["geryon"]}
    for r in results:
        r["kinds"] = {kind: k for kind, k in r["kinds"].items() if kind in implemented}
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
                    s["examples"].append({"id": r["id"], "missing": k.get("example_missing"),
                                          "extra": k.get("example_extra")})
    fields = collections.defaultdict(lambda: {"golden": 0, "equal": 0, "extra": 0, "examples": []})
    for r in results:
        for name, f in r["kinds"].get("layout", {}).get("fields", {}).items():
            s = fields[name]
            for key in ("golden", "equal", "extra"):
                s[key] += f[key]
            for ex in f["examples"]:
                if len(s["examples"]) < args.examples:
                    s["examples"].append(dict(ex, id=r["id"]))
    if fields:
        print(f"\n{'field':28} {'golden':>9} {'equal':>9} {'%':>7} {'extra':>8}")
        for name in sorted(fields, key=lambda n: -fields[n]["golden"]):
            s = fields[name]
            pct = 100.0 * s["equal"] / s["golden"] if s["golden"] else 0.0
            print(f"{name:28} {s['golden']:>9} {s['equal']:>9} {pct:>6.2f}% {s['extra']:>8}")
        for name in sorted(fields, key=lambda n: -fields[n]["golden"]):
            for ex in fields[name]["examples"]:
                print(f"\n  {name} at {ex['a']} in {ex['id']}:\n    golden {json.dumps(ex['golden'])[:300]}"
                      f"\n    geryon {json.dumps(ex['geryon'])[:300]}")
    print(f"\n{'kind':12} {'binaries equal':>16} {'golden records':>15} {'missing':>8} {'extra':>8} {'allowed':>8}")
    for kind in sorted(per_kind):
        s = per_kind[kind]
        print(f"{kind:12} {s['equal']:>7}/{s['binaries']:<8} {s['records']:>15} {s['missing']:>8} {s['extra']:>8} "
              f"{s['allowed']:>8}" + ("  (some differ only in order)" if s["order_only"] else ""))
    for kind in sorted(per_kind):
        for ex in per_kind[kind]["examples"]:
            print(f"\n  {kind} in {ex['id']}:\n    missing {(ex['missing'] or '')[:300]}\n    extra   {(ex['extra'] or '')[:300]}")
    if failed:
        print(f"\n{len(failed)} programs failed to dump, e.g. {failed[0]['id']}: {failed[0]['stderr']}")
    with_errors = [r for r in results if r["errors"]]
    if with_errors:
        print(f"{len(with_errors)} dumps have error records, e.g. {with_errors[0]['id']}: {with_errors[0]['errors'][0]}")
    if args.report:
        pathlib.Path(args.report).write_text(json.dumps({"kinds": per_kind, "results": results}, indent=1) + "\n")
    ok = not failed and not with_errors and all(s["equal"] == s["binaries"] for s in per_kind.values())
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
