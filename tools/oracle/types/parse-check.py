#!/usr/bin/env python3
"""The C parser's oracle: headers parsed by Ghidra and by Geryon, compared.

Each job is a parse as the Parse C Source dialog's "Parse to File" runs it: header files, include
paths, an options text and an architecture. Ghidra 12.2 runs them all in one headless session
(tools/oracle/java/OracleTypes.java, parse=), then `geryon-cli types parse` runs each, and the two
are compared: the preprocessor's output (<archive>_CParser.out) byte for byte, the preprocessor's
messages, and (once the C parser is ported) the archives as type dumps.

Jobs come from parser profiles or from case files:

    python3 -I tools/oracle/types/parse-check.py --case tools/oracle/types/parse-cases/cases.jsonl
    python3 -I tools/oracle/types/parse-check.py --prf linux_64 --map /data/HeaderFiles=/home/me/HeaderFiles

A case file holds a job a JSON line, {"name", "files", "includes", "options", "language",
"compiler"}, its paths relative to the case file's directory. A profile is read as ParseDialog
reads one (its include paths, -I options and files with the first --map FROM=TO prefix that
matches replaced); Geryon is given
the profile itself with the same --map, so its profile reading is checked too.

Both run with an empty working directory of their own as Java's user.dir (where #include "x"
looks first). Headless Ghidra runs with private configuration and cache folders under the work
directory. Standard library only.
"""

import argparse
import json
import re
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import REPO, default_cli, ghidra_install, work_root  # noqa: E402

ORACLE_JAVA = REPO / "tools" / "oracle" / "java"


def read_profile(path: pathlib.Path) -> dict:
    """ParseDialog.loadProfile: sections split by blank lines, lines trimmed."""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    i = 0
    sections = []
    for _ in range(3):
        sec = []
        while i < len(lines):
            line = lines[i].strip()
            i += 1
            if not line:
                break
            sec.append(line)
        sections.append(sec)
    rest = [ln.strip() for ln in lines[i:] if ln.strip()]
    return {"files": sections[0], "options": "".join(ln + "\n" for ln in sections[1]), "includes": sections[2],
            "language": rest[0] if rest else None, "compiler": rest[1] if len(rest) > 1 else None}


def write_profile(prof: dict, path: pathlib.Path) -> None:
    """A profile's sections written back as ParseDialog saves them."""
    text = "".join(f + "\n" for f in prof["files"]) + "\n" + prof["options"] + "\n"
    text += "".join(d + "\n" for d in prof["includes"]) + "\n"
    text += (prof["language"] or "") + "\n\n" + (prof["compiler"] or "") + "\n"
    path.write_text(text)


def extended_profiles(extended: str, names: list[str], install: pathlib.Path, work: pathlib.Path) -> list[str]:
    """Each named profile Ghidra stops early on, again with the smallest change that lets it
    finish (options added, file lines left out), written beside the work as <name>+ext.prf."""
    out = []
    changes = [json.loads(ln) for ln in pathlib.Path(extended).read_text().splitlines() if ln.strip()]
    for c in changes:
        if names and c["profile"] not in names:
            continue
        src = install / "Ghidra" / "Features" / "Base" / "data" / "parserprofiles" / f"{c['profile']}.prf"
        prof = read_profile(src)
        prof["options"] += "".join(o + "\n" for o in c.get("add_options", []))
        drop = set(c.get("drop_files", []))
        prof["files"] = [f for f in prof["files"] if f not in drop]
        path = work / f"{c['profile']}+ext.prf"
        write_profile(prof, path)
        out.append(str(path))
    return out


def remap(maps: list[tuple[str, str]], p: str) -> str:
    for a, b in maps:
        if p.startswith(a):
            return b + p[len(a):]
    return p


def jobs_from(args) -> list[dict]:
    jobs = []
    maps = [tuple(m.split("=", 1)) for m in args.map]
    install = ghidra_install(args.ghidra)
    for name in args.prf:
        p = pathlib.Path(name)
        if not p.is_file():
            p = install / "Ghidra" / "Features" / "Base" / "data" / "parserprofiles" / f"{name}.prf"
        prof = read_profile(p)
        options = "".join(("-I" + remap(maps, ln[2:]) if ln.startswith("-I") else ln) + "\n"
                          for ln in prof["options"].splitlines())
        if not (prof["language"] and prof["compiler"]):
            # createFileArchive refuses one without the other (and the dialog won't parse to a
            # file without both): such a profile is parsed without an architecture.
            prof["language"] = prof["compiler"] = None
        jobs.append({"name": p.stem, "files": [remap(maps, f) for f in prof["files"]],
                     "includes": [remap(maps, d) for d in prof["includes"]], "options": options,
                     "language": prof["language"], "compiler": prof["compiler"], "prf": str(p)})
    for case_file in args.case:
        base = pathlib.Path(case_file).resolve().parent
        for line in pathlib.Path(case_file).read_text().splitlines():
            if not line.strip():
                continue
            job = json.loads(line)
            if args.only and job["name"] not in args.only:
                continue
            job["files"] = [str(base / f) for f in job.get("files", [])]
            job["includes"] = [str(base / d) for d in job.get("includes", [])]
            job.setdefault("options", "")
            job.setdefault("language", None)
            job.setdefault("compiler", None)
            jobs.append(job)
    return jobs


def run_ghidra(install: pathlib.Path, jobs: list[dict], work: pathlib.Path) -> pathlib.Path:
    out = work / "ghidra"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    cwd = work / "cwd-ghidra"
    shutil.rmtree(cwd, ignore_errors=True)
    cwd.mkdir()
    # Ghidra refuses a project under a path with an element starting with '.' (~/.cache): the
    # project (a 16-byte import) goes in a temporary directory of its own.
    project = pathlib.Path(tempfile.mkdtemp(prefix="geryon-parse-check-"))
    listed = work / "jobs.jsonl"
    listed.write_text("".join(json.dumps({k: v for k, v in j.items() if k != "prf"}) + "\n" for j in jobs))
    host = work / "host.bin"
    host.write_bytes(bytes(16))
    empty = work / "none.txt"
    empty.write_text("")
    env = dict(os.environ, XDG_CONFIG_HOME=str(work / "xdg" / "config"), XDG_CACHE_HOME=str(work / "xdg" / "cache"))
    cmd = [str(install / "support" / "analyzeHeadless"), str(project), "parse", "-import", str(host), "-noanalysis",
           "-loader", "BinaryLoader", "-processor", "x86:LE:32:default", "-scriptPath", str(ORACLE_JAVA),
           "-preScript", "OracleTypes.java", f"parse={listed}", f"files={empty}", f"out={out}", "-deleteProject",
           "-log", str(work / "ghidra.log")]
    try:
        run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, cwd=cwd)
    finally:
        shutil.rmtree(project, ignore_errors=True)
    (work / "ghidra.stdout").write_text(run.stdout)
    if run.returncode != 0 or "SCRIPT ERROR" in run.stdout:
        raise SystemExit(f"Ghidra failed:\n{run.stdout[-3000:]}")
    return out


def run_geryon(cli: pathlib.Path, jobs: list[dict], maps: list[str], work: pathlib.Path, full: bool) -> pathlib.Path:
    out = work / "geryon"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    cwd = work / "cwd-geryon"
    shutil.rmtree(cwd, ignore_errors=True)
    cwd.mkdir()
    for j in jobs:
        # The compatible mode, whatever the default for headers that aren't a shipped profile.
        cmd = [str(cli), "types", "parse", str(out / f"{j['name']}.gdt"), "--cwd", str(cwd), "--mode", "ghidra",
               "--messages", str(out / f"{j['name']}.cpp-messages")]
        cmd += ["--result", str(out / f"{j['name']}.messages.json")] if full else ["--preprocess-only"]
        if full and "prf" not in j and j.get("language") and j.get("compiler"):
            cmd += ["--language", j["language"], "--compiler", j["compiler"]]
        if "prf" in j:
            cmd += ["--prf", j["prf"]] + [f"--map={m}" for m in maps]
            if full and not (j.get("language") and j.get("compiler")):
                cmd += ["--no-architecture"]
        else:
            for f in j["files"]:
                cmd += ["--file", f]
            for d in j["includes"]:
                cmd += ["--include", d]
            for o in j["options"].splitlines():
                cmd += [f"--option={o}"]
        run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd)
        (out / f"{j['name']}.stderr").write_bytes(run.stderr)
        if run.returncode not in (0, 1):
            print(f"{j['name']}: geryon-cli exited {run.returncode}: {run.stderr.decode(errors='replace')[-2000:]}")
        gdt = out / f"{j['name']}.gdt"
        if full and gdt.is_file():
            subprocess.run([str(cli), "types", "dump", str(gdt), "-o", str(out / f"{j['name']}.jsonl")], check=True)
    return out


# Object.toString of the parser's Declaration ("BAD data type struct size") carries an identity hash.
OBJECT_HASH = re.compile(r"(ghidra\.app\.util\.cparser\.C\.Declaration)@[0-9a-f]+")


def compare_results(g: dict, y: dict, show: int) -> list[str]:
    """OracleTypes' messages.json against geryon-cli's --result: outcome, C messages, error, count."""
    diffs = []
    for key in ("ok", "count"):
        if g.get(key) != y.get(key):
            diffs.append(f"{key}: Ghidra {g.get(key)!r}, Geryon {y.get(key)!r}")
    for key in ("c", "error"):
        a = OBJECT_HASH.sub(r"\1@*", g.get(key) or "")
        b = OBJECT_HASH.sub(r"\1@*", y.get(key) or "")
        if a != b:
            diffs.append(f"{key} differs: " + "\n".join(compare_text(a.encode(), b.encode(), show)))
    return diffs


def compare_text(a: bytes, b: bytes, show: int) -> list[str]:
    if a == b:
        return []
    la = a.split(b"\n")
    lb = b.split(b"\n")
    out = [f"{len(la)} lines (Ghidra) vs {len(lb)} (Geryon)"]
    shown = 0
    for i in range(max(len(la), len(lb))):
        x = la[i] if i < len(la) else None
        y = lb[i] if i < len(lb) else None
        if x != y:
            out.append(f"  line {i + 1}:\n    ghidra: {x!r}\n    geryon: {y!r}")
            shown += 1
            if shown >= show:
                break
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--prf", action="append", default=[], help="a parser profile's name or path (repeatable)")
    ap.add_argument("--map", action="append", default=[], help="FROM=TO prefix replacement for a profile's paths")
    ap.add_argument("--case", action="append", default=[], help="a case file of jobs (JSON lines)")
    ap.add_argument("--only", action="append", default=[], help="only these cases (by name)")
    ap.add_argument("--work", help="work directory (default under ~/.cache)")
    ap.add_argument("--ghidra", help="Ghidra install")
    ap.add_argument("--cli", help="geryon-cli")
    ap.add_argument("--show", type=int, default=5, help="differences to show a job")
    ap.add_argument("--reuse", action="store_true", help="reuse Ghidra's results from the last run in --work")
    ap.add_argument("--preprocess-only", action="store_true", help="compare the preprocessor's output and messages only")
    ap.add_argument("--extended", help="a file of changes that let Ghidra finish a profile: each --prf named there "
                    "(all of them if no --prf) is parsed again as <name>+ext with them")
    ap.add_argument("--extended-only", action="store_true", help="with --extended, only the changed profiles")
    args = ap.parse_args()
    work = work_root(args.work, "parse-check")
    if args.extended:
        ext = extended_profiles(args.extended, args.prf, ghidra_install(args.ghidra), work)
        args.prf = ext if args.extended_only else args.prf + ext
    jobs = jobs_from(args)
    if not jobs:
        raise SystemExit("no jobs: give --prf or --case")
    install = ghidra_install(args.ghidra)
    cli = pathlib.Path(args.cli) if args.cli else default_cli()
    gout = work / "ghidra" if args.reuse else run_ghidra(install, jobs, work)
    full = not args.preprocess_only
    yout = run_geryon(cli, jobs, args.map, work, full)
    bad = 0
    for j in jobs:
        n = j["name"]
        diffs = []
        ga = gout / f"{n}.gdt_CParser.out"
        ya = yout / f"{n}.gdt_CParser.out"
        if not ga.is_file():
            diffs.append("Ghidra wrote no _CParser.out")
        elif not ya.is_file():
            diffs.append("Geryon wrote no _CParser.out")
        else:
            d = compare_text(ga.read_bytes(), ya.read_bytes(), args.show)
            if d:
                diffs.append("_CParser.out differs: " + "\n".join(d))
        gm = gout / f"{n}.messages.json"
        if gm.is_file():
            ghidra_msgs = json.loads(gm.read_text()).get("cpp")  # none where the parse threw
            mfile = yout / f"{n}.cpp-messages"
            ours = mfile.read_text(errors="replace") if mfile.is_file() else None
            if ghidra_msgs is not None and ours is not None and ours != ghidra_msgs:
                d = compare_text(ghidra_msgs.encode(), ours.encode(), args.show)
                diffs.append("preprocessor messages differ: " + "\n".join(d))
        if full and gm.is_file():
            ym = yout / f"{n}.messages.json"
            if not ym.is_file():
                diffs.append("Geryon wrote no result")
            else:
                diffs += compare_results(json.loads(gm.read_text()), json.loads(ym.read_text()), args.show)
            gj, yj = gout / f"{n}.jsonl", yout / f"{n}.jsonl"
            if gj.is_file() != yj.is_file():
                diffs.append(f"archive: Ghidra {'wrote' if gj.is_file() else 'wrote none'}, Geryon {'wrote' if yj.is_file() else 'wrote none'}")
            elif gj.is_file():
                d = compare_text(gj.read_bytes(), yj.read_bytes(), args.show)
                if d:
                    diffs.append("archive dump differs: " + "\n".join(d))
        size = ga.stat().st_size if ga.is_file() else 0
        print(f"{n}: {'equal' if not diffs else 'DIFFERENT'} ({size} bytes)")
        for d in diffs:
            print("  " + d.replace("\n", "\n  "))
        bad += 1 if diffs else 0
    print(f"{len(jobs) - bad} of {len(jobs)} equal")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
