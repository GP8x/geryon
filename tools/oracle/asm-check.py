"""Ghidra's SleighAssembler against Geryon's port, language by language.

For each corpus project group named (by default a spread of languages), the first program of its
first project is opened headless and OracleAssembler.java writes what the assembler reads of its
language; geryon-cli asm writes the same for that language id; the two must be equal.

    tools/oracle/asm-check.py                      # the default spread
    tools/oracle/asm-check.py --groups programs-mips-elf dos-x86-16
"""

import argparse
import pathlib
import re
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import corpus_dir, default_cli, first_difference, ghidra_install, same_file, work_root  # noqa: E402

ORACLE_JAVA = pathlib.Path(__file__).resolve().parent / "java"
GROUPS = [
    "programs-x86_64-linux-gnu", "programs-i686-linux-gnu", "dos-x86-16", "programs-aarch64-linux-gnu", "programs-arm-linux-gnueabihf",
    "coff-thumbv7-pc-windows-msvc", "programs-avr-elf", "programs-mips-elf", "programs-mipsel-elf", "programs-mips64el-elf",
    "programs-powerpc-elf", "programs-powerpc64le-linux-gnu", "programs-riscv32-elf", "programs-riscv64-linux-gnu", "programs-sparc-elf",
    "programs-sparcv9-elf", "programs-m68k-elf", "programs-msp430-elf", "programs-sh4-linux-gnu", "programs-xtensa-elf",
    "programs-hexagon-elf", "programs-loongarch64-elf", "programs-hppa-linux-gnu", "programs-bpf-elf", "dex-dalvik", "java-jvm",
    "relocs-pic30-33e", "relocs-tricore", "relocs-nds32", "relocs-avr32",
]


WILD_INFOS = re.compile(r"opInfo\\n:((?: *WildOperandInfo\[.*?\]\\n)+)")
WILD_INFO = re.compile(r" *WildOperandInfo\[.*?\]\\n")


def wild_infos_sorted(line: str) -> str:
    """A wild record's operand infos are a HashSet of identity hashes: Java prints them in any
    order (the first after its "opInfo\\n:"), so each block's are sorted."""
    return WILD_INFOS.sub(lambda m: "opInfo\\n" + "".join(sorted(WILD_INFO.findall(m.group(1)))), line)


def same_unordered(a: pathlib.Path, b: pathlib.Path) -> bool:
    """Resolve outputs equal with each line's records compared as multisets: Java orders the records
    reached through different prefix paths by object identities."""
    def blocks(p: pathlib.Path) -> list[tuple[str, list[str]]]:
        out: list[tuple[str, list[str]]] = []
        for line in p.read_text(errors="replace").splitlines():
            if line.startswith("  ") and out:
                out[-1][1].append(wild_infos_sorted(line))
            else:
                out.append((line, []))
        return [(h, sorted(r)) for h, r in out]
    return blocks(a) == blocks(b)


def record_key(line: str) -> str:
    """What decides whether two records merge: a patterns record's blocks, an error's text (its
    description and children say which prefix path made it, which Java's own order decides)."""
    first = line.strip().split("\\n", 1)[0]
    at = first.find(":ins:")
    if at >= 0 and ",ctx:" in first:
        return "P" + first[at:first.rfind(" (")]
    return "E" + first[:first.rfind(" (")] if " (" in first else "E" + first


def same_modulo_paths(a: pathlib.Path, b: pathlib.Path) -> bool:
    def blocks(p: pathlib.Path) -> list[tuple[str, list[str]]]:
        out: list[tuple[str, list[str]]] = []
        for line in p.read_text(errors="replace").splitlines():
            if line.startswith("  ") and out:
                out[-1][1].append(record_key(line))
            else:
                out.append((line, []))
        return [(h, sorted(r)) for h, r in out]
    return blocks(a) == blocks(b)


def iter_blocks(p: pathlib.Path):
    """A case file's blocks, read as they come: each unindented line with the indented lines under
    it. The wild modes' files run to hundreds of megabytes (a `!Q2` line's every encoding)."""
    block: list[str] | None = None
    with open(p, errors="replace") as f:
        for raw in f:
            line = raw.rstrip("\n")
            if line.startswith("  ") and block is not None:
                block.append(line)
                continue
            if block is not None:
                yield block
            block = [line]
    if block is not None:
        yield block


def last_block(p: pathlib.Path) -> list[str]:
    """A case file's last block, from its tail."""
    with open(p, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        f.seek(max(0, size - (1 << 16)))
        tail = f.read().decode(errors="replace").splitlines()
    for i in range(len(tail) - 1, -1, -1):
        if not tail[i].startswith("  "):
            return tail[i:]
    return []


REFUSED = ("  ! The line has too many ways to parse", "  ! LimitExceeded")
# The descriptions saying which constructor made a record: of two equal records (the same patterns,
# errors and operand infos) from different constructors a set keeps the first, and Java's order of
# them is its objects' identities ("equal modulo prefix-path order").
DESCRIPTIONS = re.compile(r" \((?:Generated constructor pattern|Resolving constructor:|Resolving recursive constructor:)[^)]*\)")


def compare_blocks(java_out: pathlib.Path, geryon_out: pathlib.Path, unordered: bool) -> tuple[str | None, int, list[str], list[str], list[str]]:
    """The two files block by block: the first difference (None if none), the lines compared, the
    wild lines Java didn't finish in time ("  T"), left out: those Geryon refused too (its
    parser's step limit, which Ghidra's lacks) and those it answered; and the lines equal only
    without their records' descriptions (DESCRIPTIONS). A line Geryon refuses that Java answers
    is a difference. `unordered`: each block's records as a multiset (Java orders the records
    reached through different prefix paths by object identities)."""
    both: list[str] = []
    answered: list[str] = []
    modulo: list[str] = []
    lines = 0
    jb, gb = iter_blocks(java_out), iter_blocks(geryon_out)
    while True:
        j, g = next(jb, None), next(gb, None)
        if j is None and g is None:
            return None, lines, both, answered, modulo
        if j is None or g is None or j[0] != g[0]:
            return f"{j[0] if j else 'the end'} against {g[0] if g else 'the end'}", lines, both, answered, modulo
        if len(j) == 2 and j[1].startswith("  T "):
            (both if len(g) == 2 and g[1] in REFUSED else answered).append(j[0])
            continue
        if unordered:
            j = [j[0]] + sorted(wild_infos_sorted(x) for x in j[1:])
            g = [g[0]] + sorted(wild_infos_sorted(x) for x in g[1:])
        if j != g and unordered and sorted(DESCRIPTIONS.sub("", x) for x in j[1:]) == sorted(DESCRIPTIONS.sub("", x) for x in g[1:]):
            modulo.append(j[0])
        elif j != g:
            at = next((i for i, (a, b) in enumerate(zip(j, g)) if a != b), min(len(j), len(g)))
            return f"{j[0]}: record {at}: {(j[at] if at < len(j) else 'none')[:300]!r} against {(g[at] if at < len(g) else 'none')[:300]!r}", lines, both, answered, modulo
        lines += len(j)


def first_program(cli: pathlib.Path, gpr: pathlib.Path) -> tuple[str, str] | None:
    """The first program in a project: its folder and name."""
    out = subprocess.run([str(cli), "project", "ls", str(gpr)], capture_output=True, text=True).stdout
    folder = None
    for line in out.splitlines():
        if line.startswith("/"):
            folder = line.strip()
        elif line.strip().endswith("Program") and folder is not None:
            return folder, line.split()[0]
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--groups", nargs="*", default=GROUPS)
    ap.add_argument("--cli")
    ap.add_argument("--corpus")
    ap.add_argument("--ghidra")
    ap.add_argument("--work")
    ap.add_argument("--heap", default="2G")
    ap.add_argument("--line-seconds", type=int, default=60, help="how long Java may take over each wild line (Ghidra's parser has no limit)")
    ap.add_argument("--resume", action="store_true", help="wild modes: keep the lines an earlier run finished, and those it didn't, in --work")
    ap.add_argument("--mode", default="model", choices=["model", "solve", "grammar", "parse", "resolve", "assemble", "wild-grammar", "wild-parse", "wild"])
    args = ap.parse_args()
    corpus = corpus_dir(args.corpus)
    install = ghidra_install(args.ghidra)
    cli = pathlib.Path(args.cli).resolve() if args.cli else default_cli()
    work = work_root(args.work, "asm-check")
    projects = sorted((corpus / "projects").glob("ghidra-*"))[-1]
    failures = 0
    seen_languages = set()
    for group in args.groups:
        gpr, found = None, None
        for g in sorted(projects.glob(f"{group}-*.gpr")):
            found = first_program(cli, g)
            if found is not None:
                gpr = g
                break
        if found is None or gpr is None:
            print(f"{group}: no program", flush=True)
            continue
        folder, name = found
        java_out = work / f"{group}.{args.mode}.java.txt"
        log = work / f"{group}.log"
        # The wild lines Java doesn't finish, which each run skips; a run cut short by them (two
        # parsing threads nothing can stop) runs again.
        skip = work / f"{group}.{args.mode}.unfinished.txt"
        if not args.resume:
            skip.unlink(missing_ok=True)
            skip.with_name(skip.name + ".done").unlink(missing_ok=True)
        for _ in range(50):
            skipped = len(skip.read_text().splitlines()) if skip.exists() else 0
            with open(log, "w") as lf:
                code = subprocess.run([str(install / "support" / "analyzeHeadless"), str(gpr.parent), gpr.stem + folder, "-process", name, "-readOnly",
                                       "-noanalysis", "-scriptPath", str(ORACLE_JAVA), "-postScript", "OracleAssembler.java", args.mode, str(java_out),
                                       str(args.line_seconds), str(skip)],
                                      stdout=lf, stderr=subprocess.STDOUT, env={**__import__("os").environ, "MAXMEM": args.heap}).returncode
            # Cut short: a line it didn't finish is its last, and a new one.
            grew = (len(skip.read_text().splitlines()) if skip.exists() else 0) > skipped
            if not (grew and java_out.exists() and len(b := last_block(java_out)) == 2 and b[1].startswith("  T ")):
                break
            print(f"{group}: Java stopped at a line it didn't finish ({b[0]}); running it again without", flush=True)
        if code != 0 or not java_out.exists():
            print(f"{group}: Ghidra failed (see {log})", flush=True)
            failures += 1
            continue
        with open(java_out) as jf:
            language = jf.readline().strip().split(" ", 1)[1]
        if language in seen_languages:
            print(f"{group}: {language} already checked", flush=True)
            continue
        seen_languages.add(language)
        geryon_out = work / f"{group}.{args.mode}.geryon.txt"
        sub = {"assemble": "assemble-cases", "wild-grammar": "grammar", "wild-parse": "parse"}.get(args.mode, args.mode)
        command = [str(cli), "asm", sub, "--language", language, "-o", str(geryon_out)]
        if args.mode in ("wild-grammar", "wild-parse"):
            command.append("--wild")
        if args.mode in ("solve", "parse", "resolve", "assemble", "wild-parse", "wild"):
            command += ["--cases", str(java_out)]
        # --resume: Geryon's side as an earlier run left it, when that run finished it.
        finished = geryon_out.with_name(geryon_out.name + ".ok")
        if not (args.resume and finished.exists() and geryon_out.exists()):
            finished.unlink(missing_ok=True)
            code = subprocess.run(command, capture_output=True, text=True)
            if code.returncode != 0:
                print(f"{group}: {language}: geryon-cli failed: {code.stderr.strip()}", flush=True)
                failures += 1
                continue
            finished.touch()
        unordered = args.mode in ("resolve", "wild")
        if args.mode.startswith("wild"):
            difference, lines, both, answered, modulo = compare_blocks(java_out, geryon_out, unordered)
            for line in both:
                print(f"{group}: {language}: Java didn't finish in {args.line_seconds} s, Geryon refused it too: {line}", flush=True)
            for line in answered:
                print(f"{group}: {language}: Java didn't finish in {args.line_seconds} s, Geryon answered (not compared): {line}", flush=True)
            for line in modulo:
                print(f"{group}: {language}: equal but for which constructor's equal record a set kept (Java's identity order): {line}", flush=True)
            if difference is not None:
                print(f"{group}: {language}: DIFFERENT {difference}", flush=True)
                failures += 1
            else:
                print(f"{group}: {language}: equal ({lines} lines{f', {len(modulo)} of them modulo that order' if modulo else ''})", flush=True)
            continue
        java_cmp, geryon_cmp = java_out, geryon_out
        if not same_file(java_cmp, geryon_cmp) and not (unordered and same_unordered(java_cmp, geryon_cmp)):
            if args.mode == "resolve" and same_modulo_paths(java_cmp, geryon_cmp):
                print(f"{group}: {language}: equal modulo prefix-path order", flush=True)
                continue
            print(f"{group}: {language}: DIFFERENT {first_difference(java_cmp, geryon_cmp)}", flush=True)
            failures += 1
        else:
            print(f"{group}: {language}: equal ({len(java_cmp.read_text().splitlines())} lines)", flush=True)
    print(f"languages checked: {len(seen_languages)}, failures: {failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
