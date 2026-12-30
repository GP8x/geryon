#!/usr/bin/env python3
"""Seeds the debug information fuzzers' corpus directories from the test corpus.

    seed-debug.py [--corpus-dir DIR] [--fuzz-dir build/fuzz/tests/fuzz] [--ghidra DIR] [--fid-seeds FILE]
                  [--max-size 131072] [--per 256]

dwarf_fuzz takes the DWARF sections of the corpus's ELF programs (compressed ones inflated), and
gcc_exceptions_fuzz their .eh_frame_hdr, .eh_frame, .gcc_except_table and .debug_frame at their
addresses with RETs where their code was, each laid out as the harness reads it (its header
comment): each program of each family and variant once (whichever target's is smallest), the smallest
first, then the rest, up to --per of at most --max-size bytes. pdb_fuzz and pdb_apply_fuzz take the corpus's PDBs, and fid_fuzz
the small Function ID databases fid_seeds (built beside the fuzzers) cuts from the Ghidra install's.
Each seed is named by its hash, so seeding again adds nothing twice; what a fuzzer found before
(tests/fuzz/regressions/<fuzzer>) goes in too.
"""

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

REPO = pathlib.Path(__file__).resolve().parents[2]

# dwarf::section_names(), in its order (libs/analysis/src/dwarf/sections.cc).
DWARF = ["debug_info", "debug_abbrev", "debug_str", "debug_line_str", "debug_line", "debug_loc", "debug_loclists", "debug_ranges",
         "debug_rnglists", "debug_addr", "debug_str_offsets", "debug_macro"]
DWARF_MARKER = b"\x7fDW"
# gcc_exceptions_fuzz's block names, in its order; the last is code.
EH = [".eh_frame_hdr", ".eh_frame", ".gcc_except_table", ".debug_frame"]
EH_TEXT = 4
EH_MARKER = b"\x7fEH"
EH_UNALLOCATED = 0x7FF00000  # where a .debug_frame that isn't loaded goes
SHF_EXECINSTR, SHF_COMPRESSED, SHT_NOBITS = 0x4, 0x800, 8
# The GCC analyzer marks up every FDE, so a static program's .eh_frame takes it seconds.
MAX_SIZE = {"gcc_exceptions_fuzz": 16 * 1024}


def corpus_dir(arg):
    if arg:
        return pathlib.Path(arg)
    if env := os.environ.get("GERYON_CORPUS_DIR"):
        return pathlib.Path(env)
    return pathlib.Path.home() / "geryon-corpus"


def ghidra_dir(arg):
    for cand in (arg, os.environ.get("GHIDRA_INSTALL_DIR"), "/opt/ghidra_12.2_PUBLIC"):
        if cand and (pathlib.Path(cand) / "Ghidra").is_dir():
            return pathlib.Path(cand)
    return None


def inflate(data, compressed_type):
    if compressed_type == 1:
        return zlib.decompress(data)
    if compressed_type == 2:
        try:
            from compression import zstd  # Python 3.14
        except ImportError:
            return None
        return zstd.decompress(data)
    return None


def elf_sections(data):
    """The ELF's sections: name, flags, address and bytes (None for none), compressed ones inflated."""
    if data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        return None
    e = "<" if data[5] == 1 else ">"
    wide = data[4] == 2
    if wide:
        (shoff,) = struct.unpack_from(e + "Q", data, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", data, 0x3A)
        fmt = e + "IIQQQQIIQQ"
    else:
        (shoff,) = struct.unpack_from(e + "I", data, 0x20)
        shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", data, 0x2E)
        fmt = e + "IIIIIIIIII"
    headers = [struct.unpack_from(fmt, data, shoff + i * shentsize) for i in range(shnum)]
    if shstrndx >= len(headers):
        return None
    strtab = headers[shstrndx]
    names = data[strtab[4]:strtab[4] + strtab[5]]
    out = []
    for name_at, kind, flags, address, offset, size, *_ in headers:
        name = names[name_at:names.index(b"\0", name_at)].decode("latin-1")
        content = None if kind == SHT_NOBITS else data[offset:offset + size]
        if content is not None and flags & SHF_COMPRESSED:
            (ctype,) = struct.unpack_from(e + "I", content, 0)
            content = inflate(content[24 if wide else 12:], ctype)
        elif content is not None and name.startswith(".zdebug_") and content[:4] == b"ZLIB":
            content = zlib.decompress(content[12:])
            name = "." + name[2:]
        out.append((name, flags, address, content))
    return out


def dwarf_seed(sections):
    found = {}
    for name, _, _, content in sections:
        bare = name.lstrip("._")
        if bare in DWARF and content and bare not in found:
            found[bare] = content
    if "debug_info" not in found or "debug_abbrev" not in found:
        return None
    if any(DWARF_MARKER in c for c in found.values()):
        return None  # the harness would split it elsewhere
    return b"\0" + b"".join(DWARF_MARKER + bytes([DWARF.index(n)]) + c for n, c in found.items())


def eh_seed(sections):
    parts = []
    for name, flags, address, content in sections:
        if name in EH and content:
            if EH_MARKER in content:
                return None
            at = address or EH_UNALLOCATED
            parts.append(EH_MARKER + bytes([EH.index(name)]) + struct.pack("<I", at & 0xFFFFFFFF) + content)
    if not parts:
        return None
    for name, flags, address, content in sections:
        if flags & SHF_EXECINSTR and address:
            size = len(content) if content is not None else 0
            parts.append(EH_MARKER + bytes([EH_TEXT]) + struct.pack("<I", address & 0xFFFFFFFF) + struct.pack("<I", size))
    return b"\0" + b"".join(parts)


def add(out, seed, name=None):
    """Writes `seed` into `out` by its hash (or `name`); whether it's new."""
    target = out / (name or hashlib.sha256(seed).hexdigest())
    if target.exists():
        return False
    target.write_bytes(seed)
    return True


def chosen(seeds, per, max_size):
    """A seed per group first, the smallest first, then the rest."""
    fits = sorted((s for s in seeds if len(s[1]) <= max_size), key=lambda s: (len(s[1]), s[0]))
    firsts, rest, groups = [], [], set()
    for s in fits:
        (firsts if s[0] not in groups else rest).append(s)
        groups.add(s[0])
    return (firsts + rest)[:per], len(fits)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--fuzz-dir", default=str(REPO / "build" / "fuzz" / "tests" / "fuzz"))
    ap.add_argument("--ghidra", help="the Ghidra install whose Function ID databases are cut (default: $GHIDRA_INSTALL_DIR)")
    ap.add_argument("--fid-seeds", default=str(REPO / "build" / "fuzz" / "tests" / "fuzz" / "fid_seeds"), help="the database cutter (tests/fuzz/fid_seeds.cc)")
    ap.add_argument("--max-size", type=int, default=128 * 1024)
    ap.add_argument("--per", type=int, default=256)
    args = ap.parse_args()

    corpus = corpus_dir(args.corpus_dir)
    binaries = json.loads((corpus / "manifest.json").read_text())["binaries"]
    fuzz = pathlib.Path(args.fuzz_dir)
    regressions = REPO / "tests" / "fuzz" / "regressions"
    found = {"dwarf_fuzz": [], "gcc_exceptions_fuzz": [], "pdb_fuzz": []}
    for b in binaries:
        path = corpus / "bin" / b["path"]
        group = (b["format"], b.get("group", ""), b.get("variant", ""), b.get("name", ""))
        if b["format"] == "elf":
            try:
                sections = elf_sections(path.read_bytes())
            except (OSError, struct.error, ValueError, zlib.error):
                continue
            if not sections:
                continue
            for fuzzer, make in (("dwarf_fuzz", dwarf_seed), ("gcc_exceptions_fuzz", eh_seed)):
                if (seed := make(sections)) is not None:
                    found[fuzzer].append((group, seed))
        for extra in [b["path"]] + [e if isinstance(e, str) else e.get("path", "") for e in b.get("extra_files") or []]:
            if extra.endswith(".pdb") and (corpus / "bin" / extra).is_file():
                found["pdb_fuzz"].append((("pdb", b.get("group", ""), b.get("variant", "")), (corpus / "bin" / extra).read_bytes()))
    # PDBs the manifest doesn't name, beside their programs.
    known = {hashlib.sha256(s).digest() for _, s in found["pdb_fuzz"]}
    for pdb in sorted((corpus / "bin").rglob("*.pdb")):
        data = pdb.read_bytes()
        if hashlib.sha256(data).digest() not in known:
            known.add(hashlib.sha256(data).digest())
            found["pdb_fuzz"].append((("pdb", pdb.parent.parent.name, pdb.parent.name), data))
    found["pdb_apply_fuzz"] = found["pdb_fuzz"]
    for fuzzer, seeds in found.items():
        out = fuzz / f"{fuzzer}-corpus"
        out.mkdir(parents=True, exist_ok=True)
        picked, fit = chosen(seeds, args.per, min(args.max_size, MAX_SIZE.get(fuzzer, args.max_size)))
        added = sum(add(out, s) for _, s in picked)
        added += add_regressions(regressions, fuzzer, out)
        print(f"{fuzzer}: {added} seeds added ({len(picked)} of {fit} that fit, {len(seeds)} in all)")
    # Function ID: databases cut from the install's.
    out = fuzz / "fid_fuzz-corpus"
    out.mkdir(parents=True, exist_ok=True)
    cutter = pathlib.Path(args.fid_seeds)
    install = ghidra_dir(args.ghidra)
    added = 0
    if install is None or not cutter.is_file():
        print("fid_fuzz: no seeds cut (" + ("no Ghidra install" if install is None else f"no {cutter}") + ")")
    else:
        databases = sorted((install / "Ghidra" / "Features" / "FunctionID" / "data").glob("*.fidbf"))
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([str(cutter), tmp] + [str(d) for d in databases], check=True, stdout=subprocess.DEVNULL)
            # Named for what they were cut from: a database's id is new each time it's cut.
            for f in sorted(pathlib.Path(tmp).iterdir()):
                added += add(out, f.read_bytes(), f.name)
        print(f"fid_fuzz: {added} cut databases added (from {len(databases)})")
    added = add_regressions(regressions, "fid_fuzz", out)
    if added:
        print(f"fid_fuzz: {added} regressions added")
    return 0


def add_regressions(regressions, fuzzer, out):
    """What a fuzzer once found stays in its corpus."""
    added = 0
    for f in sorted((regressions / fuzzer).glob("*")) if (regressions / fuzzer).is_dir() else []:
        if not (out / f.name).exists():
            shutil.copyfile(f, out / f.name)
            added += 1
    return added


if __name__ == "__main__":
    sys.exit(main())
