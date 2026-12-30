#!/usr/bin/env python3
"""Seeds each loader fuzzer's corpus directory from the test corpus.

    seed-loaders.py [--corpus-dir DIR] [--fuzz-dir build/fuzz/tests/fuzz] [--max-size 262144] [--per 64]

Each fuzzer (tests/fuzz/CMakeLists.txt) takes the corpus binaries of its formats, the smallest
first, up to --per files of at most --max-size bytes; libFuzzer minimizes from there. The files
are copied, named by their hashes, so seeding again adds nothing twice; what a fuzzer found
before (tests/fuzz/regressions/<fuzzer>) goes in too. The prototype fuzzer takes the generated
TYPEINFO_CMT signatures (tools/corpus/data/xml-signatures.json).
"""

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]

# Each fuzzer and the manifest formats it's seeded with.
SEEDS = {
    "elf_load_fuzz": ["elf", "elf-relocatable"],
    "pe_load_fuzz": ["pe"],
    "macho_load_fuzz": ["macho-object", "macho-dylib", "macho-fat", "macho-executable"],
    "coff_load_fuzz": ["coff-object"],
    "mscoff_load_fuzz": ["ms-coff-object"],
    "raw_load_fuzz": ["raw", "dos-com"],
    "ihex_load_fuzz": ["intel-hex"],
    "srec_load_fuzz": ["s-record"],
    "archive_fuzz": ["lib-archive", "ar-archive"],
    "dyld_fuzz": ["dyld-cache"],
    "def_loadinto_fuzz": ["def"],
    "map_loadinto_fuzz": ["map"],
    "dbg_loadinto_fuzz": ["dbg"],
    "xml_load_fuzz": ["xml"],
    "xml_loadinto_fuzz": ["xml"],
    # The newer loaders: the corpus's DOS files; NE, minidumps and debug dumps have none there, and
    # take samples made for their checks.
    "com_load_fuzz": ["dos-com"],
    "mz_load_fuzz": ["dos-mz"],
}

SIGNATURES = REPO / "tools" / "corpus" / "data" / "xml-signatures.json"


def corpus_dir(arg: str | None) -> pathlib.Path:
    if arg:
        return pathlib.Path(arg)
    if env := os.environ.get("GERYON_CORPUS_DIR"):
        return pathlib.Path(env)
    return pathlib.Path.home() / "geryon-corpus"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus-dir")
    ap.add_argument("--fuzz-dir", default=str(REPO / "build" / "fuzz" / "tests" / "fuzz"))
    ap.add_argument("--max-size", type=int, default=256 * 1024)
    ap.add_argument("--per", type=int, default=64)
    args = ap.parse_args()

    corpus = corpus_dir(args.corpus_dir)
    binaries = json.loads((corpus / "manifest.json").read_text())["binaries"]
    fuzz = pathlib.Path(args.fuzz_dir)
    regressions = REPO / "tests" / "fuzz" / "regressions"
    for fuzzer, formats in SEEDS.items():
        found = sorted((b for b in binaries if b["format"] in formats and b["size"] <= args.max_size), key=lambda b: (b["size"], b["sha256"]))
        out = fuzz / f"{fuzzer}-corpus"
        out.mkdir(parents=True, exist_ok=True)
        added = 0
        for b in found[: args.per]:
            target = out / b["sha256"]
            if not target.exists():
                shutil.copyfile(corpus / "bin" / b["path"], target)
                added += 1
        # What a fuzzer once found stays in its corpus.
        for f in sorted((regressions / fuzzer).glob("*")) if (regressions / fuzzer).is_dir() else []:
            if not (out / f.name).exists():
                shutil.copyfile(f, out / f.name)
                added += 1
        print(f"{fuzzer}: {added} seeds added ({min(len(found), args.per)} of {len(found)} corpus files fit)")
    out = fuzz / "prototype_fuzz-corpus"
    out.mkdir(parents=True, exist_ok=True)
    added = 0
    texts = [c["text"].encode() for c in json.loads(SIGNATURES.read_text())["cases"]]
    texts += [f.read_bytes() for f in sorted((regressions / "prototype_fuzz").glob("*"))] if (regressions / "prototype_fuzz").is_dir() else []
    for text in texts:
        target = out / hashlib.sha256(text).hexdigest()
        if not target.exists():
            target.write_bytes(text)
            added += 1
    print(f"prototype_fuzz: {added} seeds added ({len(texts)} signatures)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
