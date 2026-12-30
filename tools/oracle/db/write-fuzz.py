#!/usr/bin/env python3
"""Checks Geryon's database writer against Ghidra's own.

Usage:
  write-fuzz.py [--ops N] [--rounds N] [--seed N] [--block-size N] [--ghidra DIR] [--cli PATH]
                [--work DIR] [--keep]

Each round generates a random operation log and has both Geryon and Ghidra's db package apply
it. Ghidra's DBHandle.isConsistent then checks both files, and both must hold the same tables,
records and chained buffers. Next each tool applies a second log to the file the other wrote,
so that Ghidra edits what Geryon built and the other way round, and the results are compared
again. Last, each takes up a recovery snapshot the other left behind. The log format is in
README.md. Whether the two trees came out buffer for buffer the same is reported but not required.

Run with `python3 -I`; only the standard library is used.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import random
import shutil
import subprocess
import sys
import time

sys.dont_write_bytecode = True  # no __pycache__ in the source tree
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from common import REPO, compile_java, default_cli, ghidra_install, java_tool, work_root  # noqa: E402

JAVA_SOURCES = [REPO / "tools" / "oracle" / "db" / "java" / "db" / "GeryonDbReplay.java",
                REPO / "tools" / "oracle" / "db" / "java" / "db" / "GeryonDbDump.java"]
JAR_MODULES = ("DB", "FileSystem", "Generic", "Utility")
JAVA_MEMORY = "-Xmx2G"
UNDOS = 50

BYTE, SHORT, INT, LONG, STRING, BINARY, BOOLEAN, FIXED10 = range(8)


def text(rng: random.Random, limit: int, supplementary: bool = True) -> str:
    """Mostly ASCII, with the characters whose order differs between UTF-8 and UTF-16."""
    n = rng.randrange(limit + 1)
    if rng.random() < 0.8:
        return "".join(chr(rng.randrange(97, 123)) for _ in range(n))
    high = (chr(0x1f600), chr(0x10000)) if supplementary else ()
    return "".join(rng.choice(("a", "z", chr(0xe9), chr(0x4e16), chr(0xffee), *high)) for _ in range(n))


def utf16_order(s: str) -> bytes:
    return s.encode("utf-16-be", "surrogatepass")


class Kind:
    """A table shape: how to make keys and records for it."""

    def __init__(self, key: int, columns: list[str], indexed: list[int], space: int):
        self.key, self.columns, self.indexed, self.space = key, columns, indexed, space

    def key_of(self, n: int) -> tuple[str, object]:
        """A key's token, and something that sorts as Java sorts the key."""
        if self.key == LONG:
            return f"i{n - self.space // 2}", n
        if self.key == INT:
            return f"i{n - self.space // 2}", n
        if self.key == FIXED10:
            raw = bytes([0xf0 if n % 2 else 0x10]) + n.to_bytes(9, "big")
            return "x" + raw.hex(), raw
        rng = random.Random(n)
        if self.key == STRING:
            s = "k" + text(rng, 12)
            return "x" + s.encode().hex(), utf16_order(s)
        raw = rng.randbytes(rng.randrange(1, 20))
        return "x" + raw.hex(), raw

    def value(self, rng: random.Random, index: int) -> str:
        column = self.columns[index]
        sparse = column.endswith("s")
        code = int(column.rstrip("s"))
        if sparse and rng.random() < 0.5:
            return "n"
        if code == LONG:
            return f"i{rng.randrange(-(2 ** 63), 2 ** 63)}"
        if code == INT:
            return f"i{rng.randrange(-40, 40) if rng.random() < 0.5 else rng.randrange(-(2 ** 31), 2 ** 31)}"
        if code == SHORT:
            return f"i{rng.randrange(-(2 ** 15), 2 ** 15)}"
        if code == BYTE:
            return f"i{rng.randrange(-128, 128)}"
        if code == BOOLEAN:
            return f"i{rng.randrange(2)}"
        if code == FIXED10:
            return "x" + rng.randbytes(10).hex()
        if not sparse and rng.random() < 0.05:
            return "n"
        size = rng.randrange(6000) if rng.random() < 0.03 else rng.randrange(90)
        if code == STRING:
            # An index cuts long strings at 60 UTF-16 units. Cut between surrogates, Ghidra stores
            # a '?' and then can't find its own entry, so isConsistent would fail on itself.
            return "x" + text(rng, size, index not in self.indexed or size < 28).encode().hex()
        return "x" + rng.randbytes(size).hex()


KINDS = [
    Kind(LONG, ["2", "3", "0", "6"], [0], 6000),                 # fixed records, indexed
    Kind(LONG, ["4", "5", "2"], [2, 0], 4000),                   # variable records, some indirect
    Kind(LONG, ["2", "3s", "4s", "1"], [1, 2], 4000),            # sparse, indexed sparse
    Kind(STRING, ["2", "4"], [], 3000),                          # variable keys
    Kind(BINARY, ["5"], [], 2000),                               # variable keys
    Kind(FIXED10, ["4"], [0], 3000),                             # fixed keys, variable records
    Kind(FIXED10, ["2", "3"], [], 3000),                         # fixed keys, fixed records
    Kind(INT, ["3", "2"], [1], 3000),                            # fixed keys that are numbers
    Kind(LONG, ["1"], [], 500),
]


class State:
    def __init__(self):
        self.tables: dict[str, Kind] = {}
        self.chained: dict[int, tuple[int, bool, bool]] = {}  # handle -> size, full, shrunk

    def copy(self) -> "State":
        c = State()
        c.tables = dict(self.tables)
        c.chained = dict(self.chained)
        return c


class Generator:
    def __init__(self, seed: int, block_size: int):
        self.rng = random.Random(seed)
        self.block_size = block_size
        self.state = State()
        self.committed = self.state.copy()
        self.history: list[State] = []
        self.future: list[State] = []
        self.next_table = 0
        self.next_handle = 0
        self.next_base_key = 0

    def table(self) -> tuple[str, Kind] | None:
        names = [n for n in self.state.tables if n != "Base"]
        if not names:
            return None
        name = self.rng.choice(sorted(names))
        return name, self.state.tables[name]

    def create_table(self, out):
        kind = self.rng.choice(KINDS)
        name = f"T{self.next_table}"
        self.next_table += 1
        indexed = ",".join(map(str, kind.indexed)) or "-"
        out.write(f"T {name} {kind.key} {','.join(kind.columns)} {indexed}\n")
        self.state.tables[name] = kind

    def start(self, out):
        out.write("B\n")
        # Something always changes, so every commit is a step of undo on both sides.
        key = self.next_base_key
        self.next_base_key += 1
        out.write(f"P Base i{key} i{key}\n")

    def finish(self, out):
        out.write("C\n")
        self.history.append(self.committed)
        self.history = self.history[-UNDOS:]
        self.future = []
        self.committed = self.state.copy()

    def chained_op(self, out):
        # Ghidra leaves freed buffers' ids in a chained buffer's index when it shrinks, and reads
        # them back if the buffer then grows and is opened again. That's a trap in Ghidra's code
        # rather than something to compare, so these stay clear of it: a buffer that's shrunk
        # doesn't grow again, and only a buffer with no holes in it is split and joined.
        rng = self.rng
        chained = self.state.chained

        def allowed(size: int) -> int:
            # Ghidra's grow takes an indexed buffer with one data buffer for a plain single buffer
            # and runs off the end of it. That's the few sizes between the two buffers' capacity.
            single, indexed = self.block_size - 10, self.block_size - 6
            return single if single < size <= indexed else size

        if not chained or rng.random() < 0.15:
            handle = self.next_handle
            self.next_handle += 1
            size = allowed(rng.randrange(1, 60000))
            out.write(f"H {handle} {size} {rng.randrange(2)}\n")
            full = rng.random() < 0.3 and size < 8000
            if full:
                out.write(f"W {handle} 0 {rng.randbytes(size).hex()}\n")
            chained[handle] = (size, full, False)
            return
        handle = rng.choice(sorted(chained))
        size, full, shrunk = chained[handle]
        action = rng.randrange(10)
        if action < 5:
            length = rng.randrange(1, min(size, 3000) + 1)
            at = rng.randrange(size - length + 1)
            out.write(f"W {handle} {at} {rng.randbytes(length).hex()}\n")
        elif action < 7:
            resized = allowed(rng.randrange(1, size + 1) if shrunk or rng.random() < 0.5 else rng.randrange(size, 60000))
            # And Ghidra keeps index bytes as data when one with no first data buffer shrinks to one
            # buffer, where Geryon has zeros.
            if not full and size >= self.block_size - 10 and resized < self.block_size:
                resized = size
            out.write(f"Z {handle} {resized}\n")
            if resized > size:  # what a grown buffer holds is left open, so both write it
                out.write(f"W {handle} {size} {rng.randbytes(resized - size).hex()}\n")
            chained[handle] = (resized, full, shrunk or resized < size)
        elif action < 8:
            out.write(f"Y {handle}\n")
            del chained[handle]
        elif size > 2 and full:
            at = allowed(rng.randrange(1, size))
            tail = self.next_handle
            self.next_handle += 1
            out.write(f"K {handle} {at} {tail}\n")
            chained[handle] = (at, full, True)
            chained[tail] = (size - at, full, False)
            if rng.random() < 0.7:
                out.write(f"J {handle} {tail}\n")
                chained[handle] = (size, full, True)
                del chained[tail]

    def operation(self, out):
        rng = self.rng
        roll = rng.random()
        chosen = self.table()
        if chosen is None or roll < 0.002:
            self.create_table(out)
            return
        name, kind = chosen
        if roll < 0.58:
            token, _ = kind.key_of(rng.randrange(kind.space))
            out.write(f"P {name} {token} {' '.join(kind.value(rng, c) for c in range(len(kind.columns)))}\n")
        elif roll < 0.86:
            token, _ = kind.key_of(rng.randrange(kind.space))
            out.write(f"D {name} {token}\n")
        elif roll < 0.88:
            a, b = (kind.key_of(rng.randrange(kind.space)) for _ in range(2))
            low, high = sorted((a, b), key=lambda k: k[1])
            out.write(f"G {name} {low[0]} {high[0]}\n")
        elif roll < 0.8805:
            out.write(f"E {name}\n")
        elif roll < 0.881:
            out.write(f"X {name}\n")
            del self.state.tables[name]
        elif roll < 0.882:
            renamed = f"T{self.next_table}"
            self.next_table += 1
            out.write(f"M {name} {renamed}\n")
            del self.state.tables[name]
            self.state.tables[renamed] = kind
        else:
            self.chained_op(out)

    def run(self, path: pathlib.Path, operations: int, first: bool, turn_back: bool = True):
        if not first:  # another process picks up here: it has the tables, but no history or handles
            self.history, self.future = [], []
            self.state.chained.clear()
            self.committed = self.state.copy()
        with open(path, "w", encoding="ascii") as out:
            if first:
                out.write("B\n")
                out.write(f"T Base {LONG} {INT} -\n")
                self.state.tables["Base"] = KINDS[0]
                for _ in range(3):
                    self.create_table(out)
                self.finish(out)
                self.history.clear()
            self.start(out)
            for _ in range(operations):
                self.operation(out)
                roll = self.rng.random()
                if roll < 0.03:
                    self.finish(out)
                    self.start(out)
                elif not turn_back:
                    pass
                elif roll < 0.035:
                    out.write("A\n")
                    self.state = self.committed.copy()
                    self.start(out)
                elif roll < 0.041:
                    self.finish(out)
                    if first and self.rng.random() < 0.2:
                        out.write("S\n")
                    for _ in range(self.rng.randrange(1, 4)):
                        if self.history:
                            out.write("U\n")
                            self.future.append(self.committed)
                            self.committed = self.history.pop()
                    for _ in range(self.rng.randrange(3)):
                        if self.future:
                            out.write("R\n")
                            self.history.append(self.committed)
                            self.committed = self.future.pop()
                    self.state = self.committed.copy()
                    self.start(out)
            self.finish(out)


def normalized(path: pathlib.Path) -> tuple[bytes, str]:
    """What a dump says apart from where things happen to be: a digest of each, in one order."""
    digest = hashlib.sha256()
    exact = hashlib.sha256()
    chained = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            record = json.loads(line)
            if record["t"] == "db":
                exact.update(json.dumps({k: v for k, v in record.items() if k != "database_id"}).encode())
                record = {"t": "db", "buffer_size": record["buffer_size"]}
            elif record["t"] == "table":
                # Ghidra lists sparse columns in the arbitrary order of a Set.copyOf.
                stored = record["stored"]
                types = bytes.fromhex(stored["field_types"])
                if b"\xff\x01" in types:
                    at = types.index(b"\xff\x01") + 2
                    stored["field_types"] = (types[:at] + bytes(sorted(types[at:]))).hex()
                exact.update(json.dumps(record).encode())
                record.pop("root")
            elif record["t"] == "chained":
                exact.update(line.encode())
                chained.append((record["length"], record["sha256"]))
                continue
            elif record["t"] == "error":
                raise SystemExit(f"{path}: {line}")
            else:
                exact.update(line.encode())
            digest.update(json.dumps(record, sort_keys=True).encode())
    digest.update(repr(sorted(chained)).encode())
    return digest.digest(), exact.hexdigest()


class Tools:
    def __init__(self, args):
        self.install = ghidra_install(args.ghidra)
        self.cli = pathlib.Path(args.cli) if args.cli else default_cli()
        self.work = work_root(args.work, "db-write-fuzz")
        self.work.mkdir(parents=True, exist_ok=True)
        jars = sorted(str(j) for m in JAR_MODULES for j in (self.install / "Ghidra" / "Framework" / m / "lib").glob("*.jar"))
        self.classpath = compile_java(JAVA_SOURCES, jars, self.work)
        self.block_size = args.block_size

    def java(self, cls: str, *args: str, stdin: str | None = None) -> str:
        run = subprocess.run([java_tool("java"), JAVA_MEMORY, f"-Djava.io.tmpdir={self.work}", "-cp", self.classpath,
                              f"db.{cls}", "--install", str(self.install), *args],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, input=stdin, check=False)
        if run.returncode != 0:
            raise SystemExit(f"{cls} failed:\n{run.stdout[-2000:]}\n{run.stderr[-4000:]}")
        return run.stdout

    def geryon(self, log: pathlib.Path, out: pathlib.Path, source: pathlib.Path | None = None, *more: str):
        cmd = [str(self.cli), "db", "replay", str(log), "-o", str(out), "--block-size", str(self.block_size), *more]
        if source is not None:
            cmd += ["--input", str(source)]
        run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
        if run.returncode != 0:
            raise SystemExit(f"geryon-cli db replay {log} failed:\n{run.stderr[-2000:]}")

    def ghidra(self, log: pathlib.Path, out: pathlib.Path, source: pathlib.Path | None = None):
        args = ["--replay", str(log), "--out", str(out), "--block-size", str(self.block_size)]
        if source is not None:
            args += ["--input", str(source)]
        self.java("GeryonDbReplay", *args)

    def check(self, *files: pathlib.Path):
        output = self.java("GeryonDbReplay", "--check", *map(str, files))
        bad = [l for l in output.splitlines() if l.startswith("inconsistent")]
        good = [l for l in output.splitlines() if l.startswith("consistent")]
        if bad or len(good) != len(files):
            raise SystemExit(f"Ghidra found inconsistent databases:\n{output[-3000:]}")

    def dumps(self, *files: pathlib.Path) -> list[tuple[bytes, str]]:
        """Dumps with both readers, requires them to agree, and returns the normalized forms."""
        listing = self.work / "dump-list.txt"
        jobs = []
        for f in files:
            jobs.append((f, f.with_suffix(".java.jsonl"), f.with_suffix(".geryon.jsonl")))
        listing.write_text("".join(f"{f}\t{j}\n" for f, j, _ in jobs))
        output = self.java("GeryonDbDump", "--list", str(listing))
        if any(l.startswith("fail") for l in output.splitlines()):
            raise SystemExit(f"Ghidra can't read a database:\n{output[-3000:]}")
        results = []
        for f, java_dump, geryon_dump in jobs:
            run = subprocess.run([str(self.cli), "db", "dump", str(f), "-o", str(geryon_dump)], stderr=subprocess.PIPE, text=True, check=False)
            if run.returncode != 0:
                raise SystemExit(f"geryon-cli db dump {f} failed: {run.stderr[-1000:]}")
            a, b = normalized(java_dump), normalized(geryon_dump)
            if a != b:
                raise SystemExit(f"Geryon and Ghidra read {f} differently; dumps kept in {self.work}")
            results.append(a)
            java_dump.unlink()
            geryon_dump.unlink()
        return results


def run_round(tools: Tools, seed: int, operations: int) -> dict:
    work = tools.work / f"round-{seed}"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    generator = Generator(seed, tools.block_size)
    log1, log2 = work / "ops1.log", work / "ops2.log"
    generator.run(log1, operations, True)
    generator.run(log2, operations // 4, False)

    started = time.monotonic()
    geryon, ghidra = work / "geryon.gbf", work / "ghidra.gbf"
    tools.geryon(log1, geryon)
    geryon_seconds = time.monotonic() - started
    started = time.monotonic()
    tools.ghidra(log1, ghidra)
    ghidra_seconds = time.monotonic() - started
    tools.check(geryon, ghidra)
    (geryon_dump, geryon_exact), (ghidra_dump, ghidra_exact) = tools.dumps(geryon, ghidra)
    if geryon_dump != ghidra_dump:
        raise SystemExit(f"round {seed}: the two databases differ; files kept in {work}")

    # Each now edits what the other wrote.
    edited_by_ghidra, edited_by_geryon = work / "edited-by-ghidra.gbf", work / "edited-by-geryon.gbf"
    tools.ghidra(log2, edited_by_ghidra, geryon)
    tools.geryon(log2, edited_by_geryon, ghidra)
    tools.check(edited_by_ghidra, edited_by_geryon)
    (first, _), (second, _) = tools.dumps(edited_by_ghidra, edited_by_geryon)
    if first != second:
        raise SystemExit(f"round {seed}: after editing each other's files they differ; files kept in {work}")
    # Recovery, both ways: each takes up the snapshot the other left behind after a crash.
    from_geryon, from_ghidra = work / "from-geryon", work / "from-ghidra"
    from_geryon.mkdir()
    from_ghidra.mkdir()
    shutil.copy(geryon, from_geryon / "db.1.gbf")
    shutil.copy(ghidra, from_ghidra / "db.1.gbf")
    final_geryon, recovered_by_ghidra = work / "final-geryon.gbf", work / "recovered-by-ghidra.gbf"
    tools.geryon(log2, final_geryon, from_geryon / "db.1.gbf", "--recovery-snapshot", str(from_geryon))
    tools.java("GeryonDbReplay", "--item", str(from_geryon), "--recover", "--out", str(recovered_by_ghidra))
    final_ghidra, recovered_by_geryon = work / "final-ghidra.gbf", work / "recovered-by-geryon.gbf"
    tools.java("GeryonDbReplay", "--item", str(from_ghidra), "--replay", str(log2), "--take-snapshot", "--out", str(final_ghidra))
    nothing = work / "empty.log"
    nothing.write_text("")
    tools.geryon(nothing, recovered_by_geryon, from_ghidra / "db.1.gbf", "--recover", str(from_ghidra))
    tools.check(recovered_by_ghidra, recovered_by_geryon)
    dumps = tools.dumps(final_geryon, recovered_by_ghidra, final_ghidra, recovered_by_geryon)
    if len({d for d, _ in dumps}) != 1:
        raise SystemExit(f"round {seed}: recovery changed the data; files kept in {work}")
    size = geryon.stat().st_size
    shutil.rmtree(work)
    return {"same_buffers": geryon_exact == ghidra_exact, "bytes": size, "geryon": geryon_seconds, "ghidra": ghidra_seconds}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ops", type=int, default=20000)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--block-size", type=int, default=2048)  # room for the longest index key
    parser.add_argument("--ghidra")
    parser.add_argument("--cli")
    parser.add_argument("--work")
    args = parser.parse_args()
    tools = Tools(args)
    same = 0
    for i in range(args.rounds):
        seed = args.seed + i
        result = run_round(tools, seed, args.ops)
        same += result["same_buffers"]
        print(f"seed {seed}: {args.ops} + {args.ops // 4} operations, equal in Ghidra's eyes; "
              f"{'same trees' if result['same_buffers'] else 'different trees'}, {result['bytes'] >> 10} KiB; "
              f"Geryon {result['geryon']:.1f}s, Ghidra {result['ghidra']:.1f}s", flush=True)
    print(f"{args.rounds} rounds passed; {same} built the same trees as Ghidra")
    return 0


if __name__ == "__main__":
    sys.exit(main())
