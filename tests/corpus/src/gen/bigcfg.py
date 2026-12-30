#!/usr/bin/env python3
"""Writes the graph benchmark's C source: functions with about as many basic blocks as
asked, from nested branches, loops, switches with jump tables, early returns and breaks, so
the layout performance target has a 2,000-block function to lay out. The same seed always
writes the same source.

Usage: bigcfg.py --function NAME:BLOCKS:STYLE ... --seed S --out FILE
STYLE is mixed (all of them), wide (one switch of many small cases) or deep (branches nested
deep). Run with `python3 -I`.
"""

import argparse
import pathlib
import random


class Writer:
    def __init__(self, rng: random.Random):
        self.rng = rng
        self.loop = 0  # loop nesting, for break and continue

    def k(self, n: int = 0xFFFF) -> int:
        return self.rng.randrange(1, n)

    def test(self, bits: int = 255) -> tuple[int, int]:
        """A mask and a value it can have: conditions read the volatile `sink`, so the compiler
        can't decide them and every branch stays."""
        mask = self.rng.randrange(1, bits) | 1
        return mask, self.rng.randrange(0, mask + 1) & mask

    def plain(self, ind: str) -> list[str]:
        x, y = self.rng.sample(("x", "y", "z"), 2)
        op = self.rng.choice(("+", "^", "-", "|"))
        return [f"{ind}{x} = {x} * {self.k(97)} {op} {y};", f"{ind}sink += {x};"]

    def block(self, budget: int, ind: str, depth: int) -> list[str]:
        """Statements making about `budget` basic blocks."""
        out: list[str] = []
        while budget > 0:
            kind = self.rng.choices(("plain", "if", "ifelse", "loop", "switch", "ret", "jump"),
                                    (2, 4, 4, 3, 1 if budget > 12 else 0, 1, 1 if self.loop else 0))[0]
            if depth > 30:
                kind = "plain"
            if kind == "plain" or budget < 3:
                out += self.plain(ind)
                budget -= 1
            elif kind == "if":
                inner = self.rng.randint(1, max(1, min(budget - 2, 40)))
                m, v = self.test()
                out += [f"{ind}if ((sink & {m}) == {v}) {{", *self.block(inner, ind + "  ", depth + 1), f"{ind}}}"]
                budget -= inner + 2
            elif kind == "ifelse":
                a = self.rng.randint(1, max(1, min(budget // 2, 30)))
                b = self.rng.randint(1, max(1, min(budget - a - 2, 30)))
                out += [f"{ind}if (sink > {self.k()}) {{", *self.block(a, ind + "  ", depth + 1), f"{ind}}} else {{",
                        *self.block(b, ind + "  ", depth + 1), f"{ind}}}"]
                budget -= a + b + 2
            elif kind == "loop":
                inner = self.rng.randint(1, max(1, min(budget - 3, 50)))
                self.loop += 1
                var = f"i{depth}"
                m, v = self.test(127)
                head = self.rng.choice((f"for (long {var} = 0; {var} < (sink & {self.k(15)}); {var}++) {{",
                                        f"while ((sink & {m}) != {v}) {{"))
                out += [f"{ind}{head}", *self.block(inner, ind + "  ", depth + 1), f"{ind}  sink++;", f"{ind}}}"]
                self.loop -= 1
                budget -= inner + 3
            elif kind == "switch":
                cases = self.rng.randint(5, max(5, min(budget // 3, 24)))
                each = max(1, (budget - 2) // (cases * 2))
                out.append(f"{ind}switch (sink & {(1 << cases.bit_length()) - 1}) {{")
                for c in range(cases):
                    out += [f"{ind}case {c}:", *self.block(each, ind + "  ", depth + 1), f"{ind}  break;"]
                out += [f"{ind}default:", f"{ind}  z ^= {self.k()};", f"{ind}  break;", f"{ind}}}"]
                budget -= cases * (each + 1) + 2
            elif kind == "ret":
                out.append(f"{ind}if (sink == {self.k()}) return y + {self.k()};")
                budget -= 2
            else:
                out.append(f"{ind}if (sink == {self.k()}) {self.rng.choice(('break', 'continue'))};")
                budget -= 2
        return out

    def wide(self, blocks: int) -> list[str]:
        cases = max(5, blocks - 4)
        out = ["  switch (sink % " + str(cases) + ") {"]
        for c in range(cases):
            out += [f"  case {c}:", f"    y = y * {self.k(97)} + {self.k()};", "    break;"]
        out += ["  default:", "    y = 0;", "  }"]
        return out

    def deep(self, blocks: int) -> list[str]:
        out: list[str] = []
        levels = max(1, blocks // 3)
        for d in range(levels):
            out.append("  " * (d + 1) + f"if ((sink >> {d % 60}) & 1) {{")
            out.append("  " * (d + 2) + f"y = y * {self.k(97)} + {d};")
        for d in reversed(range(levels)):
            out.append("  " * (d + 1) + "} else {")
            out.append("  " * (d + 2) + f"z ^= {self.k()};")
            out.append("  " * (d + 1) + "}")
        return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--function", action="append", required=True, help="NAME:BLOCKS:STYLE")
    ap.add_argument("--seed", type=int, default=18)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    src = ["// Written by tests/corpus/src/gen/bigcfg.py: the graph benchmark. Don't edit.",
           "volatile long sink;", ""]
    names = []
    for spec in args.function:
        name, blocks, style = spec.split(":")
        w = Writer(rng)
        body = {"mixed": lambda n: w.block(n, "  ", 0), "wide": w.wide, "deep": w.deep}[style](int(blocks))
        src += [f"__attribute__((noinline)) long {name}(long x, long y, long z) {{", *body, "  return x ^ y ^ z;", "}", ""]
        names.append(name)
    src.append("int main(int argc, char **argv) {")
    src.append("  long r = 0;")
    for name in names:
        src.append(f"  r += {name}(argc, (long)argv, r);")
    src += ["  return (int)(r & 1);", "}", ""]
    pathlib.Path(args.out).write_text("\n".join(src))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
