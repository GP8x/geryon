"""A quick look at a file, with no project.

`gy.load` imports a file into a temporary project that goes when the program is closed. This
analyzes it and says what is in it. After the file's path come `name=value` pairs for what the
file doesn't say of itself: `language=ARM:LE:32:v7 base=0x8000000` for bytes with no format.
Without a path (run from the Scripts panel) it asks for one.

    geryon-cli run quick_look.py firmware.bin language=ARM:LE:32:v7 base=0x8000000
"""
import sys

import geryon as gy

path = sys.argv[1] if len(sys.argv) > 1 else gy.ui.ask("Which file?", name="file")
given = dict(arg.split("=", 1) for arg in sys.argv[2:])
base = int(given["base"], 0) if "base" in given else None

with gy.load(path, language=given.get("language"), loader=given.get("loader"), base=base) as p:
    done = p.analyze()
    print(f"{p.name}: {p.language}, {len(p.functions)} functions, {len(list(p.strings))} strings")
    for block in p.memory.blocks:
        if not block.is_overlay:
            flags = "".join(c if on else "-" for c, on in zip("rwx", (block.read, block.write, block.execute)))
            print(f"  {block.start}  {block.size:8}  {flags}  {block.name}")
    slowest = sorted(done.times.items(), key=lambda item: -item[1])[:3]
    print("  analysis: " + ", ".join(f"{name} {ms:.0f} ms" for name, ms in slowest))
