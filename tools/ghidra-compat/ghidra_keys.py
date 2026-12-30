#!/usr/bin/env python3
"""Writes the table Settings reads a Ghidra key bindings file (.kbxml) by.

  ghidra_keys.py [--out FILE]

Each CodeBrowser action, from tools/ghidra-compat/data/codebrowser-actions.json, with the
plugins that own it, the Geryon command its key goes to (the first docs/action-map.md names
for it; none when the map gives none) and Ghidra's default keys as its sources spell them. A
file's binding that differs from those defaults is the Ghidra user's own, and that's what
comes over. Run it again after either input changes; a test checks the table is current.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO / "tools" / "lint"))
from check import table_cells  # noqa: E402


def c_string(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render(actions: list[dict], commands: dict[tuple[str, str], list[str]], version: str) -> str:
    lines = [
        f"// Ghidra {version}'s CodeBrowser actions: name, owners, the Geryon command a key goes to, Ghidra's",
        "// default keys. Written by tools/ghidra-compat/ghidra_keys.py from docs/action-map.md; don't edit.",
    ]
    for a in sorted(actions, key=lambda a: (a["name"], a["package"])):
        ids = commands.get((a["package"], a["name"]), [])
        command = ids[0] if ids else ""
        lines.append("{" + ", ".join(c_string(s) for s in (a["name"], "|".join(a["plugins"]), command, "|".join(a["keys"]))) + "},")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--actions", default=str(HERE / "data" / "codebrowser-actions.json"))
    parser.add_argument("--doc", default=str(REPO / "docs" / "action-map.md"))
    parser.add_argument("--out", default=str(REPO / "libs" / "ui" / "src" / "keymap" / "ghidra_actions.inc"))
    parser.add_argument("--check", action="store_true", help="fail when --out differs instead of writing it")
    args = parser.parse_args()
    data = json.loads(pathlib.Path(args.actions).read_text(encoding="utf-8"))
    commands: dict[tuple[str, str], list[str]] = {}
    package = ""
    for line in pathlib.Path(args.doc).read_text(encoding="utf-8").splitlines():
        heading = re.match(r"^## `([\w.]+)`", line)
        if heading:
            package = heading.group(1)
        elif line.startswith("| ") and not line.startswith("| Ghidra action"):
            cells = table_cells(line)
            if len(cells) == 4:
                commands[(package, cells[0])] = re.findall(r"`([^`]+)`", cells[2])
    text = render(data["actions"], commands, data["ghidra"])
    out = pathlib.Path(args.out)
    if args.check:
        if not out.exists() or out.read_text(encoding="utf-8") != text:
            print(f"{out} is out of date: run tools/ghidra-compat/ghidra_keys.py", file=sys.stderr)
            return 1
        return 0
    out.write_text(text, encoding="utf-8")
    print(f"{out}: {len(data['actions'])} actions, {sum(1 for a in data['actions'] if commands.get((a['package'], a['name'])))} with commands")
    return 0


if __name__ == "__main__":
    sys.exit(main())
