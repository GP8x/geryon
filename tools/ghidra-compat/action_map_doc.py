#!/usr/bin/env python3
"""Writes docs/action-map.md from the extracted actions.

  action_map_doc.py [--from MAP.json ...]

The doc is where the mapping lives: each action's Geryon commands, or why there are none. This
writes it again from tools/ghidra-compat/data/codebrowser-actions.json (a new Ghidra release's
actions), keeping each row's Geryon and Note cells as the doc has them. Rows for actions that are
new get them from --from files ([{"package", "name", "geryon": [ids], "note"}]), else are left
to be filled ("—", "not mapped yet", which the lint check refuses). --from also overrides rows.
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

INTRO = """# The CodeBrowser's actions in Geryon

Every action of the plugins Ghidra {version}'s CodeBrowser tool loads ({plugins} plugins, {count} actions),
and the Geryon command that does its job, or why there's none. The actions are read from
Ghidra's sources by `tools/ghidra-compat/action_map.py` into
`tools/ghidra-compat/data/codebrowser-actions.json`; `tools/ghidra-compat/action_map_doc.py` writes
this page again from it, keeping the Geryon and Note cells. `tools/lint/check.py` fails when an action
has no row here, a row names a command that isn't in [the commands reference](reference/commands.md),
or a row with no command doesn't say why. Keys are Ghidra's defaults; Geryon's are in its keymaps
(the Ghidra keymap binds Ghidra's).

{mapped} actions have a Geryon command; {covered} are covered another way or left out, as their notes say.
"""


def escape(text: str) -> str:
    return text.replace("|", "\\|")


def short(package: str) -> str:
    return package.removeprefix("ghidra.app.plugin.core.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--actions", default=str(HERE / "data" / "codebrowser-actions.json"))
    parser.add_argument("--doc", default=str(REPO / "docs" / "action-map.md"))
    parser.add_argument("--from", dest="maps", nargs="*", default=[])
    args = parser.parse_args()
    data = json.loads(pathlib.Path(args.actions).read_text(encoding="utf-8"))
    doc = pathlib.Path(args.doc)
    kept: dict[tuple[str, str], tuple[list[str], str]] = {}
    if doc.exists():
        package = ""
        for line in doc.read_text(encoding="utf-8").splitlines():
            heading = re.match(r"^## `([\w.]+)`", line)
            if heading:
                package = heading.group(1)
            elif line.startswith("| ") and not line.startswith("| Ghidra action"):
                cells = table_cells(line)
                if len(cells) == 4:
                    kept[(package, cells[0])] = (re.findall(r"`([^`]+)`", cells[2]), cells[3])
    for path in args.maps:
        for row in json.loads(pathlib.Path(path).read_text(encoding="utf-8")):
            kept[(row["package"], row["name"].strip())] = (list(row.get("geryon") or []), str(row.get("note") or "").strip())
    by_package: dict[str, list[dict]] = {}
    for a in data["actions"]:
        by_package.setdefault(a["package"], []).append(a)
    lines: list[str] = []
    mapped = covered = 0
    for package in sorted(by_package, key=lambda p: (short(p).count("."), short(p))):
        actions = sorted(by_package[package], key=lambda a: a["name"].lower())
        lines.append(f"## `{package}`")
        lines.append("")
        lines.append(", ".join(actions[0]["plugins"]))
        lines.append("")
        lines.append("| Ghidra action | Keys | Geryon | Note |")
        lines.append("|---|---|---|---|")
        for a in actions:
            ids, note = kept.get((package, a["name"]), ([], "not mapped yet"))
            if ids:
                mapped += 1
            else:
                covered += 1
            keys = ", ".join(a["keys"])
            geryon = ", ".join(f"`{i}`" for i in ids) if ids else "—"
            lines.append(f"| {escape(a['name'])} | {escape(keys)} | {geryon} | {escape(note)} |")
        lines.append("")
    intro = INTRO.format(version=data["ghidra"], plugins=len(data["plugins"]), count=len(data["actions"]), mapped=mapped, covered=covered)
    doc.write_text(intro + "\n" + "\n".join(lines), encoding="utf-8")
    print(f"{doc}: {len(data['actions'])} actions, {mapped} with commands")
    return 0


if __name__ == "__main__":
    sys.exit(main())
