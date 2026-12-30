#!/usr/bin/env python3
"""The CodeBrowser's actions, from a Ghidra install's sources.

  action_map.py [--ghidra DIR] [--out FILE]

Reads the plugins Ghidra's CodeBrowser tool loads (its .tool file in Public_Release.jar: the
packages it names, their RELEASED plugins, and the plugins it INCLUDEs) and, in the Java packages
of those plugins, the actions they make: ActionBuilder and ToggleActionBuilder, DockingAction and
ToggleDockingAction (and their anonymous subclasses), and the action classes whose constructor
calls super("Name", owner). With each, its default keys (keyBinding, KeyBindingData) and menu
paths where the source says them plainly.

Writes JSON: {"ghidra": version, "actions": [{"name", "package", "plugins", "keys", "menu",
"popup", "file"}]}, sorted by package and name. Run it again for a new Ghidra release; the action
map (docs/action-map.md) and its lint check read this file.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import zipfile
import xml.etree.ElementTree as ET

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent

CLASS_AFTER = re.compile(r"(?:\s|//[^\n]*|/\*.*?\*/|@\w+(?:\([^)]*\))?)*(?:public\s+)?(?:final\s+)?(?:abstract\s+)?class\s+(\w+)", re.S)


def plugin_infos(text: str):
    """Each @PluginInfo(...) in a file, its body read to the matching parenthesis (strings
    skipped), and the class it's on."""
    for m in re.finditer(r"@PluginInfo\s*\(", text):
        depth, i, quote = 1, m.end(), False
        while i < len(text) and depth:
            ch = text[i]
            if quote:
                if ch == "\\":
                    i += 1
                elif ch == '"':
                    quote = False
            elif ch == '"':
                quote = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            i += 1
        c = CLASS_AFTER.match(text, i)
        if c:
            yield text[m.end():i - 1], c.group(1)
PACKAGE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.M)
CONSTANT = re.compile(r"(?:static\s+final|final\s+static)\s+String\s+(\w+)\s*=\s*\"((?:[^\"\\]|\\.)*)\"\s*;")
STRING = r"\"((?:[^\"\\]|\\.)*)\""
# The first argument of an action's constructor: a string, or a constant of the file.
NAME_ARG = r"(?:" + STRING + r"|([A-Z_][A-Z0-9_]*))"
BUILDER = re.compile(r"new\s+(?:Toggle)?ActionBuilder\s*\(\s*" + NAME_ARG)
# Any action made with its name first: DockingAction, ListingContextAction, NavigatableContextAction …
DOCKING = re.compile(r"new\s+\w*Action\s*\(\s*" + NAME_ARG + r"\s*[,)]")
# An action class's constructor: super("Name", …), or super(plugin, "Name", …).
SUPER = re.compile(r"\bsuper\s*\(\s*(?:[\w.]+(?:\(\))?\s*,\s*)?" + NAME_ARG + r"\s*[,)]")
# CycleGroup's groups, each an action of the Data plugin's (CycleGroupAction).
CYCLE = re.compile(r"\bsuper\s*\(\s*" + STRING + r"\s*[,)]")
ACTION_CLASS = re.compile(r"class\s+\w+\s+extends\s+(\w*Action)\b")
KEY_STRING = re.compile(r"\.keyBinding\s*\(\s*" + STRING)
KEY_DATA = re.compile(r"new\s+KeyBindingData\s*\(\s*(?:" + STRING + r"|KeyEvent\.(VK_\w+)\s*(?:,\s*([^)]*))?)\)")
KEY_STROKE = re.compile(r"KeyStroke\.getKeyStroke\s*\(\s*(?:" + STRING + r"|KeyEvent\.(VK_\w+)\s*(?:,\s*([^)]*))?)\)")
MENU = re.compile(r"\.menuPath\s*\(([^)]*)\)")
POPUP = re.compile(r"\.popupMenuPath\s*\(([^)]*)\)")
MENU_DATA = re.compile(r"new\s+MenuData\s*\(\s*new\s+String\[\]\s*\{([^}]*)\}")


def strings(text: str, constants: dict[str, str]) -> list[str]:
    """The strings of an argument list: literals and the file's constants."""
    out = []
    for m in re.finditer(STRING + r"|\b([A-Z_][A-Z0-9_]*)\b", text):
        if m.group(1) is not None:
            out.append(bytes(m.group(1), "utf-8").decode("unicode_escape"))
        elif m.group(2) in constants:
            out.append(constants[m.group(2)])
    return out


def keys_of(vk: str, masks: str | None) -> str:
    """KeyBindingData(KeyEvent.VK_X, InputEvent.CTRL_DOWN_MASK | ...) as Ghidra's key text."""
    parts = []
    for mask, name in (("CTRL", "ctrl"), ("ALT", "alt"), ("SHIFT", "shift"), ("META", "meta")):
        if masks and re.search(rf"\b{mask}(?:_DOWN)?_MASK\b", masks):
            parts.append(name)
    if masks and "getMenuShortcutKeyMaskEx" in masks or masks and "DockingUtils.CONTROL_KEY_MODIFIER_MASK" in masks:
        parts.insert(0, "ctrl")
    parts.append(vk.removeprefix("VK_"))
    return " ".join(parts)


def tool_plugins(install: pathlib.Path) -> tuple[set[str], set[str]]:
    """The CodeBrowser tool's packages and its included plugin classes."""
    jar = install / "Ghidra/Configurations/Public_Release/lib/Public_Release.jar"
    with zipfile.ZipFile(jar) as z:
        root = ET.fromstring(z.read("defaultTools/CodeBrowser.tool"))
    packages, included = set(), set()
    for p in root.iter("PACKAGE"):
        packages.add(p.get("NAME"))
        for inc in p.iter("INCLUDE"):
            included.add(inc.get("CLASS"))
    return packages, included


def sources(install: pathlib.Path):
    for z in sorted(install.glob("Ghidra/*/*/lib/*-src.zip")):
        with zipfile.ZipFile(z) as zf:
            for name in zf.namelist():
                if name.endswith(".java"):
                    yield z.parent.parent.name, name, zf.read(name).decode("utf-8", "replace")


def package_names(files) -> dict[str, str]:
    """PluginPackage NAME constants: CorePluginPackage.NAME is "Ghidra Core" and so on."""
    out = {}
    for _, _, text in files:
        m = re.search(r"class\s+(\w+PluginPackage)\s+extends\s+PluginPackage", text)
        if m:
            c = re.search(r"String\s+NAME\s*=\s*\"([^\"]+)\"", text)
            if c:
                out[m.group(1)] = c.group(1)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ghidra", default="/opt/ghidra_12.2_PUBLIC")
    parser.add_argument("--out", default=str(HERE / "data" / "codebrowser-actions.json"))
    args = parser.parse_args()
    install = pathlib.Path(args.ghidra)
    version = "?"
    props = install / "Ghidra/application.properties"
    if props.exists():
        m = re.search(r"application\.version=(\S+)", props.read_text())
        version = m.group(1) if m else version
    files = list(sources(install))
    names = package_names(files)
    packages, included = tool_plugins(install)

    # The plugins the tool loads: by package (released) and named.
    plugins: dict[str, str] = {}  # class's full name -> its Java package
    for _, path, text in files:
        for body, class_name in plugin_infos(text):
            pkg = PACKAGE.search(text)
            full = f"{pkg.group(1)}.{class_name}" if pkg else class_name
            status = re.search(r"status\s*=\s*PluginStatus\.(\w+)", body)
            package = re.search(r"packageName\s*=\s*(?:\"([^\"]+)\"|(\w+)\.NAME)", body)
            package_name = (package.group(1) or names.get(package.group(2) or "", "")) if package else ""
            released = status is not None and status.group(1) == "RELEASED"
            if (package_name in packages and released) or full in included:
                plugins[full] = pkg.group(1) if pkg else ""
    by_package: dict[str, list[str]] = {}
    for full, pkg in plugins.items():
        by_package.setdefault(pkg, []).append(full.rsplit(".", 1)[-1])

    actions: dict[tuple[str, str], dict] = {}
    for module, path, text in files:
        pkg_m = PACKAGE.search(text)
        pkg = pkg_m.group(1) if pkg_m else ""
        # A plugin's actions live in its package or the packages under it.
        owners = [p for p in by_package if pkg == p or pkg.startswith(p + ".")]
        if not owners:
            continue
        owner = max(owners, key=len)
        constants = {m.group(1): bytes(m.group(2), "utf-8").decode("unicode_escape") for m in CONSTANT.finditer(text)}
        is_action_class = ACTION_CLASS.search(text) is not None
        found: list[tuple[int, str]] = []
        for rx in (BUILDER, DOCKING) + ((SUPER,) if is_action_class else ()):
            for m in rx.finditer(text):
                name = m.group(1) if m.group(1) is not None else constants.get(m.group(2) or "")
                name = name.strip() if name else name  # "Toggle " + a field's name: its fixed part
                # Swing's own key actions (ENTER, TAB) and a dialog's local ones (hex, copy) aren't the tool's.
                if name and not re.fullmatch(r"[a-z]+|[A-Z_]+|\d+", name):
                    found.append((m.start(), bytes(name, "utf-8").decode("unicode_escape") if "\\" in name else name))
        found.sort()
        for i, (at, name) in enumerate(found):
            # What belongs to it: the text up to the next action's start.
            end = found[i + 1][0] if i + 1 < len(found) else min(len(text), at + 4000)
            span = text[at:end]
            keys = [k.group(1) for k in KEY_STRING.finditer(span)]
            for k in list(KEY_DATA.finditer(span)) + list(KEY_STROKE.finditer(span)):
                keys.append(k.group(1) if k.group(1) is not None else keys_of(k.group(2), k.group(3)))
            menu = next((strings(m.group(1), constants) for m in MENU.finditer(span)), None) or next(
                (strings(m.group(1), constants) for m in MENU_DATA.finditer(span)), None)
            popup = next((strings(m.group(1), constants) for m in POPUP.finditer(span)), None)
            key = (owner, name)
            row = actions.setdefault(key, {"name": name, "package": owner, "plugins": sorted(by_package[owner]), "keys": [], "menu": None, "popup": None,
                                           "file": f"{module}:{path}"})
            for k in keys:
                if k not in row["keys"]:
                    row["keys"].append(k)
            row["menu"] = row["menu"] or menu
            row["popup"] = row["popup"] or popup
    # The actions Ghidra makes as it runs: the Data plugin's cycle groups (named in CycleGroup) and
    # its favorite data types (DataAction, "Define <type>"): a row each family.
    data_pkg = next((p for p in by_package if p.endswith(".core.data")), None)
    if data_pkg is not None:
        for module, path, text in files:
            if path.endswith("/CycleGroup.java"):
                for m in CYCLE.finditer(text):
                    actions.setdefault((data_pkg, m.group(1)), {"name": m.group(1), "package": data_pkg, "plugins": sorted(by_package[data_pkg]), "keys": [],
                                                                "menu": None, "popup": ["Data", m.group(1)], "file": f"{module}:{path}"})
        actions.setdefault((data_pkg, "Define <favorite data type>"), {"name": "Define <favorite data type>", "package": data_pkg, "plugins": sorted(by_package[data_pkg]),
                                                                       "keys": [], "menu": None, "popup": ["Data", "<favorite data type>"],
                                                                       "file": "Base:ghidra/app/plugin/core/data/DataAction.java"})
    out = {"ghidra": version, "plugins": sorted(f.rsplit(".", 1)[-1] for f in plugins), "actions": sorted(actions.values(), key=lambda r: (r["package"], r["name"]))}
    path = pathlib.Path(args.out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
    print(f"{len(plugins)} plugins, {len(actions)} actions -> {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
