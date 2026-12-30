#!/usr/bin/env python3
"""Lists what a release's decompiler offers, for a compatibility profile.

Usage: decompiler-catalog.py <vendored-cpp-dir> <output.json> [--check <decompile binary>]

Every option, rule, action and root action of the decompiler, with the source's doc comments.
This is the one place source is parsed rather than introspected: the registrations are a single
regular idiom, `addRule( new RuleX("group"))` and `registerOption(new OptionX())`, and nothing
else says what the decompiler can do. --check looks for each rule's and action's name among the
strings of the installed binary, since `setOptions` says nothing about a rule it can't find.
"""

import json
import pathlib
import re
import sys


def clean(lines: list[str]) -> str:
    """A doc comment as plain text."""
    text = " ".join(line.strip() for line in lines)
    text = re.sub(r"\\(?:brief|li|par|b|e|c|a|p)\s+", "", text)
    text = re.sub(r"\\(?:class|return|param)\b.*?(?=\\|$)", "", text)
    return re.sub(r"\s+", " ", text).strip()


def doc_comments(sources: list[pathlib.Path]) -> dict[str, str]:
    """`/// \\class X` and what follows it, and a `/// \\brief` right before `class X`."""
    docs: dict[str, str] = {}
    for path in sources:
        lines = path.read_text(errors="replace").splitlines()
        for i, line in enumerate(lines):
            if m := re.match(r"\s*/// \\class (\w+)", line):
                block = []
                j = i + 1
                while j < len(lines) and lines[j].lstrip().startswith("///"):
                    block.append(lines[j].lstrip()[3:])
                    j += 1
                if m[1] not in docs or block:
                    docs[m[1]] = clean(block)
            elif m := re.match(r"class (\w+) *:", line):
                block = []
                j = i - 1
                while j >= 0 and lines[j].lstrip().startswith("///"):
                    block.insert(0, lines[j].lstrip()[3:])
                    j -= 1
                if block and not docs.get(m[1]):
                    docs[m[1]] = clean(block)
    return docs


def class_names(headers: list[pathlib.Path], sources: list[pathlib.Path]) -> tuple[dict[str, str], dict[str, str]]:
    """Each Rule's and Action's own name, from its constructor."""
    rules: dict[str, str] = {}
    actions: dict[str, str] = {}
    for path in headers:
        text = path.read_text(errors="replace")
        for m in re.finditer(r"^class ((?:Rule|Action)\w*) *: *public (\w+) *\{(.*?)^\};", text, re.M | re.S):
            name, base, body = m[1], m[2], m[3]
            if found := re.search(r':\s*Rule\(\s*\w+\s*,\s*[^,]+,\s*"([^"]+)"\s*\)', body):
                rules[name] = found[1]
            elif found := re.search(r':\s*Action(?:Group|Pool)?\(\s*[^,]+,\s*"([^"]+)"\s*,\s*\w+\s*\)', body):
                actions[name] = found[1]
    # A constructor defined out of line, for those that take more than the group.
    for path in sources:
        text = path.read_text(errors="replace")
        for m in re.finditer(r'(\w+)::\1\([^)]*\)\s*:\s*(Rule|Action)\([^,]+,\s*[^,]+,\s*"?([^",)]+)"?', text):
            if m[2] == "Rule":
                rules.setdefault(m[1], m[3])
        for m in re.finditer(r'(\w+)::\1\([^)]*\)\s*:\s*Action\([^,]+,\s*"([^"]+)"', text):
            actions.setdefault(m[1], m[2])
    return rules, actions


def registrations(coreaction: str) -> tuple[list[tuple[str, str, str]], list[tuple[str, str]]]:
    """(rule class, group, pool) and (action class, group) in the order universalAction adds them."""
    body = coreaction[coreaction.index("void ActionDatabase::universalAction"):]
    pools: dict[str, str] = {}
    rules, actions = [], []
    for raw in body.splitlines():
        line = raw.split("//")[0]
        if m := re.search(r'(\w+) = new ActionPool\([^,]+,"(\w+)"\)', line):
            pools[m[1]] = m[2]
        if m := re.search(r'(\w+)->addRule\(\s*new (\w+)\(\s*"(\w+)"', line):
            rules.append((m[2], m[3], pools.get(m[1], "")))
        if m := re.search(r'->addAction\(\s*new (\w+)\(\s*"(\w+)"', line):
            actions.append((m[1], m[2]))
    return rules, actions


def root_actions(coreaction: str) -> dict[str, list[str]]:
    body = coreaction[coreaction.index("void ActionDatabase::buildDefaultGroups"):]
    body = body[:body.index("\n}\n")]
    lists = {m[1]: [g for g in re.findall(r'"(\w*)"', m[2]) if g] for m in re.finditer(r"char \*(\w+)\[\] = \{(.*?)\};", body, re.S)}
    return {m[1]: lists[m[2]] for m in re.finditer(r'setGroup\("(\w+)",(\w+)\)', body)}


def options(source: pathlib.Path, header: pathlib.Path, docs: dict[str, str]) -> list[dict]:
    text = source.read_text(errors="replace")
    names = {}
    for chunk in re.split(r"^(?=class Option)", header.read_text(errors="replace"), flags=re.M):
        if m := re.match(r'class (Option\w+) : public ArchOption \{.*?\bname\s*=\s*"(\w+)"', chunk, re.S):
            names[m[1]] = m[2]
    out = []
    for cls in re.findall(r"registerOption\(new (Option\w+)\(\)\)", text):
        m = re.search(rf"string {cls}::apply\(.*?\n\}}\n", text, re.S)
        body = m[0] if m else ""
        params = []
        for p in ("p1", "p2", "p3"):
            if not re.search(rf"\b{p}\b", body.split("\n", 1)[-1]):
                continue
            if re.search(rf"onOrOff\(\s*{p}\s*\)", body) or re.search(rf'{p} == "true"', body):
                params.append("bool")
            elif re.search(rf"istringstream \w+\(\s*{p}\s*\)", body):
                params.append("int")
            else:
                params.append("string")
        out.append({"name": names[cls], "class": cls, "params": params, "doc": docs.get(cls, "")})
    return out


def main() -> int:
    args = sys.argv[1:]
    check = None
    if "--check" in args:
        at = args.index("--check")
        check = pathlib.Path(args[at + 1])
        del args[at:at + 2]
    if len(args) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    cpp = pathlib.Path(args[0])
    sources = sorted(cpp.glob("*.cc")) + sorted(cpp.glob("*.hh"))
    docs = doc_comments(sources)
    rule_names, action_names = class_names(sorted(cpp.glob("*.hh")), sorted(cpp.glob("*.cc")))
    coreaction = (cpp / "coreaction.cc").read_text(errors="replace")
    added_rules, added_actions = registrations(coreaction)
    rules = [{"name": rule_names[c], "class": c, "group": g, "pool": p, "doc": docs.get(c, "")} for c, g, p in added_rules if c in rule_names]
    actions = [{"name": action_names[c], "class": c, "group": g, "doc": docs.get(c, "")} for c, g in added_actions if c in action_names]
    missing = sorted({c for c, *_ in added_rules if c not in rule_names} | {c for c, _ in added_actions if c not in action_names})
    if missing:
        print(f"no name found for: {', '.join(missing)}", file=sys.stderr)
    catalog = {"options": options(cpp / "options.cc", cpp / "options.hh", docs), "rules": rules, "actions": actions, "roots": root_actions(coreaction)}
    pathlib.Path(args[1]).write_text(json.dumps(catalog, indent=1) + "\n")
    print(f"{len(catalog['options'])} options, {len(rules)} rules, {len(actions)} actions, {len(catalog['roots'])} root actions; "
          f"{sum(1 for r in rules if not r['doc'])} rules and {sum(1 for a in actions if not a['doc'])} actions undocumented")
    if check is not None:
        image = check.read_bytes()
        # The end of a string: the linker shares a tail, so "start" can live inside "restart".
        absent = sorted({r["name"] for r in rules + actions if r["name"].encode() + b"\0" not in image})
        if absent:
            print(f"not in {check}: {', '.join(absent)}", file=sys.stderr)
            return 1
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
