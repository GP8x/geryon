#!/usr/bin/env python3
"""Writes the scripting reference: a Markdown page per area of the API under
docs/reference/scripting/, from the API's own docstrings and signatures, as the package's type
stub has them.

    make_scripting_reference.py --stubgen third_party/nanobind/3.1.0/stubgen.py \
        --module-dir build/dev/wheel/stage --package-root python --out docs/reference/scripting

With --check in place of --out it writes nothing, and says which pages differ from what the
directory holds: the test that keeps the reference current.
"""
import argparse
import ast
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from geryon_stub import make_stub  # noqa: E402  (beside this file)

# The pages, in the order the index gives them: file, title, what it is about, what is on it.
PAGES = [
    ("program", "Projects, programs and addresses",
     "Opening a project and a program of it, what a script is told of the application around it, addresses, and the errors the API raises.",
     ["open_project", "load", "program", "here", "selection", "Project", "ProgramSet", "Program", "ProgramDiff", "Matches", "MatchPair", "Analysis", "Location", "Address", "AddressLike",
      "AddressRange", "AddressSet", "Error", "NotFound", "Conflict", "ReadOnly", "DecompileError", "api_version", "__version__"]),
    ("functions", "Functions and their variables",
     "A program's functions, their signatures, parameters, locals and stack frames, and the tags they are marked with.",
     ["FunctionSet", "Function", "FunctionComparison", "VariableList", "Variable", "StackFrame", "FunctionTagSet", "FunctionTag"]),
    ("code", "Code units",
     "Instructions and their operands, basic blocks, raw p-code, references, register values and equates.",
     ["InstructionSet", "Instruction", "Operand", "BasicBlock", "PcodeOp", "Varnode", "ReferenceSet", "Reference", "RegisterSet", "Register", "EquateSet", "Equate"]),
    ("data-and-types", "Data and data types",
     "Defined data, and the data types a program stores: read, defined and changed.",
     ["DataSet", "Data", "TypeSet", "DataType", "TypeMember"]),
    ("memory", "Memory and program trees",
     "A program's bytes and checksums, its memory blocks, its patches, Copy As's formats, and the trees that divide its addresses into fragments.",
     ["Memory", "MemoryBlock", "Patch", "copy_formats", "checksum_algorithms", "export_formats", "ProgramTreeSet", "ProgramTree", "Module", "Fragment"]),
    ("search", "Search",
     "The Search panel's modes for scripts: bytes in any format, text in the listing's fields, instruction sequences, code like a "
     "selection's, scalars, possible references and address tables. Results combine as the panel's tabs do.",
     ["Search", "SearchResults", "SearchMatch"]),
    ("decompiler", "The decompiler",
     "A function's C, its tokens and variables, its high p-code, and the catalog of what the decompiler has to set.",
     ["Decompiled", "Token", "HighVariable", "HighPcode", "HighBlock", "HighOp", "HighVarnode", "decompiler", "DecompilerCatalog", "DecompilerOption",
      "DecompilerRule", "DecompilerGroup", "DecompilerAction", "DecompilerStyle"]),
    ("graphs", "Graphs",
     "Attributed graphs a script builds, or gets from a program (a function's flow graph, its call graph, the program's, the Graph menu's): their analyses, layouts and writers, and showing one in the application.",
     ["graph"]),
    ("overlays", "Overlays and coverage",
     "Layers of a script's own drawn over every view of a program that shows addresses: the listing, the decompiler, the function table and the graphs; and coverage files imported as named sets, combined by an expression.",
     ["overlay"]),
    ("fid", "Function ID databases",
     "Function ID databases: made, populated from object files, static libraries or a project folder, searched, flagged and saved as Ghidra writes them; a function's hash, and what the analyzer makes of it.",
     ["fid"]),
    ("sarif", "SARIF results",
     "Static analyzers' SARIF logs: their results placed in a program by address, source line or logical location, as the Results panel places them; nothing applied.",
     ["sarif"]),
    ("jni", "JNI",
     "A native library's JNI side: the native methods the JNI Natives analyzer finds, from its Java_ functions, the classes of the APK or jar it came from, and its RegisterNatives tables.",
     ["Jni", "JniMethod"]),
    ("writes", "Writes, transactions and dry runs",
     "How a script's changes are grouped, tried and kept. The setters themselves are on the pages of what they change.",
     ["dry_run", "ChangeSet"]),
    ("scripts", "Scripts and what they show",
     "A script that says what it is, with the parameters a dialog and the command line ask for; what it shows and asks while it runs; how it is canceled; and the settings of its own it declares.",
     ["script", "ui", "Canceled", "setting", "settings", "Settings"]),
    ("extensions", "Extensions",
     "Modules the application imports when it starts, from the extensions folders, and what they declare: commands of the application's, analyzers in its analysis, columns of its tables, text in its listing and decompiler, functions called after its events, and tools for the AI.",
     ["action", "analyzer", "annotation", "column", "on", "tool"]),
    ("ai", "The AI",
     "Asking a profile's model from a script: a question, many at once, a conversation, the agent on the AI tools; what its answers carry into what they're assigned to; and what's raised with the AI off.",
     ["ai", "provenance", "AIDisabled"]),
    ("symbols-and-notes", "Symbols, notes and the rest",
     "Symbols and namespaces, what a program takes from others, comments, bookmarks, colors, property maps, stored options and source files.",
     ["SymbolSet", "Symbol", "NamespaceSet", "ExternalSet", "ExternalLocation", "Library", "CommentSet", "Comment", "BookmarkSet", "Bookmark", "ColorSet",
      "PropertySet", "PropertyMap", "OptionSet", "OptionList", "SourceFileSet", "SourceFile"]),
]

HEADER = "<!-- Generated by tools/build/make_scripting_reference.py from the API's docstrings; don't edit it by hand. -->"

# What an object does besides its named members, by the special methods it has.
PROTOCOLS = [
    ("__iter__", "can be iterated"),
    ("__len__", "has a `len()`"),
    ("__getitem__", "is indexed with `[]`"),
    ("__setitem__", "takes `[] =`"),
    ("__delitem__", "takes `del []`"),
    ("__contains__", "answers `in`"),
    ("__enter__", "works as a `with` block"),
    ("__bool__", "is true or false"),
    ("__int__", "converts with `int()`"),
    ("__eq__", "compares with `==`"),
    ("__hash__", "can be a dict's key"),
    ("__str__", "has its own `str()`"),
]


def markdown(doc: str) -> str:
    """A docstring as Markdown: its indented examples as code blocks, its markup as backticks."""
    if not doc:
        return ""
    out: list[str] = []
    block: list[str] = []
    prose: list[str] = []

    def said() -> None:
        # A paragraph at a time: a literal may go over a line's end.
        if not prose:
            return
        text = re.sub(r":(?:class|func|meth|attr|mod|exc):`~?([^`]+)`", r"`\1`", "\n".join(prose))
        out.append(re.sub(r"``([^`]+)``", r"`\1`", text))
        prose.clear()

    def close() -> None:
        if not block:
            return
        while block and not block[-1].strip():
            block.pop()
        indent = min(len(line) - len(line.lstrip()) for line in block if line.strip())
        out.append("```python")
        out.extend(line[indent:] if line.strip() else "" for line in block)
        out.append("```")
        block.clear()

    for line in doc.strip("\n").split("\n"):
        if line.startswith("    ") or (block and not line.strip()):
            said()
            block.append(line)
            continue
        close()
        if not line.strip():
            said()
            out.append("")
            continue
        prose.append(line[:-1] if line.endswith("::") else line)
    said()
    close()
    return "\n".join(out).strip()


def one_line(doc: str) -> str:
    """A docstring's prose on one line, for a table's cell: examples left out."""
    prose = [line for line in markdown(doc).split("\n")]
    kept: list[str] = []
    fenced = False
    for line in prose:
        if line.startswith("```"):
            fenced = not fenced
            continue
        if not fenced and line.strip():
            kept.append(line.strip())
    return " ".join(kept).replace("|", "\\|")


def arguments(node: ast.FunctionDef, method: bool) -> str:
    text = ast.unparse(node.args)
    if method:
        text = re.sub(r"^self(, )?", "", text)
    text = re.sub(r"(^|, )/(, |$)", lambda m: ", " if m.group(1) and m.group(2) else "", text)
    return text.strip().strip(",").strip()


def returns(node: ast.FunctionDef) -> str:
    return ast.unparse(node.returns) if node.returns is not None else "None"


def render_class(node: ast.ClassDef) -> list[str]:
    lines = [f"## {node.name}", ""]
    bases = [ast.unparse(b) for b in node.bases]
    if bases:
        lines += [f"*A kind of {', '.join('`' + b + '`' for b in bases)}.*", ""]
    doc = markdown(ast.get_docstring(node, clean=True) or "")
    if doc:
        lines += [doc, ""]

    properties: dict[str, dict] = {}
    methods: list[ast.FunctionDef] = []
    special: set[str] = set()
    documented_special: list[ast.FunctionDef] = []
    for member in node.body:
        if not isinstance(member, ast.FunctionDef):
            continue
        decorators = [ast.unparse(d) for d in member.decorator_list]
        if "property" in decorators:
            properties[member.name] = {"type": returns(member), "doc": ast.get_docstring(member, clean=True) or "", "settable": False}
        elif any(d.endswith(".setter") for d in decorators):
            if member.name in properties:
                properties[member.name]["settable"] = True
        elif member.name.startswith("__"):
            special.add(member.name)
            if ast.get_docstring(member) and member.name in ("__getitem__", "__setitem__", "__delitem__", "__call__"):
                documented_special.append(member)
        elif not member.name.startswith("_"):
            methods.append(member)

    does = [what for name, what in PROTOCOLS if name in special]
    if does:
        lines += ["It " + ", ".join(does) + ".", ""]
    for member in documented_special:
        shape = {"__getitem__": f"x[{arguments(member, True)}] -> {returns(member)}", "__setitem__": f"x[…] = … ({arguments(member, True)})",
                 "__delitem__": f"del x[{arguments(member, True)}]", "__call__": f"x({arguments(member, True)}) -> {returns(member)}"}[member.name]
        lines += [f"`{shape}`: {one_line(ast.get_docstring(member, clean=True) or '')}", ""]

    if properties:
        lines += ["| Property | Type | |", "|---|---|---|"]
        for name, p in properties.items():
            doc_text = one_line(p["doc"])
            lines.append(f"| `{name}` | `{p['type'].replace('|', chr(92) + '|')}` | {'**Settable.** ' if p['settable'] else ''}{doc_text} |")
        lines.append("")
    for member in methods:
        lines += [f"### {node.name}.{member.name}", "", "```python", f"{member.name}({arguments(member, True)}) -> {returns(member)}", "```", ""]
        doc = markdown(ast.get_docstring(member, clean=True) or "")
        if doc:
            lines += [doc, ""]
    return lines


def render_function(node: ast.FunctionDef) -> list[str]:
    lines = [f"## gy.{node.name}", "", "```python", f"gy.{node.name}({arguments(node, False)}) -> {returns(node)}", "```", ""]
    doc = markdown(ast.get_docstring(node, clean=True) or "")
    if doc:
        lines += [doc, ""]
    return lines


def render_module(name: str, tree: ast.Module) -> list[str]:
    """A module of the package's own (``gy.ui``): its docstring, then each name in its ``__all__``."""
    lines = [f"## gy.{name}", ""]
    doc = markdown(ast.get_docstring(tree, clean=True) or "")
    if doc:
        lines += [doc, ""]
    public = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
            public = list(ast.literal_eval(node.value))
    if public is None:
        raise SystemExit(f"make_scripting_reference: gy.{name} has no __all__ to say what of it is the API")
    defined = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    for member in public:
        node = defined.get(member)
        if node is None:
            raise SystemExit(f"make_scripting_reference: gy.{name}.{member} is in its __all__ and not defined there")
        text = ast.get_docstring(node, clean=True)
        if not text:
            raise SystemExit(f"make_scripting_reference: gy.{name}.{member} has no docstring")
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            awaited = "await " if isinstance(node, ast.AsyncFunctionDef) else ""
            lines += [f"### gy.{name}.{member}", "", "```python", f"{awaited}gy.{name}.{member}({arguments(node, False)}) -> {returns(node)}", "```", "", markdown(text), ""]
            continue
        init = next((m for m in node.body if isinstance(m, ast.FunctionDef) and m.name == "__init__"), None)
        signature = arguments(init, True) if init is not None else ""
        lines += [f"### gy.{name}.{member}", "", "```python", f"gy.{name}.{member}({signature})", "```", "", markdown(text), ""]
        for method in node.body:
            if isinstance(method, ast.FunctionDef) and not method.name.startswith("_"):
                said = ast.get_docstring(method, clean=True)
                if not said:
                    raise SystemExit(f"make_scripting_reference: gy.{name}.{member}.{method.name} has no docstring")
                lines += [f"#### {member}.{method.name}", "", "```python", f"{method.name}({arguments(method, True)}) -> {returns(method)}", "```", "",
                          markdown(said), ""]
    return lines


def render_value(name: str, node: ast.AnnAssign, doc: str) -> list[str]:
    if ast.unparse(node.annotation) == "TypeAlias" and node.value is not None:
        meant = node.value.value if isinstance(node.value, ast.Constant) else ast.unparse(node.value)
        lines = [f"## gy.{name}", "", "```python", f"gy.{name} = {meant}", "```", ""]
    else:
        lines = [f"## gy.{name}", "", "```python", f"gy.{name}: {ast.unparse(node.annotation)}", "```", ""]
    if doc:
        lines += [markdown(doc), ""]
    return lines


def undocumented(tree: ast.Module) -> list[str]:
    """The public names that say nothing of themselves: every class, method, property and function
    has a docstring, and the reference is written from them."""
    missing: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and not ast.get_docstring(node):
            missing.append(node.name)
        if not isinstance(node, ast.ClassDef):
            continue
        if not ast.get_docstring(node):
            missing.append(node.name)
        for member in node.body:
            if not isinstance(member, ast.FunctionDef) or member.name.startswith("__"):
                continue
            if any(ast.unparse(d).endswith(".setter") for d in member.decorator_list):
                continue  # a property's docstring is its getter's
            if not ast.get_docstring(member):
                missing.append(f"{node.name}.{member.name}")
    return missing


def pages(stub: str, package_root: str) -> dict[str, str]:
    tree = ast.parse(stub)
    if missing := undocumented(tree):
        raise SystemExit("make_scripting_reference: these have no docstring: " + ", ".join(missing))
    items: dict[str, list[str]] = {}
    exported: list[str] = []
    body = tree.body
    for i, node in enumerate(body):
        if isinstance(node, ast.ClassDef):
            items[node.name] = render_class(node)
        elif isinstance(node, ast.FunctionDef):
            items[node.name] = render_function(node)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            name = node.target.id
            if name == "__all__":
                exported = list(ast.literal_eval(node.value)) if node.value is not None else []
                continue
            # A value's docstring is the string that follows it.
            doc = ""
            if i + 1 < len(body) and isinstance(body[i + 1], ast.Expr) and isinstance(body[i + 1].value, ast.Constant) and isinstance(body[i + 1].value.value, str):
                doc = body[i + 1].value.value
            items[name] = render_value(name, node, doc)
        elif isinstance(node, ast.ImportFrom) and node.module is None and node.level == 1:
            # A module of the package's own: its file says what it is.
            for alias in node.names:
                with open(os.path.join(package_root, "geryon", alias.name + ".py"), encoding="utf-8") as f:
                    items[alias.asname or alias.name] = render_module(alias.asname or alias.name, ast.parse(f.read()))

    placed = [name for _, _, _, names in PAGES for name in names]
    for name in ("program", "here", "selection"):
        if name not in exported:
            exported.append(name)  # answered by the module, not listed in it
    unplaced = sorted(set(exported) - set(placed))
    unknown = sorted(set(placed) - set(items))
    if unplaced:
        raise SystemExit(f"make_scripting_reference: no page holds {', '.join(unplaced)}: add each to PAGES")
    if unknown:
        raise SystemExit(f"make_scripting_reference: PAGES names what the API hasn't: {', '.join(unknown)}")

    module_doc = markdown(ast.get_docstring(tree, clean=True) or "")
    out: dict[str, str] = {}
    index = ["# The scripting API", "", HEADER, "", module_doc, "", "| Page | What is on it |", "|---|---|"]
    where: dict[str, str] = {}
    for file, title, about, names in PAGES:
        lines = [f"# {title}", "", HEADER, "", about, ""]
        lines.append("On this page: " + ", ".join(f"[`{n}`](#{anchor(n, items[n])})" for n in names) + ".")
        lines.append("")
        for name in names:
            lines += items[name]
            where[name] = f"{file}.md#{anchor(name, items[name])}"
        out[f"{file}.md"] = "\n".join(lines).rstrip("\n") + "\n"
        index.append(f"| [{title}]({file}.md) | {about} |")
    index += ["", "## Every name", ""]
    index.append(", ".join(f"[`{name}`]({where[name]})" for name in sorted(where, key=str.lower)))
    out["index.md"] = "\n".join(index).rstrip("\n") + "\n"
    return out


def anchor(name: str, rendered: list[str]) -> str:
    """The anchor GitHub gives a heading: its text in lower case, punctuation gone, spaces as dashes."""
    heading = rendered[0].lstrip("# ").strip()
    return re.sub(r"[^a-z0-9 _-]", "", heading.lower()).replace(" ", "-")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stubgen", required=True, help="nanobind's stubgen.py")
    ap.add_argument("--module-dir", required=True, help="where the built _geryon module is")
    ap.add_argument("--package-root", required=True, help="the directory the geryon package's directory is in")
    where = ap.add_mutually_exclusive_group(required=True)
    where.add_argument("--out", help="the directory to write the pages in")
    where.add_argument("--check", help="the directory whose pages should be what would be written")
    args = ap.parse_args()

    made = pages(make_stub(args.stubgen, args.module_dir, args.package_root), args.package_root)
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        for stale in sorted(set(f for f in os.listdir(args.out) if f.endswith(".md")) - set(made)):
            os.remove(os.path.join(args.out, stale))
        for name, text in made.items():
            with open(os.path.join(args.out, name), "w", encoding="utf-8") as f:
                f.write(text)
        print(f"{len(made)} pages in {args.out}")
        return 0
    wrong: list[str] = []
    have = set(f for f in os.listdir(args.check) if f.endswith(".md")) if os.path.isdir(args.check) else set()
    for name, text in made.items():
        path = os.path.join(args.check, name)
        if not os.path.exists(path):
            wrong.append(f"{name} is missing")
        else:
            with open(path, encoding="utf-8") as f:
                if f.read() != text:
                    wrong.append(f"{name} differs")
    wrong += [f"{name} is no longer a page" for name in sorted(have - set(made))]
    if wrong:
        print("The scripting reference isn't current:\n  " + "\n  ".join(wrong))
        print("Regenerate it: python3 -I tools/build/make_scripting_reference.py --stubgen third_party/nanobind/<version>/stubgen.py "
              "--module-dir build/<preset>/wheel/stage --package-root python --out docs/reference/scripting")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
