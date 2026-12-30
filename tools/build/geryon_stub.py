"""The `geryon` package's type stub, as nanobind's stub generator writes it from the built module,
put right where the module's own tricks show through. The wheel carries it (make_wheel.py) and the
scripting reference is written from it (make_scripting_reference.py).
"""
import ast
import os
import re
import subprocess
import sys
import tempfile


# The iterators are private classes, which a stub leaves out: what each gives is what matters.
_ITERATORS = {
    "_DataIterator": "Data",
    "_DataTypeIterator": "DataType",
    "_ExternalIterator": "ExternalLocation",
    "_FunctionIterator": "Function",
    "_InstructionIterator": "Instruction",
    "_SymbolIterator": "Symbol",
    "_AddressIterator": "Address",
}

# What the bindings take as any Python object and say no more of: the stub says what is meant.
# An address-like is what most of them are.
_ADDRESS_LIKE = (
    "AddressLike: TypeAlias = \"Address | int | str | Function | Symbol | Instruction | Data | Reference | ExternalLocation | Location | MemoryBlock\"\n"
    '"""Anything that says where: an address, a number, a symbol\'s name or an address as text (``"main+0x20"``), or what has an address\n'
    'of its own. Wherever the API takes an address it takes any of these."""'
)
_ADDRESS_PARAMETERS = {"address", "first", "last", "src", "dst", "start", "end", "mapped", "to", "base"}
# A parameter by its name, wherever it is; then by its method, which wins.
_PARAMETERS = {
    "other": "object",
    "default": "object",
    "variable": "HighVariable | str",
    "which": "int | str | Variable",
    "namespace": "str | Symbol | None",
    "identifier": "bytes | None",
    "color": "str | int",
    "functions": "Iterable[Function] | None",
    "members": "Iterable[tuple[str | DataType, ...] | str | DataType | dict[str, object]] | None",
    "params": "Iterable[tuple[str | DataType, ...] | str | DataType | dict[str, object]] | None",
    "values": "dict[str, int] | Iterable[tuple[str, int] | tuple[str, int, str]]",
    "type": "str | DataType",
}
_WITHIN = "AddressSet | AddressRange | MemoryBlock | Function | tuple[AddressLike, AddressLike] | None"
_OPTION_VALUE = "bool | int | str | tuple[bool | int | str, ...]"
_OPTIONS = f"dict[str, {_OPTION_VALUE} | list[{_OPTION_VALUE}]] | None"
_METHOD_PARAMETERS = {
    "Memory.__getitem__.key": "slice | AddressLike",
    "Program.address.value": "AddressLike",
    "Program.image_base.arg": "AddressLike",
    "Register.set.value": "int",
    "PropertyMap.__setitem__.value": "bool | int | str",
    "OptionList.__setitem__.value": "bool | int | float | str",
    "OptionList.set.value": "bool | int | float | str",
    "Function.thunked.to": "Function | AddressLike | None",
    "Function.update.params": "Iterable[tuple[str, str] | str | dict[str, object]] | None",
    "SymbolSet.__contains__.other": "Symbol | str",
    "FunctionTagSet.__contains__.other": "FunctionTag | str",
    # where()'s filters: a name is a glob or a compiled pattern.
    "FunctionSet.where.name": "str | Pattern[str] | None",
    "FunctionSet.where.namespace": "str | Pattern[str] | Symbol | None",
    "FunctionSet.where.tag": "str | FunctionTag | None",
    "FunctionSet.where.within": _WITHIN,
    "SymbolSet.where.name": "str | Pattern[str] | None",
    "SymbolSet.where.namespace": "str | Pattern[str] | Symbol | None",
    "SymbolSet.where.within": _WITHIN,
    # Parse C Source's lists: a str of lines, or the lines.
    "TypeSet.parse.files": "str | Iterable[str] | None",
    "TypeSet.parse.includes": "str | Iterable[str] | None",
    "TypeSet.parse.options": "str | Iterable[str] | None",
    "TypeSet.parse.maps": "dict[str, str] | str | Iterable[str] | None",
    "TypeSet.parse.standard": "dict[str, object] | None",
    "Memory.search.pattern": "bytes | bytearray | str",
    "Memory.search.within": _WITHIN,
    # p.diff: within as everywhere.
    "Program.diff.within": _WITHIN,
    "ProgramTree.organize.within": _WITHIN,
    # p.search's modes: names a str or several, within as everywhere.
    "Search.bytes.code_units": "str | Iterable[str] | None",
    "Search.bytes.within": _WITHIN,
    "Search.text.fields": "str | Iterable[str] | None",
    "Search.text.within": _WITHIN,
    "Search.instructions.lines": "str | Iterable[str]",
    "Search.instructions.within": _WITHIN,
    "Search.assembly.lines": "str | Iterable[str]",
    "Search.assembly.at": "AddressLike | None",
    "Search.assembly.within": _WITHIN,
    "Search.similar.mask": "str | Iterable[str] | None",
    "Search.similar.within": _WITHIN,
    "Search.pattern_of.mask": "str | Iterable[str] | None",
    "Search.scalars.values": "int | str",
    "Search.scalars.within": _WITHIN,
    "Search.references_to.targets": "AddressLike | AddressSet | AddressRange | MemoryBlock | tuple[AddressLike, AddressLike]",
    "Search.references_to.within": _WITHIN,
    "Search.address_tables.within": _WITHIN,
    "Search.replace.kinds": "str | Iterable[str] | None",
    "Search.strings.charsets": "str | Iterable[str] | None",
    "Search.charsets.charsets": "str | Iterable[str] | None",
    "Search.strings.within": _WITHIN,
    "Search.make_strings.candidates": "Iterable[SearchMatch]",
    "Memory.checksum.within": "AddressRange | AddressSet | MemoryBlock | Function | tuple[AddressLike, AddressLike] | None",
    "Program.offset_table.within": "AddressRange | AddressSet | MemoryBlock | tuple[AddressLike, AddressLike]",
    "Program.offset_table.base": "AddressLike | str | None",
    "Program.recover_classes.hierarchy_of": "str | int | None",
    "Program.export.within": "AddressRange | AddressSet | MemoryBlock | Function | tuple[AddressLike, AddressLike] | None",
    "Program.copy_as.within": "AddressLike | AddressRange | AddressSet | MemoryBlock | tuple[AddressLike, AddressLike] | None",
    # A decompile's overrides, by the decompiler's own names.
    "Function.decompile.options": _OPTIONS,
    "Function.decompile.rules": "dict[str, bool] | None",
    "Function.decompile.groups": "dict[str, bool] | None",
    "Function.high_pcode.style": "str | None",
    "Function.high_pcode.options": _OPTIONS,
    "Function.high_pcode.rules": "dict[str, bool] | None",
    "Function.high_pcode.groups": "dict[str, bool] | None",
    # A p-code control flow graph's focus.
    "HighPcode.control_flow_graph.location": "AddressLike | None",
    "Program.decompile_many.options": _OPTIONS,
    "Program.decompile_many.rules": "dict[str, bool] | None",
    "Program.decompile_many.groups": "dict[str, bool] | None",
    # Whose settings the catalog is asked about.
    "DecompilerOption.sent.target": "Program | Function | None",
    "DecompilerRule.value.target": "Program | Function | None",
    "DecompilerRule.enabled.target": "Program | Function | None",
    "DecompilerGroup.value.target": "Program | Function | None",
    "DecompilerGroup.enabled.target": "Program | Function | None",
}
# What a method gives, where the bindings say only "an object".
_RETURNS = {
    "Address.__sub__": "Address | int",
    "AddressRange.size": "int",
    "ChangeSet.__enter__": "ChangeSet",
    "Instruction.register_value": "int | None",
    "Instruction.manual": "tuple[str, str, str] | None",
    "ExternalLocation.resolve": "tuple[str, str | None, str] | None",
    "Memory.__getitem__": "bytes | int",
    "Memory.read_cstring": "str",
    "Memory.file_offset": "tuple[str, int] | None",
    "SearchMatch.bytes": "bytes",
    "Search.pattern_of": "dict[str, str]",
    "Search.replace": "ChangeSet",
    "Search.make_strings": "ChangeSet",
    "Program.offset_table": "ChangeSet",
    "Program.pdb": "dict[str, object] | None",
    "Register.at": "int | None",
    "Data.setting": "int | str | None",
    "Data.string": "str | None",
    "Function.decompile": "Decompiled",
    "Function.high_pcode": "HighPcode",
    "Function.cfg": "graph.Graph",
    "FunctionComparison.graph": "graph.Graph",
    "MatchPair.compare": "FunctionComparison",
    "Matches.port": "ChangeSet",
    "Matches.triage": "list[dict[str, object]]",
    "Module.children": "list[Module | Fragment]",
    "Comment.history": "list[dict[str, object]]",
    "CommentSet.history": "list[dict[str, object]]",
    "Function.call_graph": "graph.Graph",
    "Program.call_graph": "graph.Graph",
    "Program.graph": "graph.Graph",
    "HighPcode.control_flow_graph": "graph.Graph",
    "HighPcode.data_flow_graph": "graph.Graph",
    "HighPcode.combined_graph": "graph.Graph",
    "HighPcode.selected_graph": "graph.Graph",
    "HighPcode.slice_graph": "graph.Graph",
    "Program.decompile_many": "Iterator[Decompiled]",
    "Program.transaction": "AbstractContextManager[None]",
    "Program.dry_run": "ChangeSet",
    "Program.__enter__": "Program",
    "Project.__enter__": "Project",
    "PropertyMap.get": "bool | int | str | None",
    "PropertyMap.__getitem__": "bool | int | str",
    "OptionList.get": "bool | int | float | str | None",
    "OptionList.__getitem__": "bool | int | float | str",
    "DecompilerCatalog.options": "dict[str, DecompilerOption]",
    "DecompilerCatalog.rules": "dict[str, DecompilerRule]",
    "DecompilerCatalog.groups": "dict[str, DecompilerGroup]",
    "DecompilerCatalog.styles": "dict[str, DecompilerStyle]",
    "DecompilerOption.params": "tuple[str, ...]",
    "DecompilerOption.sent": "list[tuple[str, ...]]",
    "TypeSet.parse": "dict[str, object]",
}
# `get(name, default)` gives one of the set's own, or the default.
_GETS = {"TypeSet": "DataType", "FunctionSet": "Function", "FunctionTagSet": "FunctionTag", "SymbolSet": "Symbol", "NamespaceSet": "Symbol"}


def _typed(text: str) -> str:
    """The stub with what the bindings leave as `object` said: every parameter and result that is
    one is given its type here, and one this doesn't know stops the build until it is told."""
    tree = ast.parse(text)
    lines = text.split("\n")
    edits: list[tuple[int, int, int, str]] = []  # line, column, end column, what goes there
    unknown: list[str] = []

    def put(node: ast.expr, new: str) -> None:
        if node.lineno != node.end_lineno:
            raise SystemExit("geryon_stub: an annotation over several lines: the stub generator has changed")
        edits.append((node.lineno, node.col_offset, node.end_col_offset or node.col_offset, new))

    for cls in tree.body:
        if not isinstance(cls, ast.ClassDef):
            continue
        for f in cls.body:
            if not isinstance(f, ast.FunctionDef):
                continue
            where = f"{cls.name}.{f.name}"
            comparison = f.name in ("__eq__", "__ne__", "__lt__", "__le__", "__gt__", "__ge__")
            setter = any(ast.unparse(d).endswith(".setter") for d in f.decorator_list)
            optional = {a.arg for a, d in zip(reversed(f.args.args), reversed(f.args.defaults)) if isinstance(d, ast.Constant) and d.value is None}
            optional |= {a.arg for a, d in zip(f.args.kwonlyargs, f.args.kw_defaults) if isinstance(d, ast.Constant) and d.value is None}
            for a in f.args.posonlyargs + f.args.args + f.args.kwonlyargs:
                if a.annotation is None or ast.unparse(a.annotation) not in ("object", "object | None"):
                    continue
                had_none = ast.unparse(a.annotation).endswith("| None")
                if f.name == "__exit__":
                    continue  # an exception's three parts, as Python hands them over
                key = f"{where}.{a.arg}"
                if key in _METHOD_PARAMETERS:
                    put(a.annotation, _METHOD_PARAMETERS[key])
                elif a.arg in _ADDRESS_PARAMETERS:
                    put(a.annotation, "AddressLike | None" if a.arg in optional or (setter and had_none) else "AddressLike")
                elif a.arg in _PARAMETERS:
                    put(a.annotation, _PARAMETERS[a.arg])
                else:
                    unknown.append(f"{key}: {ast.unparse(a.annotation)}")
            if f.returns is not None and where in _RETURNS and ast.unparse(f.returns) in ("dict", "list", "tuple"):
                put(f.returns, _RETURNS[where])  # a container the bindings build by hand: what is in it
            elif f.returns is not None and ast.unparse(f.returns) == "object":
                if comparison:
                    put(f.returns, "bool")
                elif where in _RETURNS:
                    put(f.returns, _RETURNS[where])
                elif f.name == "get" and cls.name in _GETS:
                    put(f.returns, _GETS[cls.name] + " | None")
                else:
                    unknown.append(f"{where} -> object")
    if unknown:
        raise SystemExit("geryon_stub: say what these are (in tools/build/geryon_stub.py):\n  " + "\n  ".join(unknown))
    for line, start, end, new in sorted(edits, reverse=True):
        lines[line - 1] = lines[line - 1][:start] + new + lines[line - 1][end:]
    return "\n".join(lines)


# The package's own values the generator passes over (an instance of one of its classes), by type.
_MODULE_VALUES = {
    "settings": ("Settings", "The settings, scripts' own among them, as they stand for the program in front: ``gy.settings[\"scripts.sizes.least\"]``."),
    "provenance": ("ai._Provenance", "Records a block's writes as an AI's: ``with gy.provenance.ai(answer):``."),
}

# What the module's own values are: a value has no docstring of its own to take one from.
_VALUE_DOCS = {
    "api_version": "The scripting API's version, ``'major.minor.patch'``: a script written for one minor version runs on those after it.",
    "decompiler": "What the decompiler has to set: its options, rules, actions, groups and simplification styles, read only, with what\n"
                  "the settings have each at (:class:`DecompilerCatalog`).",
}

# What the generator leaves out of both stubs, and what each is.
_CONSTANTS = {"__version__": '__version__: str\n"""Geryon\'s version, as ``geryon-cli --version`` gives it."""'}


def _generated(stubgen: str, paths: list[str], module: str) -> str:
    with tempfile.TemporaryDirectory() as scratch:
        out = os.path.join(scratch, module + ".pyi")
        command = [sys.executable, "-I", stubgen, "-q", "-m", module, "-o", out]
        for path in paths:
            command += ["-i", path]
        # The API as it's declared: the package leaves its classes as the native module made them
        # (the AI values' setters are what it runs with, not what it says).
        subprocess.run(command, check=True, env={**os.environ, "GERYON_STUBS": "1"})
        with open(out, encoding="utf-8") as f:
            return f.read()


def _iterated(iterator: str) -> str:
    if iterator not in _ITERATORS:
        raise SystemExit(f"geryon_stub: {iterator} is a new iterator: say what it gives in _ITERATORS")
    return _ITERATORS[iterator]


def _top_level(tree: ast.Module) -> dict[str, ast.stmt]:
    names: dict[str, ast.stmt] = {}
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef)):
            names.setdefault(node.name, node)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.setdefault(node.target.id, node)
    return names


def make_stub(stubgen: str, module_dir: str, package_root: str) -> str:
    """The text of geryon/__init__.pyi. `module_dir` holds the built `_geryon` module and
    `package_root` the `geryon` package's directory."""
    paths = [module_dir, package_root]
    # The native module's stub has every class whole. The package's own has the classes too, since
    # they say they are the package's, but without their methods, which say they are the native
    # module's: so the classes are taken from the native stub, and from the package's only what
    # the package adds (its errors, its functions, what it exports).
    native = _generated(stubgen, paths, "_geryon")
    package = _generated(stubgen, paths, "geryon")
    native_tree, package_tree = ast.parse(native), ast.parse(package)
    native_names = _top_level(native_tree)

    def segment(source: str, node: ast.stmt) -> str:
        # A class or function with its decorators: get_source_segment starts at the `def`.
        lines = source.split("\n")
        first = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])
        return "\n".join(lines[first - 1 : node.end_lineno])

    exported: list[str] = []
    added: list[str] = []
    for node in package_tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "__all__" and node.value is not None:
            exported = list(ast.literal_eval(node.value))
            continue
        if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name not in native_names and not node.name.startswith("_"):
            added.append(segment(package, node))
    if not exported:
        raise SystemExit("geryon_stub: the package's stub has no __all__: has the package changed?")
    for name, text in _CONSTANTS.items():
        if name in exported and name not in native_names:
            added.append(text)  # the generator passes over names with underscores about them
    # gy.program, gy.here and gy.selection are answered by a module __getattr__: what they are is
    # what an editor wants to know.
    added.append(
        "program: Program | None\n"
        '"""The program in front in the application, or None where there is none (the command line)."""\n\n'
        "here: Location | None\n"
        '"""Where the cursor is in the program in front, or None."""\n\n'
        "selection: AddressSet | None\n"
        '"""What is selected in the program in front, or None."""'
    )

    added.append(_ADDRESS_LIKE)
    added.append("__all__: list[str] = " + repr(exported))

    # The native stub, under the package's own docstring, with the imports either needs.
    body = native
    if native_tree.body and isinstance(native_tree.body[0], ast.Expr) and isinstance(getattr(native_tree.body[0], "value", None), ast.Constant):
        body = "\n".join(native.split("\n")[native_tree.body[0].end_lineno :])
    doc = ast.get_docstring(package_tree, clean=True) or "Geryon's scripting API."
    imports = [ast.get_source_segment(native, n) for n in native_tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    more = [ast.get_source_segment(package, n) for n in package_tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    extra = [line for line in more if line is not None and line not in imports and "_geryon" not in line and "geryon." not in line]
    text = '"""\n' + doc + '\n"""\n\n' + ("\n".join(extra) + "\n" if extra else "") + body.lstrip("\n").rstrip("\n") + "\n\n" + "\n\n".join(added) + "\n"

    text = re.sub(r"\b(?:_geryon\.)?(_[A-Za-z]+Iterator)\b", lambda m: "Iterator[" + _iterated(m.group(1)) + "]", text)
    text = _typed(text)
    for line in ("from typing import Any, TypeAlias", "from re import Pattern", "from contextlib import AbstractContextManager", "from collections.abc import Callable, Iterable"):
        first = text.index("\nfrom collections.abc import ")
        text = text[: first + 1] + line + "\n" + text[first + 1 :]

    # The package's own values: an instance of one of its classes, as it is.
    for name, (kind, doc) in _MODULE_VALUES.items():
        if name in exported and re.search(rf"^{re.escape(name)}: ", text, flags=re.MULTILINE) is None:
            text = text.rstrip("\n") + f'\n\n{name}: {kind}\n"""{doc}"""\n'

    # The module's own values say what they are, as its classes do.
    for name, doc in _VALUE_DOCS.items():
        found = re.search(rf"^{re.escape(name)}: [^\n]*$", text, flags=re.MULTILINE)
        if found is None:
            raise SystemExit(f"geryon_stub: the stub has no value {name} to say anything of")
        text = text[: found.end()] + '\n"""' + doc + '"""' + text[found.end() :]

    # A module of the package's own (gy.ui) is what its file says: the wheel carries the file,
    # whose annotations a type checker reads. The stub says it is there.
    final = _top_level(ast.parse(text))
    modules = [name for name in exported if name not in final and os.path.isfile(os.path.join(package_root, "geryon", name + ".py"))]
    # The package's stub may import it already, as `from geryon import ui as ui`: once is enough.
    text = re.sub(r"^from geryon import (\w+) as \1\n", lambda m: "" if m.group(1) in modules else m.group(0), text, flags=re.MULTILINE)
    if modules:
        first = text.index("\nfrom collections.abc import ")
        text = text[: first + 1] + "".join(f"from . import {name} as {name}\n" for name in modules) + text[first + 1 :]

    # It is Python, and it says what every exported name is.
    final = _top_level(ast.parse(text))
    final.update({name: None for name in modules})
    unsaid = [name for name in exported if name not in final]
    if unsaid:
        raise SystemExit(f"geryon_stub: the stub doesn't say what these are: {', '.join(unsaid)}")
    return text
