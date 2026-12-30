"""Scripts that say what they are: ``@gy.script``, a script read without
running it, and a script's function called with its parameters from the command line.

A script is a ``.py`` file. A plain one runs whole, as ``python script.py`` would run it. One with
a ``@gy.script`` function runs, then has that function called: its typed parameters are a dialog in
the application and flags on the command line, where the project and the program come first.
"""

import argparse
import ast
import enum
import inspect
import os
import pathlib
import sys
import typing

# Set by what runs scripts: the application, ``geryon-cli run``, ``python -m geryon``. Under plain
# ``python script.py`` there is none, and a decorated script says how it is run.
_runner = False

# What a parameter can be, as the dialog and the command line take it.
_KINDS = ("program", "function", "address", "bool", "int", "float", "str", "path", "choice")
_BY_NAME = {
    "Program": "program",
    "Function": "function",
    "Address": "address",
    "AddressLike": "address",
    "bool": "bool",
    "int": "int",
    "float": "float",
    "str": "str",
    "Path": "path",
    "PurePath": "path",
}
_SCRIPT_ARGUMENTS = ("title", "category", "menu", "key", "toolbar", "description")


def script(title: "str | None" = None, *, category: "str | None" = None, menu: "str | None" = None, key: "str | None" = None, toolbar: bool = False,
           description: "str | None" = None) -> "Callable[[Callable[..., Any]], Callable[..., Any]]":
    """Declares a function the script's own: what runs once the file has run, with its typed
    parameters asked for in a dialog in the application and taken as flags on the command line.

    The script manager reads what is given here without running the file, so each is a literal.
    ``title`` is what the script is called (the function's name, made readable, if not given);
    ``category`` a path of folders to list it under (``"Analysis/Linux"``); ``menu`` a menu path to
    put it at (``"Tools/Annotate syscalls"``); ``key`` its shortcut (``"Ctrl+Alt+S"``); ``toolbar``
    whether it has a button. ``description`` is the docstring's, unless given.

    A parameter is one of: ``gy.Program`` (the program in front, or the project and the program
    given first on the command line), ``gy.Function`` and ``gy.Address`` (where the cursor is, or
    anything address-like as text), ``bool``, ``int``, ``float``, ``str``, ``pathlib.Path``, a
    ``typing.Literal`` of choices or an ``enum.Enum``; ``Optional`` of one of those may be left out.

    >>> import geryon as gy
    >>> @gy.script(category="Analysis", menu="Tools/Annotate syscalls")
    ... def annotate(p: gy.Program, overwrite: bool = False):
    ...     \"\"\"Comments each SYSCALL with what it calls.\"\"\"

    ``geryon-cli run annotate.py fw.gpr /router/httpd --overwrite`` runs it on the command line,
    and ``python -m geryon annotate.py …`` under one's own Python with the wheel. There the
    project and the program come first, or a file's path, imported and analyzed for the run;
    the rest are flags, a bool as ``--overwrite`` and ``--no-overwrite``. What the function
    changed is saved once it returns, and what it gives is printed. ``@gy.script`` with nothing
    given works as ``@gy.script()``.
    """
    if callable(title) and not isinstance(title, str):
        return script()(title)  # @gy.script, with nothing given

    def declare(function):
        if not callable(function):
            raise TypeError("@gy.script declares a function")
        function.__geryon_script__ = {
            "title": title,
            "category": category,
            "menu": menu,
            "key": key,
            "toolbar": bool(toolbar),
            "description": description,
        }
        if not _runner and getattr(function, "__module__", None) == "__main__":
            name = os.path.basename(sys.argv[0]) if sys.argv and sys.argv[0] else "the script"
            print(
                f"geryon: {name} declares a @gy.script function, which runs under `python -m geryon {name} …` "
                "or `geryon-cli run`; plain python runs the file and nothing more",
                file=sys.stderr,
            )
        return function

    return declare


def _readable(name):
    """A function's name as a title: ``annotate_syscalls`` is ``Annotate syscalls``."""
    words = name.replace("_", " ").strip()
    return words[:1].upper() + words[1:] if words else name


def _first_line(doc):
    return doc.strip().split("\n", 1)[0].strip().rstrip(".") if doc else ""


# --- Reading a script without running it -----------------------------------------


def _dotted(node):
    """``gy.Program`` as "gy.Program", ``Program`` as "Program"; None for anything else."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        inner = _dotted(node.value)
        return inner + "." + node.attr if inner is not None else None
    return None


def _enum_members(tree, name):
    """The members of an enum class the file defines, by name; None if it defines no such enum."""
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            bases = [_dotted(b) or "" for b in node.bases]
            if not any(b.split(".")[-1] in ("Enum", "IntEnum", "StrEnum") for b in bases):
                return None
            members = []
            for item in node.body:
                targets = item.targets if isinstance(item, ast.Assign) else [item.target] if isinstance(item, ast.AnnAssign) and item.value is not None else []
                members += [t.id for t in targets if isinstance(t, ast.Name) and not t.id.startswith("_")]
            return members
    return None


def _kind_of_node(node, tree):
    """What a parameter's annotation says it is: (kind, optional, choices)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            node = ast.parse(node.value, mode="eval").body  # a string annotation
        except SyntaxError:
            raise ValueError(f"the annotation {node.value!r} isn't Python")
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        sides = [node.left, node.right]
        others = [s for s in sides if not (isinstance(s, ast.Constant) and s.value is None)]
        if len(others) == 1:
            kind, _, choices = _kind_of_node(others[0], tree)
            return kind, True, choices
    if isinstance(node, ast.Subscript):
        outer = (_dotted(node.value) or "").split(".")[-1]
        inner = node.slice
        if outer == "Optional":
            kind, _, choices = _kind_of_node(inner, tree)
            return kind, True, choices
        if outer == "Literal":
            values = inner.elts if isinstance(inner, ast.Tuple) else [inner]
            if not all(isinstance(v, ast.Constant) for v in values):
                raise ValueError("a Literal's choices are literals")
            return "choice", False, [v.value for v in values]
    name = _dotted(node)
    if name is not None:
        last = name.split(".")[-1]
        if last in _BY_NAME:
            return _BY_NAME[last], False, None
        members = _enum_members(tree, last)
        if members is not None:
            return "choice", False, members
    raise ValueError(f"a parameter of type {ast.unparse(node)} isn't one a dialog or the command line can take")


def _is_script_decorator(node, script_names):
    target = node.func if isinstance(node, ast.Call) else node
    name = _dotted(target)
    return name is not None and (name in ("gy.script", "geryon.script") or name in script_names)


def describe(path):
    """What a script file says of itself, read without running it: a dict with ``kind`` ("script"
    for a ``@gy.script`` file, "plain" for one without), ``title``, ``description``,
    ``category``, ``menu``, ``key``, ``toolbar``, ``function``, ``params`` and ``error`` (why it
    can't be run as it says, or None)."""
    name = os.path.splitext(os.path.basename(path))[0]
    out = {
        "path": os.path.abspath(path),
        "kind": "plain",
        "title": _readable(name),
        "description": "",
        "category": None,
        "menu": None,
        "key": None,
        "toolbar": False,
        "function": None,
        "params": [],
        "error": None,
    }
    try:
        with open(path, "rb") as f:
            tree = ast.parse(f.read(), filename=path)
    except (OSError, SyntaxError, ValueError) as error:
        out["error"] = f"{type(error).__name__}: {error}"
        return out
    doc = ast.get_docstring(tree) or ""
    if doc:
        out["title"] = _first_line(doc) or out["title"]
        out["description"] = doc.strip()

    # `from geryon import script` (as whatever) makes `script(...)` the decorator too.
    script_names = set()
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module == "geryon":
            script_names |= {a.asname or a.name for a in node.names if a.name == "script"}
    declared = [
        (fn, d) for fn in tree.body if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) for d in fn.decorator_list if _is_script_decorator(d, script_names)
    ]
    if not declared:
        return out
    if len(declared) > 1:
        out["error"] = "a script declares one @gy.script function, not " + ", ".join(fn.name for fn, _ in declared)
        return out
    fn, decorator = declared[0]
    out["kind"] = "script"
    out["function"] = fn.name
    fn_doc = ast.get_docstring(fn) or ""
    out["title"] = _readable(fn.name)
    if fn_doc:
        out["description"] = fn_doc.strip()
    try:
        given = {}
        if isinstance(decorator, ast.Call):
            if len(decorator.args) > 1:
                raise ValueError("@gy.script takes its title, then the rest by name")
            if decorator.args:
                given["title"] = ast.literal_eval(decorator.args[0])
            for keyword in decorator.keywords:
                if keyword.arg not in _SCRIPT_ARGUMENTS:
                    raise ValueError(f"@gy.script has no argument {keyword.arg!r}")
                given[keyword.arg] = ast.literal_eval(keyword.value)
    except ValueError as error:
        message = str(error)
        if message.startswith("malformed node"):
            message = "what @gy.script is given is read without running the script, so each is a literal"
        out["error"] = message
        return out
    for key in _SCRIPT_ARGUMENTS:
        if given.get(key) is not None:
            out[key] = bool(given[key]) if key == "toolbar" else given[key]

    try:
        out["params"] = _params_from_ast(fn, tree)
    except ValueError as error:
        out["error"] = f"{fn.name}: {error}"
    return out


def _params_from_ast(fn, tree):
    args = fn.args
    positional = args.posonlyargs + args.args
    defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
    pairs = list(zip(positional, defaults)) + list(zip(args.kwonlyargs, args.kw_defaults))
    if args.vararg is not None or args.kwarg is not None:
        raise ValueError("a script's function takes named parameters, not *args or **kwargs")
    params = []
    for arg, default in pairs:
        has_default = default is not None
        value = None
        if has_default:
            try:
                value = ast.literal_eval(default)
            except ValueError:
                value = None  # an expression: the dialog shows nothing, the function has its own
        if arg.annotation is not None:
            kind, optional, choices = _kind_of_node(arg.annotation, tree)
            # An enum's member as the default: `order: Order = Order.size` is "size".
            if kind == "choice" and value is None and isinstance(default, ast.Attribute) and default.attr in (choices or []):
                value = default.attr
        elif has_default and isinstance(value, (bool, int, float, str)):
            kind, optional, choices = {bool: "bool", int: "int", float: "float", str: "str"}[type(value)], False, None
        else:
            kind, optional, choices = "str", False, None
        if isinstance(value, enum.Enum):
            value = value.name
        params.append(_param(arg.arg, kind, has_default or optional, value, choices, optional))
    _check_params(params)
    return params


def _param(name, kind, has_default, default, choices, optional):
    return {
        "name": name,
        "kind": kind,
        "required": not has_default and kind not in ("program", "function", "address"),
        "default": default,
        "choices": list(choices) if choices is not None else None,
        "optional": optional,
    }


def _check_params(params):
    programs = [p["name"] for p in params if p["kind"] == "program"]
    if len(programs) > 1:
        raise ValueError("a script works on one program: " + " and ".join(programs) + " are both programs")


# --- Running it --------------------------------------------------------------------------------


def _kind_of_type(annotation):
    """What a parameter's type says it is, from the type itself: (kind, optional, choices, convert)."""
    import geryon

    origin = typing.get_origin(annotation)
    if origin is typing.Union or (origin is not None and getattr(origin, "__name__", "") == "UnionType"):
        others = [a for a in typing.get_args(annotation) if a is not type(None)]
        if len(others) == 1:
            kind, _, choices, convert = _kind_of_type(others[0])
            return kind, True, choices, convert
    if origin is typing.Literal:
        choices = list(typing.get_args(annotation))
        return "choice", False, choices, None
    import types as _types

    if isinstance(annotation, _types.UnionType):
        others = [a for a in annotation.__args__ if a is not type(None)]
        if len(others) == 1:
            kind, _, choices, convert = _kind_of_type(others[0])
            return kind, True, choices, convert
    if isinstance(annotation, type):
        if annotation is geryon.Program:
            return "program", False, None, None
        if annotation is geryon.Function:
            return "function", False, None, None
        if annotation is geryon.Address:
            return "address", False, None, None
        if issubclass(annotation, enum.Enum):
            return "choice", False, [m.name for m in annotation], lambda name, members=annotation: members[name]
        if issubclass(annotation, pathlib.PurePath):
            return "path", False, None, annotation
        for simple in (bool, int, float, str):
            if annotation is simple:
                return simple.__name__, False, None, None
    if annotation is geryon.AddressLike:
        return "address", False, None, None
    raise ValueError(f"a parameter of type {annotation!r} isn't one a dialog or the command line can take")


def parameters(function):
    """The parameters of a declared function, as ``describe`` gives them, with how each value given
    as text becomes what the function takes (``convert``)."""
    try:
        hints = typing.get_type_hints(function)
    except Exception:
        hints = getattr(function, "__annotations__", {})
    params = []
    for p in inspect.signature(function).parameters.values():
        if p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD):
            raise ValueError("a script's function takes named parameters, not *args or **kwargs")
        has_default = p.default is not p.empty
        default = p.default if has_default else None
        if p.name in hints:
            kind, optional, choices, convert = _kind_of_type(hints[p.name])
        elif has_default and isinstance(default, (bool, int, float, str)):
            kind, optional, choices, convert = type(default).__name__, False, None, None
        else:
            kind, optional, choices, convert = "str", False, None, None
        shown = default.name if isinstance(default, enum.Enum) else default
        param = _param(p.name, kind, has_default or optional, shown if isinstance(shown, (bool, int, float, str)) or shown is None else None, choices, optional)
        param["convert"] = convert
        param["has_default"] = has_default
        params.append(param)
    _check_params(params)
    return params


def declared(namespace):
    """The ``@gy.script`` function a script's own code declared, or None."""
    found = [
        value
        for value in list(namespace.values())
        if callable(value) and hasattr(value, "__geryon_script__") and getattr(value, "__module__", None) == namespace.get("__name__", "__main__")
    ]
    if len(found) > 1:
        raise ValueError("a script declares one @gy.script function, not " + ", ".join(f.__name__ for f in found))
    return found[0] if found else None


def _int(text):
    """A number as the command line gives it: 16, 0x10, 0o20."""
    return int(text, 0)


_int.__name__ = "int"  # what argparse says of a value it refuses


def _flag(name):
    return "--" + name.replace("_", "-")


def _parser(function, params, prog):
    info = function.__geryon_script__
    title = info.get("title") or _readable(function.__name__)
    doc = info.get("description") or inspect.getdoc(function) or ""
    parser = argparse.ArgumentParser(prog=prog, description=title + (".\n\n" + doc if doc and _first_line(doc) != title else ""),
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    if any(p["kind"] in ("program", "function", "address") for p in params):
        parser.add_argument("where", nargs="*", metavar="PROJECT PROGRAM | FILE",
                            help="the project and the program's path in it, or a file to import and analyze for the run")
    for p in params:
        if p["kind"] == "program":
            continue
        flag = _flag(p["name"])
        shown = f" (default: {p['default']})" if p["default"] is not None else ""
        if p["kind"] == "bool":
            parser.add_argument(flag, dest=p["name"], action=argparse.BooleanOptionalAction, default=None, help=f"{p['name']}{shown}")
            continue
        kwargs = {"dest": p["name"], "default": None, "help": p["kind"] + shown}
        if p["kind"] == "int":
            kwargs["type"] = _int
            kwargs["metavar"] = "N"
        elif p["kind"] == "float":
            kwargs["type"] = float
            kwargs["metavar"] = "X"
        elif p["kind"] == "choice":
            kwargs["choices"] = [str(c) for c in p["choices"]]
        elif p["kind"] in ("function", "address"):
            kwargs["metavar"] = "ADDRESS"
        if p["required"]:
            kwargs["required"] = True
        parser.add_argument(flag, **kwargs)
    return parser


def _converted(param, value):
    """A value as the function takes it, from what the dialog or the command line gave."""
    if value is None:
        return None
    if param["kind"] == "choice":
        for choice in param["choices"]:
            if str(choice) == str(value):
                value = choice
                break
        else:
            raise ValueError(f"{param['name']} is one of {', '.join(map(str, param['choices']))}, not {value!r}")
    if param.get("convert") is not None:
        return param["convert"](value)
    if param["kind"] == "path":
        return pathlib.Path(value)
    return value


def _resolve(param, value, program):
    """A function or an address given as text, in the program the script works on."""
    import geryon

    if param["kind"] not in ("function", "address") or value is None or not isinstance(value, str):
        return value
    if program is None:
        raise geryon.Error(f"{param['name']} is in a program, and none was given: the project and the program come first")
    address = program.address(value)
    if param["kind"] == "address":
        return address
    function = program.functions.containing(address) or program.functions.at(address)
    if function is None:
        raise geryon.NotFound(f"{param['name']}: no function holds {address}")
    return function


def call(function, values, program=None):
    """Calls a declared function with the values given by name (a dialog's), the program for its
    Program parameter. What isn't given has its default; a Function or an Address left out is
    where the cursor is."""
    import geryon

    params = parameters(function)
    kwargs = {}
    for p in params:
        if p["kind"] == "program":
            if program is None:
                raise geryon.Error(f"{function.__name__} works on a program, and there is none")
            kwargs[p["name"]] = program
            continue
        given = values.get(p["name"])
        if given is None and p["kind"] in ("function", "address") and program is not None and geryon.here is not None:
            given = geryon.here.address if p["kind"] == "address" else geryon.here.function
            if given is None and not p["has_default"]:
                raise geryon.Error(f"{p['name']}: the cursor isn't in a function")
        if given is None:
            if p["has_default"] or p["optional"]:
                continue
            raise geryon.Error(f"{function.__name__} needs {p['name']}")
        kwargs[p["name"]] = _resolve(p, _converted(p, given), program)
    return function(**kwargs)


def run_declared(namespace, argv, prog=None, values=None):
    """After a script file has run: calls the function it declared, with its parameters from the
    command line, or from the program in front where there is one and nothing was given.
    `values`, a dialog's, by name, are taken in place of the command line. Nothing for a plain
    script."""
    import geryon

    function = declared(namespace)
    if function is None:
        return None
    params = parameters(function)
    if values is not None:
        return _shown(call(function, values, geryon.program))
    args = _parser(function, params, prog or os.path.basename(namespace.get("__file__") or "script.py")).parse_args(argv)
    where = list(getattr(args, "where", []) or [])
    if len(where) > 2:
        raise SystemExit(f"{prog or 'the script'}: the project and the program come first, or a file's path, then flags: not {' '.join(where)}")
    values = {p["name"]: getattr(args, p["name"], None) for p in params if p["kind"] != "program"}

    needs_program = any(p["kind"] in ("program", "function", "address") for p in params)
    if not needs_program:
        result = call(function, values)
        return _shown(result)
    if not where:
        program = geryon.program
        if program is None:
            raise SystemExit(f"{prog or 'the script'}: give the project and the program, or a file: PROJECT PROGRAM | FILE")
        return _shown(call(function, values, program))
    if len(where) == 1:
        # A file, imported and analyzed for the run into a project of its own, which goes with it,
        # as Ghidra's headless analyzer imports one.
        with geryon.load(where[0]) as program:
            program.analyze()
            return _shown(call(function, values, program))
    project = geryon.open_project(where[0])
    try:
        program = project.programs[where[1]]
        result = call(function, values, program)
        # What the script changed is kept: it ran to its end. A failure keeps nothing.
        if program.modified:
            program.save()
        return _shown(result)
    finally:
        project.close()


def _shown(result):
    if result is not None:
        print(result)
    return result
