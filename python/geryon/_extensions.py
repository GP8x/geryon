"""Extensions: modules the application imports at start from its extensions folders, and
what they declare with ``@gy.action``, ``@gy.analyzer``, ``@gy.column``, ``@gy.on`` and
``@gy.annotation``."""

import hashlib
import importlib.machinery
import importlib.util
import inspect
import json
import os
import sys
import traceback
from typing import Any, Callable

# Each extension's module is imported under a package of its own, named for its path, so two of
# the same name in different folders don't meet: "geryon_extension_<digest>.<name>".
PREFIX = "geryon_extension_"

# What the extensions declared, by kind, then by id ("<module>.<function>").
points = {"actions": {}, "analyzers": {}, "columns": {}, "annotations": {}, "hooks": {}, "tools": {}}
_loaded = {}  # module name -> path
_current = None  # the extension being imported: (module name, path)

# Events a hook can be on: each queued, and run on the console's thread after it happened.
EVENTS = ("program.opened", "program.closed", "program.changed", "location.changed", "analysis.done")
CONTEXTS = (None, "listing", "decompiler")
# The tables a column can be in, and what its function is given for a row of each.
TABLES = {"functions": "Function", "symbol_table": "Symbol", "strings": "Data", "data": "Data", "memory_map": "MemoryBlock"}
# Where an annotation is shown.
WHERE = ("listing", "decompiler")
# What wakes an analyzer (Ghidra's AnalyzerType), and the priorities it can be given by name
# (AnalysisPriority's): lower runs first.
KINDS = ("bytes", "instructions", "functions", "function_modifiers", "function_signatures", "data")
PRIORITIES = {"highest": 1, "format": 100, "block": 200, "disassembly": 300, "code": 400, "function": 500, "reference": 600, "data": 700,
              "function_id": 800, "data_type_propagation": 900, "low": 10000}


def module_name(module):
    """An extension's module's name as its author knows it: without its package's."""
    module = module or "extension"
    return module.partition(".")[2] if module.startswith(PREFIX) else module


def _id(function):
    return f"{module_name(function.__module__)}.{function.__qualname__}"


def _declared(kind, function, /, **what):
    """Registers what an extension declares, while it is imported. Anywhere else (a script, the
    console) a decorator leaves the function as it is: only extensions add to the application."""
    if _current is None:
        return function
    # Two of one name (lambdas, a function declared twice) are told apart by their order.
    base = _id(function)
    key, n = base, 1
    while key in points[kind]:
        n += 1
        key = f"{base}#{n}"
    points[kind][key] = {"function": function, "id": key, "path": _current[1], **what}
    return function


def action(title: str, *, context: "str | None" = None, menu: "str | None" = None,
           key: "str | None" = None) -> "Callable[[Callable[..., Any]], Callable[..., Any]]":
    """Declares a command of an extension's: it runs as a script run does, on a thread of
    its own with its tab in Script Output. Its function's parameters are a script's: a
    ``gy.Program`` is the one in front, a ``gy.Function`` or ``gy.Address`` where the cursor is, and
    any other is asked for in a dialog. ``context`` puts it in the ``"listing"``'s or the
    ``"decompiler"``'s right-click menu, ``menu`` in a menu by its path, ``key`` on a key.

    >>> @gy.action("Name it after its string", context="listing", key="Ctrl+Alt+N")
    ... def name_after_string(fn: gy.Function):
    ...     if fn.strings: fn.name = "uses_" + fn.strings[0].string[:20]
    """
    if context not in CONTEXTS:
        raise ValueError(f"an action's context is \"listing\" or \"decompiler\", or None: not {context!r}")

    def declare(function):
        from geryon import _scripts

        # Its parameters as a script's, checked now: one a dialog can't take fails its extension.
        params = [{k: v for k, v in p.items() if k != "convert"} for p in _scripts.parameters(function)]
        doc = inspect.getdoc(function) or ""
        return _declared("actions", function, title=str(title), description=doc, context=context, menu=menu, key=key, params=params)

    return declare


def column(title: str, *, table: str = "functions", numeric: bool = False) -> "Callable[[Callable[[Any], Any]], Callable[[Any], Any]]":
    """Declares a column of a table panel's: its function is given a row's object and gives
    the cell, any value (None for an empty one). The tables, and what a row is: ``"functions"``
    (a ``gy.Function``), ``"symbol_table"`` (a ``gy.Symbol``), ``"strings"`` and ``"data"``
    (a ``gy.Data``), ``"memory_map"`` (a ``gy.MemoryBlock``). Cells are computed on Python's
    thread a batch at a time as rows are shown (``scripting.columns.batch_size``), with "…" until
    then, and kept until the program changes. A number sorts as one; ``numeric`` puts the column's
    cells on the right. The table's header menu hides it, and shows it again.

    >>> @gy.column("Callers", numeric=True)
    ... def callers(fn: gy.Function):
    ...     return len(fn.callers)
    """
    if table not in TABLES:
        raise ValueError(f"a column is in one of {', '.join(TABLES)}: not {table!r}")

    def declare(function):
        return _declared("columns", function, title=str(title), table=table, numeric=bool(numeric))

    return declare


def _priority(priority):
    if isinstance(priority, int) and not isinstance(priority, bool):
        return priority
    text = str(priority).replace(" ", "")
    for sign in "+-":
        name, _, by = text.partition(sign)
        if by and name in PRIORITIES and by.isdigit():
            return PRIORITIES[name] + (int(by) if sign == "+" else -int(by))
    if text in PRIORITIES:
        return PRIORITIES[text]
    raise ValueError(f"an analyzer's priority is a number, or one of {', '.join(PRIORITIES)} (with +N or -N): not {priority!r}")


def analyzer(title: str, *, kind: str = "functions", priority: "int | str" = "low", default: bool = True,
             description: "str | None" = None) -> "Callable[[Callable[[Any, Any], Any]], Callable[[Any, Any], Any]]":
    """Declares an analyzer, which analysis runs as it runs its own: when what its ``kind``
    says is new to the program (``"bytes"``, ``"instructions"``, ``"functions"``,
    ``"function_modifiers"``, ``"function_signatures"`` or ``"data"``), at its ``priority`` among
    Ghidra's (a number, lower first, or a name: ``"function"``, ``"reference+1"`` …). Its function
    is given the analysis's own program and the new addresses, a ``gy.AddressSet``; what it writes
    is part of the analysis, step by step. It is in Analysis Options under its ``title``, on unless
    ``default`` is False, where the program keeps whether it's on, and says ``description`` (its
    function's docstring, if not given). What it prints is in the console; what it raises goes
    in the analysis's log, and analysis goes on.

    >>> @gy.analyzer("Name wrappers", kind="functions", priority="function+1")
    ... def wrappers(p: gy.Program, addresses: gy.AddressSet):
    ...     for fn in p.functions.where(within=addresses):
    ...         if fn.name.startswith("FUN_") and len(fn.call_sites) == 1:
    ...             fn.name = "wrap_" + fn.call_sites[0].name
    """
    if kind not in KINDS:
        raise ValueError(f"an analyzer is woken by one of {', '.join(KINDS)}: not {kind!r}")
    value = _priority(priority)

    def declare(function):
        doc = description if description is not None else (inspect.getdoc(function) or "")
        return _declared("analyzers", function, title=str(title), kind=kind, priority=value, default=bool(default), description=doc)

    return declare


def annotation(title: str, *, where: str = "listing") -> "Callable[[Callable[[Any], Any]], Callable[[Any], Any]]":
    """Declares an annotation: text of an extension's where a program is shown.

    - ``where="listing"``: its function is given each instruction or defined data the listing
      shows (a ``gy.Instruction`` or a ``gy.Data``) and gives its text, or None for none. It is
      shown on a line of its own in the EOL comment's column.
    - ``where="decompiler"``: its function is given each function the decompiler shows (a
      ``gy.Function``) and gives texts by address, a dict (or None). Each is shown at the end of
      the first line of C that comes from its address, or where none does, from the next address
      that one does; the function's own address's on its declaration.

    Several annotations of a place are shown together. They are computed on Python's thread as
    they are shown, and kept until the program changes; ``scripting.annotations.hidden`` hides some
    by id, and ``scripting.annotations.enabled`` all of them.

    >>> @gy.annotation("Call targets")
    ... def targets(unit):
    ...     if isinstance(unit, gy.Instruction) and unit.flow_type.endswith("CALL"):
    ...         return ", ".join(str(a) for a in unit.flows)
    >>> @gy.annotation("Entry", where="decompiler")
    ... def entry(fn):
    ...     return {fn.address: f"{len(fn.callers)} callers"}
    """
    if where not in WHERE:
        raise ValueError(f"an annotation is where one of {', '.join(WHERE)} is: not {where!r}")

    def declare(function):
        return _declared("annotations", function, title=str(title), where=where)

    return declare


def _text_of(address):
    return f"{address.space}:{address.offset:x}"


def _report(entry, where, failed, kind):
    tb = failed.__traceback__
    while tb is not None and tb.tb_next is not None and tb.tb_frame.f_globals is globals():
        tb = tb.tb_next
    text = "".join(traceback.format_exception(type(failed), failed, tb))
    print(f"The {kind} {entry['id']} failed at {where}:\n{text}", file=sys.stderr, end="")


def _annotations(where, program, rows, hidden):
    """The listing's annotations of code units, each one's text joined; or the decompiler's of
    functions, each a JSON list of [address, text]."""
    entries = [e for e in points["annotations"].values() if e["where"] == where and e["id"] not in hidden]
    out = []
    reported = set()
    for row in rows:
        address = row.get("address")
        texts, errors = {}, []
        if program is not None and address:
            if where == "listing":
                item = program.instructions.at(address) or program.data.at(address)
            else:
                item = program.functions.at(address)
            for entry in entries if item is not None else []:
                try:
                    got = entry["function"](item)
                    if where == "listing":
                        if got is not None:
                            texts.setdefault("", []).append(str(got))
                    else:
                        for at, text in (got or {}).items():
                            if text is not None:
                                texts.setdefault(_text_of(program.address(at)), []).append(str(text))
                except KeyboardInterrupt:
                    raise
                except BaseException as failed:  # an annotation's mistake is its own
                    if entry["id"] not in reported:
                        reported.add(entry["id"])
                        _report(entry, address, failed, "annotation")
                    errors.append(f"{entry['title']}: {type(failed).__name__}: {failed}")
        if where == "listing":
            text = "  ·  ".join(texts.get("", []) + errors)
            out.append({"text": text, "error": True} if errors else {"text": text})
        else:
            pairs = [[at, "  ·  ".join(t)] for at, t in texts.items()]
            if errors:
                pairs.append([address, "  ·  ".join(errors)])
            out.append({"text": json.dumps(pairs), "error": True} if errors else {"text": json.dumps(pairs)})
    return out


def _row(table, program, row):
    """A row's object, from what the application says of it: its address, and a symbol's full name."""
    address = row.get("address")
    if not address:
        return None
    if table == "functions":
        return program.functions.at(address)
    if table in ("strings", "data"):
        return program.data.at(address)
    if table == "memory_map":
        return program.memory.block_at(address)
    name = row.get("name")
    return next((s for s in program.symbols.at(address) if s.full_name == name), None)


def _cell(value):
    if value is None:
        return {"text": ""}
    if isinstance(value, bool):
        return {"text": "yes" if value else "no"}
    if isinstance(value, (int, float)):
        return {"text": str(value), "number": value}
    return {"text": str(value)}


def cells(request):
    """A column's cells for rows of the program in front (the table's): one for each row, in order,
    each its ``text`` and, for a number, the ``number``; one whose function raised says so, and
    the first of those in a batch is reported on stderr."""
    import geryon

    rows = request.get("rows", [])
    column = request.get("column", "")
    if column in ("@listing", "@decompiler"):
        return _annotations(column[1:], geryon.program, rows, set(request.get("hidden", [])))
    entry = points["columns"].get(column)
    if entry is None:
        return [{"text": ""} for _ in rows]  # the column is gone: the table will be told
    program = geryon.program
    out = []
    reported = False
    for row in rows:
        try:
            item = _row(entry["table"], program, row) if program is not None else None
            out.append(_cell(entry["function"](item) if item is not None else None))
        except KeyboardInterrupt:
            raise
        except BaseException as failed:  # a cell's mistake is its own
            if not reported:
                reported = True
                _report(entry, row.get("address"), failed, "column")
            out.append({"text": f"{type(failed).__name__}: {failed}", "error": True})
    return out


def on(event: str) -> "Callable[[Callable[[dict], Any]], Callable[[dict], Any]]":
    """Declares a hook: a function called after an event, on the console's thread, never
    holding the window up; what it prints is in the console. Its argument is what happened, as a
    dict: ``event``, its name, and ``program``, the program's path in its project. The events:

    - ``"program.opened"``: a program was opened, and is ready.
    - ``"program.closed"``: its last view closed.
    - ``"program.changed"``: it was changed (an edit, an undo, analysis, a script); a run of
      changes is one event, once they stop for ``scripting.hooks.delay``. A hook that changes
      the program is called again for its own change.
    - ``"location.changed"``: the cursor moved, to ``address`` (text, as
      ``gy.program.address()`` takes it); the latest of a run of moves.
    - ``"analysis.done"``: an analysis of it ended; ``error`` says why it failed, if it did, and
      ``canceled`` whether it was canceled (``cancelled`` too, as it was first spelled).

    A hook that raises is reported in the console, and the rest are called.

    >>> @gy.on("program.opened")
    ... def opened(event):
    ...     print("opened", event["program"])
    """
    if event not in EVENTS:
        raise ValueError(f"a hook is on one of {', '.join(EVENTS)}: not {event!r}")

    def declare(function):
        _declared("hooks", function, event=event)
        return function

    return declare


def fire(events):
    """Calls the hooks on each event, in order, with a copy of it: one that raises is reported on
    stderr and the rest still run. An interrupt (the console's) stops them all."""
    for event in events:
        for entry in [h for h in points["hooks"].values() if h["event"] == event.get("event")]:
            try:
                entry["function"](dict(event))
            except KeyboardInterrupt:
                raise
            except BaseException as failed:  # a hook's mistake is its own
                tb = failed.__traceback__
                while tb is not None and tb.tb_next is not None and tb.tb_frame.f_globals is globals():
                    tb = tb.tb_next
                text = "".join(traceback.format_exception(type(failed), failed, tb))
                print(f"The hook {entry['id']} on {event.get('event')} failed:\n{text}", file=sys.stderr, end="")


def unload():
    """Forgets every extension: what they declared, and their modules, a package's own included,
    so that importing them again runs them again."""
    for kind in points.values():
        kind.clear()
    for name in [n for n in sys.modules if n.startswith(PREFIX)]:
        del sys.modules[name]
    _loaded.clear()


def _module_name(path):
    stem = os.path.splitext(os.path.basename(path.rstrip("/")))[0]
    digest = hashlib.sha1(os.path.abspath(path).encode("utf-8")).hexdigest()[:10]
    return f"{PREFIX}{digest}.{stem}"


def load(paths):
    """Imports each extension (a .py file, or a package's folder), and says of each what it
    declared or why it failed: a list of dicts with ``path``, ``module``, ``error`` and
    ``declared`` (ids by kind). One that fails declares nothing."""
    global _current
    report = []
    interrupted = False
    for path in paths:
        name = _module_name(path)
        if interrupted:
            report.append({"path": path, "module": name, "error": "not imported: the import was interrupted", "declared": {kind: [] for kind in points}})
            continue
        before = {kind: set(entries) for kind, entries in points.items()}
        is_package = os.path.isdir(path)
        entry = os.path.join(path, "__init__.py") if is_package else path
        error = None
        try:
            package_name = name.rpartition(".")[0]
            if package_name not in sys.modules:
                parent = importlib.util.module_from_spec(importlib.machinery.ModuleSpec(package_name, None, is_package=True))
                parent.__path__ = []
                sys.modules[package_name] = parent
            spec = importlib.util.spec_from_file_location(name, entry, submodule_search_locations=[path] if is_package else None)
            module = importlib.util.module_from_spec(spec)
            sys.modules[name] = module
            _current = (name, path)
            spec.loader.exec_module(module)
            _loaded[name] = path
        except BaseException as failed:  # an extension's mistake, whatever it is, is its own
            interrupted = isinstance(failed, KeyboardInterrupt)
            for gone in [n for n in sys.modules if n == name or n.startswith(name + ".")]:
                del sys.modules[gone]
            # The frames above the extension's own are the loader's and the import machinery's.
            tb = failed.__traceback__
            while tb is not None and tb.tb_next is not None and (tb.tb_frame.f_globals is globals() or tb.tb_frame.f_code.co_filename.startswith("<frozen importlib")):
                tb = tb.tb_next
            error = "".join(traceback.format_exception(type(failed), failed, tb))
            for kind, entries in points.items():
                for gone in set(entries) - before[kind]:
                    del entries[gone]
        finally:
            _current = None
        declared = {kind: sorted(set(entries) - before[kind]) for kind, entries in points.items()}
        report.append({"path": path, "module": name, "error": error, "declared": declared})
    return report


def described():
    """What the extensions declared, for the application: everything but the functions."""
    return {kind: [{k: v for k, v in entry.items() if k != "function"} for entry in entries.values()] for kind, entries in points.items()}
