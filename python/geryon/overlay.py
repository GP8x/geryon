"""Overlays: ``gy.overlay``.

The application draws layers over every view of a program that shows addresses: the listing
(over its rows, in its marker margin and down its overview bar), the decompiler (the lines and
tokens that came from the addresses), the function table (a column for a layer of function
values) and the graphs (function graph blocks, call graph vertices, a graph's vertices with an
address). It has its own (search hits, bookmarks, AI-changed and AI-reviewed, the selection and
the highlight, complexity heat maps and coverage), and a script adds its own here: an address set,
or values over addresses and per function, which draw stronger the bigger they are (a heat map).

A layer has an id of the script's, a name the Overlays panel shows, a color (a theme token, one of
``overlay.script_1`` to ``overlay.script_6`` in turn unless it says), an order (the highest drawn
on top; the built-in layers are at 10 to 100, a script's above them) and a switch. It lives until
it is removed or its program closes; the user can switch it and move it in the Overlays panel.

    >>> gy.overlay.add("syscalls", name="System calls", addresses=p.memory.search("0f 05"))
    >>> gy.overlay.add("size", name="Size", functions={fn: fn.size for fn in p.functions})
    >>> gy.overlay.add("hot", values={block: hits for block, hits in profile.items()}, log_scale=True)
    >>> gy.overlay.change("syscalls", on=False)
    >>> gy.overlay.remove("size")
    >>> gy.overlay.coverage("/tmp/run1.drcov", name="run1")   # a coverage set, as Import Coverage does

Each needs the application's window: outside it there are no views to draw on, and each raises
``RuntimeError``.
"""

import json
from collections.abc import Iterable, Mapping
from typing import Any

import _geryon

__all__ = ["add", "change", "remove", "coverage", "expression"]


def _where(value) -> list:
    """What `value` covers, as ranges [space, first, last] (hex text; an empty space the program's
    default): an address, an address range or set, a pair (first, last), a number, or what has a
    body (a function) or an address (an instruction, data, a symbol, a basic block's start)."""
    kind = type(value).__name__
    if kind == "Address":
        return [[value.space, f"{value.offset:x}", f"{value.offset:x}"]]
    if kind == "AddressRange":
        return [[value.first.space, f"{value.first.offset:x}", f"{value.last.offset:x}"]]
    if kind == "AddressSet":
        return [r for each in value.ranges for r in _where(each)]
    if isinstance(value, bool):
        raise TypeError("an address, not a bool")
    if isinstance(value, int):
        return [["", f"{value:x}", f"{value:x}"]]
    if isinstance(value, tuple) and len(value) == 2:
        first, last = (_where(v)[0] for v in value)
        return [[first[0], first[1], last[2]]]
    body = getattr(value, "body", None)
    if body is not None and type(body).__name__ == "AddressSet":
        return _where(body)
    for name in ("range", "address", "start"):
        part = getattr(value, name, None)
        if part is not None and not callable(part):
            return _where(part)
    raise TypeError(f"gy.overlay takes addresses, ranges, address sets, functions and what has an address, not {kind}")


def _entry(value) -> list:
    """A function's entry, as [space, offset]."""
    kind = type(value).__name__
    if kind != "Address" and not isinstance(value, int):
        value = getattr(value, "address", value)
    space, first, _ = _where(value)[0]
    return [space, first]


def _program(program) -> "str | None":
    if program is None:
        return None
    if isinstance(program, str):
        return program
    path = getattr(program, "path", None)
    if not isinstance(path, str):
        raise TypeError("program= is a gy.Program or its path in its project")
    return path


def _send(kind: str, payload: dict) -> None:
    if not _geryon._has_ui():
        raise RuntimeError(f"gy.overlay.{kind}() needs Geryon's window: overlays are drawn there")
    _geryon._ui("overlay." + kind, json.dumps(payload))


def _layer(id: str, program, fields: dict) -> dict:
    if not isinstance(id, str) or not id:
        raise ValueError("a layer's id is a non-empty str")
    payload: dict[str, Any] = {"id": id, "program": _program(program)}
    if "addresses" in fields and fields["addresses"] is not None:
        given = fields["addresses"]
        items = [given] if type(given).__name__ in ("Address", "AddressRange", "AddressSet") or not isinstance(given, Iterable) else given
        payload["addresses"] = [r for each in items for r in _where(each)]
    if "values" in fields and fields["values"] is not None:
        given = fields["values"]
        pairs = given.items() if isinstance(given, Mapping) else given
        payload["values"] = [r + [float(v)] for where, v in pairs for r in _where(where)]
    if "functions" in fields and fields["functions"] is not None:
        given = fields["functions"]
        pairs = given.items() if isinstance(given, Mapping) else given
        payload["functions"] = [_entry(f) + [float(v)] for f, v in pairs]
    for key in ("name", "color", "unit"):
        if fields.get(key) is not None:
            payload[key] = str(fields[key])
    if fields.get("order") is not None:
        payload["order"] = int(fields["order"])
    for key in ("on", "column", "log_scale"):
        if fields.get(key) is not None:
            payload[key] = bool(fields[key])
    return payload


def add(id: str, *, name: "str | None" = None, addresses: Any = None, values: Any = None, functions: Any = None, color: "str | None" = None,
        order: "int | None" = None, on: bool = True, column: "bool | None" = None, unit: "str | None" = None,
        log_scale: "bool | None" = None, program: Any = None) -> None:
    """Adds a layer to a program's overlays, or replaces what one of this id holds.

    ``addresses`` is what an address set layer marks: an address, a range, an address set, a
    function (its body), or an iterable of them. ``values`` maps addresses or ranges (a basic
    block's ``.range``) to numbers, ``functions`` functions (or their entries) to numbers: each
    draws as strongly as its share of the largest (of their logarithms with ``log_scale``), and a
    layer with function values has a column of them in the function table (``column=False`` leaves
    it out) with ``unit`` after each number. ``color`` is a theme token (``"overlay.script_3"``,
    ``"ui.accent"`` …), ``order`` where it draws, ``program`` the program (a gy.Program or its path),
    the one in front unless given.
    """
    _send("add", _layer(id, program, {"name": name, "addresses": addresses, "values": values, "functions": functions, "color": color,
                                      "order": order, "on": on, "column": column, "unit": unit, "log_scale": log_scale}))


def change(id: str, *, name: "str | None" = None, addresses: Any = None, values: Any = None, functions: Any = None, color: "str | None" = None,
           order: "int | None" = None, on: "bool | None" = None, column: "bool | None" = None, unit: "str | None" = None,
           log_scale: "bool | None" = None, program: Any = None) -> None:
    """Changes a script's layer: what's given is replaced, the rest is kept. It raises nothing
    for a layer that isn't there; the application says so in the Script Output panel."""
    _send("change", _layer(id, program, {"name": name, "addresses": addresses, "values": values, "functions": functions, "color": color,
                                         "order": order, "on": on, "column": column, "unit": unit, "log_scale": log_scale}))


def remove(id: str, *, program: Any = None) -> None:
    """Removes a script's layer (a built-in one can only be switched off)."""
    _send("remove", {"id": id, "program": _program(program)})


def coverage(path: str, *, name: "str | None" = None, format: "str | None" = None, program: Any = None) -> None:
    """Imports a coverage file into a program as a named coverage set, as Import Coverage does:
    a drcov log (versions 2 and 3), a Tenet trace (each instruction's program counter), module+offset
    text or an address list, by ``format`` (``"drcov"``, ``"tenet"``, ``"module+offset"``,
    ``"addresses"``) or as its first lines say. Its modules are matched to the program by name;
    where more than one could be it, the application asks."""
    if format is not None and format not in ("drcov", "tenet", "module+offset", "modoff", "addresses"):
        raise ValueError(f'format is "drcov", "tenet", "module+offset", "addresses" or None: not {format!r}')
    _send("coverage", {"path": str(path), "name": name, "format": format, "program": _program(program)})


def expression(text: str, *, program: Any = None) -> None:
    """Sets the expression that combines a program's coverage sets into its Coverage layer:
    ``|`` union, ``&`` intersection, ``-`` difference, ``^`` symmetric difference and ``*`` every
    set, with parentheses (``"(A|B)-C"``); ``-`` binds tightest, then ``&``, ``^`` and ``|``, as
    Python's set operators do. An empty one is every set."""
    _send("expression", {"text": str(text), "program": _program(program)})
