"""What a script shows and asks for: ``gy.ui``.

In the application each shows in the run's tab of the Script Output panel, an address as
a link that moves the listing, and asks in a dialog. Outside it (``geryon-cli run``, or the wheel
in one's own Python) each prints as text, and asks through a command-line flag or the terminal
: one script works in both places.

>>> gy.ui.table([(fn.address, fn.name, fn.size) for fn in p.functions], columns=["address", "name", "size"])
>>> gy.ui.addresses(p.memory.search("0f 05"), title="SYSCALLs")
>>> name = gy.ui.ask("New name?", default=fn.name)
>>> with gy.ui.progress("Scanning", total=len(p.functions)) as bar:
...     for fn in p.functions: bar.step()
"""

import json
import sys
import time
from collections.abc import Iterable, Sequence
from typing import Any

import _geryon

__all__ = ["table", "addresses", "markdown", "ask", "form", "progress"]

# Where what is shown goes, in place of the application or the text kept here: what has the
# functions of this module's own names, with the rows and columns made plain already. A test's.
_sink = None


def _where(value):
    """What has an address, as the application links it: "space:offset" in hex, or None."""
    address = value if type(value).__name__ == "Address" else getattr(value, "address", None) if not isinstance(value, (int, str, float)) else None
    if address is None or type(address).__name__ != "Address":
        return None
    return f"{address.space}:{address.offset:x}"


def _cell(value):
    return {"text": _text(value), "address": _where(value), "number": isinstance(value, (int, float)) and not isinstance(value, bool)}


class _Application:
    """What is shown goes to the application, as JSON: `_geryon._ui`."""

    @staticmethod
    def _send(kind, payload):
        return _geryon._ui(kind, json.dumps(payload))

    def table(self, rows, columns, title):
        self._send("table", {"title": title, "columns": columns, "rows": [[_cell(v) for v in row] for row in rows]})

    def addresses(self, places, title):
        items = [{"address": _where(address), "shown": _text(address) if _where(address) is not None or not isinstance(address, int) else f"{address:#x}", "text": text}
                 for address, text in places]
        self._send("addresses", {"title": title, "items": items})

    def markdown(self, text, title):
        self._send("markdown", {"title": title, "text": text})

    def ask(self, question, default, choices, kind):
        payload = {
            "question": question,
            "default": default if isinstance(default, (bool, int, float, str)) or default is None else str(default),
            "choices": [c if isinstance(c, (bool, int, float, str)) else str(c) for c in choices] if choices is not None else None,
            "kind": {bool: "bool", int: "int", float: "float"}.get(kind, "str"),
        }
        answer = self._send("ask", payload)
        if answer is None:
            return None
        value = json.loads(answer)
        if choices is not None:
            for choice in choices:
                if choice == value or str(choice) == str(value):
                    return choice
        return _as(kind, value, question) if isinstance(value, str) and kind is not str else value

    def form(self, fields, title):
        params = [{"name": name, "kind": kind, "required": default is None and kind != "bool", "default": default, "choices": choices, "optional": False}
                  for name, kind, default, choices in fields]
        answer = self._send("form", {"title": title, "params": params})
        return None if answer is None else json.loads(answer)

    def progress(self, bar, phase):
        self._send("progress", {"title": bar.title, "total": bar.total, "value": bar.value, "message": bar.message, "phase": phase})


_APPLICATION = _Application()


def _shown_by():
    """Where what is shown now goes: a test's, the application's, or None for text."""
    if _sink is not None:
        return _sink
    return _APPLICATION if _geryon._has_ui() else None


def _text(value):
    """A value as a cell shows it: an address as Ghidra writes one, a function by its name."""
    if value is None:
        return ""
    if isinstance(value, float):
        return f"{value:g}"
    return str(value)


def _rows_and_columns(rows, columns):
    """Rows as lists of values, and the columns' names, from sequences, dicts or objects."""
    rows = list(rows)
    if columns is not None:
        columns = [str(c) for c in columns]
    plain = []
    for row in rows:
        if isinstance(row, dict):
            if columns is None:
                columns = [str(k) for k in row]
            plain.append([row.get(c) for c in columns])
        elif isinstance(row, (list, tuple)):
            plain.append(list(row))
        elif columns is not None:
            plain.append([getattr(row, c, None) for c in columns])
        else:
            plain.append([row])
    if columns is None:
        width = max((len(r) for r in plain), default=0)
        columns = [str(i + 1) for i in range(width)] if width > 1 else ["value"]
    for row in plain:
        row.extend([None] * (len(columns) - len(row)))
    return plain, columns


def table(rows: Iterable[Any], columns: Sequence[str] | None = None, *, title: str | None = None) -> None:
    """Shows rows as a table. A row is a sequence of values, a dict by column, or an object
    whose attributes the columns name. In the application it sorts and filters, and an address
    in it is a link.

    >>> gy.ui.table([fn for fn in p.functions], columns=["address", "name", "size"], title="Functions")
    """
    plain, columns = _rows_and_columns(rows, columns)
    sink = _shown_by()
    if sink is not None:
        return sink.table(plain, columns, title)
    cells = [[_text(v) for v in row] for row in plain]
    widths = [max([len(c)] + [len(row[i]) for row in cells]) for i, c in enumerate(columns)]
    numeric = [all(isinstance(row[i], (int, float)) and not isinstance(row[i], bool) for row in plain if row[i] is not None) and bool(plain) for i in range(len(columns))]

    def line(values):
        return "  ".join(v.rjust(w) if n else v.ljust(w) for v, w, n in zip(values, widths, numeric)).rstrip()

    out = []
    if title:
        out.append(title)
    out.append(line(columns))
    out.append("  ".join("-" * w for w in widths))
    out += [line(row) for row in cells]
    print("\n".join(out))
    return None


def _place(item):
    """An address-like item as (address, what to say of it)."""
    if isinstance(item, tuple) and len(item) == 2:
        return item[0], _text(item[1])
    address = getattr(item, "address", None)
    if address is not None and not isinstance(item, (int, str)):
        said = getattr(item, "full_name", None) or getattr(item, "name", None)
        if said is None and type(item).__name__ not in ("Address", "Location"):
            said = str(item)
        return address, _text(said)
    return item, ""


def addresses(items: Iterable[Any], *, title: str | None = None) -> None:
    """Shows a list of places: addresses, or what has one (functions, symbols, instructions, data,
    references), or ``(address, text)`` pairs. In the application each is a link.

    >>> gy.ui.addresses(p.memory.search("0f 05"), title="SYSCALLs")
    >>> gy.ui.addresses([(site, "calls strcpy") for site in p.functions["strcpy"].call_sites])
    """
    places = [_place(item) for item in items]
    sink = _shown_by()
    if sink is not None:
        return sink.addresses(places, title)
    out = [title] if title else []
    for address, said in places:
        shown = f"{address:#x}" if isinstance(address, int) and type(address).__name__ != "Address" else str(address)
        out.append(f"{shown}  {said}".rstrip())
    print("\n".join(out))
    return None


def markdown(text: str, *, title: str | None = None) -> None:
    """Shows Markdown: a report, rendered in the application and printed as written outside it.

    >>> gy.ui.markdown(f"# {p.name}\\n\\n{len(p.functions)} functions")
    """
    text = str(text)
    sink = _shown_by()
    if sink is not None:
        return sink.markdown(text, title)
    print(f"{title}\n\n{text}" if title else text)
    return None


_TRUE = {"y", "yes", "true", "on", "1"}
_FALSE = {"n", "no", "false", "off", "0"}


def _as(kind, text, question):
    import geryon

    if kind is bool:
        lowered = text.strip().lower()
        if lowered in _TRUE:
            return True
        if lowered in _FALSE:
            return False
        raise geryon.Error(f"{question}: yes or no, not {text!r}")
    if kind is int:
        try:
            return int(text, 0)
        except ValueError:
            raise geryon.Error(f"{question}: a number, not {text!r}") from None
    try:
        return kind(text)
    except (TypeError, ValueError) as error:
        raise geryon.Error(f"{question}: {error}") from None


def _flag_value(name):
    """What ``--name value`` or ``--name=value`` gives on the script's command line, or None."""
    flag = "--" + name.replace("_", "-")
    argv = sys.argv[1:]
    for i, arg in enumerate(argv):
        if arg == flag and i + 1 < len(argv):
            return argv[i + 1]
        if arg.startswith(flag + "="):
            return arg[len(flag) + 1:]
    return None


def ask(question: str, default: Any = None, *, choices: Sequence[Any] | None = None, kind: type | None = None, name: str | None = None) -> Any:
    """Asks the user something, and gives the answer as ``kind`` (``str``, ``int``, ``float``,
    ``bool``; the default's type if not given). With ``choices`` the answer is one of them.

    In the application it is a dialog. Outside it, ``name`` is a command-line flag that answers
    it (``name="new_name"`` takes ``--new-name VALUE``); then it asks on the terminal, if there is
    one, where an empty answer takes the default; with neither it raises ``gy.Error``.

    >>> new = gy.ui.ask("New name?", default=fn.name, name="new_name")
    >>> mode = gy.ui.ask("Which?", choices=["fast", "thorough"], default="fast")
    """
    import geryon

    if kind is None:
        kind = type(default) if default is not None and not isinstance(default, str) else str
    if choices is not None:
        choices = list(choices)
    sink = _shown_by()
    if sink is not None:
        answer = sink.ask(str(question), default, choices, kind)
        if answer is None:
            raise geryon.Canceled(f"{question}: not answered")
        return answer

    def checked(value):
        if choices is not None and value not in choices:
            for choice in choices:
                if str(choice) == str(value):
                    return choice
            raise geryon.Error(f"{question}: one of {', '.join(map(str, choices))}, not {value!r}")
        return value

    if name is not None:
        given = _flag_value(name)
        if given is not None:
            return checked(_as(kind, given, question))
    stdin = sys.stdin
    if stdin is not None and hasattr(stdin, "isatty") and stdin.isatty():
        hint = f" [{'/'.join(map(str, choices))}]" if choices else ""
        shown = f" ({default})" if default is not None else ""
        answer = input(f"{question}{hint}{shown} ")
        if answer == "" and default is not None:
            return default
        return checked(_as(kind, answer, question))
    flag = f": give --{name.replace('_', '-')}" if name is not None else ""
    raise geryon.Error(f"{question!r} can't be asked: there is no terminal to ask on{flag}")


def _field(name, value):
    """A form's field from its default: (name, kind, default, choices)."""
    if isinstance(value, (list, tuple)):
        choices = list(value)
        if not choices:
            raise ValueError(f"{name}: a list of choices has at least one")
        return name, "choice", choices[0], choices
    if value is None:
        return name, "str", None, None
    kind = {bool: "bool", int: "int", float: "float", str: "str"}.get(type(value))
    if kind is None:
        raise TypeError(f"{name}: a field's default is text, a number, True or False, a list of choices, or None")
    return name, kind, value, None


def form(fields: dict[str, Any], *, title: str | None = None) -> dict[str, Any]:
    """Asks several things at once, and gives the answers by name. Each field is named by its key;
    its value is its default, whose type says what it takes (text, a whole number, a number,
    yes or no), a list of choices (the first the default), or None for text that must be given.

    In the application it is a dialog, and Cancel raises ``gy.Canceled``. Outside it each field
    is a command-line flag (``--max-size 4096``), then a question on the terminal, if there is
    one; with neither it raises ``gy.Error``.

    >>> got = gy.ui.form({"prefix": "sub_", "max_size": 4096, "thunks": False, "order": ["size", "name"]},
    ...                  title="Rename small functions")
    >>> got["prefix"], got["order"]
    """
    import geryon

    parsed = [_field(str(name), value) for name, value in fields.items()]
    sink = _shown_by()
    if sink is not None:
        answer = sink.form(parsed, title)
        if answer is None:
            raise geryon.Canceled(f"{title or 'the form'}: not answered")
        out = {}
        for name, kind, default, choices in parsed:
            value = answer.get(name, default)
            if kind == "int" and isinstance(value, float) and value.is_integer():
                value = int(value)
            out[name] = value
        return out
    kinds = {"bool": bool, "int": int, "float": float, "str": str, "choice": str}
    return {name: ask(name.replace("_", " ").capitalize() + "?", default, choices=choices, kind=kinds[kind] if kind != "choice" else None, name=name)
            for name, kind, default, choices in parsed}


class progress:
    """How far a long job has got, as a ``with`` block: a task's progress bar in the
    application, and a line on standard error now and then outside it. ``total`` is how many steps
    there are, if that is known.

    >>> with gy.ui.progress("Decompiling", total=len(fns)) as bar:
    ...     for fn in fns:
    ...         bar.step(message=fn.name)
    """

    # Outside the application: at most a line this often, in seconds.
    every = 1.0

    def __init__(self, title: str, total: int | None = None) -> None:
        self.title = str(title)
        self.total = total
        self.value = 0
        self.message = None
        self._said = 0.0
        self._sink = None

    def __enter__(self) -> "progress":
        self._sink = _shown_by()
        if self._sink is not None:
            self._sink.progress(self, "start")
        return self

    def __exit__(self, kind, error, trace):
        if self._sink is not None:
            self._sink.progress(self, "end")
        elif kind is None and self._said:
            print(f"{self.title}: done", file=sys.stderr)
        return False

    def step(self, n: int = 1, *, message: str | None = None) -> None:
        """Goes ``n`` steps on, with what it is doing now if that is said."""
        self.set(self.value + n, message=message)

    def set(self, value: int, *, message: str | None = None) -> None:
        """Says how far it has got."""
        self.value = value
        if message is not None:
            self.message = str(message)
        if self._sink is not None:
            self._sink.progress(self, "step")
            return
        now = time.monotonic()
        if now - self._said < self.every:
            return
        self._said = now
        if self.total:
            said = f"{self.value}/{self.total} ({100 * self.value // self.total}%)"
        else:
            said = str(self.value)
        print(f"{self.title}: {said}" + (f" {self.message}" if self.message else ""), file=sys.stderr)
