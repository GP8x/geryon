"""SARIF results: ``gy.sarif``.

SARIF is what static analyzers write: GCC's ``-fanalyzer -fdiagnostics-format=sarif-file``,
clang's analyzer, CodeQL, CI scanners, and Ghidra's own SARIF export. Here a log's results are
placed in a program as the Results panel places them: by an address in a space the log names, by
a source file's lines through the program's source map (DWARF's line tables), or by a logical
location (a function by name, Ghidra's ``name@address`` forms). Nothing is applied to the
program; a location the program can't hold says why.

    >>> log = gy.sarif.read("bugs.c.sarif")            # the program in front, or program=p
    >>> for r in log.results:
    ...     print(r.level, r.rule, r.address, r.function and r.function.name, r.message)
    >>> [step.address for step in log.results[0].flows[0]]   # a code flow's steps
    >>> unplaced = [r for r in log.results if r.address is None]
"""

from typing import Any

import _geryon

__all__ = ["Log", "Result", "Place", "read"]


class Place:
    """Where a location is: its ``addresses`` (an AddressSet, empty when it isn't in the
    program), its first ``address``, ``by`` what it was found ("address", "source" or
    "logical"), and the ``problem`` there is where it isn't. A code flow's step also has its
    ``message`` and ``nesting``."""

    def __init__(self, d: dict):
        self.__dict__.update(d)

    def __repr__(self) -> str:
        return f"<gy.sarif.Place {self.address} by {self.by or '-'}>"


class Result:
    """A result: its ``tool``, ``rule``, ``level``, ``kind`` and ``message``, the rule's help as
    ``rule_help``, its first ``address`` and the ``function`` holding it, every location's
    ``addresses``, ``locations`` and code ``flows`` as Places, its ``properties``, and the
    ``problem`` where no location is in the program. ``run`` and ``index`` say where it is in
    the log."""

    def __init__(self, d: dict):
        d = dict(d)
        d["locations"] = [Place(l) for l in d["locations"]]
        d["flows"] = [[Place(s) for s in flow] for flow in d["flows"]]
        self.__dict__.update(d)

    def __repr__(self) -> str:
        return f"<gy.sarif.Result {self.level} {self.rule} at {self.address}>"


class Log:
    """A log placed in a program: its ``results``, the ``tools`` of its runs, its SARIF
    ``version`` and what was read past (``warnings``)."""

    def __init__(self, d: dict):
        self.version = d["version"]
        self.tools = list(d["tools"])
        self.warnings = list(d["warnings"])
        self.results = [Result(r) for r in d["results"]]

    def __repr__(self) -> str:
        return f"<gy.sarif.Log {len(self.results)} results>"


def read(path: str, *, program: Any = None, source_lines: bool = True) -> Log:
    """Reads a SARIF log and places its results in ``program`` (the one in front by default).
    ``source_lines=False`` places them only as Ghidra does (no source lines)."""
    import geryon
    p = program if program is not None else geryon.program
    if p is None:
        raise RuntimeError("no program: open one, or pass program=")
    return Log(_geryon._sarif_read(str(path), p, source_lines))
