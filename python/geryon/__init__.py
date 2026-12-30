"""Geryon's scripting API.

By convention the package is imported as ``gy``::

    import geryon as gy

Scripts and the console in the application have ``gy`` already.

    with gy.open_project("~/re/Firmware.gpr") as proj:
        p = proj.programs["/router/httpd"]
        for fn in p.functions:
            print(fn.address, fn.name)
"""

import _geryon
from _geryon import (
    Address,
    AddressRange,
    AddressSet,
    Analysis,
    BasicBlock,
    Bookmark,
    BookmarkSet,
    ChangeSet,
    ColorSet,
    Comment,
    CommentSet,
    Data,
    DataSet,
    DataType,
    Decompiled,
    DecompilerAction,
    DecompilerCatalog,
    DecompilerGroup,
    DecompilerOption,
    DecompilerRule,
    DecompilerStyle,
    Equate,
    EquateSet,
    ExternalLocation,
    ExternalSet,
    Fragment,
    Function,
    FunctionComparison,
    FunctionSet,
    FunctionTag,
    FunctionTagSet,
    HighBlock,
    HighOp,
    HighPcode,
    HighVariable,
    HighVarnode,
    Instruction,
    InstructionSet,
    Jni,
    JniMethod,
    Library,
    Location,
    Memory,
    MemoryBlock,
    Module,
    NamespaceSet,
    Operand,
    OptionList,
    OptionSet,
    PcodeOp,
    MatchPair,
    Matches,
    Program,
    ProgramDiff,
    ProgramSet,
    ProgramTree,
    ProgramTreeSet,
    Project,
    PropertyMap,
    PropertySet,
    Reference,
    ReferenceSet,
    Register,
    RegisterSet,
    Search,
    SearchMatch,
    Patch,
    SearchResults,
    SourceFile,
    SourceFileSet,
    StackFrame,
    Symbol,
    SymbolSet,
    Token,
    TypeMember,
    TypeSet,
    Variable,
    VariableList,
    Varnode,
    __version__,
    api_version,
    checksum_algorithms,
    copy_formats,
    export_formats,
    decompiler,
    load,
    open_project,
)

from ._errors import AIDisabled, Canceled, Cancelled, Conflict, DecompileError, Error, NotFound, ReadOnly
from ._extensions import action, analyzer, annotation, column, on
from ._scripts import script
from ._settings import Settings, setting, settings
from ._tools import tool
from . import ui
from . import ai
from . import fid
from . import graph
from . import overlay
from . import sarif
from .ai import provenance

__all__ = [
    "AIDisabled",
    "Address",
    "AddressLike",
    "AddressRange",
    "AddressSet",
    "Analysis",
    "BasicBlock",
    "Bookmark",
    "BookmarkSet",
    "Canceled",
    "ChangeSet",
    "ColorSet",
    "Comment",
    "CommentSet",
    "Conflict",
    "Data",
    "DataSet",
    "DataType",
    "DecompileError",
    "Decompiled",
    "DecompilerAction",
    "DecompilerCatalog",
    "DecompilerGroup",
    "DecompilerOption",
    "DecompilerRule",
    "DecompilerStyle",
    "Equate",
    "EquateSet",
    "Error",
    "ExternalLocation",
    "ExternalSet",
    "Fragment",
    "Function",
    "FunctionComparison",
    "FunctionSet",
    "FunctionTag",
    "FunctionTagSet",
    "HighBlock",
    "HighOp",
    "HighPcode",
    "HighVariable",
    "HighVarnode",
    "Instruction",
    "InstructionSet",
    "Jni",
    "JniMethod",
    "Library",
    "Location",
    "Memory",
    "MemoryBlock",
    "Module",
    "NamespaceSet",
    "NotFound",
    "Operand",
    "OptionList",
    "OptionSet",
    "PcodeOp",
    "MatchPair",
    "Matches",
    "Program",
    "ProgramDiff",
    "ProgramSet",
    "ProgramTree",
    "ProgramTreeSet",
    "Project",
    "PropertyMap",
    "PropertySet",
    "ReadOnly",
    "Reference",
    "ReferenceSet",
    "Register",
    "RegisterSet",
    "Search",
    "SearchMatch",
    "Patch",
    "SearchResults",
    "Settings",
    "SourceFile",
    "SourceFileSet",
    "StackFrame",
    "Symbol",
    "SymbolSet",
    "Token",
    "TypeMember",
    "TypeSet",
    "Variable",
    "VariableList",
    "Varnode",
    "__version__",
    "action",
    "ai",
    "analyzer",
    "annotation",
    "api_version",
    "checksum_algorithms",
    "copy_formats",
    "export_formats",
    "column",
    "fid",
    "decompiler",
    "dry_run",
    "graph",
    "load",
    "on",
    "open_project",
    "overlay",
    "provenance",
    "sarif",
    "script",
    "setting",
    "settings",
    "tool",
    "ui",
]

AddressLike = Address | int | str | Function | Symbol | Instruction | Data | Reference | ExternalLocation | Location | MemoryBlock
"""Anything that says where: an address, a number, a symbol's name or an address as text
(``"main+0x20"``), or what has an address of its own. Wherever the API takes an address it takes
any of these."""


def dry_run(program: "Program | None" = None, label: "str | None" = None) -> "ChangeSet":
    """Tries a block's writes to a program and takes them back, leaving a :class:`ChangeSet`.

    The program is the one given, or the one in front in the application.

    >>> with gy.dry_run(p) as cs:
    ...     for fn in p.functions:
    ...         if fn.name.startswith("FUN_"): fn.name = "sub_" + fn.name[4:]
    >>> print(cs)       # what it would do
    >>> cs.apply()      # does it
    """
    if program is None:
        program = _geryon._ambient_program()
    if program is None:
        raise ValueError("gy.dry_run() needs a program: gy.dry_run(p), or p.dry_run()")
    return program.dry_run(label)


def _own_exports():
    """The classes are the package's, whichever module holds their code, and so are the methods
    of one written in Python (a stub generator leaves a method of another module's out of its
    class)."""
    import types

    for name in __all__:
        exported = globals()[name]
        if not (isinstance(exported, type) or callable(exported)):
            continue
        held = getattr(exported, "__module__", None)
        try:
            exported.__module__ = __name__
        except (AttributeError, TypeError):
            continue
        if not isinstance(exported, type) or held == __name__:
            continue
        for member in vars(exported).values():
            for code in (getattr(member, "__func__", None), getattr(member, "fget", None), getattr(member, "fset", None), member):
                if isinstance(code, types.FunctionType) and code.__module__ == held:
                    code.__module__ = __name__


_own_exports()
del _own_exports

# An AI's values carry their provenance into what they're assigned to; the stubs describe
# the classes as they're declared.
if not __import__("os").environ.get("GERYON_STUBS"):
    ai._wrap_setters()

def _program():
    # In an AI tool's call, the program its session is on, the command line's too.
    from . import _tools
    session = _tools._session
    if session is not None and session.program is not None:
        return session.program
    return _geryon._ambient_program()


# The application's state of the moment. With no application around (the command line, plain
# Python) there is none, and they are None.
_AMBIENT = {
    "program": _program,
    "here": _geryon._ambient_here,
    "selection": _geryon._ambient_selection,
    "highlight": _geryon._ambient_highlight,
}


def __getattr__(name):
    """``gy.program`` is the program in front, ``gy.here`` where the cursor is in it (a
    :class:`Location`), ``gy.selection`` what is selected (an :class:`AddressSet`), ``gy.highlight``
    its Program Highlight; the last two can be set in the window."""
    ask = _AMBIENT.get(name)
    if ask is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return ask()


def __dir__():
    return sorted([*globals(), *_AMBIENT])


def _set_selection(value, kind="select", name="selection"):
    """``gy.selection = …``: the listing in front selects it: an address, a range, an
    AddressSet, a function (its body), an (first, last) pair or a list of them; None or [] clears.
    ``gy.highlight = …`` sets the Program Highlight the same way."""
    import json as _json
    from .overlay import _where
    if not _geryon._has_ui():
        raise RuntimeError(f"gy.{name} is set in Geryon's window: there's no listing here")
    if value is None:
        items = []
    elif type(value).__name__ in ("Address", "AddressRange", "AddressSet") or isinstance(value, (int, tuple)) or getattr(value, "body", None) is not None:
        items = [value]
    else:
        items = list(value)
    ranges = [r for each in items for r in _where(each)]
    _geryon._ui(kind, _json.dumps({"program": None, "ranges": ranges}))


class _Module(__import__("types").ModuleType):
    """The package: ``gy.selection`` read, and set in the window."""

    @property
    def selection(self):
        return _geryon._ambient_selection()

    @selection.setter
    def selection(self, value):
        _set_selection(value)

    @property
    def highlight(self):
        return _geryon._ambient_highlight()

    @highlight.setter
    def highlight(self, value):
        _set_selection(value, "highlight", "highlight")


__import__("sys").modules[__name__].__class__ = _Module
