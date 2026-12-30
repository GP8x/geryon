"""AI tools: Python functions that the agent, the MCP server and ``gy.ai`` call, declared
with ``@gy.tool``. A tool's JSON schema comes from its type hints, and its description and its
parameters' from its docstring (Google style: an ``Args:`` section of ``name: what it is``).

Geryon's own tools are below; an extension adds its own with ``@gy.tool`` as it is imported.
A tool that writes says so (``@gy.tool(writes=True)``): the chat offers those only with Agent on,
and an agent run's writes go into one dry run, reviewed when the run ends."""

import inspect
import json
import typing
from typing import Any, Callable

from . import _extensions

# Geryon's own tools, by name; extensions' are in _extensions.points["tools"].
builtin = {}


def _json_type(hint):
    """A type hint as a JSON schema: str, int, float, bool, list[...], dict, X | None, Literal."""
    origin = typing.get_origin(hint)
    args = typing.get_args(hint)
    if hint is str:
        return {"type": "string"}
    if hint is bool:
        return {"type": "boolean"}
    if hint is int:
        return {"type": "integer"}
    if hint is float:
        return {"type": "number"}
    if hint is dict or origin is dict:
        return {"type": "object"}
    if hint is list or origin is list:
        return {"type": "array", "items": _json_type(args[0]) if args else {}}
    if origin is typing.Literal:
        return {"type": "string", "enum": [str(a) for a in args]}
    if origin is typing.Union or str(origin) == "<class 'types.UnionType'>":
        rest = [a for a in args if a is not type(None)]
        return _json_type(rest[0]) if len(rest) == 1 else {}
    return {"type": "string"}


def _docs(function):
    """A docstring's description, and its parameters' by name (an ``Args:`` section)."""
    doc = inspect.getdoc(function) or ""
    description, params, current = [], {}, None
    in_args = False
    for line in doc.splitlines():
        stripped = line.strip()
        if stripped in ("Args:", "Arguments:", "Parameters:"):
            in_args = True
            continue
        if in_args:
            if not stripped:
                current = None
                continue
            indent = len(line) - len(line.lstrip())
            name, colon, text = stripped.partition(":")
            name = name.split("(")[0].strip()
            if colon and indent <= 4 and name.isidentifier():
                current = name
                params[name] = text.strip()
            elif current is not None:
                params[current] += " " + stripped
            continue
        description.append(line)
    return " ".join(" ".join(description).split()), params


def describe(function, name=None, writes=False, navigates=False):
    """A tool as the model is told of it: its name, description and parameters' JSON schema."""
    description, param_docs = _docs(function)
    hints = typing.get_type_hints(function)
    properties, required = {}, []
    for p in inspect.signature(function).parameters.values():
        if p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD):
            continue
        schema = dict(_json_type(hints.get(p.name, str)))
        if p.name in param_docs:
            schema["description"] = param_docs[p.name]
        if p.default is inspect.Parameter.empty:
            required.append(p.name)
        else:
            schema["default"] = p.default
        properties[p.name] = schema
    out = {"name": name or function.__name__, "description": description, "writes": bool(writes),
           "parameters": {"type": "object", "properties": properties, "required": required}}
    if navigates:
        out["navigates"] = True
    return out


def tool(function: "Callable[..., Any] | None" = None, *, name: "str | None" = None,
         writes: bool = False) -> Any:
    """Declares a function an AI tool: the agent, the MCP server and ``gy.ai`` may call it.
    Its parameters' type hints make its JSON schema, and its docstring describes it to the model.
    One that changes the program says ``writes=True``.

        >>> @gy.tool
        ... def count_xrefs(target: str) -> int:
        ...     \"\"\"How many references there are to an address or a symbol.
        ...
        ...     Args:
        ...         target: an address or a name
        ...     \"\"\"
        ...     return len(gy.program.refs.to(target))

    Declared in an extension, it is there while the extension is; elsewhere it leaves the
    function as it is."""
    def declare(f):
        spec = describe(f, name, writes)
        return _extensions._declared("tools", f, **spec)
    return declare(function) if function is not None else declare


def _builtin(writes=False, navigates=False):
    def declare(f):
        spec = describe(f, None, writes, navigates)
        builtin[spec["name"]] = {"function": f, "id": spec["name"], "path": "geryon", **spec}
        return f
    return declare


def all_tools():
    """Every tool by name: Geryon's own, then the extensions', which may not take an own one's name."""
    out = dict(builtin)
    for entry in _extensions.points["tools"].values():
        out.setdefault(entry["name"], entry)
    return out


def described():
    """Every tool as the model is told of it."""
    return [{k: v for k, v in entry.items() if k in ("name", "description", "parameters", "writes", "navigates", "path")} for entry in all_tools().values()]


# --- Sessions: a run's calls, and the dry run its writes go into ---------------------
#
# Many sessions may work on one program at once (the chat's turn, MCP drafts): a program's
# view has one dry run open at a time, so they take turns. A session's dry run is put aside, its
# changes kept, while another's calls run, and opened again, its changes tried again, for its own.

import threading

_sessions = {}
_lock = threading.RLock()  # one call at a time, whoever's
_holders = {}  # a program's path: the session whose dry run is open on it
_projects = {}  # a project opened by path (the command line's): [project, sessions using it]


class Session:
    def __init__(self, key, label, writes, program=None, project_path=None):
        import geryon
        self.key, self.label, self.writes = key, label, writes
        self.program = program if program is not None else geryon.program
        self.project_path = project_path  # a project the session opened, given back at its end
        self.dry = None   # its dry run, open
        self.kept = None  # its dry run, put aside while another's is open

    def _where(self):
        return getattr(self.program, "path", None) if self.program is not None else None

    def activate(self):
        """Its own view of its program: any other session's dry run put aside, its own opened."""
        where = self._where()
        holder = _holders.get(where)
        if holder is not None and holder is not self:
            holder.suspend()
        if self.dry is None and self.kept is not None:
            dry, self.kept = self.kept, None
            dry._reopen()
            self.dry = dry
        if self.dry is not None:
            _holders[where] = self

    def suspend(self):
        if self.dry is not None:
            dry, self.dry = self.dry, None
            dry.__exit__(None, None, None)
            self.kept = dry
        if _holders.get(self._where()) is self:
            del _holders[self._where()]

    def write(self):
        if not self.writes:
            raise PermissionError("this tool changes the program, which this session may not: in the chat, switch Agent on")
        if self.program is None:
            raise RuntimeError("no program is open")
        if self.dry is None and self.kept is None:
            self.dry = self.program.dry_run(self.label)
            self.dry.__enter__()
            _holders[self._where()] = self

    def end(self):
        out = ""
        dry = self.dry or self.kept
        self.suspend()
        if dry is not None:
            out = dry.to_json() if len(dry) else ""
            if len(dry):
                _ended[self.key] = dry  # for gy.ai.agent, which hands it back
        self.dry = self.kept = None
        if self.project_path is not None:
            entry = _projects.get(self.project_path)
            if entry is not None:
                entry[1] -= 1
                if entry[1] <= 0:
                    del _projects[self.project_path]
                    entry[0].close()
            self.project_path = None
        return out


_session = None  # the one a tool is being called in
_ended = {}  # sessions' dry runs as they ended, by key, until taken


def take_ended(key):
    """A session's dry run as it ended (a ChangeSet), or None: gy.ai.agent's changes."""
    with _lock:
        return _ended.pop(key, None)



def begin(key, label, writes, program=None, project_path=None, program_path=None):
    """Opens a session: on `program`, or one of a project opened by path (the command line's,
    opened once for all the sessions on it), or the one in front."""
    with _lock:
        if program is None and project_path:
            import geryon
            entry = _projects.get(project_path)
            if entry is None:
                entry = _projects[project_path] = [geryon.open_project(project_path), 0]
            entry[1] += 1
            try:
                program = entry[0].programs[program_path]
            except Exception:
                entry[1] -= 1
                raise
        else:
            project_path = None
        _sessions[key] = Session(key, label, writes, program, project_path)


def end(key):
    with _lock:
        session = _sessions.pop(key, None)
        return session.end() if session is not None else ""


def call(key, name, arguments):
    """Calls a tool in a session: {"result": ...} or {"error": "..."}, which the model is told;
    of one that writes, with how many changes it "staged"."""
    global _session
    with _lock:
        session = _sessions.get(key)
        if session is None:
            return {"error": f"there's no session {key}"}
        entry = all_tools().get(name)
        if entry is None:
            return {"error": f"there's no tool {name}"}
        if not isinstance(arguments, dict):
            return {"error": "a tool's arguments are a JSON object"}
        before = None  # how many changes the session had staged, for a tool that stages more
        try:
            session.activate()
            if entry.get("writes"):
                session.write()
                before = len(session.dry)
            _session = session
            out = {"result": entry["function"](**arguments)}
        except TypeError as e:
            out = {"error": f"{name}: {e}"}
        except Exception as e:  # what went wrong goes back to the model, which can try again
            out = {"error": f"{type(e).__name__}: {e}"}
        finally:
            _session = None
        if before is not None:
            out["staged"] = len(session.dry) - before
        return out


def program():
    """The program a tool works on: its session's, or the one in front."""
    import geryon
    p = _session.program if _session is not None else geryon.program
    if p is None:
        raise RuntimeError("no program is open")
    return p


# --- Geryon's own tools -----------------------------------------------------------------------

_MAX_TEXT = 30000


def _cut(text, most=_MAX_TEXT):
    return text if len(text) <= most else text[:most] + f"\n… ({len(text) - most} more characters left out)"


def _function(which):
    p = program()
    f = p.functions.get(which)
    if f is None:
        f = p.functions.containing(p.address(which))
    if f is None:
        raise LookupError(f"there's no function {which}")
    return f


def _brief(f):
    return {"name": f.name, "entry": str(f.address), "signature": f.signature}


@_builtin()
def current_location() -> dict:
    """Where the user is: the program, the address of the cursor and the function it is in."""
    import geryon
    here = geryon.here
    p = program()
    if here is None:
        return {"program": p.path}
    f = here.function
    out = {"program": p.path, "address": str(here.address), "function": f.name if f is not None else None}
    fragments = _fragments_at(p, here.address)
    if fragments:
        out["fragments"] = fragments
    return out


def _fragments_at(p, address):
    """Each tree's fragment holding an address, by its path."""
    out = {}
    for name in p.trees:
        frag = p.trees[name].fragment_at(address)
        if frag is not None:
            out[name] = frag.path
    return out


@_builtin()
def list_program_trees(limit: int = 200) -> dict:
    """The program's trees as outlines: each folder with what's in it, each fragment with its size
    and first address. Imports and debug information make them: by segment, section or source file.

    Args:
        limit: the most nodes shown of each tree
    """
    p = program()
    trees = {}
    for name in p.trees:
        lines = []

        def walk(module, depth):
            for child in module.children:
                if len(lines) >= limit:
                    return
                indent = "  " * depth
                if isinstance(child, _geryon().Module):
                    note = f"  # {child.comment}" if child.comment else ""
                    lines.append(f"{indent}{child.name}/{note}")
                    walk(child, depth + 1)
                else:
                    ranges = child.ranges
                    size = len(ranges)
                    first = f" at {ranges.min}" if size else ""
                    lines.append(f"{indent}{child.name} ({size} bytes{first})")

        walk(p.trees[name].root, 0)
        if len(lines) >= limit:
            lines.append(f"… (the rest left out: {limit} nodes listed)")
        trees[name] = _cut("\n".join(lines))
    return {"program": p.path, "trees": trees}


@_builtin()
def fragment_at(address: str) -> dict:
    """The fragment of each program tree that holds an address, by its path through the folders.

    Args:
        address: where
    """
    p = program()
    return {"address": str(p.address(address)), "fragments": _fragments_at(p, p.address(address))}


def _geryon():
    import geryon
    return geryon


@_builtin()
def list_functions(name_contains: str = "", limit: int = 100, include_external: bool = False) -> list:
    """The program's functions: name, entry point and signature.

    Args:
        name_contains: only those whose name has this in it (any case)
        limit: the most to list
        include_external: list functions of other programs (libraries' imports) too
    """
    out = []
    want = name_contains.lower()
    for f in program().functions:
        if f.is_external and not include_external:
            continue
        if want and want not in f.name.lower():
            continue
        out.append(_brief(f))
        if len(out) >= limit:
            break
    return out


@_builtin()
def list_classes(name_contains: str = "", limit: int = 200) -> list:
    """The C++ classes Recover Classes recovered: each class's path, parents, structure and
    how many vftables and functions with a role it has. Classes not recovered yet aren't listed.

    Args:
        name_contains: only those whose path has this in it (any case)
        limit: the most to list
    """
    out = []
    want = name_contains.lower()
    for c in program().classes():
        if want and want not in c["path"].lower():
            continue
        out.append({"path": c["path"], "parents": [p["path"] for p in c["parents"]], "inheritance": c["inheritance"],
                    "structure": c["structure"], "vftables": len(c["vftables"]), "functions": len(c["roles"])})
        if len(out) >= limit:
            break
    return out


@_builtin()
def get_class(path: str) -> dict:
    """A recovered C++ class in full: its parents (virtual or not), its structure, each vftable with
    its slots' functions, and each function's role (constructor, destructor, deleting destructor ...)
    with the step of the recovery that gave it and the reason.

    Args:
        path: the class's namespace path, as ns::Class
    """
    p = program()
    for c in p.classes():
        if c["path"] != path:
            continue

        def name(address):
            f = p.functions.at(address) if address is not None else None
            return f.name if f is not None else (str(address) if address is not None else None)
        return {"path": c["path"], "inheritance": c["inheritance"], "structure": c["structure"],
                "parents": [{"path": x["path"], "virtual": x["virtual"]} for x in c["parents"]],
                "vftables": [{"address": str(v["address"]), "structure": v["structure"],
                              "slots": [name(s) for s in v["slots"]]} for v in c["vftables"]],
                "functions": [{"function": name(r["function"]), "address": str(r["function"]), "role": r["role"],
                               "step": r["step"], "reason": r["reason"]} for r in c["roles"]]}
    raise ValueError("no recovered class " + path + ": list_classes() lists them")


@_builtin()
def get_function(function: str) -> dict:
    """A function's details: signature, size, comment, tags, callers, callees and the strings it refers to.

    Args:
        function: its name, or an address in it
    """
    f = _function(function)
    return {**_brief(f), "size": f.size, "comment": f.comment, "tags": f.tags, "is_thunk": f.is_thunk,
            "callers": [c.name for c in f.callers][:50], "callees": [c.name for c in f.callees][:50],
            "strings": [{"address": str(s.address), "value": s.string} for s in f.strings][:50],
            "parameters": [{"name": v.name, "type": v.type, "storage": v.storage} for v in f.params]}


@_builtin()
def explain_function_id(function: str) -> dict:
    """Why Function ID named a function as it did, or didn't: its hash, the library functions
    of the databases in use that share its full hash with their scores and verdicts, and the
    outcome (the name given, or why none).

    Args:
        function: its name, or an address in it
    """
    import geryon
    f = _function(function)
    e = geryon.fid.explain(f)
    for c in e["candidates"]:
        for k in ("full_hash", "specific_hash"):
            c[k] = hex(c[k] & (2**64 - 1))
    if e["hash"]:
        e["hash"] = {k: (hex(v & (2**64 - 1)) if k.endswith("hash") else v) for k, v in e["hash"].items()}
    e["candidates"] = e["candidates"][:50]
    return {"function": f.name, "entry": str(f.address), **e}


@_builtin()
def search_function_id(database: str, name_contains: str = "", full_hash: str = "", limit: int = 100) -> list:
    """Function records of a Function ID database file (.fidb or .fidbf): by a part of their
    name, or by full hash (hex, as explain_function_id gives it).

    Args:
        database: the database file's path
        name_contains: a part of the name
        full_hash: the full hash, 0x-prefixed hex
        limit: at most this many records
    """
    import geryon
    full = None
    if full_hash:
        full = int(full_hash, 16)
        full = full - 2**64 if full >= 2**63 else full
    with geryon.fid.open(database) as db:
        found = db.find(name_contains or None, full_hash=full)[:limit]
    for r in found:
        for k in ("full_hash", "specific_hash"):
            r[k] = hex(r[k] & (2**64 - 1))
        r["entry"] = hex(r["entry"] & (2**64 - 1))
    return found


@_builtin()
def sarif_results(log: str, level: str = "", rule: str = "", limit: int = 100) -> dict:
    """A SARIF log's results (a static analyzer's findings) placed in the program: each one's rule,
    level, message, address and function, or why it isn't in the program, and its code flow's
    steps. For triage: nothing is applied.

    Args:
        log: the SARIF file's path
        level: only results of this level (error, warning, note)
        rule: only results of this rule id
        limit: at most this many results
    """
    import geryon
    placed = geryon.sarif.read(log, program=program())
    out = []
    for r in placed.results:
        if (level and r.level != level) or (rule and r.rule != rule):
            continue
        out.append({"rule": r.rule, "level": r.level, "message": _cut(r.message, 2000),
                    "address": str(r.address) if r.address is not None else None,
                    "function": r.function.name if r.function is not None else None,
                    "problem": r.problem or None,
                    "flow": [{"address": str(s.address) if s.address is not None else None, "message": s.message}
                             for flow in r.flows[:1] for s in flow][:30]})
        if len(out) >= limit:
            break
    return {"tools": placed.tools, "results": out, "total": len(placed.results)}


@_builtin()
def jni_methods(limit: int = 500) -> dict:
    """A native library's JNI methods: each one's Java name and descriptor as far as they're known,
    the function that implements it, and how it was found (a Java_ export, an overloaded one's
    arguments, the classes of the APK or jar the library came from, or a RegisterNatives table).

    Args:
        limit: at most this many methods
    """
    p = program()
    methods = p.jni.methods()
    out = []
    for m in methods[:limit]:
        f = p.functions.at(m.function)
        out.append({"java": m.java_name, "descriptor": m.descriptor, "static": m.is_static, "function": f.name if f is not None else None,
                    "entry": str(m.function), "found": m.found, "table": str(m.table) if m.table is not None else None})
    return {"methods": out, "total": len(methods)}


@_builtin()
def decompile(function: str) -> dict:
    """A function decompiled to C, as the decompiler shows it now, with its variables.

    Args:
        function: its name, or an address in it
    """
    f = _function(function)
    d = f.decompile()
    return {"function": f.name, "entry": str(f.address), "c": _cut(d.c),
            "variables": [{"name": v.name, "type": v.type, "parameter": v.is_parameter} for v in d.variables]}


@_builtin()
def disassemble(function: str = "", address: str = "", count: int = 64) -> list:
    """Instructions, as the listing shows them: a function's from its entry, or from an address.

    Args:
        function: a function's name or an address in it
        address: where to start, if no function is given
        count: the most instructions
    """
    p = program()
    out = []
    if function:
        for insn in _function(function).instructions:
            out.append(f"{insn.address}  {insn.text}")
            if len(out) >= count:
                break
        return out
    at = p.address(address)
    insn = p.instructions.containing(at) or p.instructions.at(at)
    while insn is not None and len(out) < count:
        out.append(f"{insn.address}  {insn.text}")
        insn = insn.next
    return out


@_builtin()
def xrefs_to(target: str, limit: int = 100) -> list:
    """The references to an address or a symbol: where each comes from, its type and the function it is in.

    Args:
        target: an address or a name
        limit: the most to list
    """
    out = []
    for r in program().refs.to(target):
        caller = r.caller
        out.append({"from": str(r.from_), "type": r.type, "function": caller.name if caller is not None else None})
        if len(out) >= limit:
            break
    return out


@_builtin()
def xrefs_from(function: str, limit: int = 200) -> list:
    """What a function refers to: calls, jumps and data, from each of its instructions.

    Args:
        function: its name, or an address in it
        limit: the most to list
    """
    out = []
    for insn in _function(function).instructions:
        for r in insn.refs:
            out.append({"from": str(r.from_), "to": str(r.to), "type": r.type})
            if len(out) >= limit:
                return out
    return out


@_builtin()
def search_strings(contains: str, limit: int = 50) -> list:
    """The program's defined strings that have some text in them (any case).

    Args:
        contains: the text to look for
        limit: the most to list
    """
    out = []
    want = contains.lower()
    for s in program().strings:
        value = s.string or ""
        if want in value.lower():
            out.append({"address": str(s.address), "value": value[:500]})
            if len(out) >= limit:
                break
    return out


@_builtin()
def read_memory(address: str, length: int = 64) -> dict:
    """Bytes of memory, as hex: as far as memory there is initialized.

    Args:
        address: where to start
        length: how many bytes, at most 4096
    """
    data = program().memory.read(address, max(0, min(length, 4096)))
    return {"address": address, "hex": data.hex()}


@_builtin()
def get_type(name: str) -> dict:
    """A data type: its kind, length and members (a structure's or a union's), values (an enum's) or prototype.

    Args:
        name: its name or its path
    """
    t = program().types.get(name)
    if t is None:
        raise LookupError(f"there's no type {name}")
    out = {"name": t.name, "path": t.path, "kind": t.kind, "length": t.length, "description": t.description}
    if t.members:
        out["members"] = [{"name": m.name, "type": m.type, "offset": m.offset, "comment": m.comment} for m in t.members]
    if t.values:
        out["values"] = t.values
    if t.prototype:
        out["prototype"] = t.prototype
    return out


@_builtin()
def list_types(name_contains: str = "", limit: int = 100) -> list:
    """The program's data types: name, path, kind and length.

    Args:
        name_contains: only those whose name has this in it (any case)
        limit: the most to list
    """
    out = []
    want = name_contains.lower()
    for t in program().types:
        if want and want not in t.name.lower():
            continue
        out.append({"name": t.name, "path": t.path, "kind": t.kind, "length": t.length})
        if len(out) >= limit:
            break
    return out


@_builtin()
def callgraph(function: str, depth: int = 1, limit: int = 200) -> dict:
    """The calls around a function, as the call graph explorer finds them: its callers and callees to a depth, each function once with how many calls away it is (level: negative for callers, positive for callees), and each call between them with how many sites make it. A call to a thunk counts as one to the function it goes to.

    Args:
        function: its name, or an address in it
        depth: how many calls away, at most 3
        limit: the most functions listed, at most 1000
    """
    f = _function(function)
    depth = max(1, min(depth, 3))
    limit = max(1, min(limit, 1000))
    g = f.call_graph(depth, per_vertex=30)
    vertices = g.vertices
    kept = vertices[:limit]
    functions = []
    for v in kept:
        entry = {"name": v.name, "entry": v.get("Address", v.id), "level": int(v["Level"])}
        if v.get("VertexType") == "External":
            entry["external"] = True
        for attribute, key in (("MoreCallers", "more_callers"), ("MoreCallees", "more_callees")):
            if attribute in v.attributes:
                entry[key] = int(v[attribute])
        functions.append(entry)
    shown = set(kept)
    calls = [{"from": e.source.name, "to": e.target.name, "count": int(e["Count"])} for e in g.edges if e.source in shown and e.target in shown]
    out = {"function": f.name, "entry": str(f.address), "functions": functions, "calls": calls}
    truncated = []
    if len(vertices) > len(kept):
        truncated.append(f"{len(vertices) - len(kept)} more functions (limit {limit}), and their calls")
    if any("more_callers" in x or "more_callees" in x for x in functions):
        truncated.append("more_callers and more_callees: those past 30 a function has, not listed")
    if truncated:
        out["truncated"] = truncated
    return out


@_builtin()
def get_cfg(function: str, limit: int = 200) -> dict:
    """A function's control flow graph, as the Function Graph has it: its basic blocks (start, end, how each is left, which are entries and exits), the edges between them with their kinds (fall, true, false, jump, computed, call), its natural loops and how they nest, and its single-entry, single-exit regions of two blocks or more (the program structure tree), each with the region it is in (0: the whole function). Read-only.

    Args:
        function: its name, or an address in it
        limit: the most blocks listed, at most 1000; edges, loops and regions are listed among those
    """
    f = _function(function)
    limit = max(1, min(limit, 1000))
    g = f.cfg()
    vertices = g.vertices
    kept = vertices[:limit]
    shown = set(kept)
    blocks = []
    for v in kept:
        block = {"start": v.id, "end": v["End"], "flow": v["FlowType"]}
        if v.name != v.id:
            block["label"] = v.name
        if v.get("Entry"):
            block["entry"] = True
        if v.get("Exit"):
            block["exit"] = True
        blocks.append(block)
    edges = [{"from": e.source.id, "to": e.target.id, "kind": e["Role"], "flow": e["FlowType"]} for e in g.edges if e.source in shown and e.target in shown]
    most_edges, most_listed, most_body = 3 * limit, 100, 50
    truncated = []
    if len(vertices) > len(kept):
        truncated.append(f"{len(vertices) - len(kept)} more blocks (limit {limit}), and what is only among them")
    if len(edges) > most_edges:
        truncated.append(f"{len(edges) - most_edges} more edges")
        edges = edges[:most_edges]

    def body_of(members):
        listed = [v.id for v in members if v in shown]
        return listed[:most_body], len(members)

    loops, found = [], g.loops()
    numbered = {id(loop): n for n, loop in enumerate(found)}
    for n, loop in enumerate(found):
        if loop.header not in shown:
            continue
        body, size = body_of(loop.body)
        entry = {"id": n, "header": loop.header.id, "depth": loop.depth, "parent": numbered[id(loop.parent)] if loop.parent is not None else None,
                 "blocks": size, "body": body, "back_edges": [[e.source.id, e.target.id] for e in loop.back_edges]}
        if loop.irreducible:
            entry["irreducible"] = True
        loops.append(entry)
    if len(loops) > most_listed:
        truncated.append(f"{len(loops) - most_listed} more loops")
        loops = loops[:most_listed]
    regions, tree = [], g.regions()
    numbered = {id(r): n for n, r in enumerate(tree)}
    for n, region in enumerate(tree[1:], start=1):  # the first is the whole function; a block alone is a region of its own
        if len(region.vertices) < 2 or not any(v in shown for v in region.vertices):
            continue
        body, size = body_of(region.vertices)
        regions.append({"id": n, "parent": numbered[id(region.parent)] if region.parent is not None else None, "depth": region.depth,
                        "entry": region.entry_vertex.id if region.entry_vertex is not None else None,
                        "exit": region.exit_vertex.id if region.exit_vertex is not None else None, "blocks": size, "body": body})
    if len(regions) > most_listed:
        truncated.append(f"{len(regions) - most_listed} more regions")
        regions = regions[:most_listed]
    if any(len(x["body"]) < x["blocks"] for x in loops + regions):
        truncated.append(f"a loop's or region's body lists at most {most_body} of its blocks, and only those listed above")
    out = {"function": f.name, "entry": str(f.address), "block_count": len(vertices), "edge_count": len(g.edges), "blocks": blocks, "edges": edges,
           "loops": loops, "regions": regions}
    if truncated:
        out["truncated"] = truncated
    return out


def _other_program(path):
    """A program the tools may read beside the session's: of the project the session opened (the
    command line's), else one open in the application; the session's own where none is named."""
    if not path:
        return program()
    session = _session
    if session is not None and session.project_path is not None:
        entry = _projects.get(session.project_path)
        if entry is not None:
            return entry[0].programs[path]
    import _geryon
    other = _geryon._ambient_program_at(path)
    if other is None:
        raise LookupError(f"there's no program {path} open: list_programs gives those there are")
    return other


def _other_function(p, which):
    f = p.functions.get(which)
    if f is None:
        f = p.functions.containing(p.address(which))
    if f is None:
        raise LookupError(f"there's no function {which} in {p.path}")
    return f


@_builtin()
def compare_functions(function: str, other: str, other_program: str = "", with_c: bool = True, limit: int = 200) -> dict:
    """Two functions compared as the Compare tab compares them: how similar their instructions are (Ghidra's correlation), the instructions side by side (same, changed, only in one), their blocks as the CFG diff matches them (identical, changed, only in one), and their C as a unified diff. For a patch diff: which blocks a fix added, what a new check tests. Read-only.

    Args:
        function: this program's function, by name or by an address in it
        other: the function to compare it with, by name or by an address in it
        other_program: the other function's program, by its path in the project (list_programs gives them); empty for this one
        with_c: decompile both and give their C's diff
        limit: the most instruction rows and diff lines listed
    """
    a = _function(function)
    theirs = _other_program(other_program)
    b = _other_function(theirs, other)
    c = a.compare(b)
    rows = [{"a": str(x) if x is not None else None, "b": str(y) if y is not None else None, "status": status} for x, y, status in c.rows]
    out = {"a": {**_brief(a), "program": program().path}, "b": {**_brief(b), "program": theirs.path},
           "similarity": round(c.similarity, 4), "same": c.same, "changed": c.changed, "only_a": c.only_a, "only_b": c.only_b,
           "rows": rows[:limit],
           "blocks": [{"a": str(x) if x is not None else None, "b": str(y) if y is not None else None, "status": status} for x, y, status in c.blocks]}
    if len(rows) > limit:
        out["rows_left_out"] = len(rows) - limit
    if with_c:
        lines = c.c_diff().splitlines()
        out["c_diff"] = _cut("\n".join(lines[:limit]))
        if len(lines) > limit:
            out["c_diff_lines_left_out"] = len(lines) - limit
    return out


@_builtin()
def diff_programs(other_program: str, kinds: str = "", align: str = "same", limit: int = 200) -> dict:
    """Where this program and another differ, kind by kind, as Ghidra's Program Diff finds it: the bytes, code units, comments of each kind, references, equates, labels, functions, bookmarks, properties, function tags, source map and register values that aren't the same, as ranges of this program's addresses, and the memory only one has. For a patch diff or two versions of a program: what changed, and where to look. Read-only.

    Args:
        other_program: the other program, by its path in the project (list_programs gives them)
        kinds: some kinds only, comma-separated (bytes, code_units, labels, functions …); empty for all sixteen
        align: how the other's addresses meet this one's: same (Ghidra's), image_base, or blocks (matched by name and file offset)
        limit: the most ranges listed of each kind
    """
    theirs = _other_program(other_program)
    wanted = [k.strip() for k in kinds.split(",") if k.strip()] or None
    d = program().diff(theirs, kinds=wanted, align=align)

    def ranges(s):
        listed = [[str(r.first), str(r.last)] for r in s]
        return listed[:limit], max(0, len(listed) - limit)

    out = {"a": program().path, "b": theirs.path, "align": align, "kinds": {}}
    for name in ("in_common", "only_a", "only_b"):
        out[name], left = ranges(getattr(d, name))
        if left:
            out[name + "_left_out"] = left
    for kind in d.kinds:
        listed, left = ranges(d[kind])
        if listed:
            out["kinds"][kind] = {"ranges": listed, "addresses": len(d[kind])}
            if left:
                out["kinds"][kind]["ranges_left_out"] = left
    if d.warning:
        out["warning"] = d.warning
    return out


@_builtin()
def match_programs(other_program: str, matchers: str = "", changed_only: bool = False, limit: int = 300) -> dict:
    """This program's functions paired with another program's by the program match: identical bytes or masked instructions, the same names, the same strings and imports, calls of matched pairs, and the same shape; each pair with a similarity (0 to 1) and a confidence. For porting names from an analyzed build, or for a patch diff: the pairs below 1.0 similarity are what changed. Read-only.

    Args:
        other_program: the other program, by its path in the project (list_programs gives them)
        matchers: some matchers only, comma-separated (exact_bytes, exact_instructions, names, references, calls, structure); empty for those the settings turn on
        changed_only: list only the pairs whose similarity is below 1
        limit: the most pairs, and functions of each program alone, listed
    """
    theirs = _other_program(other_program)
    wanted = [m.strip() for m in matchers.split(",") if m.strip()] or None
    m = program().match(theirs, matchers=wanted)
    pairs = [x for x in m.pairs if not changed_only or x.similarity < 1]
    pairs.sort(key=lambda x: x.similarity)
    out = {"a": program().path, "b": theirs.path, "found": m.found,
           "pairs": [{"a": str(x.a.address), "a_name": x.a.name, "b": str(x.b.address), "b_name": x.b.name, "by": x.by,
                      "similarity": round(x.similarity, 4), "confidence": round(x.confidence, 4), "confident": x.confident} for x in pairs[:limit]],
           "only_a": [{"address": str(f.address), "name": f.name} for f in m.only_a[:limit]],
           "only_b": [{"address": str(f.address), "name": f.name} for f in m.only_b[:limit]]}
    for key, listed in (("pairs", pairs), ("only_a", m.only_a), ("only_b", m.only_b)):
        if len(listed) > limit:
            out[key + "_left_out"] = len(listed) - limit
    return out


@_builtin()
def get_comments(address: str) -> dict:
    """The comments at an address, by kind: eol, pre, post, plate and repeatable.

    Args:
        address: where
    """
    p = program()
    return {kind: p.comments.get(address, kind) for kind in ("eol", "pre", "post", "plate", "repeatable")}


@_builtin()
def list_comments(contains: str = "", kind: str = "", limit: int = 100) -> dict:
    """The program's comments, in address order: each one's address, kind, function and text.

    Args:
        contains: only those whose text has this (case ignored)
        kind: only this kind: eol, pre, post, plate or repeatable
        limit: the most listed
    """
    p = program()
    found = p.comments.search(contains, kinds=[kind] if kind else None)
    rows = []
    for c in found[:limit]:
        f = p.functions.containing(c.address)
        rows.append({"address": str(c.address), "kind": c.kind, "function": f.name if f is not None else None, "text": _cut(c.text, 400)})
    out = {"comments": rows, "count": len(found)}
    if len(found) > limit:
        out["more"] = f"{len(found) - limit} more not listed"
    return out


@_builtin()
def program_info() -> dict:
    """What the program is: its format, language, compiler, image base, hashes, where it came from,
    and how many functions, blocks and symbols it has (the Program Summary's facts)."""
    p = program()
    info = p.options["Program Information"] if "Program Information" in p.options else {}
    keys = ("Executable Format", "Executable Location", "Executable MD5", "Executable SHA256", "Created With Ghidra Version", "Date Created")
    out = {"program": p.path, "name": p.name, "language": str(p.language), "compiler": str(p.compiler), "image_base": str(p.image_base),
           "functions": len(p.functions), "memory_blocks": len(p.memory.blocks), "symbols": len(p.symbols)}
    for k in keys:
        v = info.get(k) if hasattr(info, "get") else None
        if v is not None:
            out[k] = v
    return out


@_builtin()
def list_tags() -> dict:
    """The program's function tags: each one's name, comment and how many functions have it."""
    p = program()
    return {"tags": [{"name": t.name, "comment": t.comment, "functions": len(t.functions)} for t in p.tags]}


@_builtin()
def list_libraries() -> dict:
    """The libraries the program names (its external programs): each one's name and the program in
    the project it's linked to, if any (Load Libraries links them)."""
    p = program()
    return {"libraries": [{"name": lib.name, "linked": lib.path} for lib in p.externals.libraries if lib.name != "<EXTERNAL>"]}


@_builtin()
def instruction_info(address: str) -> dict:
    """What an instruction is made of, as the Instruction panel shows it: its text, length,
    flow type, operands (text, scalar, address, register), the processor context it was decoded
    under, its mask, the SLEIGH constructors that make it (table, file, line) and its processor
    manual's page.

    Args:
        address: the instruction's address, or a name
    """
    p = program()
    i = p.instructions.at(p.address(address))
    if i is None:
        raise ValueError(f"there's no instruction at {address}")
    ops = []
    for op in i.operands:
        ops.append({k: str(getattr(op, k)) for k in ("text", "value", "register") if getattr(op, k, None) is not None})
    manual = i.manual()
    return {
        "address": str(i.address), "text": str(i), "length": i.length, "flow_type": i.flow_type,
        "operands": ops, "context": i.context, "mask": i.mask.hex(),
        "constructors": [{"table": t, "file": f.rsplit("/", 1)[-1], "line": n, "depth": d} for t, f, n, d in i.constructors],
        "manual": None if manual is None else {"pdf": manual[0].rsplit("/", 1)[-1], "page": manual[1], "description": manual[2]},
    }


@_builtin()
def peek_code(address: str, count: int = 8, mode: str = "") -> dict:
    """What the bytes at an address would be as instructions, decoded without changing the program
   : for asking "is this code?" of data or undefined bytes. It stops at defined data or bytes
    that don't decode, saying so.

    Args:
        address: where to start
        count: how many instructions, at most 64
        mode: an instruction-set mode the language has, as modes lists them ("Thumb"); empty for the
            program's own context there
    """
    p = program()
    lines = p.decode(p.address(address), count=max(1, min(int(count), 64)), mode=mode or None)
    return {"address": address, "modes": [m["name"] for m in p.instruction_set_modes], "instructions": [{**l, "address": str(l["address"])} for l in lines]}


@_builtin()
def describe_address(address: str) -> dict:
    """Where an address is: its offset from the image base, its block and the offset in it, the
    function holding it and the offset from its entry, its data's path ("cfg.handlers[3].fn"), the
    imported file's offset of its byte, and its source lines; each only where it applies.

    Args:
        address: the address, or a name
    """
    p = program()
    out = p.describe_address(p.address(address))
    if "file" in out:
        name, offset = out["file"]
        out["file"] = {"name": name, "offset": hex(offset)}
    if "imagebase" in out:
        out["imagebase"] = hex(out["imagebase"])
    return out


@_builtin()
def list_source_files(limit: int = 200) -> dict:
    """The source files the program names (from its debug information or added since): each one's
    path, where it's read from (Geryon's own transform, Ghidra's, the sources.path_map setting)
    and whether it's there, and how many address ranges came from it.

    Args:
        limit: the most listed
    """
    import os
    p = program()
    files = list(p.source_files)
    out = []
    for f in files[:limit]:
        where = f.resolved_path
        out.append({"path": f.path, "read_from": where, "present": where is not None and os.path.isfile(where), "entries": len(f.entries)})
    return {"files": out, "count": len(files)}


@_builtin()
def read_source(path: str, first_line: int = 1, last_line: int = 0, address: str = "") -> dict:
    """Lines of a source file the program names, as the Source Files panel reads it; or, with
    address, the file and lines that address came from (and around them when no lines are given).

    Args:
        path: the file's path or name, as list_source_files gives it; may be empty with address
        first_line: the first line wanted, from 1
        last_line: the last; 0 for 40 lines on
        address: an address whose source lines are wanted
    """
    p = program()
    marked = []
    if address:
        found = p.source_files.lines_at(p.address(address))
        if not found:
            return {"address": address, "lines": [], "note": "no source line is recorded for that address"}
        f0, line0 = found[0][0], found[0][1]
        path = path or f0.path
        marked = [line for f, line in found if f.path == f0.path]
        if first_line == 1 and last_line == 0:
            first_line = max(1, line0 - 10)
            last_line = line0 + 10
    f = p.source_files[path]
    lines = f.read().splitlines()
    first = max(1, first_line)
    last = min(len(lines), last_line if last_line > 0 else first + 39)
    shown = "\n".join(f"{n:>6}{'>' if n in marked else ' '} {lines[n - 1]}" for n in range(first, last + 1))
    return {"path": f.path, "read_from": f.resolved_path, "first_line": first, "last_line": last, "lines_in_file": len(lines),
            "marked": marked, "text": _cut(shown)}


@_builtin()
def pdb_info() -> dict:
    """The PDB the program names (its file, id and age, whether one is loaded already) and the files
    the symbol search finds for it, each with how near it is: exact, age differs or GUID differs
    (Load PDB)."""
    p = program()
    named = p.pdb
    if named is None:
        return {"pdb": None, "found": []}
    return {"pdb": named, "found": p.find_pdbs(ignore_age=True, ignore_guid=True)}


@_builtin()
def functions_with_tag(tag: str, limit: int = 200) -> dict:
    """The functions a tag is on.

    Args:
        tag: its name
        limit: the most listed
    """
    p = program()
    found = p.tags[tag].functions
    return {"tag": tag, "functions": [_brief(f) for f in found[:limit]], "count": len(found)}


@_builtin(writes=True)
def tag_functions(tag: str, functions: list, remove: bool = False) -> str:
    """Puts a function tag on functions (made if it's new), or takes it off with remove.

    Args:
        tag: the tag's name
        functions: names or addresses of the functions
        remove: take the tag off instead
    """
    done = 0
    for which in functions:
        f = _function(str(which))
        if remove:
            f.remove_tag(tag)
        else:
            f.add_tag(tag)
        done += 1
    return f"{tag} {'taken off' if remove else 'put on'} {done} function(s)"


@_builtin()
def get_comment_history(address: str, kind: str = "eol") -> dict:
    """Every version of a comment, newest first: who wrote it, when, and what it said.

    Args:
        address: where
        kind: eol, pre, post, plate or repeatable
    """
    p = program()
    return {"address": str(p.address(address)), "kind": kind, "versions": p.comments.history(address, kind=kind)}


@_builtin()
def get_pcode(function: str, high: bool = False, style: str = "decompile", variant: str = "overrides", limit: int = 400) -> dict:
    """A function's p-code: its instructions' raw ops, or with high, the decompiler's own.

    Args:
        function: its name, or an address in it
        high: the decompiler's high p-code, in place of the raw
        style: with high, its simplification style: decompile, normalize, register, paramid, firstpass or jumptable
        variant: the raw p-code's: overrides (as the listing has it), sleigh (as the language alone gives it) or decompiler (with the fixups a decompile is given)
        limit: the most raw ops
    """
    f = _function(function)
    if high:
        return {"function": f.name, "high": True, "style": style, "pcode": _cut(str(f.high_pcode(style=style)))}
    lines = []
    for op in f.pcode(variant):
        lines.append(f"{op.address}  {op}")
        if len(lines) >= limit:
            lines.append(f"… (the rest left out: {limit} ops listed)")
            break
    return {"function": f.name, "high": False, "variant": variant, "pcode": _cut("\n".join(lines))}


@_builtin()
def search_bytes(pattern: str, format: str = "hex", limit: int = 50) -> list:
    """Where bytes are in the program's memory (its loaded blocks), and the function each is in.

    Args:
        pattern: what to look for, as the format reads it: hex bytes with ? for any half of a byte ("48 8b ?? 24"), a number, text
        format: "hex", "binary", "value" (a 4-byte integer), "float", "double", "string" or "regex"
        limit: the most to list
    """
    p = program()
    out = []
    for m in p.search.bytes(pattern, format, max=max(1, limit)):
        f = p.functions.containing(m.address)
        out.append({"address": str(m.address), "function": f.name if f is not None else None})
    return out


def _found(matches, limit: int, describe) -> dict:
    """A search's matches as a tool gives them: each described, and whether there were more."""
    return {"matches": [describe(m) for m in matches][:limit], "more": matches.more}


def _where(p, m) -> dict:
    f = p.functions.containing(m.address)
    return {"address": str(m.address), "function": f.name if f is not None else None}


@_builtin()
def search_text(pattern: str, fields: str = "comments", limit: int = 50) -> dict:
    """Where words are in the program's comments, labels, functions or instructions, as the listing shows them.

    Args:
        pattern: the words; * for any run of characters, ? for any one
        fields: where to look, by commas: comments, labels, functions (signatures and variables), mnemonics, operands, data_values
        limit: the most to list
    """
    p = program()
    names = [f.strip() for f in fields.split(",") if f.strip()]
    return _found(p.search.text(pattern, fields=names, max=max(1, limit)), limit, lambda m: {**_where(p, m), "field": m.field, "text": m.text[:300]})


@_builtin()
def search_scalars(values: str, limit: int = 50) -> dict:
    """Where constants are used: instructions' operands and data holding a value or one in a range.

    Args:
        values: a value or values and ranges, by commas: "0x5a827999", "-1", "0x10..0xff"
        limit: the most to list
    """
    p = program()
    return _found(p.search.scalars(values, max=max(1, limit)), limit, lambda m: {**_where(p, m), "value": m.value, "code": m.text[:200]})


@_builtin()
def search_instructions(lines: str, limit: int = 50) -> dict:
    """Where instructions come in a row: a line each, as the listing writes them, * for any part ("call *").

    Args:
        lines: the instructions, a line each; a line "..." lets a few others come between
        limit: the most to list
    """
    p = program()
    return _found(p.search.instructions(lines, max=max(1, limit)), limit, lambda m: {**_where(p, m), "instructions": m.text[:300]})


@_builtin()
def find_references_to(address: str, limit: int = 50) -> dict:
    """Where memory holds a pointer to an address, whether or not a reference is stored there: for what has no references yet.

    Args:
        address: what's pointed to: an address or a name
        limit: the most to list
    """
    p = program()
    return _found(p.search.references_to(p.address(address), max=max(1, limit)), limit, lambda m: {**_where(p, m), "stored": bool(m.value)})


@_builtin()
def find_string_candidates(charsets: str = "", min_length: int = 5, pascal: bool = False, words_only: bool = False, script: str = "", limit: int = 50) -> dict:
    """Strings in memory that aren't defined yet: printable ASCII (one-, two- and four-byte), and text in other charsets if named. Each says whether it reads as words.

    Args:
        charsets: other charsets to look for text in, by commas ("Shift_JIS", "GBK", "windows-1251"); none for ASCII only
        min_length: the fewest characters a string has
        pascal: Pascal strings (a length before the characters) instead of the ASCII ones
        words_only: only strings the word model takes for text
        script: with charsets, only their strings with characters of this script ("HAN", "CYRILLIC", "HIRAGANA")
        limit: the most to list
    """
    p = program()
    names = [c.strip() for c in charsets.split(",") if c.strip()]
    status = {1: "not defined", 2: "overlaps a defined string", 3: "inside code or data"}
    found = p.search.strings(min_length=max(2, min_length), charsets=names, pascal=pascal, word_model="StringModel.sng", words_only=words_only,
                             required_script=script.strip().upper(), max=max(1, limit))
    return _found(found, limit, lambda m: {"address": str(m.address), "string": m.text[:300], "type": m.field, "status": status.get(m.value, ""),
                                           "is_word": bool(m.word)})


@_builtin(writes=True)
def make_string(address: str, charset: str = "", pascal: bool = False, skip_chars: int = 0, char_array: bool = False, truncate: bool = False) -> str:
    """Makes the string candidate that starts at an address a defined string.

    Args:
        address: where the string starts
        charset: its charset, if it isn't ASCII
        pascal: it's a Pascal string, its length before its characters
        skip_chars: characters at its start to leave out
        char_array: make it an array of characters instead
        truncate: cut it short where something else is defined, rather than leave it
    """
    p = program()
    at = p.address(address)
    names = [charset] if charset else []
    found = [m for m in p.search.strings(charsets=names, ascii=not names, pascal=pascal, null_terminated=False, within=(at, at + 4096), max=10)
             if m.address == at]
    if not found:
        return f"no string candidate starts at {at}"
    p.search.make_strings(found[:1], offset=max(0, skip_chars), char_array=char_array, truncate=truncate).apply()
    return f"made a {found[0].field} at {at}: {found[0].text[:80]!r}"


@_builtin()
def list_patches(limit: int = 50, unrecorded: bool = True) -> dict:
    """The program's patches: bytes that differ from the file's (less what relocations changed) or that a patch record explains, each with its bytes before and now, who made it and why.

    Args:
        limit: the most to list
        unrecorded: list changes no record explains (a loader's, an analyzer's, Ghidra's) too
    """
    p = program()
    rows = p.find_patches(unrecorded=unrecorded)
    def describe(r):
        f = p.functions.containing(r.address)
        out = {"address": str(r.address), "function": f.name if f is not None else None, "length": r.length,
               "original": r.original.hex()[:256], "current": r.current.hex()[:256], "recorded": r.recorded}
        if r.recorded:
            out.update(source=r.source, note=r.note, time=r.time, changed_since=r.changed_since)
        return out
    return {"patches": [describe(r) for r in rows[:limit]], "more": len(rows) > limit}


@_builtin()
def checksum(algorithm: str = "sha256", start: str = "", end: str = "", source: str = "memory") -> dict:
    """A checksum or hash: of memory between two addresses (all of it if none), or of the imported file as it was or with its patches.

    Args:
        algorithm: checksum8, checksum16, checksum32, adler32, crc16, crc16_ccitt, crc32, crc32c, crc64, md2, md5, sha1, sha256, sha384, sha512, sha3_256 or blake2b
        start: the first address, or a name; none for all memory
        end: the last address; none for just the code unit or function at start
        source: memory, file (as imported) or patched_file (with its patches)
    """
    p = program()
    within = None
    if start:
        first = p.address(start)
        if end:
            within = (first, p.address(end))
        else:
            f = p.functions.containing(first)
            within = f if f is not None else (first, first)
    return {"algorithm": algorithm, "source": source, "value": p.memory.checksum(algorithm, within, source=source)}


@_builtin(writes=True)
def patch_bytes(address: str, hex: str, note: str = "") -> str:
    """Patches bytes, as one change: the instructions they touch are disassembled again with them, and the patch is recorded with its note.

    Args:
        address: where the bytes go: an address or a name
        hex: the new bytes in hex, spaces allowed ("90 90", "eb05")
        note: why: what the patch does, as the Patches panel shows it
    """
    p = program()
    at = p.address(address)
    data = bytes.fromhex(hex)
    if not data:
        raise ValueError("a patch has bytes")
    before = p.memory.read(at, len(data))
    if before == data:
        return f"the bytes at {at} are {hex} already"
    p.patch(at, data, note=note or None, source="ai")
    return f"patched {len(data)} byte(s) at {at}: {before.hex()} -> {data.hex()}"


@_builtin(writes=True)
def replace_names(find: str, replace: str, kinds: str = "labels,functions") -> str:
    """Replaces text in many names at once, as search and replace does: every name of those kinds holding `find`.

    Args:
        find: the text to replace, wherever it is in a name
        replace: what replaces it
        kinds: what to rename, by commas: labels, functions, namespaces, classes, parameters, local_variables, datatypes, datatype_fields, enum_values
    """
    p = program()
    names = [k.strip() for k in kinds.split(",") if k.strip()]
    changes = p.search.replace(find, replace, kinds=names)
    if len(changes) == 0:
        return f"no names of those kinds hold {find!r}"
    changes.apply()
    return f"{len(changes)} change(s): {find!r} replaced with {replace!r}"


@_builtin(writes=True)
def rename(target: str, new_name: str) -> str:
    """Renames a function, or the primary label at an address.

    Args:
        target: a function's or a label's name, or its address
        new_name: the new name, a C identifier
    """
    p = program()
    f = p.functions.get(target) or p.functions.at(p.address(target))
    if f is not None:
        f.name = new_name
        return f"renamed the function at {f.address} to {new_name}"
    symbols = p.symbols.at(target)
    if not symbols:
        raise LookupError(f"there's nothing named {target}")
    symbols[0].name = new_name
    return f"renamed {target} to {new_name}"


@_builtin(writes=True)
def rename_variable(function: str, name: str, new_name: str) -> str:
    """Renames one of a function's parameters or local variables, as the decompiler names them.

    Args:
        function: its function's name, or an address in it
        name: the variable's name now
        new_name: the new name, a C identifier
    """
    f = _function(function)
    f.decompile().rename(name, new_name)
    return f"renamed {name} to {new_name} in {f.name}"


@_builtin(writes=True)
def retype_variable(function: str, name: str, type: str) -> str:
    """Changes the type of one of a function's parameters or local variables, as the decompiler names them.

    Args:
        function: its function's name, or an address in it
        name: the variable's name
        type: its new type, as C: "char *", "uint32_t", "struct header *"
    """
    f = _function(function)
    f.decompile().retype(name, type)
    return f"{name} in {f.name} is now {type}"


@_builtin(writes=True)
def set_signature(function: str, signature: str) -> str:
    """Sets a function's prototype, as C.

    Args:
        function: its name, or an address in it
        signature: the prototype: "int parse(char *buf, size_t n)"
    """
    f = _function(function)
    f.signature = signature
    return f"{f.name} is now {f.signature}"


@_builtin(writes=True)
def set_comment(address: str, text: str, kind: str = "eol") -> str:
    """Sets the comment at an address.

    Args:
        address: where
        text: the comment
        kind: eol, pre, post, plate or repeatable
    """
    program().comments.set(address, text, kind)
    return f"set the {kind} comment at {address}"


@_builtin(writes=True)
def create_function(address: str, name: str = "") -> dict:
    """Makes a function at an address.

    Args:
        address: its entry point
        name: its name; the default one if empty
    """
    f = program().functions.create(address, name or None)
    return _brief(f)


@_builtin(writes=True)
def create_struct(name: str, fields: list, length: int = 0) -> dict:
    """Defines a structure: its fields as objects of offset, name, type (as C) and comment.

    Args:
        name: its name
        fields: [{"offset": 0, "name": "len", "type": "uint32_t", "comment": "…"}, …]
        length: its length in bytes, if more than its fields need
    """
    members = []
    for field in sorted(fields, key=lambda f: int(f.get("offset", 0))):
        members.append({"name": field["name"], "type": field["type"], "offset": int(field.get("offset", 0)), "comment": field.get("comment")})
    t = program().types.struct("/" + name, members, length=length or None)
    return {"name": t.name, "path": t.path, "length": t.length}


@_builtin(writes=True)
def apply_type(address: str, type: str) -> str:
    """Defines data of a type at an address.

    Args:
        address: where
        type: the type, as C or by its name
    """
    d = program().data.create(address, type, clear="undefined")
    return f"{d.type} at {d.address}"


@_builtin(writes=True)
def add_bookmark(address: str, comment: str, category: str = "AI") -> str:
    """Sets a note bookmark at an address, for the user to come back to.

    Args:
        address: where
        comment: what to say of it
        category: its category
    """
    program().bookmarks.add(address, comment, "Note", category)
    return f"bookmarked {address}"


@_builtin(writes=True)
def add_tag(function: str, tag: str) -> str:
    """Tags a function: CRYPTO, NETWORK, PARSER …

    Args:
        function: its name, or an address in it
        tag: the tag
    """
    f = _function(function)
    f.add_tag(tag)
    return f"tagged {f.name} {tag}"


# --- Navigation: the window's alone, while the chat's program is in front ------------

def _navigate(action):
    """Asks the window to move the user's view: what it did, or the button it showed for it."""
    import _geryon
    from . import ui
    if not _geryon._has_ui():
        raise RuntimeError("moving the user's view needs Geryon's window")
    answer = ui._APPLICATION._send("navigate", {**action, "program": program().path})
    told = json.loads(answer) if answer else {}
    if "error" in told:
        raise RuntimeError(told["error"])
    if told.get("suggested"):
        return {"suggested": True, "action": action, "said": "shown to the user as a button, which they may follow"}
    return told.get("done", "done")


def _place(text):
    from . import ui
    a = program().address(text)
    where = ui._where(a)
    if where is None:
        raise ValueError(f"{text} isn't an address of the program")
    return where, str(a)


@_builtin(navigates=True)
def goto(address: str) -> Any:
    """Moves the user's listing (and decompiler) to an address, to show them something.

    Args:
        address: an address, or a name
    """
    p = program()
    f = p.functions.get(address)
    where, shown = _place(str(f.address) if f is not None else address)
    return _navigate({"op": "goto", "address": where, "shown": shown})


@_builtin(navigates=True)
def highlight(ranges: list[str]) -> Any:
    """Marks addresses in the user's listing in the AI's own highlight layer, to point them out;
    the user's selection and highlight stay as they are.

    Args:
        ranges: each "START-END", or one address
    """
    out, shown = [], []
    for given in ranges:
        first, _, last = str(given).partition("-")
        start, start_shown = _place(first.strip())
        end, end_shown = _place(last.strip()) if last else (start, start_shown)
        out.append([start, end])
        shown.append(start_shown if start == end else f"{start_shown}-{end_shown}")
    if not out:
        raise ValueError("no ranges were given")
    return _navigate({"op": "highlight", "ranges": out, "shown": ", ".join(shown)})


@_builtin(navigates=True)
def open_view(view: typing.Literal["listing", "decompiler", "pcode", "symbol_tree", "search", "review", "ai_changes", "function_graph", "call_graph",
                                   "program_call_graph", "block_flow_graph", "code_flow_graph", "calls_graph", "data_references_graph"], address: str = "") -> Any:
    """Opens a view of the program for the user: the listing, the decompiler, p-code, the symbol tree, search, the Review panel or the AI changes; or a graph: the function graph, the call graph around a function, the whole program's call graph, or one of the Graph menu's (block flow, code flow, the calls between the program's subroutines, data references).

    Args:
        view: which
        address: where it shows, for the listing, decompiler and p-code; for a graph, the function or place it is of (a Graph menu graph is of the user's selection if there is one, else of the function there)
    """
    action = {"op": "open_view", "view": view}
    if address:
        action["address"], action["shown"] = _place(address)
    return _navigate(action)
