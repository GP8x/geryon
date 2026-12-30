"""What the application's Python runtime calls to run code. Not part of the API."""

import ast
import builtins
import codeop
import json
import keyword
import linecache
import os
import re
import sys
import traceback
import types

import _geryon
import geryon
from geryon import _extensions, _scripts, _tools

# Everything here runs scripts: a @gy.script function is called once its file has run.
_scripts._runner = True


class _Stream:
    """sys.stdout or sys.stderr, sent to where the application shows a script's output."""

    encoding = "utf-8"
    errors = "replace"

    def __init__(self, error):
        self._error = error

    def write(self, text):
        if not isinstance(text, str):
            raise TypeError(f"write() argument must be str, not {type(text).__name__}")
        if text:
            _geryon._write(text, self._error)
        return len(text)

    def flush(self):
        pass

    def isatty(self):
        return False

    def writable(self):
        return True

    def readable(self):
        return False


def install_output():
    """Sends sys.stdout and sys.stderr to the application, if it takes them."""
    if _geryon._has_output():
        sys.stdout = _Stream(False)
        sys.stderr = _Stream(True)


def _ended(run):
    """Calls `run`, and says how it ended: (exit code, traceback, canceled)."""
    try:
        try:
            run()
        finally:
            for stream in (sys.stdout, sys.stderr):
                try:
                    stream.flush()
                except Exception:
                    pass
        return (0, "", False)
    except SystemExit as stop:
        code = stop.code
        if code is None:
            return (0, "", False)
        if isinstance(code, int):
            return (code, "", False)
        print(code, file=sys.stderr)
        return (1, "", False)
    except KeyboardInterrupt:
        return (130, "", True)
    except BaseException as error:
        # The frames above the script's own are the runner's: they say nothing of the script.
        tb = error.__traceback__
        while tb is not None and tb.tb_frame.f_globals in (globals(), vars(_scripts)) and tb.tb_next is not None:
            tb = tb.tb_next
        return (1, "".join(traceback.format_exception(type(error), error, tb)), False)


def run_action(action_id, values, _args):
    """Runs an extension's action, as a run of its own: its parameters as a script's,
    `values` a dialog's (JSON) for those it asks for."""

    def run():
        entry = _extensions.points["actions"].get(action_id)
        if entry is None:
            raise geryon.NotFound(f"no extension has an action {action_id}: was it reloaded without it?")
        given = json.loads(values) if values else {}
        _scripts._shown(_scripts.call(entry["function"], given, geryon.program))

    return _ended(run)


def extensions_load(paths):
    """Imports extensions, their paths NUL-separated, in place of those imported before:
    what each declared or why it failed, and everything they declared, as JSON."""
    _extensions.unload()
    report = _extensions.load([p for p in paths.split("\0") if p])
    for entry in report:
        if entry["error"]:
            print(f"Extension {entry['path']} wasn't loaded:\n{entry['error']}", file=sys.stderr, end="")
    return json.dumps({"extensions": report, "points": _extensions.described()})


def run_analyzer(analyzer_id, ranges, _args):
    """Runs an extension's analyzer over addresses of the analysis's program, gy.program here
   : `ranges` is the set, as JSON [[space, first, last], …]."""

    def run():
        entry = _extensions.points["analyzers"].get(analyzer_id)
        if entry is None:
            raise geryon.NotFound(f"no extension has an analyzer {analyzer_id}: was it reloaded without it?")
        program = geryon.program
        addresses = _geryon._address_set(program, [tuple(r) for r in json.loads(ranges)])
        entry["function"](program, addresses)

    return _ended(run)


def extensions_cells(request):
    """An extension's column's cells for rows of the program in front, the table's: the
    request and the cells as JSON."""
    return json.dumps(_extensions.cells(json.loads(request)))


def tools_list(_unused):
    """Every AI tool, as the model is told of them, as JSON."""
    return json.dumps(_tools.described())


def tools_begin(request):
    """Opens a session of tool calls (an agent's run, a chat's turn): {"session", "label", "writes"},
    and {"project", "program"} paths for one of a project, or the program in front."""
    r = json.loads(request)
    _tools.begin(r["session"], r.get("label") or "AI", bool(r.get("writes")), project_path=r.get("project"), program_path=r.get("program"))
    return ""


def tools_call(request):
    """Calls a tool in a session: {"session", "name", "arguments"}; {"result"} or {"error"} as JSON."""
    r = json.loads(request)
    return json.dumps(_tools.call(r["session"], r["name"], r.get("arguments") or {}), default=str)


def tools_end(session):
    """Closes a session: what its writes would do, as a ChangeSet's JSON, or nothing."""
    return _tools.end(session)


def extensions_fire(events):
    """Calls the extensions' hooks on events, given as a JSON list."""
    _extensions.fire(json.loads(events))
    return ""


def graph_events(events):
    """Tells the graphs scripts showed what the user did in them, given as a JSON list (gy.graph.show)."""
    from . import graph
    graph._fire(json.loads(events))
    return ""


_debug_listening = None  # (host, port) once debugpy listens: it does until the process ends


def _debug_begin(request):
    """Debug Script: debugpy listening, this thread traced, and with `wait`, a client
    attached (its breakpoints set) before the script runs. Stop ends the wait."""
    global _debug_listening
    try:
        import debugpy
    except ImportError:
        raise SystemExit(
            "debugpy isn't installed for scripts: Install Python Package… with debugpy puts it in their environment "
            "(scripting.environment), or install it in scripting.venv's"
        ) from None
    where = (str(request.get("host") or "127.0.0.1"), int(request.get("port") or 5678))
    if _debug_listening is None:
        # Its adapter is started with sys.executable: Geryon's own Python, unless that's Geryon.
        configure = getattr(debugpy, "configure", None)
        if configure is not None and not os.path.basename(sys.executable or "").startswith("python"):
            import shutil

            found = shutil.which(f"python{sys.version_info.major}.{sys.version_info.minor}") or shutil.which("python3")
            if found:
                configure(python=found)
        try:
            debugpy.listen(where)
        except Exception as error:
            raise SystemExit(f"debugpy can't listen on {where[0]}:{where[1]}: {error} (scripting.debug.host and scripting.debug.port)") from None
        _debug_listening = where
    elif _debug_listening != where:
        print(
            f"debugpy listens on {_debug_listening[0]}:{_debug_listening[1]} from the first Debug Script; "
            f"{where[0]}:{where[1]} is taken up when Geryon starts again",
            file=sys.stderr,
        )
    # The console's thread isn't one threading started: debugpy is told of it.
    debugpy.debug_this_thread()
    debugpy.trace_this_thread(True)
    if request.get("wait", True) and not debugpy.is_client_connected():
        import threading

        name = request.get("name") or "Attach to Geryon"
        print(f"Waiting for a debugger on {_debug_listening[0]}:{_debug_listening[1]} (VS Code: Run and Debug, {name})…", flush=True)
        # Waited for on a thread of its own, so that Stop (gy.Canceled, raised here) ends it.
        attached = threading.Event()

        def wait():
            try:
                debugpy.wait_for_client()
            finally:
                attached.set()

        threading.Thread(target=wait, name="geryon-debug-wait", daemon=True).start()
        try:
            while not attached.wait(0.1):
                pass
        except BaseException:
            cancel = getattr(debugpy.wait_for_client, "cancel", None)
            if cancel is not None:
                cancel()
            raise
        print("Debugger attached.", flush=True)


def _debug_end():
    """The thread is no longer traced once the run ends: other runs aren't slowed."""
    debugpy = sys.modules.get("debugpy")
    if debugpy is not None and _debug_listening is not None:
        try:
            debugpy.trace_this_thread(False)
        except Exception:
            pass


def _run(code_of, filename, argv, directory, values=None, debug=None):
    """Runs code as `__main__` in a module of its own. Gives (exit code, traceback, canceled).
    With `debug`, under debugpy."""
    module = types.ModuleType("__main__")
    module.__file__ = filename
    module.gy = geryon
    module.geryon = geryon

    saved_main = sys.modules.get("__main__")
    saved_argv = sys.argv
    sys.modules["__main__"] = module
    sys.argv = argv
    if directory is not None:
        sys.path.insert(0, directory)

    def run():
        code = code_of()
        if debug is not None:
            _debug_begin(debug)
        exec(code, module.__dict__)
        # A @gy.script function is the script's own: called with its parameters.
        _scripts.run_declared(module.__dict__, argv[1:], prog=os.path.basename(filename), values=values)

    try:
        return _ended(run)
    finally:
        if debug is not None:
            _debug_end()
        if directory is not None:
            try:
                sys.path.remove(directory)
            except ValueError:
                pass
        sys.argv = saved_argv
        if saved_main is not None:
            sys.modules["__main__"] = saved_main
        else:
            sys.modules.pop("__main__", None)


def run_file(path, values, args):
    """Runs a script file; `values` is a @gy.script function's parameters by name as JSON (a
    dialog's), or empty for its command line."""

    def code_of():
        with open(path, "rb") as f:
            return compile(f.read(), path, "exec", dont_inherit=True)

    given = json.loads(values) if values else None
    return _run(code_of, path, [path, *args], os.path.dirname(os.path.abspath(path)), given)


def debug_file(path, request, args):
    """run_file under debugpy: `request` is {"debug": {host, port, wait, name}, "values":
    a @gy.script function's parameters or null}, as JSON."""
    given = json.loads(request)

    def code_of():
        with open(path, "rb") as f:
            return compile(f.read(), path, "exec", dont_inherit=True)

    return _run(code_of, path, [path, *args], os.path.dirname(os.path.abspath(path)), given.get("values"), given.get("debug") or {})


def use_environment(path):
    """Makes a virtual environment's packages importable, ahead of the system's: its
    site-packages, if it is of this Python's version. Gives why not, or "" once they are."""
    import importlib
    import site

    try:
        with open(os.path.join(path, "pyvenv.cfg"), encoding="utf-8") as f:
            values = {k.strip(): v.strip() for k, _, v in (line.partition("=") for line in f) if v}
    except OSError:
        return f"{path} isn't a virtual environment: it has no pyvenv.cfg"
    version = values.get("version_info") or values.get("version") or ""
    ours = f"{sys.version_info.major}.{sys.version_info.minor}"
    if ".".join(version.split(".")[:2]) != ours:
        return f"{path} is Python {version or '(it says no version)'}, and Geryon's is {ours}: its packages aren't used"
    packages = os.path.join(path, "lib", f"python{ours}", "site-packages")
    if not os.path.isdir(packages):
        return f"{path} has no {os.path.relpath(packages, path)}"
    if packages not in sys.path:
        before = list(sys.path)
        site.addsitedir(packages)
        added = [p for p in sys.path if p not in before]
        # Its packages before the system's: what the user installed is what they meant.
        sys.path[:] = added + [p for p in sys.path if p not in added]
    importlib.invalidate_caches()
    return ""


def describe(path):
    """What a script file says of itself, read without running it, as JSON."""
    return json.dumps(_scripts.describe(path))


def run_source(source, name, args):
    def code_of():
        return compile(source, name, "exec", dont_inherit=True)

    return _run(code_of, name, [name, *args], None)


class Console:
    """The interactive console's session: what it defines stays from one input to the next."""

    def __init__(self):
        self.namespace = {"__name__": "__console__", "__doc__": None, "gy": geryon, "geryon": geryon}
        self._compile = codeop.CommandCompiler()
        self._inputs = 0

    def push(self, source):
        """Runs `source` if it is whole, as Python's own prompt would. Gives (incomplete, canceled)."""
        filename = f"<console:{self._inputs + 1}>"
        code = tree = None
        try:
            # One statement, as typed: a block is whole once a blank line ends it.
            code = self._compile(source, filename, "single")
            if code is None:
                return (True, False)
        except SyntaxError:
            # Not one statement as the prompt reads them: several at once, as pasted, if it parses.
            try:
                tree = ast.parse(source, filename, "exec")
            except SyntaxError as error:
                _geryon._console_accepted()
                self._report(error)
                return (False, False)
        except (OverflowError, ValueError) as error:
            _geryon._console_accepted()
            self._report(error)
            return (False, False)
        self._inputs += 1
        linecache.cache[filename] = (len(source), None, source.splitlines(True), filename)
        _geryon._console_accepted()  # it's whole: whatever it prints comes after this
        try:
            if code is not None:
                exec(code, self.namespace)
            else:
                # All of them run, and the last one's value shows.
                last = None
                if tree.body and isinstance(tree.body[-1], ast.Expr):
                    last = ast.Interactive(body=[tree.body.pop()])
                exec(compile(tree, filename, "exec"), self.namespace)
                if last is not None:
                    exec(compile(last, filename, "single"), self.namespace)
        except SystemExit as leaving:
            # What a script says as it gives up is said here too; nothing leaves.
            if leaving.code is None or isinstance(leaving.code, int):
                print("The console stays open: close the window to leave Geryon.", file=sys.stderr)
            else:
                print(leaving.code, file=sys.stderr)
        except KeyboardInterrupt:
            print("KeyboardInterrupt", file=sys.stderr)
            return (False, True)
        except BaseException as error:
            self._report(error)
        finally:
            for stream in (sys.stdout, sys.stderr):
                try:
                    stream.flush()
                except Exception:
                    pass
        return (False, False)

    def _report(self, error):
        """An exception as Python's prompt shows one: its traceback, without this module's frames."""
        tb = error.__traceback__
        while tb is not None and tb.tb_frame.f_globals is globals():
            tb = tb.tb_next
        sys.stderr.write("".join(traceback.format_exception(type(error), error, tb)))

    def complete(self, text):
        """What could finish the name or attribute at the end of `text`.

        Gives (how many characters at the end of `text` a candidate replaces, the candidates).
        """
        fragment = re.search(r"[A-Za-z_][\w.]*\.?$|\.$", text)
        if fragment is None:
            return (0, [])
        path = fragment.group(0)
        head, dot, last = path.rpartition(".")
        try:
            import jedi  # the live objects, with what jedi knows of them

            names = [c.name for c in jedi.Interpreter(text, [self.namespace]).complete()]
        except Exception:
            if dot:
                try:
                    target = eval(head, self.namespace)
                except Exception:
                    return (len(last), [])
                names = dir(target)
            else:
                names = list(self.namespace) + keyword.kwlist + dir(builtins)
        wanted = sorted({n for n in names if n.startswith(last) and (last.startswith("_") or not n.startswith("_"))})
        return (len(last), wanted)


_console = None


def console():
    global _console
    if _console is None:
        _console = Console()
    return _console


def console_push(source, _unused, _args):
    incomplete, canceled = console().push(source)
    return (1 if incomplete else 0, "", canceled)


def console_complete(text):
    return console().complete(text)


def console_reset():
    global _console
    _console = None


def editor_complete(source, line, column, path):
    """What could finish the name at line:column (1-based, 0-based) of a script being edited.

    jedi over the whole buffer where it's installed, with the stubs on its path as the editors'
    pyrightconfig.json has them; otherwise the console's names, from the line up to the cursor.
    Gives (how many characters before the cursor a candidate replaces, the candidates).
    """
    lines = source.split("\n")
    upto = lines[line - 1][:column] if 0 < line <= len(lines) else ""
    fragment = re.search(r"[A-Za-z_]\w*$", upto)
    replaces = len(fragment.group(0)) if fragment else 0
    try:
        import jedi

        project = None
        stubs = os.environ.get("GERYON_STUBS_DIR")
        if stubs:
            project = jedi.Project(os.path.dirname(path) or ".", added_sys_path=[stubs])
        found = jedi.Script(source, path=path or None, project=project).complete(line, column)
        names = [c.name for c in found]
        return (replaces, sorted(set(names), key=names.index))
    except Exception:
        return console().complete(upto)


def editor_check(source, path):
    """A syntax error in a script being edited: (line, column, message), or None."""
    try:
        ast.parse(source, path or "<script>")
    except SyntaxError as error:
        return (error.lineno or 1, error.offset or 0, error.msg)
    except (ValueError, MemoryError) as error:
        return (1, 0, str(error))
    return None
