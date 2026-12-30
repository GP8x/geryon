"""Functions whose names match, as a table.

A script that says what it is: its function is declared with `@gy.script`, and its typed
parameters are a dialog in the application and flags on the command line, after the project
and the program:

    geryon-cli run functions_matching.py fw.gpr /router/httpd --pattern 'str*' --least 32

What it shows goes through `gy.ui`: a table in the Script Output panel, or aligned columns in a
terminal.
"""
import geryon as gy


@gy.script(category="Examples", menu="Tools/Examples/Functions matching")
def functions_matching(p: gy.Program, pattern: str = "*", least: int = 0, thunks: bool = False):
    """Lists the functions whose names match a glob, biggest first."""
    found = [fn for fn in p.functions.where(name=pattern, external=False, thunk=None if thunks else False) if fn.size >= least]
    found.sort(key=lambda fn: (-fn.size, fn.address))
    gy.ui.table(found, columns=["address", "name", "size"], title=f"Functions matching {pattern}: {len(found)}")
