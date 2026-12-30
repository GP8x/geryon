"""``python -m geryon script.py [ARGS]``: runs a script as ``geryon-cli run`` does, under
one's own Python with the geryon wheel installed. A plain script runs whole; a ``@gy.script``
one then has its function called, the project and the program first and the rest as flags."""

import os
import runpy
import sys

from . import _scripts

_USAGE = "usage: python -m geryon SCRIPT [ARGS...]\n\nRuns a script with the geryon package, as geryon-cli run does."


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(_USAGE, file=sys.stderr if not argv else sys.stdout)
        return 2 if not argv else 0
    path = argv[0]
    if not os.path.isfile(path):
        print(f"python -m geryon: no script {path}", file=sys.stderr)
        return 2
    sys.argv = [path, *argv[1:]]
    sys.path.insert(0, os.path.dirname(os.path.abspath(path)))
    _scripts._runner = True
    namespace = runpy.run_path(path, run_name="__main__")
    _scripts.run_declared(namespace, sys.argv[1:], prog=os.path.basename(path))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
