#!/usr/bin/env python3
"""Installs the `geryon` wheel into a venv made for the test, with the venv's own pip and no
network, and runs a script with it, as a user would.

    wheel_test.py --wheel build/dev/wheel/geryon-0.0.1-cp312-abi3-linux_aarch64.whl --scripts examples/scripts

With --scripts it then runs one of the cookbook's recipes there as `python recipe.py ...`; with
--cli and --binary too, every recipe, on a project geryon-cli makes of the binary.
A @gy.script script runs as `python -m geryon script.py ...`.
"""
import argparse
import os
import subprocess
import sys
import tempfile
import venv

SCRIPT = r'''
import os, sys
import geryon as gy

assert gy.program is None and gy.here is None, "no application is around"
assert isinstance(gy.api_version, str) and gy.api_version.count(".") == 2
package = os.path.dirname(gy.__file__)
assert os.path.exists(os.path.join(package, "__init__.pyi")) and os.path.exists(os.path.join(package, "py.typed")), "the stubs come with it"
assert not os.path.exists(os.path.join(package, "_host.py")), "what is the application's own stays there"
import ast
with open(os.path.join(package, "__init__.pyi"), encoding="utf-8") as f:
    stub = ast.parse(f.read())
methods = {c.name: {m.name for m in c.body if isinstance(m, ast.FunctionDef)} for c in stub.body if isinstance(c, ast.ClassDef)}
assert {"get", "show"} <= methods["Settings"], "a class written in Python keeps its methods in the stub"

code = os.path.join(sys.argv[1], "tiny.bin")
with open(code, "wb") as f:
    f.write(bytes([0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3]))          # MOV EAX,0x2a / RET
try:
    p = gy.load(code, language="x86:LE:64:default", base=0x1000)
except gy.Error as e:
    if "Ghidra" in str(e):                                          # no install on this machine
        print("SKIPPED the engine:", e)
        raise SystemExit(0)
    raise
with p:
    p.disassemble(0x1000)
    answer = p.functions.create(0x1000, "answer")
    answer.return_type = "int"
    assert [str(i) for i in p.instructions] == ["MOV EAX,0x2a", "RET"] and answer.signature == "int answer(void)"
    assert "return 0x2a;" in answer.decompile().c
    assert p.analyze() and p.undo() and p.redo()
assert p.closed
print("OK", gy.__version__, gy.api_version)
'''


DECLARED = r'''
import geryon as gy

@gy.script
def hello(who: str, times: int = 1, loud: bool = False):
    """Says hello."""
    said = ("hello " + who) * times
    gy.ui.table([(who, times)], columns=["who", "times"])
    return said.upper() if loud else said
'''


def declared(python: str, scratch: str) -> bool:
    """A decorated script under one's own Python: by python -m geryon, and what plain python says."""
    path = os.path.join(scratch, "hello.py")
    with open(path, "w") as f:
        f.write(DECLARED)
    ran = subprocess.run([python, "-m", "geryon", path, "--who", "you", "--times", "2", "--loud"], capture_output=True, text=True)
    print(ran.stdout + ran.stderr, end="")
    if ran.returncode != 0 or ran.stdout != "who  times\n---  -----\nyou      2\nHELLO YOUHELLO YOU\n":
        return False
    usage = subprocess.run([python, "-m", "geryon", path], capture_output=True, text=True)
    if usage.returncode != 2 or "the following arguments are required: --who" not in usage.stderr:
        print(usage.stdout + usage.stderr, end="")
        return False
    plain = subprocess.run([python, path, "--who", "you"], capture_output=True, text=True)
    if plain.returncode != 0 or plain.stdout != "" or "runs under `python -m geryon hello.py" not in plain.stderr:
        print(plain.stdout + plain.stderr, end="")
        return False
    return True


# What each recipe is given after the project and the program, on a project of an x86-64 Linux
# program with a main; the rest are run apart.
GALLERY = {
    "functions_by_size.py": [], "who_calls.py": ["main"], "strings_and_users.py": [], "comment_calls.py": [], "export_json.py": [],
    "search_decompiled.py": [], "tag_roots.py": [], "constant_returns.py": [], "find_bytes.py": [], "control_flow_dot.py": ["main"],
    "rename_by_pattern.py": [], "labels_from_csv.py": ["{csv}"], "define_struct.py": ["_IO_stdin_used"], "nop_out.py": ["main"],
}


def gallery(python: str, cli: str, binary: str, scripts: str, scratch: str) -> bool:
    """Every recipe of the cookbook under one's own Python, on a project made for it."""
    project = os.path.join(scratch, "gallery", "gallery.gpr")
    os.makedirs(os.path.dirname(project))
    for command in ([cli, "project", "create", os.path.dirname(project), "gallery"], [cli, "import", project, binary, "--name", "hello"],
                    [cli, "analyze", project, "/hello", "--save"]):
        made = subprocess.run(command, capture_output=True, text=True)
        if made.returncode != 0:
            print(" ".join(command) + "\n" + made.stdout + made.stderr, end="")
            return False
    labels = os.path.join(scratch, "labels.csv")
    with open(labels, "w") as f:
        f.write("# address, name\nmain+4,gallery_label\n")
    there = {name for name in os.listdir(scripts) if name.endswith(".py")}
    if there != set(GALLERY) | {"functions_matching.py", "quick_look.py"}:
        print("the gallery has recipes this doesn't run:", sorted(there - set(GALLERY)))
        return False
    runs = [[python, os.path.join(scripts, recipe), project, "/hello", *[labels if a == "{csv}" else a for a in extra]] for recipe, extra in GALLERY.items()]
    runs.append([python, "-m", "geryon", os.path.join(scripts, "functions_matching.py"), project, "/hello", "--pattern", "*"])
    runs.append([python, os.path.join(scripts, "quick_look.py"), binary])
    for command in runs:
        ran = subprocess.run(command, capture_output=True, text=True)
        if ran.returncode != 0:
            print(" ".join(command) + "\n" + ran.stdout + ran.stderr, end="")
            return False
    print(f"OK the gallery: {len(runs)} recipes")
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--wheel", required=True)
    ap.add_argument("--scripts", help="the cookbook's recipes: examples/scripts")
    ap.add_argument("--cli", help="geryon-cli, to make the project every recipe runs on")
    ap.add_argument("--binary", help="what that project holds: an x86-64 Linux program with a main")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="geryon-wheel-test-") as scratch:
        env = os.path.join(scratch, "venv")
        venv.EnvBuilder(with_pip=True, symlinks=True).create(env)
        python = os.path.join(env, "bin", "python")
        installed = subprocess.run(
            [python, "-m", "pip", "install", "--no-index", "--no-deps", "--disable-pip-version-check", "--quiet", args.wheel],
            capture_output=True, text=True)
        if installed.returncode != 0:
            print(installed.stdout + installed.stderr)
            return 1
        ran = subprocess.run([python, "-c", SCRIPT, scratch], capture_output=True, text=True)
        print(ran.stdout + ran.stderr, end="")
        if ran.returncode != 0 or not ("OK " in ran.stdout or "SKIPPED" in ran.stdout):
            return 1
        if not declared(python, scratch):
            return 1
        if args.scripts and "OK " in ran.stdout:
            # A recipe is a plain script: the file the first run left, looked at with no project.
            recipe = [python, os.path.join(args.scripts, "quick_look.py"), os.path.join(scratch, "tiny.bin"), "language=x86:LE:64:default", "base=0x1000"]
            looked = subprocess.run(recipe, capture_output=True, text=True)
            print(looked.stdout + looked.stderr, end="")
            if looked.returncode != 0 or looked.stderr or not looked.stdout.startswith("tiny.bin: x86:LE:64:default, ") or "  00001000 " not in looked.stdout:
                return 1
            if args.cli and args.binary and os.path.exists(args.binary) and not gallery(python, args.cli, args.binary, args.scripts, scratch):
                return 1
        return 0


if __name__ == "__main__":
    sys.exit(main())
