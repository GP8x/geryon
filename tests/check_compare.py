#!/usr/bin/env python3
"""compare.py's layout comparer catches what it should: changed, missing, extra and reordered
records, extra fields, a dump cut short and error records. Its result is the evidence for
listing parity, so it is checked itself. Usage: check_compare.py <tools/oracle>. Run with
`python3 -I`; only the standard library is used.
"""

import gzip, json, pathlib, sys, tempfile
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import compare

def rec(a, *fields):
    return json.dumps({"t": "layout", "a": a, "f": [list(f) for f in fields]})

A = ("Address", 0, 20, 100, "1000")
B = ("Bytes", 0, 120, 80, "90")
X = ("Mnemonic", 0, 230, 70, "NOP")
Y = ("Mnemonic", 0, 230, 70, "RET")
golden = [rec("ram:1000", A, B, X), rec("ram:1001", A, X), rec("ram:1002", A, Y)]

def run(mine_lines):
    with tempfile.TemporaryDirectory() as d:
        g = pathlib.Path(d, "g.jsonl.gz")
        with gzip.open(g, "wt", encoding="utf-8") as f:
            f.write("\n".join(golden) + "\n")
        m = pathlib.Path(d, "m.jsonl")
        m.write_text("\n".join(mine_lines) + "\n")
        return compare.compare_layouts(m, g, 5)

def check(name, cond):
    print(("ok  " if cond else "FAIL"), name)
    if not cond:
        global bad
        bad = True

bad = False
k, cut, errs = run(golden)
check("identical: equal", k["equal"] and k["missing"] == 0 and k["extra"] == 0 and not cut and not errs)
check("identical: fields all equal", all(s["golden"] == s["equal"] for s in k["fields"].values()))

k, _, _ = run([golden[0], rec("ram:1001", A, Y), golden[2]])
check("changed text: not equal", not k["equal"] and k["missing"] == 1 and k["extra"] == 1)
check("changed text: names the field", k["fields"]["Mnemonic"]["equal"] == 2 and k["fields"]["Mnemonic"]["golden"] == 3)
check("changed text: example", k["example_missing"] is not None and k["example_extra"] is not None)

k, _, _ = run([golden[0], golden[2]])
check("missing record", not k["equal"] and k["missing"] == 1 and k["extra"] == 0)

k, _, _ = run(golden + [rec("ram:1003", A, X)])
check("extra record", not k["equal"] and k["missing"] == 0 and k["extra"] == 1)

k, _, _ = run([golden[1], golden[0], golden[2]])
check("order only: flagged, not equal", not k["equal"] and k["order_only"] and k["missing"] == 0 and k["extra"] == 0)

k, _, _ = run([rec("ram:1000", A, B, X, ("EOL Comment", 0, 650, 240, "x")), golden[1], golden[2]])
check("extra field", not k["equal"] and k["fields"]["EOL Comment"]["extra"] == 1)

k, cut, _ = run([golden[0], '{"t":"layout","a":"ram:10'])
check("cut short: detected", cut and not k["equal"])

k, _, errs = run(['{"t":"error","message":"boom"}'] + golden)
check("error record: reported, layouts equal", len(errs) == 1 and k["equal"])
sys.exit(1 if bad else 0)
