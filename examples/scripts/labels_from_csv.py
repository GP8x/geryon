"""Labels from a CSV file.

Reads `address,name` or `address,name,namespace` lines and makes each a label, the namespaces made
as they are needed. An address is anything the API takes for one: `0x401000`, `ram:00401000`,
`main+0x20`. A line the program refuses (a name with a space in it, say) stops the run, and the
transaction takes back what the lines before it did: the file goes in whole or not at all.
Without the file's path it asks for one.
"""
import csv
import sys

import geryon as gy

p = gy.program or gy.open_project(sys.argv[1]).programs[sys.argv[2]]
path = sys.argv[3] if len(sys.argv) > 3 else gy.ui.ask("Which CSV file of labels?", default="labels.csv", name="csv")

made = 0
with open(path, newline="") as f, p.transaction(f"Labels from {path}"):
    for row in csv.reader(f):
        if not row or row[0].startswith("#"):
            continue
        address, name, *rest = [cell.strip() for cell in row]
        namespace = p.namespaces.create(rest[0]) if rest and rest[0] else None
        p.symbols.create(address, name, namespace)
        made += 1
print(f"{made} labels made")

if gy.program is None:
    p.save()
