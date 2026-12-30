"""Tag the functions nothing calls.

The roots of the call graph are where a program is entered: its entry points, its callbacks, and
code analysis hasn't found the callers of. This gives each the function tag ROOT and a bookmark,
so they are a filter away in the function list and the bookmarks panel.
"""
import sys

import geryon as gy

p = gy.program or gy.open_project(sys.argv[1]).programs[sys.argv[2]]

roots = [fn for fn in p.functions if not fn.is_external and not fn.is_thunk and not fn.call_sites]
with p.transaction("Tag the call graph's roots"):
    for fn in roots:
        fn.add_tag("ROOT")
        p.bookmarks.add(fn, "nothing calls this", category="roots")
for fn in roots:
    print(f"{fn.address}  {fn.full_name}")
print(f"{len(roots)} roots")

if gy.program is None:
    p.save()
