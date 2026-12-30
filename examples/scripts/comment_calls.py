"""Say what each call calls.

Puts the callee's signature in a post comment at every call, so a listing reads without a jump to
each function. The whole run is one transaction: one step of undo, and nothing at all if it fails
part way. Calls that already have a post comment are left alone.
"""
import sys

import geryon as gy

p = gy.program or gy.open_project(sys.argv[1]).programs[sys.argv[2]]

written = 0
with p.transaction("Comment calls with signatures"):
    for fn in p.functions:
        for site in fn.call_sites:
            if p.comments.get(site.address, "post") is None:
                p.comments.set(site.address, fn.signature, "post")
                written += 1
print(f"{written} calls commented")

if gy.program is None:
    p.save()
