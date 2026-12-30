#!/usr/bin/env python3
"""Copies a file installed on this machine into the corpus, or a member out of a zip or jar
there, if it's still the bytes pinned.

    pin.py SOURCE OUT SHA256 [--member NAME]

A source that's changed fails the job rather than quietly giving the corpus other bytes; one that's
gone is build.py's to skip. Nothing is downloaded.
"""

import argparse
import hashlib
import pathlib
import sys
import zipfile


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("source")
    ap.add_argument("out")
    ap.add_argument("sha256")
    ap.add_argument("--member")
    args = ap.parse_args()
    if args.member:
        with zipfile.ZipFile(args.source) as z:
            data = z.read(args.member)
    else:
        data = pathlib.Path(args.source).read_bytes()
    got = hashlib.sha256(data).hexdigest()
    if got != args.sha256:
        where = f"{args.source}!{args.member}" if args.member else args.source
        print(f"{where}: sha256 {got}, pinned {args.sha256}", file=sys.stderr)
        return 1
    pathlib.Path(args.out).write_bytes(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
