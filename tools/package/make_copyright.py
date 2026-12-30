#!/usr/bin/env python3
"""Writes the Debian copyright file for Geryon's packages: NOTICE, Geryon's license, then what
each package bundles and under what license, in the machine-readable format, with the texts that
aren't in /usr/share/common-licenses taken from the vendored copies.

    make_copyright.py --source . --out build/package/copyright
"""

import argparse
import pathlib
import re

FORMAT = "https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"

# What the packages carry besides Geryon's own code: the files, who holds them, their license.
BUNDLED = [
    ("third_party/ghidra-cpp/* third_party/ghidra-xml/*", "Ghidra's contributors (National Security Agency)", "Apache-2.0"),
    ("third_party/binexport/*", "Google LLC", "Apache-2.0"),
    ("third_party/qt-ads/*", "2017 Uwe Kindler and contributors", "LGPL-2.1+"),
    ("third_party/nanobind/*", "2022 Wenzel Jakob", "BSD-3-Clause"),
    ("third_party/nanobind/*/ext/robin_map/*", "2017 Thibaut Goetghebuer-Planchon", "MIT"),
    ("resources/icons/lucide/*", "Lucide Icons and Contributors", "ISC"),
    ("resources/fonts/JetBrainsMono/*", "2020 The JetBrains Mono Project Authors", "OFL-1.1"),
]


def indented(text: str) -> str:
    """A license text as a copyright file holds it: each line set in by a space, a blank one a dot."""
    lines = text.strip("\n").splitlines()
    return "\n".join(" " + line.rstrip() if line.strip() else " ." for line in lines)


def mit_text(header: pathlib.Path) -> str:
    """robin-map's MIT license, from the comment it opens its header with."""
    block = header.read_text().split("*/", 1)[0]
    lines = [re.sub(r"^\s*/?\*+ ?", "", line) for line in block.splitlines()]
    return "\n".join(lines).strip()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--source", required=True, help="the geryon source tree")
    ap.add_argument("--out", required=True, help="the copyright file to write")
    args = ap.parse_args()
    src = pathlib.Path(args.source)

    nanobind = next(src.glob("third_party/nanobind/*/LICENSE"))
    robin_map = next(src.glob("third_party/nanobind/*/ext/robin_map/include/tsl/robin_map.h"))
    texts = {
        "Apache-2.0": "On Debian systems, the full text of the Apache License, Version 2.0 is in\n/usr/share/common-licenses/Apache-2.0.",
        "LGPL-2.1+": "This library is free software; you can redistribute it and/or modify it under the terms of\n"
                     "the GNU Lesser General Public License as published by the Free Software Foundation; either\n"
                     "version 2.1 of the License, or (at your option) any later version.\n\n"
                     "On Debian systems, the full text of the GNU Lesser General Public License, Version 2.1 is in\n"
                     "/usr/share/common-licenses/LGPL-2.1.",
        "BSD-3-Clause": nanobind.read_text(),
        "MIT": mit_text(robin_map),
        "ISC": (src / "resources/icons/lucide/LICENSE").read_text(),
        "OFL-1.1": (src / "resources/fonts/JetBrainsMono/OFL.txt").read_text(),
    }

    out = [f"Format: {FORMAT}", "Upstream-Name: Geryon", "Comment:", indented((src / "NOTICE").read_text()), "",
           "Files: *", "Copyright: 2026 Geryon's authors", " Ghidra's contributors (National Security Agency)",
           "License: Apache-2.0", ""]
    for files, holder, license in BUNDLED:
        out += [f"Files: {files}", f"Copyright: {holder}", f"License: {license}", ""]
    for name, text in texts.items():
        out += [f"License: {name}", indented(text), ""]
    pathlib.Path(args.out).write_text("\n".join(out).rstrip("\n") + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
