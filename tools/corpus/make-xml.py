#!/usr/bin/env python3
"""The xml corpus family's samples: corpus programs exported to Ghidra's XML Input Format,
as File > Export > XML writes them with its default options, each imported only and analysed.

    make-xml.py OUT_DIR SAMPLES.json [--ghidra DIR]

SAMPLES.json lists {"id", "path", "hints"} (a corpus entry's id, its file, its import hints). Each
is imported into Ghidra (analyzeHeadless, one run per variant and set of hints) and exported by
tools/oracle/java/OracleExportXml.java to OUT_DIR/<variant>/<variant>__<id, slashes as __>.xml with
its .bytes, the variants being "import" (-noanalysis) and "analysed" (skipped for a sample hinted
noanalysis). What depends on the machine or the moment is made fixed: INFO_SOURCE's USER and
TIMESTAMP, the paths the program was imported from, the Date Created property and the analyzers'
times.
"""

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools" / "oracle"))
from common import ghidra_install  # noqa: E402

ORACLE_JAVA = REPO / "tools" / "oracle" / "java"
USER = "geryon"
TIMESTAMP = "Thu Jan 01 00:00:00 GMT 2026"
DATE_CREATED = "0x19b76daa800"  # 2026-01-01T00:00:00Z, in milliseconds


def flat(sample_id: str) -> str:
    return sample_id.replace("/", "__")


def normalized(text: str, staged: pathlib.Path, sample_id: str) -> str:
    """The export with what isn't the program's own made fixed."""
    text = re.sub(r'(<INFO_SOURCE USER=")[^"]*(")', lambda m: m.group(1) + USER + m.group(2), text, count=1)
    text = re.sub(r'( TIMESTAMP=")[^"]*(")', lambda m: m.group(1) + TIMESTAMP + m.group(2), text, count=1)
    text = re.sub(r'(<PROPERTY NAME="Program Information\.Date Created" TYPE="date" VALUE=")[^"]*(")',
                  lambda m: m.group(1) + DATE_CREATED + m.group(2), text)
    # Each analyzer's time (StoredAnalyzerTimes, saved escaped inside the property's value) as 0.
    text = re.sub(r'(<PROPERTY NAME="Program Information\.Analysis Times\.Times" TYPE="custom" VALUE=")([^"]*)(")',
                  lambda m: m.group(1) + re.sub(r'(TYPE=&amp;quot;long&amp;quot; VALUE=&amp;quot;)\d+(&amp;quot;)', r'\g<1>0\g<2>', m.group(2)) + m.group(3),
                  text)
    # The staged file's path (as itself and inside FSRLs) becomes where the corpus keeps the sample.
    return text.replace(str(staged), "/corpus/" + sample_id)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out")
    ap.add_argument("samples")
    ap.add_argument("--ghidra")
    args = ap.parse_args()
    install = ghidra_install(args.ghidra)
    out = pathlib.Path(args.out)
    samples = json.loads(pathlib.Path(args.samples).read_text())
    groups: dict[tuple, list[dict]] = {}
    for s in samples:
        hints = s.get("hints") or {}
        for variant in ("import", "analysed"):
            if variant == "analysed" and hints.get("noanalysis"):
                continue
            groups.setdefault((variant, hints.get("loader"), hints.get("processor")), []).append(s)
    for (variant, loader, processor), items in sorted(groups.items(), key=lambda g: tuple(map(str, g[0]))):
        with tempfile.TemporaryDirectory(prefix="make-xml-", dir=os.environ.get("XDG_CACHE_HOME")) as tmp:
            work = pathlib.Path(tmp)
            stage, exported = work / "stage", work / "out"
            stage.mkdir()
            names = {}
            for s in items:
                name = f"{variant}__{flat(s['id'])}"
                shutil.copyfile(s["path"], stage / name)
                names[name] = s
            cmd = [str(install / "support" / "analyzeHeadless"), str(work), "export", "-import", *[str(stage / n) for n in names],
                   "-scriptPath", str(ORACLE_JAVA), "-postScript", "OracleExportXml.java", f"out={exported}",
                   "-log", str(work / "ghidra.log")]
            if variant == "import":
                cmd.append("-noanalysis")
            if loader:
                cmd += ["-loader", loader]
            if processor:
                cmd += ["-processor", processor]
            run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            (out / variant).mkdir(parents=True, exist_ok=True)
            for name, s in names.items():
                xml = exported / f"{name}.xml"
                if run.returncode != 0 or not xml.is_file():
                    raise SystemExit(f"Ghidra didn't export {s['id']} ({variant}):\n{run.stdout[-3000:]}")
                (out / variant / xml.name).write_text(normalized(xml.read_text(), stage / name, s["id"]))
                if (exported / f"{name}.bytes").is_file():
                    shutil.copyfile(exported / f"{name}.bytes", out / variant / f"{name}.bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
