# Project oracle

`geryon-cli project ls --dump` and `java/GeryonProjectDump.java` (Ghidra's own
`LocalFileSystem` and `DefaultProjectData`, opened as a read-only view) write the same JSON
lines for a project. `parity.py` requires them to be byte-identical for every corpus
project and every fixture project.

```bash
python3 -I tools/oracle/project/make-fixtures.py      # once per Ghidra release
```

```bash
python3 -I tools/oracle/project/parity.py             # every project (seconds)
```

```bash
python3 -I tools/oracle/project/check-lock.py         # Geryon sees a live Ghidra's lock
```

The last two also run as the `project_parity` and `project_lock` ctests (label `oracle`).

## Fixtures

`make-fixtures.py` writes `<corpus>/fixtures/ghidra-<version>-<rev8>/`. Headless Ghidra
imports a corpus program, then `java/MakeFixtureProject.java` adds what corpus projects
lack:

- Latin-1 and symbol-heavy names, empty and nested folders
- renamed, moved, copied and deleted files, and a read-only file
- file and folder links: relative, absolute, and external `ghidra://` URLs
- a data type archive and program user data

`java/ArchiveFixture.java` archives the project with Ghidra's own `ArchiveTask`. The
script then derives variants from copies:

| Project | What it exercises |
|---|---|
| `fixture.gpr` | the project as Ghidra wrote it (IndexedV1) |
| `v0/fixture.gpr` | an IndexedV0 index, without file ids |
| `journal/fixture.gpr` | an older index plus a `~journal.dat` covering every journal command |
| `mangled/fixture.gpr` | the pre-index layout: one directory per folder, mangled names |
| `damaged/fixture.gpr` | an unparsable property file and a hidden `.ghidra.` item |
| `fixture.gar` | Geryon restores it; Ghidra lists the restored copy, which must equal Geryon's in-place listing of the archive |

A missing property file is not among the fixtures, because Ghidra's read-only view fails
on one (it tries to remove the item). `tests/project_test.cc` covers that case: Geryon
skips the item, as Ghidra shows the project after it has cleaned up.

## Format

One JSON object per line, in this order:

1. one `project` line;
2. for each of `idata`, `versioned` and `user` that exists: an `fs` line, then per folder
   (depth first, sorted by code point) an `fsfolder` line and its `item` lines;
3. the project view: per folder (depth first, sorted) a `folder` line and its `file` lines.

| `t` | Fields |
|---|---|
| `project` | `name` |
| `fs` | `fs`, `kind` (Ghidra's class: `IndexedV1LocalFileSystem`, `IndexedLocalFileSystem`, `MangledLocalFileSystem`) |
| `fsfolder` | `fs`, `path` |
| `item` | `fs`, `path`, `kind` (`database`, `datafile`, `link`, `unknown`), `file_id` (or null), `content_type`, `content_type_version`, `read_only`, `version`, `checkout_id`, `checkout_version`, `local_checkout_version`, `length`, and `text` for links |
| `folder` | `path` |
| `file` | `path`, `content_type`, `file_id`, `read_only`, `versioned`, `version`, `latest_version`, `checked_out`, `length`, and `link` (`path`, `folder`, `external`) for links |
| `error` | `fs` or none, `message` |

Strings escape only `"`, `\` and control characters, on both sides.

## The versioned fixture

`make-version-fixture.py` writes `<corpus>/fixtures/ghidra-<version>-<rev8>/versioned/`: a copy of a
small corpus project in which Ghidra adds a copy of a program to the project's own version control
and checks in two changes (`../java/OracleVersions.java`), then saves its own read of each version
as a private program beside it (`../java/OracleVersionCopy.java`). `db_ghidra_test` reads each
version through Geryon's version reader and requires the records of Ghidra's copy.

```bash
python3 -I tools/oracle/project/make-version-fixture.py
```

