# Supporting new Ghidra releases

Geryon supports Ghidra **12.2** and its patch releases. A Ghidra of any other version isn't used
until Geryon has a compatibility profile for it. This page says what a profile is, how Geryon
treats databases from other releases, and what supporting a new one takes.

## What changes between Ghidra releases

| Surface | Where it lives in Ghidra | Effect on Geryon |
|---|---|---|
| Database schemas and versions | `ProgramDB.DB_VERSION` (33 in 12.2), the version constants of its adapters and managers, table schemas | The reader must interpret them, and the writer must write what the installed Ghidra expects |
| Decompiler wire format | `ElementId` and `AttributeId` in Java, mirrored in C++ `marshal.cc`; command and query names | Geryon must speak the installed `decompile` binary's dialect |
| `.sla` format | `slaformat.cc` `FORMAT_VERSION` (4 in 12.2) | The vendored libsla must read the installed `.sla` files |
| Language versions | `.ldefs` versions, `.lang` and `.trans` files | A program saved with an older version of its language is upgraded before it can be changed |
| Enumerations | `SourceType`, `RefType`, `SymbolType`, comment types, data type class ids … | Stored as integers, so they must map exactly |
| Analyzer and option names | The auto-analysis registry and option keys | Must match for options to carry between the two |
| Behavior | Loaders, analyzers, decompiler output | Shows up as differences in the parity tests |
| Features | New plugins, loaders, analyzers, file systems | New features to port |

## Compatibility profiles

A **profile** is a generated, committed description of one Ghidra release:

```
compat/
  ghidra-12.2/
    profile.json       version, revision, build date, and the database versions
    schemas.json       every table's schema (name, key type, columns, indexes) in a new program
                       and new data type archives
    marshal_ids.json   the decompiler protocol's element, attribute and built-in type ids
    decompiler.json    the decompiler's options, rules, actions and root actions
    enums.json         SourceType, RefType, SymbolType and the other stored enumerations
    languages.json     every language, with its version and compiler specs
    analyzers.json     every analyzer, with its type and priority
    loaders.json       every loader, with its tier
    opinions.json      the languages each loader offers for a file
    data_types.json    the built-in data types, and each compiler spec's data organization
    elf.json           the ELF loader's names, processor extensions and relocations
    listing.json       the listing's fields and display options
    sla.json           the .sla format version
third_party/ghidra-cpp/
  12.2/                that release's decompiler and Sleigh C++ sources, unchanged
  patches/             Geryon's patches to them, applied to a copy in the build tree
```

`tools/ghidra-compat/extract.sh <ghidra-install>` writes one. It runs `java/ExtractProfile.java`
under that install's own headless Ghidra, which reads what it needs by reflection and from
databases it has just made, not from source. Two parts come from elsewhere. The `.sla` format
version is read from the installed `.sla` files. The decompiler's catalog is read from the vendored
C++ sources, since C++ can't be reflected, and its names are checked against the installed
`decompile` binary.

The build turns the profiles into C++ tables (`tools/ghidra-compat/codegen.py`), and the code reads
them through `compat::Profile`. Code written by hand must not name a schema version, an id or an
enumeration's value: `tools/lint/check.py` looks for those.

### One vendored C++ release per build

Every vendored release defines `namespace ghidra`, so two can't be linked into one binary, and
libsla reads only `.sla` files of its own format version. A build uses the newest vendored release,
or the one `GERYON_GHIDRA_CPP_VERSION` names. One build that supports two releases with different
`.sla` formats would need a namespace for each.

## What Geryon does with other releases

- **Installs:** Geryon uses the install that `ghidra.install_dir` or `GHIDRA_INSTALL_DIR` names,
  or else the newest one it finds in `ghidra.search_paths` that it has a profile for. A patch
  release (12.2.1) goes by its release's profile (12.2). An install without a profile isn't used,
  and Geryon says why.
- **Writing:** databases are written with the versions in the chosen install's profile, so that
  Ghidra opens them without an upgrade.
- **Older databases:** a program whose database version is older than the install's opens read-only.
  The first change to it offers an upgrade, which keeps a backup and has headless Ghidra do the
  work. A program saved by a Ghidra older than 12.0 doesn't open until Ghidra 12 has saved it.
- **Older languages:** a program saved with an older version of its language also opens read-only,
  and Geryon does that upgrade itself. If Ghidra has since renamed the language, open the program
  once in Ghidra.
- **Newer databases:** Geryon never writes a database that a newer Ghidra saved. It opens one
  read-only if it can read it.

## Adding a release

1. Install the new release next to the old one, for example in `/opt/ghidra_12.3_PUBLIC`.
2. Vendor its C++ sources with `tools/ghidra-compat/vendor-cpp.sh /opt/ghidra_12.3_PUBLIC`, then
   configure a build. It stops at the first patch that no longer applies, to be rebased by hand.
3. Extract its profile with `tools/ghidra-compat/extract.sh /opt/ghidra_12.3_PUBLIC`.
4. Compare the two profiles: `diff -ru compat/ghidra-12.2 compat/ghidra-12.3`. The build takes care
   of versions, ids and values that changed. A table or column with a new meaning, a changed
   decompiler query, and a new analyzer, option or loader need code.
5. Extract the CodeBrowser's actions with
   `tools/ghidra-compat/action_map.py --ghidra /opt/ghidra_12.3_PUBLIC`, then run
   `action_map_doc.py` and `ghidra_keys.py` from the same folder. If Ghidra's C grammars changed,
   run `javacc.py` too.
6. Make the golden data for the release, which is kept by Ghidra version, and run the parity tests
   ([tools/oracle/README.md](../tools/oracle/README.md)).
7. Name the release in the README.

The `profile_reproducible` test, one of the parity tests, extracts the profile again from the
installed Ghidra and fails if it differs from the committed one.
