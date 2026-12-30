# Test oracle

Headless Ghidra produces the **golden data** that Geryon is measured against. Geryon's own
`geryon-cli dump` must emit exactly these records for the same program.

```bash
python3 -I tools/corpus/build.py          # build the corpus into ~/geryon-corpus
```

```bash
python3 -I tools/oracle/make-golden.py    # analyze what is new or changed
```

```bash
python3 -I tools/oracle/make-golden.py --reopen    # add missing reopen snapshots only
```

```bash
python3 -I tools/oracle/make-golden.py --report
```

## Layout

```
~/geryon-corpus/                        ($GERYON_CORPUS_DIR; no '.'-prefixed elements)
  manifest.json                         every built binary: id, path, sha256, format, tools …
  bin/<group>/<target>/<variant>/<name>
  golden/ghidra-<ver>-<rev8>/
    index.json                          sha256 -> status, project, program path, oracle hash
    <sha256>/import.jsonl.gz            after loading, before analysis (loader parity)
    <sha256>/analyzed.jsonl.gz          after default auto-analysis, in the same session
    <sha256>/reopen.jsonl.gz            the saved program reopened read-only
    <sha256>/pcode.jsonl.gz             each instruction's raw p-code, from the reopen pass
    <sha256>/listing.jsonl.gz           the CodeBrowser listing, every default field, from the reopen pass
    <sha256>/decomp.jsonl.gz            every function, decompiled
    <sha256>/*.meta.json                counts and timings (never compared)
    logs/                               headless logs per batch
  projects/ghidra-<ver>-<rev8>/*.gpr    the Ghidra projects (DB test inputs)
  packed/ghidra-<ver>-<rev8>/*.gzf      programs packed by db/make-gzf.py (packed-DB inputs)
  fixtures/ghidra-<ver>-<rev8>/         fixture projects and a .gar from project/make-fixtures.py
  work/                                 scratch space for the oracle runners
```

The type oracle, `types/parity.py`, compares `geryon-cli types dump` with
`java/OracleTypes.java` over data type archives (by default every `.gdt` in the Ghidra install):
the archive's architecture and data organization, every category, and every type with its
packing, members, bit-fields, enum values, typedef settings and function definition.
`types/parity.py --new` checks the archive writer: empty archives made by Ghidra and by
`geryon-cli types new`, file archives and project archives (in a project of each's own), equal
record for record and as Ghidra reads Geryon's.
`types/edit-check.py` applies the same random ChangeSet of type ops to two copies of a new
archive, one through `geryon-cli types apply`, one through Ghidra's own API, and compares the
dumps. After an op Ghidra refuses, the oracle saves the archive and opens it again: a failed
`replaceDataType` leaves the replaced type's DB object marked as being deleted, and it then
ignores replacements of its members for the rest of the session (where Ghidra's objects go
stale, Geryon does what a reopen does). An edit Ghidra would leave
inconsistent, insertBitFieldAt on a packed structure, is refused by both. The Data Types
panel's paste and drop are ops too: `type_move` with a conflict handler
(Category.moveDataType), `type_copy` (DataTypeTreeCopyMoveTask.copyDataType, within the archive or
from Ghidra's own generic_clib_64.gdt) and `category_copy` (Category.copyCategory, whose lists are
taken by name on both sides, as Java's maps give no order of their own). Set and Clear
Architecture are `archive_architecture` (StandAloneDataTypeManager.setProgramArchitecture,
TRANSLATE or CLEAR, and clearProgramArchitecture) among a few x86, AArch64 and ARM architectures.

`types/capture-check.py` checks Capture Function Data Types: corpus programs (each
project copied first) captured into new archives by `geryon-cli types apply --from-program` with a
`function_capture` item and by Ghidra's CaptureFunctionDataTypesCmd (OracleTypes' `capture=`),
then both dumped and compared. `--projects` takes project name globs, `--only` a program glob
and `--per-project` how many of each. Ghidra won't open a project under a path with a part that
starts with a dot, so give `--work` a plain folder. The program edit check (`edit-check.py`)
has Apply Function Data Types too: `apply_function_types` from a shipped archive's category,
which OracleEdit runs as ApplyFunctionDataTypesCmd.

`types/parse-check.py` is the C parser's oracle: header files parsed as the Parse
C Source dialog's "Parse to File" parses them, by Ghidra (`OracleTypes.java parse=`) and by
`geryon-cli types parse`, each with an empty working directory as Java's user.dir. It compares the
preprocessor's output (`<archive>_CParser.out`) byte for byte and its messages, the outcome
(succeeded, the C parser's messages, what it threw, the type count) and the archives as type dumps
(`--preprocess-only` for the first two alone). Jobs come from parser profiles (`--prf`, their paths
moved with `--map FROM=TO`) or from case files (`types/parse-cases/cases.jsonl` for the
preprocessor, `c-cases.jsonl` for the C parser). `--extended types/parse-extended.jsonl` adds
the extended jobs: each profile Ghidra stops early on with the headers it was written against,
again as `<name>+ext` with the smallest change that lets it finish (options added, each change's
reason in the file); `--extended-only` runs those alone. A profile naming
a language without a compiler spec, which `createFileArchive` refuses, is parsed without an
architecture on both sides.

`types/layout-check.py` is the standards mode's layout oracle, with no Ghidra in it: an
archive's structures and unions (from its type dump) measured by a compiler on the host for the
archive's target or the `--target`s given (x86-64 and i686 GCC, clang as MSVC, mingw-w64's GCC
with `-mms-bitfields`). Each type C can name by its tag or a typedef goes into a probe that
includes the parsed headers and holds `sizeof`, `_Alignof`, `offsetof` and each member's `sizeof`
as constants, and an instance a bit-field with that bit-field set to all ones; the probe is
compiled, never run, and the object file's sections read back and compared with each type's
length and alignment and each component's offset, length and bits. Members of anonymous
structures and unions are reached through them as C reaches them; a member name a header has as
a macro (glibc's `sa_handler`, `si_pid`) is undefined in the probe. The hand-written cases are
`types/layout-cases/layout.h`; the headers of the host's x86-64 cross sysroot (glibc's and
Linux's) make a larger set that compiles cleanly.

`types/pp-compare.py` checks the standards mode's preprocessor against the compiler its
predefined macro set came from (`--predefined`: GCC for Linux and mingw-w64, clang as MSVC with
its own macros undefined, clang for macOS): the same files, include paths and options
preprocessed by `geryon-cli types parse --mode standard --preprocess-only` and by the compiler's
`-E -nostdinc`, compared token by token with line markers and pragmas left out; a listed file
neither finds is left out of both. `--keep DIR` keeps both outputs and both include trees
(`-H`, and `GERYON_PP_TRACE` for Geryon's).

`types/syntax-compare.py` checks the standards mode's parser the same way: the same job read by
`geryon-cli types parse --mode standard --syntax-only` and by the compiler's `-fsyntax-only
-nostdinc`, and the lines each reports an error at compared (GCC's error in a macro taken at the
macro's outermost use, as Geryon and clang put it; `--near N` lines apart counting as the same).
An error only Geryon reports is a parser bug or a check the compiler doesn't make; one only the
compiler reports, a check Geryon doesn't make or a different recovery. The compiler stops at a
header it can't find: `--stub-missing N` gives both an empty one and runs again. The shipped
profiles' `-D_USE_ATTRIBUTES_FOR_SAL` writes SAL as attributes no C compiler takes; undo it with
`--option=-U_USE_ATTRIBUTES_FOR_SAL`. The Visual Studio headers name files in mixed case: on a
case-sensitive file system both compilers need a mirror with the spellings the `#include`s use.
`types/cc_common.py` holds what both scripts share (the compilers per set, a profile's sections).

`types/mode-compare.py` compares the two modes' archives: the same job parsed in Ghidra's
mode and in the standards mode (`--standard` passes an argument to the latter alone), both dumped,
the anonymous types (`_struct_N`, `enum_N`, `_func_N`, whose numbers the modes' counters give
differently) named by a hash of what they hold, and the differences grouped by what they are
(a type only one mode made, a structure's packing or members, an enum's values, a function's
parameters …) with a few of each shown. Each group is either one of Ghidra's quirks, a
difference of the predefined macros (Ghidra's mode has none of a compiler's), or a bug.
`GERYON_PARSE_TRACE` makes the parser say each typedef it declares and in which scope.

The DB oracle, which compares `geryon-cli db dump` with Ghidra's own `db` package over
these projects and the install's `.gdt`/`.fidbf` files, is in [`db/`](db/README.md). The
project oracle, which compares `geryon-cli project ls` with Ghidra's own project
classes, is in [`project/`](project/README.md).

Work is keyed by binary SHA-256 and Ghidra version + revision, with two keys per entry
: an analysis key for what shapes the saved programs, and a dump key for the scripts
that read them back. Changing a dump script reruns only the reopen pass (`--reopen`); a new
Ghidra release gets its own directory.

Two import hints trim what's made for a program this host can't afford in full:
`noanalysis` imports and reopens it only (no analyzed, decompile or listing snapshot, and
analysis-check leaves it out), and `nodecompile` analyzes it but skips the decompile snapshot.

The analyzed snapshot is dumped in the session that ran the analysis, so it can show state
Ghidra only holds in memory. The data type manager's sorted list, for one, keeps stale
duplicate entries after analysis renames or moves types. A second, read-only headless run
(`-process -readOnly -noanalysis`) therefore reopens each saved program and dumps it again.
That reopen snapshot is what Ghidra shows for the file, so `compare.py` measures file
readers against it. It takes about four minutes for the whole corpus.

## String rendering check

The corpus's strings are nearly all ASCII, so `string-check.py` renders seeded random byte
strings in every charset and string layout Geryon decodes through Ghidra's
`StringDataInstance` (`checks/StringRender.java`, one headless run over a tiny raw import)
and through `geryon-cli check-strings`, and compares the representation, the value and the
`s_` label. Ghidra's results are cached per set of cases.

```bash
python3 -I tools/oracle/string-check.py --cases 20000 --seed 1
```

## Value encoding check

Edit Value writes what Ghidra's Patch Data writes. `value-check.py` makes seeded cases
(a built-in type, its settings, the memory under it, texts valid and broken), encodes each text
and Ghidra's own representation of the data through `DataType.encodeRepresentation`
(`checks/ValueEncode.java`, one headless run over a tiny raw import) and through `geryon-cli
check-values`, and compares what's accepted and the bytes; the messages differ by design.
`edit-check.py`'s `value_set` and assembler `patch` ops check what the edits store.

```bash
python3 -I tools/oracle/value-check.py --cases 20000 --seed 2
```

## XML export check

XML export writes Ghidra's XML byte for byte. `xml-check.py` exports the corpus projects'
programs with Ghidra (`checks/XmlExportAll.java`, one read-only headless run a project, cached
until the project changes) and with `geryon-cli export --format xml`, and compares the files
section by section, and their `.bytes` files; INFO_SOURCE, which says who wrote the file, is left
out. `--sections` compares only some.

```bash
python3 -I tools/oracle/xml-check.py --only 'programs-*' --count 20
```

## GZF round-trip check

GZF goes between Ghidra and Geryon unchanged both ways. `gzf-check.py` packs corpus
programs with `geryon-cli export --format gzf` and has Ghidra import them, has Ghidra pack them
(`checks/GzfExportAll.java`) and `geryon-cli import` them, then has Ghidra dump each import
(OracleDump, reopened read-only) and compares it with the dump of the program it came from.

```bash
python3 -I tools/oracle/gzf-check.py --only 'programs-x86_64-*' --count 2
```

## Correlation check

The instruction correlation equals Ghidra's. `correlate-check.py` has Ghidra run
HashedFunctionAddressCorrelation over every function two builds of a corpus program share
(`checks/CorrelatePairs.java`: O0g against O2g and O2g against Osg by default, functions paired by
a full name unique in each), then `geryon-cli compare correlate` over the same pairs, and compares
the matched instruction pairs and the instruction counts. Ghidra's side is cached in
`<corpus>/work/correlate-check`.

```bash
python3 -I tools/oracle/correlate-check.py --only 'programs-*' --count 10
```

## Pinning check

Pinning equals Ghidra's. `pin-check.py` pairs functions as the correlation check
does, has Ghidra decompile each pair and pin it as the Decompiler Diff View does
(`checks/PinPairs.java`), then `geryon-cli compare pin` over the same pairs, and compares the pinned
ops (by sequence number) and varnodes (by unique id). Ghidra's side is cached in
`<corpus>/work/pin-check`. A decompile whose op numbering differs from Ghidra's shows as a
difference even where the pairing is the same.

```bash
python3 -I tools/oracle/pin-check.py --only 'programs-*' --count 8
```

## Apply check

Function Comparison's applies write what Ghidra's write. `apply-check.py`
takes programs in pairs, a target and a source: the source is the target's own build at another
level, another program of its project, or (`--cross`) another project's program, packed as a GZF
that Geryon reads as it is and Ghidra imports into its copy of the project. It makes a list of
applies of the source's functions to the target's: a function's name, its signature with skeleton
types and with its types whole (`FunctionUtility`), half between functions of the same name; and
(`--variables`) a decompiled variable's name, type and skeleton type from its partner, mostly the
pairs Pinning matched (`geryon-cli compare variables`), as the Decompiler Diff View's token applies
make them (`HighFunctionDBUtil.updateDBVariable`, `RenameLabelCmd`). Geryon applies the list with
`geryon-cli edit --from-program`, Ghidra with `java/OracleApply.java`, each item in a transaction
that a failure rolls back; then both copies of the target are dumped and must be equal, and the
same items must have failed. A difference prints each field that differs, whole; and where
`compare variables` couldn't do a pair (no function at an address, a failed decompile) it says
so rather than making fewer variable applies.

```bash
python3 -I tools/oracle/apply-check.py --only '*' --count 14 --applies 40 --variables 40 --seed 22 --cross 0.3
```

The run above: 14 pairs over MIPS, SPARC64, AArch64, x86-64, MinGW PE, RISC-V, JVM, PowerPC,
BPF, Hexagon and a 90,000-record Ghidra PE, 1,120 applies, every pair equal.

## Program Diff check

Program Diff finds Ghidra's differences. `diff-check.py` takes pairs of programs:
two builds of one program in a project (O0 against O2, say), or a program and a copy of it given
edit-check's random edits by `geryon-cli edit`, packed as a GZF that Geryon reads as it is and
Ghidra imports into its copy of the project. `geryon-cli diff --json` and Ghidra's `ProgramDiff`
(`java/OracleProgramDiff.java`, `getDifferences` with a `ProgramDiffFilter` of each of the 16 kinds
alone) must find the same ranges of each kind, and the same memory in common and in one program
alone. Only Ghidra's alignment, the same addresses, is checked: Ghidra has no other.

```bash
python3 -I tools/oracle/diff-check.py --only '*' --pairs both --count 40 --edits 150 --seed 7
```

## Apply check (Program Diff)

Program Diff's Apply writes what Ghidra's writes. `merge-check.py` takes the same
pairs as the diff check and applies the second program's differences to the first in two copies
of its project: Geryon with a `diff_apply` item (`geryon-cli edit --from-program`), Ghidra with
`java/OracleMerge.java`, which finds every kind of difference first (as the Diff window has them
before an Apply) and runs `ProgramMergeManager.merge` with the same settings over the same
addresses. Both copies are dumped and must be equal. `--settings random` picks each kind's setting
at random (the defaults are Ghidra's Apply Settings); `--within some` applies a few of the
differences' ranges rather than all of them.

```bash
python3 -I tools/oracle/merge-check.py --only '*' --pairs both --settings random --within some --count 40 --seed 12
```

## Class recovery reference

`recover-classes-script.py OUT_DIR` writes the oracle's copy of Ghidra's
RecoverClassesFromRTTIScript and its `classrecovery` package into OUT_DIR, renamed
(GeryonRecoverClassesFromRTTIScript.java, package `geryonclassrecovery`) so Ghidra compiles it
beside its own, with each HashMap and HashSet keyed by an object that hashes by identity
(RecoveredClass, Function, a class namespace, the GCC typeinfo classes) an insertion-ordered one, and
the decompiler's timeout fixed (600 s): such a map's order changes from run to run, and a loaded
machine shouldn't change what decompiles. Maps keyed by addresses, integers or strings keep
HashMap's order, the same each run, as stock Ghidra's. Run it headless with `-scriptPath OUT_DIR
-postScript GeryonRecoverClassesFromRTTIScript.java` after the analysis. With `GERYON_CLASS_TRACE=FILE` in the
environment it also writes the class model it ends with to FILE, a JSON line a class (the class, its
parents and their kinds, hierarchy, vftables with their slots and base classes, vbtable, flags, each
role's functions and the computed members), to compare a model with Geryon's before anything is stored. With
`GERYON_CLASS_TRACE_STEPS` set too, both sides also write the model after each of the sixteen steps
of the Windows recoverer's processConstructorAndDestructors, to FILE.<nn>-<step>, which pins a
difference to the step it starts in. `classes-check.py REF GERYON` compares two traces. On the install's
decompile.exe (659 classes) and a MinGW program, the stock script run twice and the copy store the
same records but for comment history, whose versions both sides group by the millisecond.

## Decompiler check

`decomp-check.py` decompiles each program through `geryon-cli decompile --json` and compares the
C with `decomp.jsonl.gz`, function by function, grouping differences by their first differing
line. Results stay in `~/.cache/geryon/decomp-check`, with each differing function's diff under
`diffs/`. `--tree` also reads every syntax tree. A release build takes about 8 minutes for the
corpus.

```bash
python3 -I tools/oracle/decomp-check.py --tree --require 99
```

`decomp-markup.py` covers what the corpus has next to none of. It imports five corpus binaries into a
project of its own in `~/geryon-corpus/work/decomp-markup`, has `OracleDecompileMarkup.java` place
equates of every kind, stack depth changes, compiler spec extensions, call fixups and union facets
on them, and compares Geryon's decompile with Ghidra's. It fails if a program offered none of what
it should have, or if Ghidra's C doesn't show the names placed, so a fixture that stopped testing
anything is noticed. The project is rebuilt only when the scripts or binaries change.

```bash
python3 -I tools/oracle/decomp-markup.py
```

For a difference that the output doesn't explain, `java/OracleDecompileDebug.java` writes Ghidra's
Debug Function Decompilation XML for one function, which shows everything its callback answered:

```bash
analyzeHeadless <projects> <project>/<stem>/<folder> -process <program> -readOnly -noanalysis \
  -scriptPath tools/oracle/java -postScript OracleDecompileDebug.java entry=ram:401630 out=<file>
```

`demangle-check.py` holds the demanglers against Ghidra's, name by name, comparing what each one
parses to. The GNU one takes names from files or from shared libraries' dynamic symbols. With
`--microsoft BITS` it's the Microsoft one: `--fid` adds every function's name from the Function ID
databases Ghidra ships, `--mutate N` that many damaged copies of them, and `--as-function` reads
plain C names as functions':

```bash
python3 -I tools/oracle/demangle-check.py --library /usr/lib/aarch64-linux-gnu/libstdc++.so.6
python3 -I tools/oracle/demangle-check.py --microsoft 32 --as-function --fid --mutate 400000
```

## Add To Program and loader logs

`import-check.py --file BASE --add FILE [--add-loader L] [--add-arg A] [--add-option N=V]`
checks Add To Program, which analyzeHeadless can't do: `java/OracleAddTo.java`, run in the base's
headless import before OracleDump, loads the file into it as AddToProgramDialog does (the loaders
offered, the chosen one's spec in the program's language, the options validateFormInput checks
and okCallback loads, then loadInto) and writes `addto.json` beside the snapshot. Natively the
base is imported and the file added with `geryon-cli import --into`. Every record kind is
compared, the label history too, plus `addto` (the loaders offered, the one used, the outcome and
why it failed) and `log` (the loader's MessageLog, a line a record). A pair's snapshot is kept by
the base's import and what's added how, under `<work>/golden/addto/`. With `--analyzers FILE` the base is analyzed
first with only those analyzers on both sides (OracleAnalyzers, then OracleAddTo and OracleDump as
post-scripts). Corpus files whose import hints name `add_to` (the `addto` family) are such pairs, kept
under the corpus golden's `addto/`; those hinted `analyzed` are checked again on the analyzed base when
`--analyzers` is given. Pairs whose added files are the same bytes share a snapshot, so `addto.json`
keeps the file Ghidra loaded, and its log's path is read as the pair's own.

`import-check.py --specs [--only GLOB | --file F ...]` compares the loaders and load specs each file
gets, in order: Ghidra's from `java/OracleLoadSpecs.java` (LoaderService.getSupportedLoadSpecs over
the listed files, run in a headless import of a small file of its own), kept by sha256 under
`<work>/golden/specs/`, against `geryon-cli import --list-specs --json`.

`import-check.py --fs [--only GLOB | --file F ...]` compares what the file systems that
open each file find in it: Ghidra's from `java/OracleFs.java` (FileSystemService.probeFileForFilesystem,
then every directory's listing in getListing's order, each file opened with getByteProvider), kept
by sha256 under `<work>/golden/fs/`, against `geryon-cli fs --json`: the file system's type, and
every file and folder with its path, name and FSRL (without MD5s), a file's size and SHA-256, or
the exception that opening it threw (a mount that fails is the file's `error`). Records are kept by
the file's path and bytes and its siblings' (a split cache's base reads them). With `--only`, a corpus entry's extra files (a split dyld
cache's subcaches) are listed too. A corpus file's `search_paths` hint may name `{bin}`, the
corpus's bin folder, for a search path that's another corpus file (the `dyld` family's caches).

`log` is compared for `--file` imports too: Ghidra's comes from the headless log's "Additional
info:" block that ProgramLoader echoes for each import, kept as `log.json` (or `logs.json` by
FSRL for a layout import), and Geryon's from `geryon-cli import --log`.

## Record format (JSONL, one object per line, gzip)

Addresses are `"<space>:<hex offset>"` (e.g. `"ram:401000"`). Stack addresses use a signed
decimal offset (`"stack:-16"`). Records of each kind are in address order (symbols then by
path, references then by target, operand and type). Nothing depends on time, paths or random
ids, and two runs on the same binary are byte-identical.

| `t` | Fields |
|---|---|
| `program` | `phase`, `name`, `language`, `compiler`, `image_base`, `format`, `sha256`, `pointer_size`, `big_endian` |
| `block` | `name`, `start`, `end`, `size`, `perm` (`rwx`/`-`), `init`, `type`, `overlay`, `volatile`, `artificial`, `source`, `comment`, `sources[]` (`start`, `len`, and `file`+`offset` for file bytes, `mapped` for mapped blocks, `scheme` for byte mapping), `sha256` of the block's bytes (null when uninitialized) |
| `filebytes` | `name`, `offset`, `size`, `original_sha256`, `modified_sha256` |
| `insn` | `a`, `len`, `bytes` (hex), `mnemonic`, `operands` (CodeUnitFormat with default options), `text` (`Instruction.toString()`), optional `fallthrough`, `flow_override` |
| `data` | `a`, `len`, `type` (path), `value` (default representation) |
| `symbol` | `id`, `name`, `path` (with namespaces), `a`, `kind`, `source`, `primary`, `external`, `global`. Stored symbols only, no dynamic `LAB_`/`DAT_` names |
| `namespace` | `id`, `name`, `path`, `kind` (`Global`, `Namespace`, `Class`, `Library`), `source`, `external`: namespaces, classes and libraries, which have no address and so no `symbol` record. The global namespace first, in every dump, then by path and id; an older golden has none, and isn't compared for them |
| `function` | `entry`, `name`, `path`, `external`, `signature`, `convention`, `return_type`, `return_storage`, `params[]` (`ordinal`, `name`, `type`, `storage`, `source`), `locals[]` (`name`, `type`, `storage`, `first_use`, `source`), `body` (ranges), `thunk_of`, `noreturn`, `inline`, `varargs`, `custom_storage`, `call_fixup`, `purge`, `tags[]`, `frame` (`size`, `local_size`, `param_offset`, `return_offset`) |
| `ref` | `from`, `to`, `type`, `op`, `source`, `primary`, `kind` (`memory`/`stack`/`register`/`external`/`offset`/`shifted`), plus `library` and `label` for external references |
| `entry` | `a`: external entry points |
| `type` | `path`, `kind` (`struct`/`union`/`enum`/`typedef`/`pointer`/`array`/`function`/`builtin`), `len`, `align`, `source_archive`, plus `packing` and `components[]` for composites, `values` for enums, `base`, `target`, `element`/`count`, or `prototype` |
| `comment` | `a`, `kind` (`EOL`/`PRE`/`POST`/`PLATE`/`REPEATABLE`), `text` |
| `bookmark` | `a`, `type`, `category`, `comment` |
| `labelhist` | `a`, `action` (`ADD`/`REMOVE`/`RENAME`), `label`, `user`, `date`: the label history in its table's order, only with OracleDump's `labelhist=1` (`geryon-cli dump --label-history`), which Add To Program's snapshots use |
| `equate` | `name`, `value`, `refs[]` (`[address, operand]`) |
| `tag` | `name`, `comment` (function tag definitions) |
| `reloc` | `a`, `type`, `values` (hex, or null when the relocation has none), `bytes` (the original bytes, hex, or null), `symbol`, `status`, `len` |
| `fragment` | `tree`, `path` (`/module/…/fragment`), `ranges` |
| `context` | `register`, `ranges[]` (`[start, end, hex value]`) |
| `prop` | `map`, `kind` (`int`/`long`/`string`/`void`/`object`), `a`, `value` (objects as their string form, null for void maps): user property maps |
| `srcfile` | `path`, `id_type`, `id` |
| `srcmap` | `file`, `line`, `a`, `len`: source map entries in address order |
| `option` | `list` (`Program Information` or `Analyzers`), `name`, `value`. Dates, paths and timings are left out |
| `error` | `section`, `message`: a section that failed to dump (the rest still is) |
| `decomp` | (in `decomp.jsonl.gz`) `entry`, `name`, `status` (`ok`/`error`/`timeout`), `c` (normalized C) or `error` |

## Program match check

The program match is right where it's confident. `match-check.py` takes corpus
programs built three ways: with names at one level, stripped at another, and with names at that
other level (the same build as the stripped one, so its functions are at the stripped one's
addresses). `geryon-cli match` pairs the first's functions with the stripped one's, and the third
says which function each truly is. It reports precision over the confident pairs (confidence at
least `match.confident`) and recall, by matcher, and fails below 99% precision.

```bash
python3 -I tools/oracle/match-check.py --only 'programs-*' --count 400 --seed 2
```

## BinExport check

Geryon's BinExport files are good BinExport2, checked with no Google tool:
`binexport-check.py` exports corpus programs (`geryon-cli bindiff export`), reads each back with
Geryon's reader, which checks the format's rules, has protoc decode it to text and encode that
again, which must give the same bytes, and compares its call graph with the program's functions.

```bash
python3 -I tools/oracle/binexport-check.py --only '*' --count 200
```

## BinDiff result check

Geryon's `.BinDiff` files are BinDiff's SQLite schema, as
DatabaseWriter::PrepareDatabase in BinDiff's `database_writer.cc` makes it, checked with no Google
tool: `bindiff-check.py` matches two builds of a corpus program at different levels and writes the
result (`geryon-cli match --fresh --bindiff`), reads it back with Geryon's reader, which checks the
schema's rules, and with Python's own sqlite3: the tables with BinDiff's columns and declared
types, `integrity_check`, every reference (algorithms, function, block and file rows; SQLite's own
`foreign_key_check` can't run, as BinDiff's `file.id` has no key), the counts each function row
gives; and the rows must be the match's pairs, each at a function of its program.

```bash
python3 -I tools/oracle/bindiff-check.py --count 200 --seed 2
```

