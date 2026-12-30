# DB oracle

`geryon-cli db dump` and `java/db/GeryonDbDump.java` (Ghidra's own `db` package) write the
same JSON lines for a database. `parity.py` requires them to be byte-identical across every
corpus project DB and every `.gdt`, `.gzf` and `.fidbf` the Ghidra install ships.

```bash
python3 -I tools/oracle/db/parity.py                  # everything (about a minute)
```

```bash
python3 -I tools/oracle/db/parity.py --no-corpus      # only the install's databases
```

```bash
build/dev/apps/geryon-cli/geryon-cli db dump <file-or-item-dir> -o dump.jsonl
```

Inputs are buffer files (`db.N.gbf`, `.fidbf`), project item directories (`~NNNNNNNN.db`,
whose highest `db.N.gbf` is current) or packed databases (`.gdt`, `.gzf`). The same check
also runs as the `db_parity` ctest (label `oracle`). `geryon-cli db check <paths…>` reads
databases fully and checks their table layouts against the compatibility profile, with no
Java involved.

## Format

One JSON object per line, compact, in this order:

1. one `db` line;
2. per master-table entry, in table-number order, a `table` line followed by its `rec`
   lines in key order and, if reading it failed, an `error` line;
3. one `chained` line per chained buffer, by first buffer id.

| `t` | Fields |
|---|---|
| `db` | `buffer_size` (bytes per buffer, block size − 5), `buffers`, `free` (sorted free buffer indexes), `file_params` (buffer-file header parameters), `db_params` (DBParms: master root, database id high, low, …), `database_id` |
| `table` | `num`, `name`, `index_column` (−1 for a primary table), `root`, `max_key`, `records` (the master table's count), `stored` (`key_type`, `field_types` as hex, `field_names`, exactly as stored), `schema` (`version`, `key` and `columns[]` as `{name, type[, sparse]}`) |
| `rec` | `table`, `key`, `v` (one value per column) |
| `chained` | `id`, `length`, `sha256` of the decoded content |
| `error` | `table` or `chained`, `message` (also for a record count that disagrees with the master table) |

Type names: `byte`, `short`, `int`, `long`, `string`, `binary`, `boolean`, `fixed10`, and
`index(<indexed>,<primary key>)`, with `,legacy` for legacy long-key index fields.

Values:

| Field | JSON |
|---|---|
| byte, short, int, long | number (signed) |
| boolean | number: the stored byte |
| string | string when the bytes are valid UTF-8, else `{"hex": …}` |
| binary | hex string up to 64 bytes, else `{"len": n, "sha256": …}` (`--full-binary`: always hex) |
| fixed10 | hex string |
| index | `[indexed value, primary key]` |
| null string or binary, absent sparse column | `null` |

Strings escape only `"`, `\` and control characters (as `\u00XX`), on both sides, so equal
dumps are equal bytes.

Chained buffers are found from the raw buffers. A type 8 buffer is a head unless its
length field is −1. A type 9 buffer is a head unless a head's live index slots name it.
The rule finds DBBuffers (memory, file bytes) and indirect records alike.

# Write oracle

`write-fuzz.py` has Geryon and Ghidra's `db` package apply the same random operations, has
Ghidra's `DBHandle.isConsistent` check both files, and requires them to hold the same tables,
records and chained buffers. Each tool then applies a second log to the file the other wrote.

```bash
python3 -I tools/oracle/db/write-fuzz.py --ops 20000 --rounds 3
```

`resave-check.py` saves corpus programs unchanged with `geryon-cli project resave`, on copies
under `<corpus>/work`, and requires Ghidra to find them consistent and reading as before, to
open each one with no warning, and to change and save it, after which Geryon reads the result.

```bash
python3 -I tools/oracle/db/resave-check.py --only 'programs-*'
```

## Operation logs

`geryon-cli db replay <log> -o <file>` and `java/db/GeryonDbReplay.java` apply the same log, one
operation a line, tokens separated by a space. A value is `n` (null), `i<decimal>` or
`x<hex>` (the bytes of a string, binary or fixed10). Tables are named by the generator; columns
are `c0`, `c1` … and the key is `K`.

| Line | Does |
|---|---|
| `T name key cols indexed` | create a table: field type codes, columns comma-separated with `s` on sparse ones, indexed columns or `-` |
| `B`, `C`, `A` | begin, commit, abort a transaction |
| `U`, `R` | undo, redo |
| `S` | a Save, for Geryon; Ghidra ignores it, as its undo wouldn't survive one |
| `P table key v…` | put a record |
| `D table key`, `G table low high`, `E table` | delete a record, a range of keys, or every record |
| `X table`, `M old new` | delete or rename a table |
| `H handle size masked` | create a chained buffer |
| `W handle offset hex`, `Z handle size` | write to it, resize it keeping its data |
| `K handle offset new`, `J handle other`, `Y handle` | split it, join another onto it, delete it |

## What the fuzzer steers around

These are places where Ghidra itself misbehaves, so comparing against it would prove nothing.
Geryon does the sensible thing in each.

- An indexed string cut at 60 UTF-16 units between surrogates is stored with a `?`, and Ghidra
  then can't find its own entry, so `isConsistent` fails on a file Ghidra wrote.
- A chained buffer that shrinks leaves freed ids in its index, and reads them back if it grows
  and is opened again.
- A chained buffer with no first data buffer that shrinks to one buffer keeps index bytes as data.
- `ChainedBuffer.grow` takes an indexed buffer with a single data buffer, the few sizes between
  the two kinds' capacity, for a plain single buffer and runs off the end of it.
