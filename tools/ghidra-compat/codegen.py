#!/usr/bin/env python3
"""Generates C++ tables from compatibility profiles.

Usage: codegen.py <compat-dir> <output.inc>

Reads every <compat-dir>/ghidra-<version>/ profile and writes constexpr tables consumed by
libs/compat/src/compat.cc. Only that file includes the output, so profile data never turns
into hand-written constants elsewhere.
"""

import json
import pathlib
import re
import sys


def version_key(name: str):
    return tuple(int(p) for p in name.split("."))


def ident(version: str) -> str:
    return "v" + version.replace(".", "_")


def cstr(s: str) -> str:
    out = []
    for ch in s:
        if ch in ('\\', '"'):
            out.append('\\' + ch)
        elif ch == '\n':
            out.append('\\n')
        elif ch == '\r':
            out.append('\\r')
        elif ch == '\t':
            out.append('\\t')
        elif ord(ch) < 0x20:
            out.append(f'\\x{ord(ch):02x}""')  # closed, so a following hex digit isn't eaten
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def id_table(name: str, mapping: dict) -> str:
    rows = ",\n".join(f"    {{{cstr(k)}, {int(v)}}}" for k, v in sorted(mapping.items()))
    return f"inline constexpr IdEntry {name}[] = {{\n{rows}\n}};\n"


def string_table(name: str, items) -> str:
    rows = ",\n".join(f"    {cstr(s)}" for s in sorted(items))
    return f"inline constexpr std::string_view {name}[] = {{\n{rows}\n}};\n"


def name_table(name: str, mapping: dict) -> str:
    rows = ",\n".join(f"    {{{cstr(k)}, {cstr(v)}}}" for k, v in sorted(mapping.items()))
    return f"inline constexpr NameEntry {name}[] = {{\n{rows}\n}};\n"


def listing_tables(v: str, listing: dict) -> str:
    """The default listing formats and option values."""
    out = []
    formats = []
    for m, model in enumerate(listing["models"]):
        rows = []
        for r, row in enumerate(model["rows"]):
            fields = ",\n".join(
                f"    {{{cstr(f['field'])}, {int(f['x'])}, {int(f['width'])}, {'true' if f['enabled'] else 'false'}}}"
                for f in row)
            out.append(f"inline constexpr ListingField {v}_listing_{m}_{r}[] = {{\n{fields}\n}};\n" if row else
                       f"inline constexpr std::span<const ListingField> {v}_listing_{m}_{r}{{}};\n")
            rows.append(f"ListingRow{{{v}_listing_{m}_{r}}}")
        out.append(f"inline constexpr ListingRow {v}_listing_rows_{m}[] = {{{', '.join(rows)}}};\n")
        formats.append(f"    {{{cstr(model['name'])}, {v}_listing_rows_{m}}}")
    out.append(f"inline constexpr ListingFormat {v}_listing_formats[] = {{\n" + ",\n".join(formats) + "\n};\n")
    for kind in ("display", "field"):
        opts = listing[f"{kind}_options"]
        rows = ",\n".join(f"    {{{cstr(k)}, {cstr(o['type'])}, {cstr(o['value'])}}}" for k, o in sorted(opts.items()))
        out.append(f"inline constexpr ListingOption {v}_listing_{kind}_options[] = {{\n{rows}\n}};\n")
    return "".join(out)


def decompiler_tables(v: str, catalog: dict) -> str:
    """What the decompiler offers."""
    out = []
    options = []
    for i, o in enumerate(catalog["options"]):
        out.append(f"inline constexpr std::string_view {v}_decompiler_params_{i}[] = {{{', '.join(cstr(p) for p in o['params'])}}};\n")
        options.append(f"    {{{cstr(o['name'])}, {cstr(o['class'])}, {cstr(o['doc'])}, {v}_decompiler_params_{i}}}")
    out.append(f"inline constexpr DecompilerOption {v}_decompiler_options[] = {{\n" + ",\n".join(options) + "\n};\n")
    rules = [f"    {{{cstr(r['name'])}, {cstr(r['class'])}, {cstr(r['group'])}, {cstr(r['pool'])}, {cstr(r['doc'])}}}" for r in catalog["rules"]]
    out.append(f"inline constexpr DecompilerRule {v}_decompiler_rules[] = {{\n" + ",\n".join(rules) + "\n};\n")
    actions = [f"    {{{cstr(a['name'])}, {cstr(a['class'])}, {cstr(a['group'])}, {cstr(a['doc'])}}}" for a in catalog["actions"]]
    out.append(f"inline constexpr DecompilerAction {v}_decompiler_actions[] = {{\n" + ",\n".join(actions) + "\n};\n")
    roots = []
    for i, (name, groups) in enumerate(catalog["roots"].items()):
        out.append(f"inline constexpr std::string_view {v}_decompiler_root_{i}[] = {{{', '.join(cstr(g) for g in groups)}}};\n")
        roots.append(f"    {{{cstr(name)}, {v}_decompiler_root_{i}}}")
    out.append(f"inline constexpr DecompilerRoot {v}_decompiler_roots[] = {{\n" + ",\n".join(roots) + "\n};\n")
    return "".join(out)


def data_type_tables(v: str, dt: dict) -> str:
    """Data organizations, the compiler spec -> organization map, and built-in data types."""
    parts = []
    orgs = []
    for i, o in enumerate(dt["organizations"]):
        sa = ", ".join(f"{{{int(k)}, {a}}}" for k, a in sorted(o["size_alignment"].items(), key=lambda x: int(x[0])))
        parts.append(f"inline constexpr SizeAlignment {v}_org{i}_sizes[] = {{{sa}}};\n")
        parts.append(name_table(f"{v}_org{i}_stored", o["stored"]))
        b = lambda x: "true" if x else "false"
        orgs.append(
            "    {" + f".big_endian = {b(o['big_endian'])}, .pointer_size = {o['pointer_size']}, "
            f".pointer_shift = {o['pointer_shift']}, .signed_char = {b(o['signed_char'])}, "
            f".char_size = {o['char_size']}, .wchar_size = {o['wchar_size']}, .short_size = {o['short_size']}, "
            f".int_size = {o['int_size']}, .long_size = {o['long_size']}, .long_long_size = {o['long_long_size']}, "
            f".float_size = {o['float_size']}, .double_size = {o['double_size']}, "
            f".long_double_size = {o['long_double_size']}, .absolute_max_alignment = {o['absolute_max_alignment']}, "
            f".machine_alignment = {o['machine_alignment']}, .default_alignment = {o['default_alignment']}, "
            f".default_pointer_alignment = {o['default_pointer_alignment']}, .size_alignment = {v}_org{i}_sizes, "
            f".bitfield_ms_convention = {b(o['bitfield_ms_convention'])}, "
            f".bitfield_type_alignment = {b(o['bitfield_type_alignment'])}, "
            f".bitfield_zero_length_boundary = {o['bitfield_zero_length_boundary']}, "
            f".stored = {v}_org{i}_stored" + "}")
    parts.append(f"inline constexpr DataOrganization {v}_organizations[] = {{\n" + ",\n".join(orgs) + "\n};\n")
    parts.append(id_table(f"{v}_compiler_organizations", dt["compiler_specs"]))
    rows = []
    for i, (cls, t) in enumerate(sorted(dt["builtins"].items())):
        parts.append(f"inline constexpr int {v}_bt{i}_len[] = {{{', '.join(map(str, t['length']))}}};\n")
        parts.append(f"inline constexpr int {v}_bt{i}_align[] = {{{', '.join(map(str, t['alignment']))}}};\n")
        parts.append(f"inline constexpr int {v}_bt{i}_alen[] = {{{', '.join(map(str, t['aligned_length']))}}};\n")
        parts.append(f"inline constexpr std::string_view {v}_bt{i}_mn[] = {{{', '.join(cstr(m) for m in t['mnemonic'])}}};\n")
        prefix = cstr(t["label_prefix"]) if t.get("label_prefix") is not None else '""'
        base = cstr(t["base"]) if t.get("base") is not None else '""'
        opt = lambda key: cstr(t[key]) if t.get(key) is not None else '""'
        tri = lambda key: "-1" if t.get(key) is None else ("1" if t[key] else "0")
        fmt = str(t["format"]) if t.get("format") is not None else "-1"
        rows.append(f"    {{{cstr(cls)}, {cstr(t['name'])}, {cstr(t['category'])}, {prefix}, {cstr(t.get('kind', 'builtin'))}, "
                    f"{base}, {v}_bt{i}_len, {v}_bt{i}_align, {opt('repr')}, {tri('signed')}, {fmt}, {opt('charset')}, "
                    f"{opt('string_layout')}, {tri('array_string')}, {v}_bt{i}_alen, {t['metatype']}, "
                    f"{'true' if t['zero_length'] else 'false'}, {opt('abbrev_prefix')}, {opt('default_label')}, "
                    f"{v}_bt{i}_mn}}")
    parts.append(f"inline constexpr BuiltinType {v}_builtins[] = {{\n" + ",\n".join(rows) + "\n};\n")
    return "".join(parts)


def layout_table(name: str, tables: dict) -> str:
    """TableLayout rows (sorted by table name) and their column arrays."""
    parts, rows = [], []
    for i, (table, t) in enumerate(sorted(tables.items())):
        sparse = set(t.get("sparse_columns", []))
        indexed = set(t.get("indexed_columns", []))
        cols = ",\n".join(f"    {{{cstr(c['name'])}, {cstr(c['type'])}, {'true' if c['name'] in sparse else 'false'}, "
                          f"{'true' if c['name'] in indexed else 'false'}}}"
                          for c in t["columns"])
        if t["columns"]:
            parts.append(f"inline constexpr ColumnLayout {name}_{i}[] = {{\n{cols}\n}};\n")
            col_span = f"{name}_{i}"
        else:
            col_span = "{}"
        rows.append(f"    {{{cstr(table)}, {int(t['version'])}, {cstr(t['key_type'])}, {cstr(t['key_name'])}, {col_span}}}")
    parts.append(f"inline constexpr TableLayout {name}[] = {{\n" + ",\n".join(rows) + "\n};\n")
    return "".join(parts)


def elf_tables(v: str, elf: dict) -> str:
    """The ELF loader's type tables: Ghidra's own, and each extension's."""
    parts = []

    def types(name: str, entries: list) -> str:
        rows = ",\n".join(f"    {{{int(e['value'])}, {cstr(e['name'])}, {cstr(e.get('description') or '')}, "
                          f"{cstr(e.get('value_type', ''))}}}" for e in entries)
        parts.append(f"inline constexpr ElfType {name}[] = {{\n{rows}\n}};\n")
        return name

    def tables(name: str, label: str, t: dict) -> str:
        ph = types(f"{name}_ph", t["program_header_types"])
        sh = types(f"{name}_sh", t["section_header_types"])
        dt = types(f"{name}_dt", t["dynamic_types"])
        return (f"{{{cstr(label)}, {ph}, {sh}, {dt}, {cstr(t.get('data_type_suffix') or '')}}}")

    default = tables(f"{v}_elf_default", "", elf["default"])
    exts = [tables(f"{v}_elf_ext{i}", name, elf["extensions"][name]) for i, name in enumerate(elf["extension_order"])]
    parts.append(f"inline constexpr ElfTypeTables {v}_elf_default = {default};\n")
    parts.append(f"inline constexpr ElfTypeTables {v}_elf_extensions[] = {{\n    " + ",\n    ".join(exts) + "\n};\n")
    handlers = []
    for i, name in enumerate(elf["relocation_handler_order"]):
        entries = sorted(elf["relocation_handlers"][name].items(), key=lambda kv: kv[1])
        rows = ", ".join(f"{{{value}, {cstr(n)}}}" for n, value in entries)
        parts.append(f"inline constexpr ElfRelocationName {v}_elf_reloc{i}[] = {{{rows}}};\n")
        handlers.append(f"{{{cstr(name)}, {v}_elf_reloc{i}}}")
    parts.append(f"inline constexpr ElfRelocationNames {v}_elf_relocations[] = {{\n    " + ",\n    ".join(handlers) + "\n};\n")
    return "".join(parts)


def load(profile_dir: pathlib.Path, name: str):
    with open(profile_dir / f"{name}.json", encoding="utf-8") as f:
        return json.load(f)


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    compat_dir = pathlib.Path(sys.argv[1])
    out_path = pathlib.Path(sys.argv[2])

    dirs = []
    for d in compat_dir.iterdir():
        m = re.fullmatch(r"ghidra-(\d+\.\d+(?:\.\d+)?)", d.name)
        if d.is_dir() and m:
            dirs.append((m.group(1), d))
    if not dirs:
        print(f"error: no ghidra-<version> profiles in {compat_dir}", file=sys.stderr)
        return 1
    dirs.sort(key=lambda p: version_key(p[0]))

    parts = [
        "// Generated by tools/ghidra-compat/codegen.py from compat/ghidra-*/. Do not edit.\n",
        "namespace geryon::compat::generated {\n\n",
    ]
    profiles = []
    for version, d in dirs:
        v = ident(version)
        prof = load(d, "profile")
        if prof.get("profile_format") != 1:
            print(f"error: {d}: unsupported profile_format {prof.get('profile_format')}", file=sys.stderr)
            return 1
        ids = load(d, "marshal_ids")
        enums = load(d, "enums")
        schemas = load(d, "schemas")
        languages = load(d, "languages")
        analyzers = load(d, "analyzers")
        loaders = load(d, "loaders")
        listing = load(d, "listing")
        decompiler = load(d, "decompiler")
        sla = load(d, "sla")

        parts.append(id_table(f"{v}_elements", ids["elements"]))
        parts.append(id_table(f"{v}_attributes", ids["attributes"]))
        parts.append(id_table(f"{v}_builtin_type_ids", ids["builtin_type_ids"]))
        parts.append(id_table(f"{v}_source_types",
                              {k: e["storage_id"] for k, e in enums["source_type"].items()}))
        parts.append(id_table(f"{v}_comment_types", enums["comment_type"]))
        parts.append(id_table(f"{v}_option_types", enums["option_type"]))
        parts.append(id_table(f"{v}_relocation_status", enums["relocation_status"]))
        parts.append(id_table(f"{v}_symbol_types", enums["symbol_type"]))
        ranges = ", ".join(f"{{{lo}, {hi}}}" for lo, hi in enums["symbol_name_invalid"])
        parts.append(f"inline constexpr CodePointRange {v}_symbol_name_invalid[] = {{{ranges}}};\n")
        parts.append(name_table(f"{v}_symbol_type_display", enums["symbol_type_display"]))
        parts.append(id_table(f"{v}_ref_types", enums["ref_type"]))
        parts.append(id_table(f"{v}_program_tables",
                              {k: t["version"] for k, t in schemas["program"].items()}))
        parts.append(id_table(f"{v}_archive_tables",
                              {k: t["version"] for k, t in schemas["data_type_archive"].items()}))
        parts.append(layout_table(f"{v}_program_layouts", schemas["program"]))
        parts.append(layout_table(f"{v}_archive_layouts", schemas["data_type_archive"]))
        parts.append(layout_table(f"{v}_file_archive_layouts", schemas["data_type_file"]))
        fresh = schemas["new_program"]
        rows = ",\n".join(f"    {{{cstr(t['name'])}, {cstr(t.get('indexed_column', ''))}}}" for t in fresh["tables"])
        parts.append(f"inline constexpr NewTable {v}_new_program_tables[] = {{\n{rows}\n}};\n")
        # What new data type archives make: a .gdt's tables and a project archive's, in order.
        new_archive = schemas.get("new_archive", {})
        for kind in ("file", "project"):
            if new_archive.get(kind):
                rows = ",\n".join(f"    {{{cstr(t['name'])}, {cstr(t.get('indexed_column', ''))}}}" for t in new_archive[kind])
                parts.append(f"inline constexpr NewTable {v}_new_{kind}_archive_tables[] = {{\n{rows}\n}};\n")
        parts.append(layout_table(f"{v}_metadata_layout", {fresh["metadata_table"]: fresh["metadata"]}))
        parts.append(data_type_tables(v, load(d, "data_types")))
        parts.append(string_table(f"{v}_languages", languages.keys()))
        parts.append(string_table(f"{v}_analyzers", analyzers.keys()))
        parts.append(id_table(f"{v}_analyzer_priorities", {k: a["priority"] for k, a in analyzers.items()}))
        parts.append(name_table(f"{v}_loaders", {k: e["class"] for k, e in loaders.items()}))
        parts.append(listing_tables(v, listing))
        parts.append(decompiler_tables(v, decompiler))
        parts.append(elf_tables(v, load(d, "elf")))
        parts.append("\n")

        profiles.append(
            "  Profile{\n"
            f"      .ghidra_version = {cstr(prof['ghidra_version'])},\n"
            f"      .ghidra_revision = {cstr(prof['ghidra_revision'])},\n"
            f"      .ghidra_build_date = {cstr(prof['ghidra_build_date'])},\n"
            f"      .java_min = {int(prof['java_min'])},\n"
            f"      .program_db_version = {int(prof['program_db_version'])},\n"
            f"      .program_upgrade_required_before = {int(prof['program_upgrade_required_before'])},\n"
            f"      .data_type_archive_db_version = {int(prof['data_type_archive_db_version'])},\n"
            f"      .data_type_manager_db_version = {int(prof['data_type_manager_db_version'])},\n"
            f"      .sla_format_version = {int(sla['format_version'])},\n"
            f"      .sla_file_count = {int(sla['files'])},\n"
            f"      .element_ids = {v}_elements,\n"
            f"      .attribute_ids = {v}_attributes,\n"
            f"      .builtin_type_ids = {v}_builtin_type_ids,\n"
            f"      .symbol_name_invalid = {v}_symbol_name_invalid,\n"
            f"      .source_types = {v}_source_types,\n"
            f"      .comment_types = {v}_comment_types,\n"
            f"      .option_types = {v}_option_types,\n"
            f"      .relocation_status = {v}_relocation_status,\n"
            f"      .symbol_types = {v}_symbol_types,\n"
            f"      .symbol_type_display = {v}_symbol_type_display,\n"
            f"      .ref_types = {v}_ref_types,\n"
            f"      .program_tables = {v}_program_tables,\n"
            f"      .archive_tables = {v}_archive_tables,\n"
            f"      .program_layouts = {v}_program_layouts,\n"
            f"      .archive_layouts = {v}_archive_layouts,\n"
            f"      .file_archive_layouts = {v}_file_archive_layouts,\n"
            f"      .new_program_tables = {v}_new_program_tables,\n"
            + "".join(f"      .new_{kind}_archive_tables = {v}_new_{kind}_archive_tables,\n"
                      for kind in ("file", "project") if schemas.get("new_archive", {}).get(kind)) +
            f"      .metadata_layout = {v}_metadata_layout[0],\n"
            f"      .organizations = {v}_organizations,\n"
            f"      .compiler_organizations = {v}_compiler_organizations,\n"
            f"      .builtins = {v}_builtins,\n"
            f"      .languages = {v}_languages,\n"
            f"      .analyzers = {v}_analyzers,\n"
            f"      .analyzer_priorities = {v}_analyzer_priorities,\n"
            f"      .loaders = {v}_loaders,\n"
            f"      .listing_formats = {v}_listing_formats,\n"
            f"      .listing_display_options = {v}_listing_display_options,\n"
            f"      .listing_field_options = {v}_listing_field_options,\n"
            f"      .decompiler_options = {v}_decompiler_options,\n"
            f"      .decompiler_rules = {v}_decompiler_rules,\n"
            f"      .decompiler_actions = {v}_decompiler_actions,\n"
            f"      .decompiler_roots = {v}_decompiler_roots,\n"
            f"      .elf_default = {v}_elf_default,\n"
            f"      .elf_extensions = {v}_elf_extensions,\n"
            f"      .elf_relocations = {v}_elf_relocations,\n"
            "  }"
        )

    parts.append("inline constexpr Profile kProfiles[] = {\n" + ",\n".join(profiles) + ",\n};\n\n")
    parts.append("}  // namespace geryon::compat::generated\n")

    text = "".join(parts)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if not out_path.exists() or out_path.read_text(encoding="utf-8") != text:
        out_path.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
