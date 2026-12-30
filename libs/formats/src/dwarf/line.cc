// DWARFLine, DWARFFile and DWARFLineProgramExecutor: a unit's line table and its program's rows.

#include "geryon/formats/dwarf/line.hh"

#include <cstdio>
#include <stdexcept>

namespace geryon::formats::dwarf {

namespace {

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

bool slash(char c) { return c == '/' || c == '\\'; }

/// new DWARFFile(name).
LineFile named(std::string name) {
  LineFile f;
  f.name = std::move(name);
  return f;
}

/// isAbsolutePath.
bool absolute(std::string_view s) { return (!s.empty() && slash(s[0])) || (s.size() > 3 && s[1] == ':' && slash(s[2])); }

/// fixupDir: "." is the compile directory, a relative one under it.
LineFile fixup_dir(LineFile dir, const std::string& compile_dir) {
  if (!compile_dir.empty()) {
    if (dir.name == ".") {
      dir.name = compile_dir;
    } else if (!absolute(dir.name)) {
      dir.name = append_path(compile_dir, dir.name);
    }
  }
  return dir;
}

/// DWARFLineContentType.Def: a content type's id and form.
struct ContentDef {
  int id = 0;
  AttributeDef def;
};

constexpr int kPath = 1, kDirectoryIndex = 2, kTimestamp = 3, kSize = 4, kMd5 = 5;  // DW_LNCT_*

std::vector<ContentDef> read_content_defs(BinaryReader& r) {
  std::vector<ContentDef> out;
  const int count = r.next_u8();
  for (int i = 0; i < count; ++i) {
    // DWARFAttributeDef.read: an id and form of 0 read as none, which Java then fails on.
    auto d = read_attribute_def(r);
    if (!d) throw IoError("A line table entry format of 0 and 0");
    out.push_back({d->raw_id, *d});
  }
  return out;
}

LineFile read_file_v5(BinaryReader& r, const std::vector<ContentDef>& defs, int int_size, const LineContext& unit) {
  std::optional<std::string> name;
  LineFile f;
  for (const ContentDef& d : defs) {
    FormContext context{r, unit.pointer_size, int_size, d.def, unit.charset, unit.string_of};
    const AttributeValue v = read_value(d.def.form, context);
    switch (d.id) {
      case kPath:
        if (const auto* s = std::get_if<StringValue>(&v)) {
          name = s->value;
        } else {
          name.reset();
        }
        break;
      case kDirectoryIndex: {
        const auto* n = std::get_if<NumericValue>(&v);
        f.directory_index = n != nullptr ? n->unsigned_int_exact() : -1;
        break;
      }
      case kTimestamp: {
        const auto* n = std::get_if<NumericValue>(&v);
        f.modification_time = n != nullptr ? n->value() : 0;
        break;
      }
      case kSize: {
        const auto* n = std::get_if<NumericValue>(&v);
        f.length = n != nullptr ? n->unsigned_value() : 0;
        break;
      }
      case kMd5: {
        const auto* b = std::get_if<BlobValue>(&v);
        f.md5 = b != nullptr ? std::optional(b->bytes) : std::nullopt;
        break;
      }
      default: break;
    }
  }
  if (!name) throw IoError("No name value for DWARFLine file");
  f.name = std::move(*name);
  return f;
}

}  // namespace

std::string append_path(std::string_view a, std::string_view b) {
  std::string out;
  for (std::string_view path : {a, b}) {
    if (path.empty()) continue;
    const bool ends = !out.empty() && slash(out.back());
    const bool starts = slash(path[0]);
    if (!ends && !starts && !out.empty()) {
      out += '/';
    } else if (starts && ends) {
      path.remove_prefix(1);
    }
    out += path;
  }
  return out;
}

const LineFile& LineTable::directory(int index) const {
  if (0 <= index && index < static_cast<int>(directories.size())) return directories[static_cast<std::size_t>(index)];
  throw IoError("Invalid dir index " + std::to_string(index) + " for line table at 0x" + hex(static_cast<std::uint64_t>(start)) + ": ");
}

const LineFile& LineTable::file(int index) const {
  if (version < 5) {
    if (0 < index && index <= static_cast<int>(files.size())) return files[static_cast<std::size_t>(index - 1)];
  } else if (0 <= index && index < static_cast<int>(files.size())) {
    return files[static_cast<std::size_t>(index)];
  }
  throw IoError("Invalid file index " + std::to_string(index) + " for line table at 0x" + hex(static_cast<std::uint64_t>(start)) + ": ");
}

std::string LineTable::path_of(const LineFile& f) const {
  try {
    const std::string dir = f.directory_index >= 0 ? directory(f.directory_index).name : std::string();
    return append_path(dir, f.name);
  } catch (const IoError&) {
    return f.name;
  }
}

LineTable read_line_table(BinaryReader& r, int default_int_size, const LineContext& unit) {
  LineTable t;
  t.start = static_cast<std::int64_t>(r.index());
  const auto length = read_length(r, default_int_size);
  if (!length) throw DwarfError("Invalid DWARFLine length at 0x" + hex(static_cast<std::uint64_t>(t.start)));
  t.length = length->length;
  t.int_size = length->int_size;
  t.end = static_cast<std::int64_t>(r.index()) + length->length;
  t.version = r.next_u16();
  const std::string compile_dir = unit.compile_directory && unit.compile_directory->find_first_not_of(" \t\n\r\f\v") != std::string::npos ? *unit.compile_directory : "";
  const auto common = [&] {
    t.minimum_instruction_length = r.next_u8();
  };
  if (t.version < 5) {
    const std::int64_t header_length = static_cast<std::int64_t>(r.next_value(t.int_size));
    t.opcodes_start = static_cast<std::int64_t>(r.index()) + header_length;
    common();
    t.maximum_operations_per_instruction = t.version >= 4 ? r.next_u8() : 1;
  } else {
    t.address_size = r.next_u8();
    t.segment_selector_size = r.next_u8();
    const std::int64_t header_length = static_cast<std::int64_t>(r.next_value(t.int_size));
    t.opcodes_start = static_cast<std::int64_t>(r.index()) + header_length;
    common();
    t.maximum_operations_per_instruction = r.next_u8();
  }
  t.default_is_stmt = r.next_u8() != 0;
  t.line_base = r.next_s8();
  t.line_range = r.next_u8();
  t.opcode_base = r.next_u8();
  t.standard_opcode_lengths.assign(static_cast<std::size_t>(t.opcode_base), 0);
  if (t.opcode_base > 0) t.standard_opcode_lengths[0] = 1;
  for (int i = 1; i < t.opcode_base; ++i) t.standard_opcode_lengths[static_cast<std::size_t>(i)] = r.next_u8();
  if (t.version < 5) {
    t.directories.push_back(named(compile_dir));
    for (std::string dir = r.next_string_in(unit.charset); !dir.empty(); dir = r.next_string_in(unit.charset)) {
      t.directories.push_back(fixup_dir(named(std::move(dir)), compile_dir));
    }
    // DWARFFile.readV4 until an empty name.
    while (true) {
      std::string name = r.next_string_in(unit.charset);
      if (name.empty()) break;
      LineFile f;
      f.name = std::move(name);
      f.directory_index = r.next_unsigned_var_int_exact(false);
      f.modification_time = r.next_leb128(false);
      f.length = r.next_leb128(false);
      t.files.push_back(std::move(f));
    }
    return t;
  }
  const auto dir_defs = read_content_defs(r);
  const int directories = r.next_unsigned_var_int_exact(false);
  for (int i = 0; i < directories; ++i) t.directories.push_back(fixup_dir(read_file_v5(r, dir_defs, t.int_size, unit), compile_dir));
  const auto file_defs = read_content_defs(r);
  const int files = r.next_unsigned_var_int_exact(false);
  for (int i = 0; i < files; ++i) t.files.push_back(read_file_v5(r, file_defs, t.int_size, unit));
  return t;
}

namespace {

/// DWARFUtil.toString of the opcode classes' constants: the name, else "Unknown DWARF Value: 0x<unsigned>".
std::string standard_name(int op) {
  static constexpr std::string_view kNames[] = {"",
                                                "DW_LNS_copy",
                                                "DW_LNS_advance_pc",
                                                "DW_LNS_advance_line",
                                                "DW_LNS_set_file",
                                                "DW_LNS_set_column",
                                                "DW_LNS_negate_statement",
                                                "DW_LNS_set_basic_block",
                                                "DW_LNS_const_add_pc",
                                                "DW_LNS_fixed_advanced_pc",
                                                "DW_LNS_set_prologue_end",
                                                "DW_LNS_set_epilog_begin",
                                                "DW_LNS_set_isa"};
  if (op >= 1 && op <= 12) return std::string(kNames[op]);
  return "Unknown DWARF Value: 0x" + hex(static_cast<std::uint32_t>(op));
}

std::string extended_name(int op) {
  switch (op) {
    case 1: return "DW_LNE_end_sequence";
    case 2: return "DW_LNE_set_address";
    case 3: return "DW_LNE_define_file";
    case 4: return "DW_LNE_set_discriminator";
    case 0x80: return "DW_LNE_lo_user";
    case 0xff: return "DW_LNE_hi_user";
    default: return "Unknown DWARF Value: 0x" + hex(static_cast<std::uint32_t>(op));
  }
}

}  // namespace

std::vector<LineRow> line_rows(const ByteProvider& debug_line, bool little_endian, const LineTable& t, int pointer_size, bool address_0_is_tombstone) {
  std::vector<LineRow> rows;
  BinaryReader r(debug_line, little_endian, static_cast<std::uint64_t>(t.opcodes_start));
  LineRow fresh;
  fresh.is_statement = t.default_is_stmt;
  LineRow state = fresh;
  // Java's integer division by a line range of 0 is an ArithmeticException, out of every catch.
  const auto line_range = [&] {
    if (t.line_range == 0) throw std::domain_error("/ by zero");
    return t.line_range;
  };
  const std::int64_t end = t.end;
  while (static_cast<std::int64_t>(r.index()) < end) {
    const int opcode = r.next_u8();
    if (opcode == 0) {
      // executeExtended: its length, then its opcode as a signed byte.
      const int length = r.next_unsigned_var_int_exact(false);
      const std::uint64_t old = r.index();
      const int extended = r.next_s8();
      const std::string name = extended_name(extended);
      switch (extended) {
        case 1: {  // DW_LNE_end_sequence
          state.end_sequence = true;
          LineRow row = state;
          --row.address;
          rows.push_back(row);
          state = fresh;
          break;
        }
        case 2:  // DW_LNE_set_address
          state.address = static_cast<std::int64_t>(r.next_value(pointer_size));
          state.tombstone = address_0_is_tombstone && state.address == 0;
          break;
        case 3:  // DW_LNE_define_file, read and not used
          (void)r.next_utf8_string();
          (void)r.next_unsigned_var_int_exact(false);
          (void)r.next_leb128(false);
          (void)r.next_leb128(false);
          break;
        case 4: state.discriminator = r.next_leb128(false); break;  // DW_LNE_set_discriminator
        default: throw DwarfLineError("Unknown extended instruction: " + name);
      }
      if (old + static_cast<std::uint64_t>(length) != r.index()) {
        throw DwarfLineError("Bad extended opcode decoding, length mismatch @0x" + hex(old) + ": " + name);
      }
    } else if (opcode >= t.opcode_base) {
      // executeSpecial.
      const int adjusted = (opcode & 0xff) - t.opcode_base;
      const int address_increment = (adjusted / line_range()) & 0xff;
      const int line_increment = (t.line_base + adjusted % line_range()) & 0xff;
      state.line += static_cast<std::int8_t>(line_increment);
      state.address += static_cast<std::int64_t>(address_increment) * t.minimum_instruction_length;
      rows.push_back(state);
      state.basic_block = state.prologue_end = state.epilogue_begin = false;
      state.discriminator = 0;
    } else {
      switch (opcode) {
        case 1:  // DW_LNS_copy
          rows.push_back(state);
          state.discriminator = 0;
          state.basic_block = state.prologue_end = state.epilogue_begin = false;
          break;
        case 2: state.address += r.next_leb128(false) * t.minimum_instruction_length; break;  // DW_LNS_advance_pc
        case 3: state.line += r.next_var_int(true); break;                                     // DW_LNS_advance_line
        case 4: state.file = r.next_unsigned_var_int_exact(false); break;                      // DW_LNS_set_file
        case 5: state.column = r.next_unsigned_var_int_exact(false); break;                    // DW_LNS_set_column
        case 6: state.is_statement = !state.is_statement; break;                              // DW_LNS_negate_statement
        case 7: state.basic_block = true; break;                                               // DW_LNS_set_basic_block
        case 8: {                                                                              // DW_LNS_const_add_pc
          const int adjusted = 255 - t.opcode_base;
          state.address += static_cast<std::int64_t>(t.minimum_instruction_length) * ((adjusted / line_range()) & 0xff);
          break;
        }
        case 9: state.address += r.next_u16(); break;  // DW_LNS_fixed_advanced_pc
        case 10: state.prologue_end = true; break;      // DW_LNS_set_prologue_end
        case 11: state.epilogue_begin = true; break;    // DW_LNS_set_epilog_begin
        case 12: state.isa = r.next_leb128(false); break;  // DW_LNS_set_isa
        // Opcodes past these, however long the header says they are, aren't run.
        default: throw DwarfLineError("Unsupported standard opcode: " + standard_name(opcode));
      }
    }
  }
  return rows;
}

}  // namespace geryon::formats::dwarf
