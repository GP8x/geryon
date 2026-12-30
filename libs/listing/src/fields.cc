#include "fields.hh"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <utility>

#include "geryon/lang/sleigh.hh"
#include "geryon/listing/pcode.hh"

namespace geryon::listing {

namespace {

using program::Address;
using program::TypeKind;

const char kHex[] = "0123456789abcdef";

std::optional<std::uint32_t> segment_of(const Context& c, Address a) {
  if (!a.space->segmented) return std::nullopt;
  if (const program::MemoryBlock* b = c.block_at(a)) return b->segment;
  return std::nullopt;
}

bool is_code_unit(const Proxy& p) { return (p.kind == Proxy::Kind::CodeUnit || p.kind == Proxy::Kind::OpenData) && p.cu != nullptr; }

// --- AddressFieldFactory ---------------------------------------------------------------------

bool address_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p)) return false;
  const Address a = p.cu->address;
  // AddressFieldFactory's Address Display Options.
  constexpr std::string_view kOptions = "Address Field.Address Display Options";
  const auto flag = [&](std::string_view entry, bool fallback) {
    const auto v = c.config.options.state(kOptions, entry);
    return v ? *v == "true" : fallback;
  };
  int min_digits = 8;
  if (const auto v = c.config.options.state(kOptions, "MinHexDigits")) std::from_chars(v->data(), v->data() + v->size(), min_digits);
  const bool upper = flag("DisplayUpperCase", false), pad_zeros = flag("PadWithZeros", false), block_name = flag("ShowBlockName", false);
  const program::AddressSpace& s = *a.space;
  std::string text;
  if (s.segmented || s.is_stack() || (min_digits == 8 && !pad_zeros)) {
    // Ghidra's own toString(false, 8): segmented and stack addresses keep their form.
    text = program::ghidra_address_string(a, segment_of(c, a), false);
  } else {
    // GenericAddress.toString(false, minNumDigits): padded to the digits asked, never past the space's.
    const int max_digits = ((s.bits - 1) / 4) + 1;
    const int pad = std::min(pad_zeros ? 16 : min_digits, max_digits);
    std::uint64_t display = a.offset, mod = 0;
    if (s.word_size > 1) {
      mod = display % s.word_size;
      display /= s.word_size;
    }
    char buf[24];
    std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(display));
    const std::string hex = buf;
    if (static_cast<int>(hex.size()) < pad) text = std::string(static_cast<std::size_t>(pad) - hex.size(), '0');
    text += hex;
    if (mod != 0) {
      std::snprintf(buf, sizeof buf, ".%llx", static_cast<unsigned long long>(mod));
      text += buf;
    }
  }
  if (upper) std::ranges::transform(text, text.begin(), [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
  if (block_name) {
    if (const program::MemoryBlock* b = c.block_at(a)) {
      f.elements.emplace_back(b->name + ":" + text, Style::Address);
      return true;
    }
  }
  if (s.show_name) text = s.name + (s.is_overlay() ? "::" : ":") + text;
  f.elements.emplace_back(std::move(text), Style::Address);
  return true;
}

// --- BytesFieldFactory -----------------------------------------------------------------------

/// getStructureComponentAlignmentBytes: what's between a packed structure's component and the
/// next one.
std::vector<std::uint8_t> alignment_bytes(const Context& c, const Proxy& p) {
  if (p.component == nullptr) return {};
  const DataComponent& d = *p.component;
  if (!c.is_structure(d.parent_type) || c.types->find(c.types->typedef_base(d.parent_type))->packing < 0) return {};
  const DataComponent parent = c.parent_of(d);
  const int ordinal = d.path.back();
  std::uint64_t size = 0;
  if (ordinal == c.component_count(parent) - 1) {
    size = parent.last().offset - d.last().offset;
  } else {
    const auto next = c.component(parent, ordinal + 1);
    if (!next || next->address.offset <= d.last().offset + 1) return {};
    size = next->address.offset - d.last().offset - 1;
  }
  if (size == 0) return {};
  return c.bytes(Address{d.address.space, d.address.offset + static_cast<std::uint64_t>(d.length)}, static_cast<int>(size));
}

bool bytes_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p)) return false;
  const CodeUnit& cu = *p.cu;
  // Instructions show every parsed byte, even past a length override.
  const int n = cu.is_instruction() ? (p.instruction != nullptr ? p.instruction->proto_length : cu.length)
                                    : std::min(cu.length, 100);
  std::vector<std::uint8_t> bytes = c.bytes(cu.address, n);
  if (bytes.empty()) return false;
  const Options& o = c.config.options;
  if (cu.is_instruction() && o.boolean("Bytes Field.Reverse Instruction Byte Ordering", false) &&
      !c.program->big_endian()) {
    std::ranges::reverse(bytes);
  }
  const int group = std::max(1, o.integer("Bytes Field.Byte Group Size", 1));
  const std::string delim = o.text("Bytes Field.Delimiter", " ");
  const bool upper = o.boolean("Bytes Field.Display in Upper Case", false);
  // buildAttributedByteValues: `residual` bytes of the first group are already out.
  const auto add_bytes = [&](const std::vector<std::uint8_t>& values, int residual, Style style, bool delimit_last) {
    const char* digits = upper ? "0123456789ABCDEF" : kHex;
    std::string buf;
    int group_size = group - residual, in_group = 0;
    for (std::size_t i = 0; i < values.size(); ++i) {
      buf += digits[values[i] >> 4];
      buf += digits[values[i] & 0xf];
      if (++in_group == group_size) {
        in_group = 0;
        group_size = group;
        if (i + 1 < values.size() || delimit_last) buf += delim;
        f.elements.emplace_back(std::move(buf), style);
        buf.clear();
      }
    }
    if (in_group > 0) f.elements.emplace_back(std::move(buf), style);
  };
  // A packed structure's padding shows after the component before it.
  std::vector<std::uint8_t> padding;
  if (o.boolean("Bytes Field.Display Structure Alignment Bytes", true) && static_cast<int>(bytes.size()) == cu.length) padding = alignment_bytes(c, p);
  add_bytes(bytes, 0, Style::Bytes, !padding.empty());
  if (!padding.empty()) add_bytes(padding, static_cast<int>(bytes.size()) % group, Style::BytesAlignment, false);
  f.flow = Field::Flow::Packed;
  f.max_lines = o.integer("Bytes Field.Maximum Lines To Display", 3);
  return true;
}

// --- MnemonicFieldFactory --------------------------------------------------------------------

namespace {

/// The references from a code unit's operand (`op`; the mnemonic's is -1).
std::vector<const program::Reference*> operand_references(const Context& c, Address from, int op) {
  std::vector<const program::Reference*> out;
  if (auto it = c.refs->from().find(from); it != c.refs->from().end()) {
    for (const program::Reference& r : it->second) {
      if (r.op == op) out.push_back(&r);
    }
  }
  return out;
}

/// OperandFieldHelper.isUnderlined: by Underline References, none, all, or (Hidden) those with a
/// reference the text doesn't show: one not primary, or a data item's primary one.
bool operand_underlined(const Context& c, Address from, int op, bool primary_hidden) {
  const std::string choice = c.config.options.text("Operands Field.Underline References", "Hidden");
  if (choice == "None") return false;
  if (primary_hidden) return true;
  const auto refs = operand_references(c, from, op);
  if (choice == "Hidden") return std::ranges::any_of(refs, [](const program::Reference* r) { return !r->primary; });
  return !refs.empty();
}

void underline(Field& f) {
  for (Element& e : f.elements) {
    for (Run& r : e.runs) r.underline = true;
  }
}

}  // namespace

bool mnemonic_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p)) return false;
  const CodeUnit& cu = *p.cu;
  const Address at = p.component != nullptr ? p.component->address : cu.address;
  // Underline Fields With References: the code unit's mnemonic references.
  const auto mark = [&] {
    if (c.config.options.boolean("Mnemonic Field.Underline Fields With References", true) && !operand_references(c, at, -1).empty()) {
      underline(f);
    }
    return true;
  };
  if (cu.is_instruction()) {
    if (p.instruction == nullptr) {
      f.elements.emplace_back("BAD-Instruction", Style::BadPrototype);
      return true;
    }
    const program::Instruction& in = *p.instruction;
    const bool overridden = in.flow_override() != 0 || in.fallthrough_overridden() || in.length != in.proto_length;
    f.elements.emplace_back(in.mnemonic, overridden ? Style::MnemonicOverride : Style::Mnemonic);
    return mark();
  }
  if (p.component != nullptr && p.component->dynamic) {
    f.elements.emplace_back(p.component->type_name, Style::Mnemonic);
    return mark();
  }
  f.elements.emplace_back(cu.data != nullptr ? data_mnemonic(c, *cu.data) : std::string("??"), Style::Mnemonic);
  return mark();
}

// --- OperandFieldFactory ---------------------------------------------------------------------

/// DefaultDataType.getRepresentation: an undefined byte as hex with an 'h', and the
/// character when it's printable ASCII.
Element undefined_representation(const Context& c, Address a) {
  const std::vector<std::uint8_t> b = c.bytes(a, 1);
  if (b.empty()) return Element("??", Style::Scalar);
  Element out({"0123456789ABCDEF"[b[0] >> 4], "0123456789ABCDEF"[b[0] & 0xf], 'h'}, Style::Scalar);
  if (b[0] > 31 && b[0] < 128) out.runs.push_back({std::string("    ") + static_cast<char>(b[0]), Style::String});
  return out;
}

bool operands_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p)) return false;
  const CodeUnit& cu = *p.cu;
  const Options& o = c.config.options;
  const bool space_after = o.boolean("Operands Field.Add Space After Separator", false);
  if (cu.is_instruction()) {
    if (p.instruction == nullptr) return false;
    const program::Instruction& in = *p.instruction;
    std::vector<bool> between;  // per element: a separator between operands (a String, not a Character)
    const auto separator = [&](std::size_t i) {
      if (i >= in.separators.size() || !in.separators[i]) return;
      f.elements.emplace_back(*in.separators[i] + (space_after ? " " : ""), Style::Separator);
      between.resize(f.elements.size(), false);
      between.back() = true;
    };
    separator(0);
    // The raw p-code, for inferred variable markup; read only when there are operands.
    std::optional<std::vector<lang::PcodeOpData>> pcode;
    if (!in.operands.empty()) {
      if (auto ops = c.instructions->pcode(*cu.stored)) pcode = std::move(*ops);
    }
    for (std::size_t i = 0; i < in.operands.size(); ++i) {
      // An operand without representation objects adds no element.
      if (!in.operands[i].empty()) {
        Element e;
        for (program::OperandRun& r : c.markup->operand_runs(in, i, pcode ? &*pcode : nullptr, true)) {
          using K = program::OperandRun::Kind;
          const Style st = r.kind == K::Separator ? Style::Separator
                           : r.kind == K::Register ? Style::Register
                           : r.kind == K::Scalar || r.kind == K::Equate ? Style::Scalar
                           : r.kind == K::Address || r.kind == K::Label ? Style::Label
                           : r.kind == K::Variable ? Style::Variable
                                                   : Style::Default;
          e.runs.push_back({std::move(r.text), st, r.target});
          if (st == Style::Label && r.target.valid()) {
            if (const program::Symbol* s = c.primary_symbol(r.target)) e.runs.back().mark = c.symbols->provenance(*s);
          }
        }
        if (e.runs.empty()) e.runs.push_back({"", Style::Default});
        if (operand_underlined(c, cu.address, static_cast<int>(i), false)) {
          for (Run& r : e.runs) r.underline = true;
        }
        f.elements.push_back(std::move(e));
      }
      separator(i + 1);
    }
    if (f.elements.empty()) return false;
    f.max_lines = o.integer("Operands Field.Maximum Lines To Display", 2);
    if (o.boolean("Operands Field.Wrap on Semicolons", false)) {
      // breakIntoLines: a new line after each ';' of an operand's representation.
      between.resize(f.elements.size(), false);
      std::vector<Element> lines(1);
      for (std::size_t i = 0; i < f.elements.size(); ++i) {
        for (const Run& r : f.elements[i].runs) {  // copied: the field keeps its elements on one line
          // A ';' Character: the operand's characters come as Separator runs, merged.
          if (between[i] || r.style != Style::Separator || r.text.find(';') == std::string::npos) {
            lines.back().runs.push_back(r);
            continue;
          }
          std::size_t from = 0;
          for (std::size_t semi = r.text.find(';'); semi != std::string::npos; semi = r.text.find(';', from)) {
            Run piece = r;
            piece.text = r.text.substr(from, semi + 1 - from);
            lines.back().runs.push_back(std::move(piece));
            lines.emplace_back();
            from = semi + 1;
          }
          if (from < r.text.size()) {
            Run rest = r;
            rest.text = r.text.substr(from);
            lines.back().runs.push_back(std::move(rest));
          }
        }
      }
      std::erase_if(lines, [](const Element& e) { return e.runs.empty(); });  // no empty lines
      if (lines.size() > 1) {
        f.elements = std::move(lines);
        f.flow = Field::Flow::Lines;
      }
    }
    return true;
  }
  if (p.component != nullptr && p.component->dynamic) return false;  // values of dynamic components wait
  if (cu.data == nullptr) {
    f.elements.push_back(undefined_representation(c, cu.address));
    return true;
  }
  // CodeUnitFormat.getDataValueRepresentation: a type too big for the item, its reference's
  // label, an equate for its value, else the value.
  const program::DefinedData& d = *cu.data;
  // A data item's primary reference is hidden unless its label is what shows.
  const bool has_primary = std::ranges::any_of(operand_references(c, cu.address, 0), [](const program::Reference* r) { return r->primary; });
  const auto mark = [&](bool primary_hidden) {
    if (operand_underlined(c, cu.address, 0, primary_hidden)) underline(f);
    return true;
  };
  const int type_length = c.types->length(d.type);
  if ((d.length != 0 || !c.types->zero_length(d.type)) && type_length > d.length) {
    f.elements.emplace_back("Data type \"" + c.types->display_name(d.type) + "\" is too big for available space. Size = " +
                                std::to_string(type_length) + " bytes, available = " + std::to_string(d.length) + " bytes",
                            Style::BadReference);
    f.flow = Field::Flow::Wrapped;  // shouldWordWrap: it has an error
    return mark(has_primary);
  }
  if (auto label = c.markup->data_reference(d)) {
    f.elements.emplace_back(std::move(*label), Style::Label);
    return mark(false);
  }
  if (auto error = program::pointer_error(*c.program, *c.types, *c.settings, d)) {
    f.elements.emplace_back(std::move(*error), Style::BadReference);
    return mark(has_primary);
  }
  auto value = program::value_representation(*c.program, *c.types, *c.settings, c.config.guids, d);
  const bool string = program::string_data(*c.program, *c.types, *c.settings, d).has_string_value;
  f.elements.emplace_back(value ? *value : "<" + value.error().message + ">", !value ? Style::Error : string ? Style::String : Style::Scalar);
  // A translation the AI made shows as AI work does.
  if (value && c.settings->translation(d.address) != nullptr) {
    const program::Provenance by = c.translation_provenance(d.address);
    for (Run& r : f.elements.back().runs) r.mark = by;
  }
  mark(has_primary);
  // shouldWordWrap: with Enable Word Wrapping, a string's or an enum's value.
  if (value && o.boolean("Operands Field.Enable Word Wrapping", false)) {
    const program::DataTypeRecord* t = c.types->find(d.type);
    if ((t != nullptr && t->kind == program::TypeKind::Enum) || string) {
      f.flow = Field::Flow::Wrapped;
      f.max_lines = o.integer("Operands Field.Maximum Lines To Display", 2);
    }
  }
  return true;
}

// --- ParallelInstructionFieldFactory ---------------------------------------------------------

bool parallel_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p) || !p.cu->is_instruction()) return false;
  // The language's ParallelInstructionLanguageHelper; Ghidra's only one is Hexagon's, which
  // marks instructions inside a packet by their packetOffset context.
  const auto& props = c.program->language_properties();
  auto helper = props.find("parallelInstructionHelperClass");
  if (helper == props.end() || !helper->second.ends_with("HexagonParallelInstructionHelper")) return false;
  const program::Register* reg = c.program->registers().find("packetOffset");
  if (reg == nullptr) return false;
  auto v = c.registers->value(*reg, p.cu->address);
  if (!v || !v->has_value() || v->unsigned_hex() == "0") return false;
  f.elements.emplace_back("||", Style::Parallel);
  return true;
}

// --- PcodeFieldFactory -----------------------------------------------------------------------

bool pcode_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p) || !p.cu->is_instruction()) return false;
  auto ops = c.instructions->pcode(*p.cu->stored, true);  // getPcode(true): with overrides
  if (!ops) {
    f.elements.emplace_back("<" + ops.error().message + ">", Style::Error);
    return true;
  }
  const Options& o = c.config.options;
  f.elements = format_pcode(*c.program, *ops, c.instructions->user_op_names(), o.boolean("Pcode Field.Display Raw Pcode", false),
                            o.integer("Pcode Field.Maximum Lines To Display", 30));
  f.flow = Field::Flow::Lines;
  return !f.elements.empty();
}

// --- Open/close fields -----------------------------------------------------------------------

bool has_components(const Context& c, const CodeUnit& cu) {
  if (cu.data == nullptr) return false;
  const std::int64_t base = c.types->typedef_base(cu.data->type);
  const program::DataTypeRecord* t = c.types->find(base);
  if (t == nullptr) return false;
  if (t->kind == TypeKind::Array) return t->count > 0;
  if (t->kind == TypeKind::Composite) return !t->components.empty() || t->num_components > 0;
  if (auto dyn = program::dynamic_components(*c.program, *c.types, *cu.data)) return !dyn->empty();
  return false;
}

bool open_close_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p)) return false;
  const int indent = p.component != nullptr ? static_cast<int>(p.component->path.size()) : 0;
  if (!has_components(c, *p.cu)) {
    if (indent == 0) return false;
    f.widget = Field::Widget::Indent;  // IndentField: a component that doesn't open
    f.indent = indent;
    return true;
  }
  f.widget = Field::Widget::OpenClose;
  f.open = p.open;
  f.indent = indent;
  f.data = p.cu->address;
  if (p.component != nullptr) f.data_path = p.component->path;
  return true;
}

bool field_name_field(Context& c, const Proxy& p, Field& f) {
  if (p.kind != Proxy::Kind::OpenData || p.component == nullptr) return false;
  const DataComponent& d = *p.component;
  // An array's element: its index as Array Index Format says (FieldNameFieldFactory.IndexFormat).
  if (d.field_name.starts_with('[') && !d.path.empty()) {
    const std::string format = c.config.options.text("Array Options.Array Index Format", "decimal");
    const int radix = format == "hex" ? 16 : format == "octal" ? 8 : format == "binary" ? 2 : 10;
    const std::string prefix = format == "hex" ? "0x" : format == "octal" ? "0" : "", postfix = format == "binary" ? "b" : "";
    std::string digits;
    for (unsigned v = static_cast<unsigned>(d.path.back()); digits.empty() || v != 0; v /= static_cast<unsigned>(radix)) digits.insert(digits.begin(), "0123456789abcdef"[v % static_cast<unsigned>(radix)]);
    f.elements.emplace_back("[" + prefix + digits + postfix + "]", Style::FieldName);
    return true;
  }
  f.elements.emplace_back(d.field_name, Style::FieldName);
  return true;
}

bool function_open_close_field(Context&, const Proxy& p, Field& f) {
  if (p.kind != Proxy::Kind::Function || p.function == nullptr) return false;
  f.widget = Field::Widget::FunctionOpenClose;
  f.open = p.open;
  f.data = p.function->entry;
  return true;
}

bool collapsed_code_field(Context& c, const Proxy& p, Field& f) {
  if (p.kind != Proxy::Kind::CodeUnit || p.cu == nullptr) return false;
  const program::Function* fn = c.function_containing(p.cu->address);
  if (fn == nullptr || fn->symbol == nullptr) return false;
  f.elements.emplace_back("<Collapsed: " + c.symbols->shown_name(*fn->symbol) + "()>", Style::CommentAuto);
  return true;
}

bool variables_open_close_field(Context&, const Proxy& p, Field& f) {
  if (p.kind != Proxy::Kind::Variable || !p.first) return false;
  f.widget = Field::Widget::VariablesOpenClose;
  f.open = p.variables_open;
  f.data = p.function->entry;
  return true;
}

// --- SeparatorFieldFactory and SpaceFieldFactory ------------------------------------------------

/// Ghidra's listing font advances this many pixels per '.'.
constexpr int kSeparatorCharWidth = 7;

bool separator_field(Context&, const Proxy& p, Field& f) {
  if (p.kind != Proxy::Kind::Address) return false;
  f.elements.emplace_back(std::string(static_cast<std::size_t>(f.width / kSeparatorCharWidth), '.'), Style::Separator);
  return true;
}

/// TaintFieldFactory: what the debugger's taint emulation found, so nothing in a listing.
bool no_field(Context&, const Proxy&, Field&) { return false; }

bool space_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p)) return false;
  auto it = c.spaces.find(p.cu->address);
  if (it == c.spaces.end() || it->second == 0) return false;
  f.flow = Field::Flow::Lines;
  for (std::int64_t i = 0; i < std::abs(it->second); ++i) f.elements.emplace_back(std::string(), Style::Default);
  return true;
}

// --- The offset fields (AbstractOffsetFieldFactory) ---------------------------------------------

std::string offset_text(const Context& c, std::string_view group, std::int64_t offset, std::string_view name) {
  const std::string prefix(group);
  char buf[32];
  if (c.config.options.boolean(prefix + ".Use Hex", true)) {
    std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(offset));
  } else {
    std::snprintf(buf, sizeof buf, "%lld", static_cast<long long>(offset));
  }
  return c.config.options.boolean(prefix + ".Show Name", false) ? std::string(name) + ":" + buf : std::string(buf);
}

bool file_offset_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p)) return false;
  const Address a = p.cu->address;
  std::string text;
  if (const program::MemoryBlock* b = c.block_at(a)) {
    const std::uint64_t in_block = a.offset - b->start.offset;
    for (const program::SubBlock& sub : b->subs) {
      if (sub.type != program::SubBlock::FileBytes || in_block < sub.offset || in_block - sub.offset >= sub.length) continue;
      const auto& files = c.program->file_bytes();
      const auto file = std::ranges::find_if(files, [&](const program::FileBytes& fb) { return fb.id == sub.int_data; });
      text = offset_text(c, "File Offset Field", sub.long_data + static_cast<std::int64_t>(in_block - sub.offset), file != files.end() ? file->name : "");
      break;
    }
  }
  f.elements.emplace_back(std::move(text), Style::Offset);
  return true;
}

bool function_offset_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p)) return false;
  const Address a = p.cu->address;
  std::string text;
  if (const program::Function* fn = c.function_containing(a)) {
    text = offset_text(c, "Function Offset Field", static_cast<std::int64_t>(a.offset - fn->entry.offset),
                       fn->symbol != nullptr ? c.symbols->shown_name(*fn->symbol) : "");
  }
  f.elements.emplace_back(std::move(text), Style::Offset);
  return true;
}

bool imagebase_offset_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p)) return false;
  const Address a = p.cu->address, base = c.program->image_base();
  std::string text;
  if (a.space == base.space) text = offset_text(c, "Imagebase Offset Field", static_cast<std::int64_t>(a.offset - base.offset), "imagebase");
  f.elements.emplace_back(std::move(text), Style::Offset);
  return true;
}

bool block_offset_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p)) return false;
  const Address a = p.cu->address;
  std::string text;
  if (const program::MemoryBlock* b = c.block_at(a)) {
    text = offset_text(c, "MemoryBlock Offset Field", static_cast<std::int64_t>(a.offset - b->start.offset), b->name);
  }
  f.elements.emplace_back(std::move(text), Style::Offset);
  return true;
}

// --- InstructionMaskValueFieldFactory -------------------------------------------------------------

/// getFormattedBytes: each byte's bits, with dots between.
std::string mask_bits(const std::vector<std::uint8_t>& bytes) {
  std::string out;
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    if (i != 0) out += '.';
    for (int bit = 7; bit >= 0; --bit) out += (bytes[i] >> bit & 1) != 0 ? '1' : '0';
  }
  return out;
}

bool instruction_mask_field(Context& c, const Proxy& p, Field& f) {
  if (p.kind != Proxy::Kind::CodeUnit || p.cu == nullptr || !p.cu->is_instruction()) return false;
  auto masks = c.instructions->masks(*p.cu->stored);
  if (!masks) return false;
  const std::vector<std::uint8_t> memory = c.bytes(p.cu->address, static_cast<int>(masks->instruction.size()));
  if (memory.size() != masks->instruction.size()) return false;
  const auto line = [&](std::string label, const std::vector<std::uint8_t>& bytes, Style style) {
    Element e(std::move(label), Style::MaskLabel);
    e.runs.push_back(Run{mask_bits(bytes), style});
    f.elements.push_back(std::move(e));
  };
  const auto add = [&](const std::string& name, const std::vector<std::uint8_t>& mask) {
    std::vector<std::uint8_t> value = mask;
    for (std::size_t i = 0; i < value.size(); ++i) value[i] &= memory[i];
    line("M[" + name + "]: ", mask, Style::MaskBits);
    line("V[" + name + "]: ", value, Style::MaskValue);
  };
  add("m", masks->instruction);
  for (std::size_t i = 0; i < masks->operands.size(); ++i) add(std::to_string(i), masks->operands[i]);
  f.flow = Field::Flow::Lines;
  return true;
}

// --- ArrayValuesFieldFactory --------------------------------------------------------------------

bool array_values_field(Context& c, const Proxy& p, Field& f) {
  if (p.component == nullptr) return false;
  const DataComponent parent = c.parent_of(*p.component);
  const int per_line = c.array_values_per_line();
  const int index = p.component->path.back();
  const int remaining = c.component_count(parent) - index;
  const int count = std::min(remaining, per_line);
  const bool last_line = remaining <= count;
  for (int i = 0; i < count; ++i) {
    const auto child = c.component(parent, index + i);
    if (!child) continue;
    const program::DefinedData d = child->defined();
    auto value = program::value_representation(*c.program, *c.types, *c.settings, c.config.guids, d);
    std::string text = value ? *value : "<" + value.error().message + ">";
    // Padded to a decent minimum, for readability.
    const std::size_t minimum = static_cast<std::size_t>(child->length) * 3 + 1;
    if (text.size() < minimum) text.insert(0, minimum - text.size(), ' ');
    if (!last_line || i != count - 1) text += ',';
    f.elements.emplace_back(std::move(text), Style::ArrayValues);
  }
  f.flow = Field::Flow::Packed;
  f.max_lines = per_line;
  return true;
}

/// Formats a field can sit in, as its factory's acceptsType says.
constexpr unsigned in(std::initializer_list<Formats::Model> models) {
  unsigned out = 0;
  for (const Formats::Model m : models) out |= 1U << m;
  return out;
}
constexpr unsigned kUnit = in({Formats::CodeUnit}), kData = in({Formats::CodeUnit, Formats::OpenData}),
                   kAnyData = in({Formats::CodeUnit, Formats::OpenData, Formats::Array}), kFunction = in({Formats::Function}),
                   kVariable = in({Formats::Variable});

struct Entry {
  std::string_view name;
  Factory code_unit;  ///< in the divider, plate, code unit, open data and array formats
  Factory function;   ///< in the function format
  Factory variable;   ///< in the variable format
  unsigned formats;
};

constexpr Entry kFactories[] = {
    {"Address", address_field, nullptr, nullptr, kAnyData},
    {"Bytes", bytes_field, nullptr, nullptr, kData},
    {"Mnemonic", mnemonic_field, nullptr, nullptr, kData},
    {"Operands", operands_field, nullptr, nullptr, kData},
    {"Parallel ||", parallel_field, nullptr, nullptr, kUnit},
    {"PCode", pcode_field, nullptr, nullptr, kData},
    {"+", open_close_field, function_open_close_field, variables_open_close_field, kAnyData | kFunction | kVariable},
    {"Field Name", field_name_field, nullptr, nullptr, in({Formats::OpenData, Formats::Array})},
    {"Collapsed Code", collapsed_code_field, nullptr, nullptr, in({Formats::Divider})},
    {"Label", label_field, nullptr, nullptr, kData},
    {"XRef Header", xref_header_field, nullptr, nullptr, kData},
    {"XRef", xref_field, nullptr, nullptr, kData},
    {"Plate Comment", plate_field, nullptr, nullptr, kData | in({Formats::Plate})},
    {"Pre-Comment", pre_comment_field, nullptr, nullptr, kData},
    {"Post-Comment", post_comment_field, nullptr, nullptr, kData},
    {"Memory Block Start", memory_block_start_field, nullptr, nullptr, in({Formats::Plate})},
    {"EOL Comment", eol_comment_field, nullptr, nullptr, kData},
    {"Source Map", source_map_field, nullptr, nullptr, kUnit},
    {"Register Transition", register_transition_field, nullptr, nullptr, kUnit},
    {"Stack Depth", stack_depth_field, nullptr, nullptr, kUnit},
    {"Register", nullptr, register_field, nullptr, kFunction},
    {"Function Signature", nullptr, function_signature_field, nullptr, kFunction},
    {"Thunked-Function", nullptr, thunked_function_field, nullptr, kFunction},
    {"Function Call-Fixup", nullptr, call_fixup_field, nullptr, kFunction},
    {"Function Tags", nullptr, function_tags_field, nullptr, kFunction},
    {"Function Repeatable Comment", nullptr, function_repeatable_comment_field, nullptr, kFunction},
    {"Variable Type", nullptr, nullptr, variable_type_field, kVariable},
    {"Variable Location", nullptr, nullptr, variable_location_field, kVariable},
    {"Variable Name", nullptr, nullptr, variable_name_field, kVariable},
    {"Variable Comment", nullptr, nullptr, variable_comment_field, kVariable},
    {"Variable XRef Header", nullptr, nullptr, variable_xref_header_field, kVariable},
    {"Variable XRef", nullptr, nullptr, variable_xref_field, kVariable},
    {"Separator", separator_field, nullptr, nullptr, in({Formats::Divider})},
    {"Taint", no_field, nullptr, nullptr, kUnit},
    {"Space", space_field, nullptr, nullptr, kUnit},
    {"File Offset", file_offset_field, nullptr, nullptr, kAnyData},
    {"Function Offset", function_offset_field, nullptr, nullptr, kAnyData},
    {"Imagebase Offset", imagebase_offset_field, nullptr, nullptr, kAnyData},
    {"MemoryBlock Offset", block_offset_field, nullptr, nullptr, kAnyData},
    {"Array Values", array_values_field, nullptr, nullptr, in({Formats::Array})},
    {"Var Assign", assigned_variable_field, nullptr, nullptr, kUnit},
    {"Instr Mask/Value", instruction_mask_field, nullptr, nullptr, kUnit},
    {"Function Purge", nullptr, function_purge_field, nullptr, kFunction},
    {"Signature Source", nullptr, signature_source_field, nullptr, kFunction},
};

}  // namespace

std::vector<std::string> available_fields(Formats::Model model) {
  std::vector<std::string> out = {"Spacer"};
  for (const Entry& e : kFactories) {
    if (factory_for(model, e.name) != nullptr) out.emplace_back(e.name);
  }
  std::ranges::sort(out);
  return out;
}

Factory factory_for(Formats::Model model, std::string_view name) {
  for (const Entry& e : kFactories) {
    if (e.name != name || (e.formats & (1U << model)) == 0) continue;
    switch (model) {
      case Formats::Function:
        return e.function;
      case Formats::Variable:
        return e.variable;
      default:
        return e.code_unit;
    }
  }
  return nullptr;
}

namespace {

/// DataType.getMnemonic(settings): `style` is the data's "mnemonic" setting
/// (DataTypeMnemonicSettingsDefinition: 0 default, 1 assembly, 2 C).
std::string type_mnemonic(const Context& c, std::int64_t id, int style, int depth) {
  const program::DataTypeManager& t = *c.types;
  if (id == 0 || depth > 32) return "??";
  const program::DataTypeRecord* r = t.find(id);
  if (r == nullptr) return t.display_name(id);
  switch (r->kind) {
    case TypeKind::Builtin: {
      const compat::BuiltinType* b = r->builtin;
      if (b == nullptr || b->mnemonic.empty()) return t.name(id);
      if (style < 2) return std::string(b->mnemonic[static_cast<std::size_t>(style)]);
      // The C mnemonic depends on the data organization.
      const auto& orgs = c.program->profile().organizations;
      const auto org = static_cast<std::size_t>(&t.organization() - orgs.data());
      const std::size_t i = b->mnemonic.size() > 3 && org < b->mnemonic.size() - 2 ? 2 + org : 2;
      return std::string(b->mnemonic[std::min(i, b->mnemonic.size() - 1)]);
    }
    case TypeKind::Pointer:
      if (r->target <= 0) return "addr";
      return type_mnemonic(c, r->target, style, depth + 1) + " *";
    case TypeKind::Array: {
      // DataTypeUtilities.getMnemonic: the innermost element's mnemonic, then every dimension.
      std::string dims;
      const program::DataTypeRecord* a = r;
      std::int64_t base = id;
      while (a != nullptr && a->kind == TypeKind::Array) {
        dims += "[" + std::to_string(a->count) + "]";
        base = a->target;
        a = t.find(base);
      }
      return type_mnemonic(c, base, style, depth + 1) + dims;
    }
    case TypeKind::FunctionDef:
      return t.prototype(*r);
    default:
      return t.display_name(id);
  }
}

}  // namespace

std::string data_mnemonic(const Context& c, const program::DefinedData& d) {
  // getMnemonicStyle: the setting if it's a valid style, else assembly.
  int style = 1;
  if (const program::DataSettings::Value* v = c.settings->find(*c.types, d, "mnemonic"); v && v->number) {
    if (*v->number >= 0 && *v->number <= 2) style = static_cast<int>(*v->number);
  }
  std::string m = type_mnemonic(c, d.type, style, 0);
  if (c.config.options.boolean("Mnemonic Field.Show Data Mutability", false)) {
    // CodeUnitFormat.getMnemonicRepresentation: the "mutability" setting (1 volatile, 2 constant).
    if (const program::DataSettings::Value* v = c.settings->find(*c.types, d, "mutability"); v && v->number) {
      if (*v->number == 2) m = "const " + m;
      if (*v->number == 1) m = "volatile " + m;
    }
  }
  return m;
}

}  // namespace geryon::listing
