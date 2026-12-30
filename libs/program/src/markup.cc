#include "geryon/program/markup.hh"

#include <algorithm>
#include <charconv>
#include <climits>
#include <cstdio>
#include <set>

#include "geryon/base/java_char.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/registers.hh"
#include "geryon/program/symbols.hh"

// A port of CodeUnitFormat.getOperandRepresentationList with CodeUnitFormatOptions (by
// default no namespaces, register and stack variable markup, no inferred variables and no
// extended references; block names are never shown), and of SymbolUtilities' dynamic label
// names with the data types' label prefixes.

namespace geryon::program {

namespace {

constexpr int kUnkLevel = 0, kSubLevel = 3, kExtLevel = 5;
constexpr const char* kDynamicPrefix[] = {"UNK_", "DAT_", "LAB_", "SUB_", "UNK_", "EXT_", "FUN_"};
constexpr int kRead = 1, kWrite = 2, kIndirect = 4;

bool is_memory(const Address& a) {
  if (!a.valid()) return false;
  const AddressSpace* s = a.space->is_overlay() ? a.space->overlay_base : a.space;
  return s->type == SpaceType::Ram || s->type == SpaceType::Code || s->type == SpaceType::Other;
}

Address physical(Address a) {
  if (a.valid() && a.space->is_overlay()) a.space = a.space->overlay_base;
  return a;
}

/// SymbolUtilities.getDiffString.
std::string diff_string(std::int64_t diff) {
  if (diff < 10) return std::to_string(diff);
  char buf[24];
  std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(diff));
  return buf;
}

std::int64_t subtract(Address a, Address b) { return static_cast<std::int64_t>(a.offset - b.offset); }

}  // namespace

namespace {

/// TemplateSimplifier.findMatchingEnd: the '>' closing a template that starts at `start`.
std::optional<std::size_t> template_end(const std::string& input, std::size_t start) {
  int nesting = 0;
  for (std::size_t i = start; i < input.size(); ++i) {
    if (input[i] == '>') {
      if (nesting == 0) return i;
      --nesting;
    } else if (input[i] == '<') {
      ++nesting;
    }
  }
  return std::nullopt;
}

/// TemplateSimplifier.doSimplify.
std::string simplify_at(const std::string& input, int depth, const TemplateOptions& options) {
  std::string out;
  std::size_t pos = 0;
  bool any = false;
  for (std::size_t i = 0; i < input.size(); ++i) {
    if (input[i] != '<') continue;
    auto end = template_end(input, i + 1);
    if (!end || *end <= i) continue;
    any = true;
    out += input.substr(pos, i - pos);
    const std::string templ = input.substr(i + 1, *end - i - 1);
    if (depth == 0) {
      out += "<" + (static_cast<int>(templ.size()) <= options.min_length ? templ : std::string()) + ">";
    } else {
      std::string inner = simplify_at(templ, depth - 1, options);
      if (static_cast<int>(inner.size()) > options.max_length) {
        // middleTruncate: the template's two ends, half the maximum each.
        const std::size_t part = std::min(static_cast<std::size_t>(std::max(0, options.max_length / 2)), templ.size());
        inner = templ.substr(0, part) + "..." + templ.substr(templ.size() - part);
      }
      out += "<" + inner + ">";
    }
    pos = *end + 1;
    i = *end;
  }
  if (!any) return input;
  return out + input.substr(pos);
}

}  // namespace

std::string simplify_template(const std::string& input, const TemplateOptions& options) {
  if (!options.enabled) return input;
  return simplify_at(input, options.depth, options);  // a negative depth: every level
}

namespace {

/// Varnode.intersects / contains over storage varnodes.
bool overlaps(const Varnode& v, const AddressSpace* s, std::int64_t off, int size) {
  if (v.address.space != s) return false;
  const auto a0 = static_cast<std::int64_t>(v.address.offset);
  const std::int64_t a1 = a0 + v.size - 1, b1 = off + size - 1;
  return !(b1 < a0 || off > a1);
}

/// Java int arithmetic for first-use offsets: negative offsets sort after the rest.
int shifted_use(int v) {
  if (v >= 0) return v;
  return static_cast<int>(static_cast<std::uint32_t>(INT_MAX) - static_cast<std::uint32_t>(v));
}

}  // namespace

/// StringDataInstance.makeStringLabel.
std::string make_string_label(const std::string& prefix, const std::u32string& str, int max_length) {
  bool needs_underscore = false;
  std::set<std::string_view> scripts;
  std::string buffer;
  for (std::size_t i = 0; i < str.size() && static_cast<int>(buffer.size()) < max_length; ++i) {
    const char32_t cp = str[i];
    if (cp >= 0x20 && cp < 0x7f && cp != ' ') {  // StringUtilities.isDisplayable
      if (needs_underscore) {
        if (!buffer.empty()) buffer += '_';
        needs_underscore = false;
      }
      buffer += static_cast<char>(cp);
    } else {
      scripts.insert(java_char::unicode_script(cp));
      needs_underscore = true;
    }
  }
  scripts.erase("LATIN");
  scripts.erase("COMMON");
  std::string summary;
  for (std::string_view s : scripts) summary += (summary.empty() ? "" : "_") + std::string(s);
  if (!summary.empty()) summary += "#";
  return prefix + summary + buffer;
}

/// One element of a representation list: an object of the default representation, or
/// markup text that replaced one.
struct OperandMarkup::Item {
  bool text = false;
  OpObject obj;
  std::string str;
  OperandRun::Kind kind = OperandRun::Kind::Label;  ///< what replaced text is
  Address target;                                   ///< where a replacing label leads
  bool auto_param = false;                          ///< a variable that's an auto-parameter
};

Result<OperandMarkup> OperandMarkup::create(const Program& program, const SymbolTable& symbols, const ReferenceTable& refs,
                                            const FunctionManager& functions, const DataTypeManager& types,
                                            const InstructionReader& instructions, Format format) {
  auto units = CodeUnits::load(program, types, instructions);
  if (!units) return std::unexpected(units.error());
  auto settings = DataSettings::load(program);
  if (!settings) return std::unexpected(settings.error());
  auto own_units = std::make_shared<const CodeUnits>(std::move(*units));
  auto own_settings = std::make_shared<const DataSettings>(std::move(*settings));
  auto m = create(program, symbols, refs, functions, types, std::move(format), *own_units, *own_settings);
  if (!m) return m;
  m->own_units_ = std::move(own_units);
  m->own_settings_ = std::move(own_settings);
  return m;
}

Result<OperandMarkup> OperandMarkup::create(const Program& program, const SymbolTable& symbols, const ReferenceTable& refs,
                                            const FunctionManager& functions, const DataTypeManager& types, Format format,
                                            const CodeUnits& units, const DataSettings& settings) {
  OperandMarkup m;
  m.format_ = std::move(format);
  m.read_type_ = compat::Profile::lookup(program.profile().ref_types, "READ").value_or(-1);
  m.data_type_ = compat::Profile::lookup(program.profile().ref_types, "DATA").value_or(-1);
  m.program_ = &program;
  m.symbols_ = &symbols;
  m.refs_ = &refs;
  m.functions_ = &functions;
  m.types_ = &types;
  m.units_ = &units;
  m.settings_ = &settings;
  // The first primary symbol at each address, in the table's order: sorted by address first (in
  // that order at each), then each goes in at the end.
  std::vector<std::pair<Address, const Symbol*>> primary;
  for (const Symbol& s : symbols.all()) {
    if (s.address.valid() && (is_memory(s.address) || s.address.space->type == SpaceType::External) && symbols.primary(s)) {
      primary.emplace_back(s.address, &s);
    }
  }
  const auto before = [](const auto& x, const auto& y) { return x.first < y.first; };
  if (!std::ranges::is_sorted(primary, before)) std::ranges::stable_sort(primary, before);
  for (const auto& [a, s] : primary) {
    if (m.primary_.empty() || m.primary_.rbegin()->first < a) m.primary_.emplace_hint(m.primary_.end(), a, s);
  }
  if (auto r = m.reload_equates(program); !r) return std::unexpected(r.error());
  for (const auto& e : program.profile().ref_types) {
    const std::string_view n = e.name;
    int f = 0;
    if (n == "READ" || n == "READ_IND" || n == "READ_WRITE" || n == "READ_WRITE_IND") f |= kRead;
    if (n == "WRITE" || n == "WRITE_IND" || n == "READ_WRITE" || n == "READ_WRITE_IND") f |= kWrite;
    if (n == "INDIRECTION" || n == "DATA_IND" || n == "READ_IND" || n == "WRITE_IND" || n == "READ_WRITE_IND") f |= kIndirect;
    m.ref_flags_[e.id] = f;
  }
  return m;
}

std::string equate_display_name(const Equate& equate, const DataTypeManager& types) {
  const std::string_view name = equate.name;
  if (!name.starts_with("dtID")) return equate.name;
  std::int64_t id = 0;
  if (const std::size_t colon = name.find(':'); colon != std::string_view::npos) {
    std::from_chars(name.data() + colon + 1, name.data() + name.size(), id);
  }
  for (const DataTypeRecord& t : types.all()) {
    if (t.kind != TypeKind::Enum || t.universal_id != id) continue;
    for (const auto& [text, value] : t.values) {
      if (value == equate.value) return text;
    }
    break;
  }
  // formatNameForEquateError.
  char hex[32];
  const std::uint64_t magnitude = equate.value < 0 ? -static_cast<std::uint64_t>(equate.value) : static_cast<std::uint64_t>(equate.value);
  std::snprintf(hex, sizeof hex, "0x%s%llx <BAD EQUATE>", equate.value < 0 ? "-" : "", static_cast<unsigned long long>(magnitude));
  return hex;
}

Result<void> OperandMarkup::reload_equates(const Program& program) {
  auto eqs = program.equates();
  if (!eqs) return std::unexpected(eqs.error());
  equates_.clear();
  for (const Equate& e : *eqs) {
    // OperandFieldFactory shows Equate.getDisplayName.
    const std::string shown = types_ != nullptr ? equate_display_name(e, *types_) : e.name;
    for (const EquateRef& r : e.refs) equates_[{r.address, r.operand}].emplace_back(shown, e.value);
  }
  return {};
}

void OperandMarkup::set_primary(Address a, const Symbol* symbol) {
  if (symbol == nullptr) {
    primary_.erase(a);
  } else {
    primary_[a] = symbol;
  }
}

std::string OperandMarkup::address_string(Address a) const {
  // SymbolUtilities.getAddressString: Address.toString() with ':' as '_'.
  std::optional<std::uint32_t> segment;
  if (a.space->segmented) {
    if (const MemoryBlock* b = program_->block_at(a)) segment = b->segment;
  }
  std::string s = ghidra_address_string(a, segment);
  std::ranges::replace(s, ':', '_');
  return s;
}

std::optional<OperandMarkup::CodeUnit> OperandMarkup::code_unit_containing(Address a) const {
  if (const program::CodeUnit* cu = units_->containing(a)) return CodeUnit{cu->address, cu->length, cu->is_instruction(), cu->data};
  // Undefined bytes are one-byte undefined data; outside memory there's no code unit.
  if (program_->block_at(a) == nullptr) return std::nullopt;
  return CodeUnit{a, 1, false, nullptr};
}

const Reference* OperandMarkup::primary_reference(Address from, int op) const {
  auto it = refs_->from().find(from);
  if (it == refs_->from().end()) return nullptr;
  for (const Reference& r : it->second) {
    if (r.op == op && r.primary) return &r;
  }
  return nullptr;
}

std::optional<OperandMarkup::Sym> OperandMarkup::primary_symbol(Address a) const {
  if (!a.valid()) return std::nullopt;
  const bool external = a.space->type == SpaceType::External;
  if (!is_memory(a) && !external) return std::nullopt;
  if (auto it = primary_.find(a); it != primary_.end()) {
    const Symbol* s = it->second;
    return Sym{s, a, symbols_->shown_name(*s), false, s->source == symbols_->default_source, symbols_->parent_namespace(*s)};
  }
  if (external) {
    for (const Symbol& s : symbols_->all()) {
      if (s.address == a) {
        return Sym{&s, a, symbols_->shown_name(s), false, s.source == symbols_->default_source, symbols_->parent_namespace(s)};
      }
    }
    return std::nullopt;
  }
  if (!refs_->levels().contains(a)) return std::nullopt;  // dynamic symbols exist where references point
  return Sym{nullptr, a, {}, true, true};  // named on demand (sym_name), as Ghidra's are
}

std::string OperandMarkup::sym_name(const Sym& s) const { return s.dynamic ? dynamic_name(s.address) : s.name; }

std::optional<OperandMarkup::Sym> OperandMarkup::symbol_for(const Reference& ref) const {
  // SymbolManager.getSymbol(Reference).
  if (is_memory(ref.to) && ref.symbol_id) {
    if (const Symbol* s = symbols_->find(*ref.symbol_id); s != nullptr && s->address == ref.to) {
      return Sym{s, s->address, symbols_->shown_name(*s), false, s->source == symbols_->default_source, symbols_->parent_namespace(*s)};
    }
  }
  if (ref.to.valid() && ref.to.space->type != SpaceType::External) {
    if (auto v = referenced_variable(ref)) {
      // A variable lives in its function's namespace.
      const Function* f = function_containing(ref.from);
      const std::int64_t parent = f != nullptr && f->symbol != nullptr ? f->symbol->id : 0;
      return Sym{nullptr, Address{}, v->name, false, v->source == symbols_->default_source, parent};
    }
  }
  return primary_symbol(ref.to);
}

const Function* OperandMarkup::function_containing(Address a) const { return functions_->containing(a); }

std::optional<Variable> OperandMarkup::referenced_variable(const Reference& ref) const {
  const int f = ref_flags_.contains(ref.type) ? ref_flags_.at(ref.type) : 0;
  return referenced_variable(ref.from, ref.to, (f & kWrite) == 0 && (f & (kRead | kIndirect)) != 0);
}

std::optional<Variable> OperandMarkup::referenced_variable(Address from, Address to, bool is_read, int size) const {
  // FunctionManagerDB.getReferencedVariable.
  const Function* func = function_containing(from);
  if (func == nullptr || !to.valid()) return std::nullopt;
  std::vector<Variable> params = functions_->parameters(*func);
  const std::vector<Variable> locals = functions_->local_variables(*func);
  const RegisterModel& regs = program_->registers();
  const Register* reg = regs.at(to.space, to.offset, std::max(size, 1));
  const auto matches = [&](const Variable& v) {
    if (v.storage.kind != VariableStorage::Kind::Varnodes) return false;
    for (const Varnode& vn : v.storage.varnodes) {
      if (reg != nullptr ? overlaps(vn, reg->space, static_cast<std::int64_t>(reg->offset), reg->min_bytes())
                         : overlaps(vn, to.space, static_cast<std::int64_t>(to.offset), 1)) {
        return true;
      }
    }
    return false;
  };
  std::optional<Variable> param;
  std::vector<const Variable*> candidates;
  for (const Variable& v : params) {
    if (matches(v)) param = v;
  }
  for (const Variable& v : locals) {
    if (matches(v)) candidates.push_back(&v);
  }
  int use = static_cast<int>(subtract(from, func->entry));
  if (is_read) {
    if (use == 0) return param;
    --use;
  }
  use = shifted_use(use);
  const Variable* best = nullptr;
  int best_use = 0;
  for (const Variable* v : candidates) {
    const int first = shifted_use(v->first_use);
    if (first <= use && (best == nullptr || (candidates.size() > 1 && best_use < first))) {
      best = v;
      best_use = first;
      if (candidates.size() == 1) break;
    }
  }
  if (best != nullptr) return *best;
  return param;
}

std::string OperandMarkup::string_label(const StringData& s, bool abbreviated, int max_length) const {
  // StringDataInstance.getLabel(abbrev + "_", prefix, default label): abbreviated, just the
  // type's prefix.
  if (s.offcut_invalid) return s.default_label;
  if (abbreviated) return s.label_prefix;
  // The translation where the string shows it.
  const std::optional<std::u32string>& text = s.show_translated && s.translated ? s.translated : s.value;
  if (!text) return s.default_label;
  if (text->empty()) return s.abbrev_prefix;
  return make_string_label(s.abbrev_prefix, *text, max_length);
}

std::string OperandMarkup::pointer_label(const DefinedData& data) const {
  // PointerDataType.getLabelString.
  const Reference* ref = primary_reference(data.address, 0);
  if (ref == nullptr) return "PTR";
  auto sym = symbol_for(*ref);
  if (!sym) return "PTR";
  if (!sym->default_source) return "PTR_" + sym->name;
  // getPointerClassification: deep (beyond two levels) or self-referencing pointers.
  {
    std::set<Address> seen{ref->from};
    if (ref->from == ref->to) return "PTR_LOOP";
    int depth = 1;
    const Reference* r = ref;
    while (r != nullptr && is_memory(r->to)) {
      const Address to = r->to;
      if (!seen.insert(to).second) return "PTR_LOOP";
      if (++depth > 2) return "PTR_PTR";
      auto cu = code_unit_containing(to);
      if (!cu || cu->instruction) break;
      Address at = cu->address;
      if (cu->data != nullptr && to != cu->address) {
        int rest = 0;
        (void)data_path(*cu, static_cast<int>(subtract(to, cu->address)), rest);
        at = Address{to.space, to.offset - static_cast<std::uint64_t>(rest)};
      }
      r = primary_reference(at, 0);
    }
  }
  // getCleanSymbolName: without an "_<address>" or "@<address>" suffix.
  std::string name = sym_name(*sym);
  const std::size_t at = name.rfind('@'), us = name.rfind('_');
  const auto valid = [](std::size_t i) { return i != std::string::npos && i >= 1; };
  if (valid(at) || valid(us)) {
    const bool by_at = valid(at) && (!valid(us) || at > us);
    const std::size_t cut = by_at ? at : us;
    const std::string base = name.substr(0, cut);
    if (name == base + (by_at ? "@" : "_") + address_string(ref->to)) name = base;
  }
  for (std::size_t p = name.find("::"); p != std::string::npos; p = name.find("::", p + 1)) name.replace(p, 2, "_");
  return "PTR_" + name;
}

std::optional<std::string> OperandMarkup::label_prefix(const DefinedData& data) const {
  return data_label_prefix(CodeUnit{data.address, data.length, false, &data}, std::nullopt);
}

std::optional<std::string> OperandMarkup::data_label_prefix(const CodeUnit& cu, std::optional<int> offcut) const {
  // Data.getDefaultLabelPrefix / DataType.getDefaultOffcutLabelPrefix, per type.
  if (cu.data == nullptr) return std::nullopt;  // undefined bytes have none
  const DataTypeManager& types = *types_;
  // The no-argument getDefaultLabelPrefix, as arrays of non-strings use it.
  const auto plain = [&](auto&& self, std::int64_t id, int depth) -> std::optional<std::string> {
    const DataTypeRecord* t = types.find(id);
    if (t == nullptr || depth > 32) return std::nullopt;
    switch (t->kind) {
      case TypeKind::Builtin:
        if (t->builtin == nullptr || t->builtin->label_prefix.empty()) return std::nullopt;
        return std::string(t->builtin->label_prefix);
      case TypeKind::Typedef: return (t->flags & 1) != 0 ? self(self, t->target, depth + 1) : std::optional(t->name);  // auto-named: the base's
      case TypeKind::Pointer: return std::string("PTR");
      case TypeKind::Composite: return t->is_union ? "UNION_" + t->name : t->name;  // StructureDB, UnionDB
      case TypeKind::Enum: return t->name;
      case TypeKind::Array: {
        if (t->target == 0) return std::string("ARRAY");
        return self(self, t->target, depth + 1).value_or("null") + "_ARRAY";
      }
      default: return std::nullopt;
    }
  };
  const DataTypeRecord* t = types.find(cu.data->type);
  // TypedefDB: an auto-named typedef (a pointer typedef Ghidra named) labels as its base.
  for (int depth = 0; t != nullptr && t->kind == TypeKind::Typedef && (t->flags & 1) != 0 && depth < 32; ++depth) t = types.find(t->target);
  if (t == nullptr) return std::nullopt;
  switch (t->kind) {
    case TypeKind::Typedef: return t->name;  // a named typedef labels by its name
    case TypeKind::Pointer: return pointer_label(*cu.data);
    case TypeKind::Composite: return t->is_union ? "UNION_" + t->name : t->name;
    case TypeKind::Enum: return t->name;
    case TypeKind::Array: {
      const StringData s = string_data(*program_, types, *settings_, *cu.data, offcut.value_or(0));
      if (s.is_string) return string_label(s);
      return plain(plain, t->id, 0);
    }
    case TypeKind::Builtin: {
      const compat::BuiltinType* b = t->builtin;
      if (b == nullptr) return std::nullopt;
      if (b->repr == "AbstractStringDataType") return string_label(string_data(*program_, types, *settings_, *cu.data, offcut.value_or(0)));
      if (b->kind == "pointer") return pointer_label(*cu.data);
      const std::string_view cls = b->class_name;
      if (cls == "ghidra.program.model.data.CharDataType" || cls == "ghidra.program.model.data.SignedCharDataType" ||
          cls == "ghidra.program.model.data.UnsignedCharDataType") {
        std::array<std::byte, 1> byte{};
        std::string out = std::string(b->label_prefix) + "_";
        const MemoryBlock* blk = program_->block_at(cu.address);
        if (blk == nullptr || !program_->read_block(*blk, cu.address.offset - blk->start.offset, byte)) return out + "??";
        const auto v = static_cast<int>(static_cast<std::int8_t>(byte[0]));
        if (v > 31 && v < 128) return out + static_cast<char>(v);
        char hex[8];
        std::snprintf(hex, sizeof hex, "%02X", v & 0xff);
        return out + hex + "h";
      }
      if (b->repr == "WideCharDataType" || b->repr == "WideChar16DataType" || b->repr == "WideChar32DataType") {
        // The wide chars' getDefaultLabelPrefix(buf, ...): the value as its ASCII char or in hex.
        std::string out = std::string(b->label_prefix) + "_";
        const int size = types.length(t->id);
        std::array<std::byte, 4> bytes{};
        const MemoryBlock* blk = program_->block_at(cu.address);
        if ((size != 2 && size != 4) || blk == nullptr ||
            !program_->read_block(*blk, cu.address.offset - blk->start.offset, std::span(bytes).first(static_cast<std::size_t>(size)))) {
          return out + "??";
        }
        std::uint32_t v = 0;
        for (int i = 0; i < size; ++i) v |= std::to_integer<std::uint32_t>(bytes[static_cast<std::size_t>(program_->big_endian() ? size - 1 - i : i)]) << (8 * i);
        if (v >= 0x20 && v <= 0x7f) return out + static_cast<char>(v);
        char hex[16];
        std::snprintf(hex, sizeof hex, "%x", v);
        return out + hex + "h";
      }
      if (b->label_prefix.empty()) return std::nullopt;
      return std::string(b->label_prefix);
    }
    default: return std::nullopt;
  }
}

int OperandMarkup::element_length(const DataTypeRecord& array) const {
  // Array.getElementLength: the element type's length; the stored one for dynamic elements.
  const int el = types_->length(array.target);
  if (el > 0) return el;
  return array.length > 0 ? array.length : 1;
}

std::string OperandMarkup::data_path(const CodeUnit& cu, int offset, int& rest) const {
  // Data.getPrimitiveAt(offset).getPathName(): the root's label, then each component's
  // field name (".name", or "[i]" for array elements); `rest` is what's left of the offset.
  const DataTypeManager& types = *types_;
  std::string path;
  {
    auto sym = primary_symbol(cu.address);
    path = sym ? sym_name(*sym) : dynamic_name(cu.address);
  }
  std::int64_t type = cu.data != nullptr ? cu.data->type : 0;
  int length = cu.length;
  rest = offset;
  for (int depth = 0; depth < 64; ++depth) {
    if (rest < 0 || rest >= length) break;
    const DataTypeRecord* t = types.find(types.typedef_base(type));
    if (t == nullptr) break;
    if (t->kind == TypeKind::Array) {
      const int el = element_length(*t);
      const int index = rest / el;
      if (index >= t->count) break;
      path += "[" + std::to_string(index) + "]";
      rest -= index * el;
      type = t->target;
      length = el;
    } else if (t->kind == TypeKind::Composite && !t->is_union) {
      // StructureDB.getComponentContaining: a defined component, else (unpacked) the
      // undefined byte filling the offset.
      const TypeComponent* found = nullptr;
      for (const TypeComponent& c : t->components) {
        if (c.length > 0 && rest >= c.offset && rest < c.offset + c.length) {
          found = &c;
          break;
        }
      }
      std::string field;
      int comp_offset = rest, comp_length = 1;
      std::int64_t comp_type = 0;
      if (found != nullptr) {
        field = found->name ? *found->name : "field" + std::to_string(found->ordinal) + "_0x" + [&] {
          char b[16];
          std::snprintf(b, sizeof b, "%x", found->offset);
          return std::string(b);
        }();
        comp_offset = found->offset;
        comp_length = found->length;
        comp_type = found->type;
      } else {
        if (t->packing >= 0 || rest == t->length) break;
        int ordinal = t->num_components - (t->length - rest);
        for (const TypeComponent& c : t->components) {
          if (c.offset > rest) {
            ordinal = c.ordinal - (c.offset - rest);
            break;
          }
        }
        char b[16];
        std::snprintf(b, sizeof b, "%x", rest);
        field = "field" + std::to_string(ordinal) + "_0x" + b;
      }
      path += "." + field;
      rest -= comp_offset;
      type = comp_type;
      length = comp_length;
      if (comp_type == 0) break;
    } else {
      break;
    }
  }
  return path;
}

std::string OperandMarkup::dynamic_name(Address a) const {
  // SymbolUtilities.getDynamicName(program, address).
  if (!is_memory(a)) return {};
  auto lit = refs_->levels().find(a);
  const int level = lit == refs_->levels().end() ? kUnkLevel : std::clamp(lit->second, 0, 6);
  auto cu = code_unit_containing(a);
  if (!cu) return kDynamicPrefix[level] + address_string(a);
  const std::int64_t diff = subtract(a, cu->address);
  if (cu->instruction) {
    if (diff != 0) {
      if (auto it = primary_.find(cu->address); it != primary_.end()) return symbols_->shown_name(*it->second) + "+" + diff_string(diff);
      return "LAB_" + address_string(cu->address) + "+" + diff_string(diff);
    }
    if (functions_->entries().contains(cu->address) || functions_->external_entries().contains(cu->address)) {
      return "FUN_" + address_string(cu->address);
    }
    if (level == kSubLevel) return "SUB_" + address_string(cu->address);
    if (level == kExtLevel) return "EXT_" + address_string(cu->address);
    return "LAB_" + address_string(cu->address);
  }
  // getDynamicDataName.
  const bool is_string = cu->data != nullptr && string_data(*program_, *types_, *settings_, *cu->data).has_string_value;
  if (!is_string && cu->data != nullptr && diff > 0) {
    const DataTypeRecord* t = types_->find(types_->typedef_base(cu->data->type));
    int n = 0;
    if (t != nullptr && cu->data->length >= types_->length(cu->data->type)) {
      if (t->kind == TypeKind::Composite) n = t->num_components;
      if (t->kind == TypeKind::Array) n = t->count;
    }
    if (n > 0) {
      int rest = 0;
      const std::string path = data_path(*cu, static_cast<int>(diff), rest);
      return rest == 0 ? path : path + "+" + diff_string(rest);
    }
  }
  if (diff != 0) {
    // generateOffcutDataName.
    const auto prefix = data_label_prefix(*cu, static_cast<int>(diff));
    const std::string offcut = "+" + diff_string(diff);
    if (auto it = primary_.find(cu->address); it != primary_.end()) return symbols_->shown_name(*it->second) + offcut;
    if (prefix) return *prefix + "_" + address_string(cu->address) + offcut;
    return kDynamicPrefix[level] + address_string(cu->address) + offcut;
  }
  if (auto prefix = data_label_prefix(*cu, std::nullopt)) return *prefix + "_" + address_string(a);
  return kDynamicPrefix[level] + address_string(a);
}

std::string OperandMarkup::symbol_label(const Sym& s, Address markup) const {
  // getSymbolLabelString.
  const auto simplify = [this](const std::string& name) { return simplify_template(name, format_.templates); };
  if (is_memory(s.address)) {
    auto cu = code_unit_containing(s.address);
    if (cu && cu->address != s.address) {
      const std::int64_t diff = subtract(s.address, cu->address);
      if (cu->instruction) {
        if (s.dynamic) {
          if (auto containing = primary_symbol(cu->address)) {
            return simplify(add_namespace(sym_name(*containing), containing->parent, markup)) + "+" + diff_string(diff);
          }
        }
        return simplify(sym_name(s));
      }
      // getOffcutDataString.
      auto off = primary_symbol(s.address);
      if (!off) return simplify(sym_name(s));
      const bool dynamic_string = off->dynamic && cu->data != nullptr && string_data(*program_, *types_, *settings_, *cu->data).has_string_value;
      if (dynamic_string && !format_.offcut_info) {
        // trimOffset: the name up to its last '_'.
        std::string name = sym_name(*off);
        if (const auto u = name.rfind('_'); u != std::string::npos && u > 0) name.resize(u);
        return name;
      }
      if (dynamic_string && format_.abbreviated_labels) {
        // The string's offcut label prefix, abbreviated, at the string's own address.
        const StringData sub = string_data(*program_, *types_, *settings_, *cu->data, static_cast<int>(diff));
        const std::string prefix = sub.offcut_invalid ? sub.default_label : sub.label_prefix;
        return prefix + "_" + address_string(cu->address) + "+" + diff_string(diff);
      }
      return dynamic_string ? sym_name(*off) : simplify(sym_name(*off));
    }
    if (cu && cu->data != nullptr) {
      const StringData sd = string_data(*program_, *types_, *settings_, *cu->data);
      if (sd.has_string_value) {
        // getLabelStringForStringData: a char array in uninitialized memory has its array's prefix.
        if (!s.dynamic) return simplify(s.name);
        if (sd.is_string) return string_label(sd, format_.abbreviated_labels, format_.label_string_length) + "_" + address_string(s.address);
        if (const auto prefix = data_label_prefix(*cu, std::nullopt)) return *prefix + "_" + address_string(s.address);
        return sym_name(s);
      }
    }
  }
  return simplify(add_namespace(sym_name(s), s.parent, markup));
}

std::string OperandMarkup::add_namespace(const std::string& name, std::int64_t parent, Address markup) const {
  using N = Format::Namespaces;
  if (format_.namespaces == N::Never || parent == 0) return name;
  const Symbol* ns = symbols_->find(parent);
  if (ns == nullptr) return name;
  // SymbolTable.getNamespace(address): the function holding the address, else global.
  const Function* here = markup.valid() ? function_containing(markup) : nullptr;
  const bool local = here != nullptr && here->symbol != nullptr && here->symbol->id == parent;
  if ((local && format_.namespaces == N::NonLocal) || (!local && format_.namespaces == N::Local)) return name;
  std::string ns_name;
  if (local && format_.local_prefix) {
    ns_name = *format_.local_prefix;
  } else if (format_.library_in_namespace) {
    ns_name = symbols_->shown_path(*ns);
  } else {
    // NamespaceUtils.getNamespacePathWithoutLibrary.
    for (const Symbol* n = ns; n != nullptr && n->id != 0; n = symbols_->find(symbols_->parent_namespace(*n))) {
      if (n->type == symbols_->library_type) break;
      ns_name = symbols_->shown_name(*n) + (ns_name.empty() ? "" : "::" + ns_name);
      if (symbols_->parent_namespace(*n) == n->id) break;
    }
  }
  if (!ns_name.empty() && !ns_name.ends_with("::")) ns_name += "::";
  return ns_name + name;
}

std::string OperandMarkup::memory_reference_label(Address from, const Reference& ref) const {
  auto sym = symbol_for(ref);
  std::string label = sym ? symbol_label(*sym, from) : ghidra_address_string(ref.to);
  // addBlockName: ShowBlockName.NON_LOCAL puts the block's name before a label in another block.
  if (format_.block_names && is_memory(ref.to)) {
    const MemoryBlock* to = program_->block_at(ref.to);
    if (to != nullptr && to != program_->block_at(from)) label = to->name + ":" + label;
  }
  // getExtendedPointerReferenceMarkup: a read (or indirect) reference to a pointer shows
  // what the pointer points to, when that has a real symbol.
  const int f = ref_flags_.contains(ref.type) ? ref_flags_.at(ref.type) : 0;
  if (format_.follow_pointers && ((f & kIndirect) != 0 || ref.type == read_type_)) {
    auto cu = code_unit_containing(ref.to);
    if (cu && cu->data != nullptr && cu->address == ref.to) {
      auto it = refs_->from().find(ref.to);
      if (it != refs_->from().end() && it->second.size() == 1 && it->second[0].type == data_type_) {
        auto target = symbol_for(it->second[0]);
        if (target && !target->dynamic && (target->stored != nullptr || !target->name.empty())) {
          return "->" + symbol_label(*target, ref.from);
        }
      }
    }
  }
  return label;
}

std::optional<std::string> OperandMarkup::data_reference(const DefinedData& data) const {
  const Reference* ref = primary_reference(data.address, 0);
  if (ref == nullptr) return std::nullopt;
  const DataTypeRecord* t = types_->find(types_->typedef_base(data.type));
  if (t != nullptr && (t->kind == TypeKind::Composite || t->kind == TypeKind::Array)) return std::nullopt;
  return reference_representation(data.address, *ref, std::nullopt);
}

std::optional<std::string> OperandMarkup::reference_representation(Address from, const Reference& ref,
                                                                    const std::optional<Variable>& var) const {
  const SpaceType to = ref.to.valid() ? ref.to.space->type : SpaceType::None;
  if (to != SpaceType::External) {
    if (var) return variable_offset(&ref, *var);
    if (to == SpaceType::Stack) {
      return "Stack[" + Scalar(32, static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(ref.to.offset))), true).str() + "]";
    }
    if (to == SpaceType::Register) return std::nullopt;
  }
  if (is_memory(ref.to) && ref.offset) {
    // getOffsetReferenceRepresentation: the base's label and the offset. Into the EXTERNAL
    // block the reference is stored at its base (OffsetReferenceDB.getBaseAddress).
    Reference base = ref;
    const MemoryBlock* block = program_->block_at(ref.to);
    if (block == nullptr || block->name != "EXTERNAL") base.to.offset = ref.to.offset - static_cast<std::uint64_t>(ref.offset_or_shift);
    base.type = data_type_;
    base.offset = false;
    base.symbol_id.reset();
    const std::string sign = ref.offset_or_shift < 0 ? "" : "+";
    return memory_reference_label(from, base) + sign + Scalar(64, static_cast<std::uint64_t>(ref.offset_or_shift), true).str();
  }
  if (is_memory(ref.to) || to == SpaceType::External) return memory_reference_label(from, ref);
  return std::nullopt;
}

std::string OperandMarkup::variable_offset(const Reference* ref, const Variable& v, const Scalar* replaced) const {
  // VariableOffset(ref, variable).getObjects(false).
  const int f = ref != nullptr && ref_flags_.contains(ref->type) ? ref_flags_.at(ref->type) : 0;
  const bool data_access = (f & (kRead | kWrite)) != 0;
  std::int64_t offset = 0;
  if (ref != nullptr && ref->to.valid() && ref->to.space->is_stack() && v.storage.is_stack()) {
    offset = static_cast<std::int32_t>(ref->to.offset) - static_cast<std::int32_t>(v.storage.varnodes[0].address.offset);
  }
  return variable_objects(v, offset, false, data_access, replaced);
}

std::string OperandMarkup::variable_objects(const Variable& v, std::int64_t offset, bool indirect, bool data_access,
                                            const Scalar* replaced) const {
  std::string name = v.name;
  std::int64_t adjustment = 0;
  if (format_.scalar_adjustment && replaced != nullptr) {
    const bool stack = v.storage.is_stack();
    adjustment = (stack ? replaced->signed_value() : static_cast<std::int64_t>(replaced->value)) - offset;
    if (!v.storage.varnodes.empty() && (stack || is_memory(v.storage.varnodes[0].address))) {
      const Address at = v.storage.varnodes[0].address;
      adjustment -= stack ? static_cast<std::int32_t>(at.offset) : static_cast<std::int64_t>(at.offset);  // a stack offset is signed
    }
  }
  std::int64_t abs = offset < 0 ? -offset : offset;
  if (abs <= INT_MAX) {
    const VarType vt = functions_->data_type(v);
    std::int64_t id = vt.kind == VarType::Kind::Stored ? vt.id : -1;
    // A pointer variable used indirectly: its target's fields, shown through the pointer.
    bool as_pointer = false;
    if (indirect) {
      if (vt.kind == VarType::Kind::Pointer) {
        if (vt.target && vt.target->kind == VarType::Kind::Stored) {
          id = vt.target->id;
          as_pointer = true;
        } else {
          id = -1;
          as_pointer = vt.target != nullptr;
        }
      } else if (const DataTypeRecord* t = id >= 0 ? types_->find(types_->typedef_base(id)) : nullptr;
                 t != nullptr && (t->kind == TypeKind::Pointer || (t->builtin != nullptr && t->builtin->kind == "pointer"))) {
        id = t->kind == TypeKind::Pointer ? t->target : -1;
        as_pointer = true;
      }
    }
    int off = static_cast<int>(abs);
    while (off > 0 || (data_access && off == 0)) {
      const DataTypeRecord* t = id >= 0 ? types_->find(types_->typedef_base(id)) : nullptr;
      if (t == nullptr) break;
      if (t->kind == TypeKind::Composite && !t->is_union) {
        // Structure.getComponentAt: a component starting exactly there.
        const TypeComponent* c = nullptr;
        for (const TypeComponent& x : t->components) {
          if (x.length > 0 && off >= x.offset && off < x.offset + x.length) {
            c = &x;
            break;
          }
        }
        if (c == nullptr) {
          if (t->packing >= 0 || off >= t->length) break;
          // an undefined filler byte at exactly the offset: its default name
          int ordinal = t->num_components - (t->length - off);
          for (const TypeComponent& x : t->components) {
            if (x.offset > off) {
              ordinal = x.ordinal - (x.offset - off);
              break;
            }
          }
          char b[16];
          std::snprintf(b, sizeof b, "%x", off);
          name += (as_pointer ? "->field" : ".field") + std::to_string(ordinal) + "_0x" + b;
          off = 0;
          break;
        }
        if (c->offset != off || (static_cast<std::uint64_t>(c->type) >> 56) == 9) break;  // not at the offset, or a bit-field
        char b[16];
        std::snprintf(b, sizeof b, "%x", c->offset);
        name += (as_pointer ? "->" : ".") + (c->name ? *c->name : "field" + std::to_string(c->ordinal) + "_0x" + b);
        off -= c->offset;
        id = c->type;
      } else if (t->kind == TypeKind::Array) {
        const int el = element_length(*t);
        if (off >= types_->length(t->id)) break;
        const int index = off / el;
        if (as_pointer) name.insert(0, "*");
        name += "[" + std::to_string(index) + "]";
        off -= index * el;
        id = t->target;
      } else {
        break;
      }
      as_pointer = false;
    }
    abs = off;
  }
  if (abs != 0 || adjustment != 0) {
    const std::int64_t adjusted = (offset < 0 ? -abs : abs) + adjustment;
    name += adjusted < 0 ? "-" : "+";
    name += Scalar(32, static_cast<std::uint64_t>(adjusted < 0 ? -adjusted : adjusted), true).str();
  }
  return name;
}

std::optional<std::string> OperandMarkup::implied_register_variable(const Instruction& in, const Function* func, const Scalar& s,
                                                                    const Register* reg) const {
  if (func == nullptr || !format_.register_variables || !format_.inferred_variables) return std::nullopt;
  const std::int64_t value = s.get();
  if (s.is_signed && value <= 0) return std::nullopt;
  auto var = referenced_variable(in.address, Address{reg->space, reg->offset}, true, reg->min_bytes());
  if (!var) return std::nullopt;
  // Only a pointer to a composite, and an offset within one of them.
  const VarType vt = functions_->data_type(*var);
  std::int64_t target = -1;
  if (vt.kind == VarType::Kind::Pointer) {
    if (vt.target && vt.target->kind == VarType::Kind::Stored) target = vt.target->id;
  } else if (vt.kind == VarType::Kind::Stored) {
    const DataTypeRecord* t = types_->find(types_->typedef_base(vt.id));
    if (t != nullptr && t->kind == TypeKind::Pointer) target = t->target;
  }
  if (target < 0) return std::nullopt;
  const DataTypeRecord* pointee = types_->find(types_->typedef_base(target));
  if (pointee == nullptr || pointee->kind != TypeKind::Composite || value > types_->length(pointee->id)) return std::nullopt;
  return variable_objects(*var, value, true, true, &s);
}

std::string OperandMarkup::operand(const Instruction& in, std::size_t op_index, const std::vector<lang::PcodeOpData>* pcode) const {
  std::string out;
  for (const OperandRun& r : operand_runs(in, op_index, pcode)) out += r.text;
  return out;
}

std::vector<OperandRun> OperandMarkup::operand_runs(const Instruction& in, std::size_t op_index,
                                                    const std::vector<lang::PcodeOpData>* pcode, bool as_field) const {
  using RK = OperandRun::Kind;
  const int op = static_cast<int>(op_index);
  std::vector<Item> list;
  for (const OpObject& o : in.operands[op_index]) {
    Item it;
    it.obj = o;
    list.push_back(std::move(it));
  }
  const auto is_kind = [&](std::size_t i, OpObject::Kind k) { return !list[i].text && list[i].obj.kind == k; };
  const auto replace = [&](std::size_t i, std::string s, RK kind = RK::Label, Address target = {}) {
    list[i].text = true;
    list[i].str = std::move(s);
    list[i].kind = kind;
    list[i].target = target;
  };

  // getRegisterIndexMap: registers appearing once (a second appearance removes one).
  std::vector<std::pair<const Register*, std::size_t>> regs;
  for (std::size_t i = 0; i < list.size(); ++i) {
    if (!is_kind(i, OpObject::Kind::Register)) continue;
    auto it = std::ranges::find(regs, list[i].obj.reg, &std::pair<const Register*, std::size_t>::first);
    if (it != regs.end()) {
      regs.erase(it);
    } else {
      regs.emplace_back(list[i].obj.reg, i);
    }
  }
  const Function* func = function_containing(in.address);
  const Reference* primary = primary_reference(in.address, op);
  std::optional<Variable> var;
  if (primary != nullptr && func != nullptr) var = referenced_variable(*primary);

  // A label for a reference to memory, with an "offset " when a scalar only part-names it
  // (addScalarAdjustment); none when the scalar doesn't name it at all. Include Scalar
  // Reference Adjustment adds how: the shift, the mask, or the difference.
  const auto scalar_adjusted = [&](std::string label, const Reference& ref, const Scalar& s, bool scalar_operand) -> std::optional<std::string> {
    const Address addr = ref.to;
    const std::uint64_t original = addr.space->is_stack() && s.bits == addr.space->bits ? static_cast<std::uint64_t>(s.signed_value()) : s.value;
    std::uint64_t addr_offset = addr.offset / std::max(1u, addr.space->word_size);
    if (addr.space->segmented) addr_offset = addr.offset & 0xffff;  // SegmentedAddress.getSegmentOffset, roughly
    if (original == addr_offset || original == addr.offset) return label;
    const bool adjust = format_.scalar_adjustment;
    if (is_memory(addr)) {
      for (int shift : {1, 2, 8, 16}) {
        if ((addr_offset >> shift) == original && original != 0) return "offset " + label + (adjust ? " >>" + std::to_string(shift) : "");
      }
      for (std::uint64_t mask : {0xffffULL, 0xffffffffULL}) {
        if ((addr_offset & mask) == original) {
          char hex[24];
          std::snprintf(hex, sizeof hex, "0x%llx", static_cast<unsigned long long>(mask));
          return "offset " + label + (adjust ? std::string(" &") + hex : "");
        }
      }
      if (!scalar_operand) return std::nullopt;
      label = "offset " + label;
    }
    if (adjust) {
      auto delta = static_cast<std::int64_t>(original - addr_offset);
      label += delta < 0 ? '-' : '+';
      if (delta < 0) delta = -delta;
      label += Scalar(static_cast<int>(addr.space->bits), static_cast<std::uint64_t>(delta), true).str();
    }
    return label;
  };
  const auto memory_scalar = [&](const Scalar& s, std::size_t i) {
    if (primary == nullptr || !is_memory(primary->to)) return false;
    auto rep = scalar_adjusted(memory_reference_label(in.address, *primary), *primary, s, list.size() == 1);
    if (!rep) return false;
    replace(i, *rep, RK::Label, primary->to);
    return true;
  };
  const auto variable_rep = [&](const Reference& ref, const std::optional<Variable>& v, const std::optional<Scalar>& s) -> std::string {
    if (v) return variable_offset(&ref, *v, s ? &*s : nullptr);
    // A stack reference to no variable: "Stack[offset]" (a stack address takes no "offset ").
    std::string text = "Stack[" + Scalar(32, static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(ref.to.offset))), true).str() + "]";
    if (s) return scalar_adjusted(text, ref, *s, false).value_or(text);
    return text;
  };

  // performAddressMarkup.
  bool consumed = false;
  if (primary != nullptr && is_memory(primary->to)) {
    for (std::size_t i = 0; i < list.size(); ++i) {
      if (is_kind(i, OpObject::Kind::Address) && physical(primary->to) == physical(list[i].obj.address)) {
        replace(i, memory_reference_label(in.address, *primary), RK::Label, primary->to);
        consumed = true;
        break;
      }
    }
  }
  if (consumed) {
    primary = nullptr;
    var.reset();
  }

  // performScalarMarkup.
  {
    int scalars = 0, addresses = 0;
    std::size_t last_address = 0;
    bool zero = false, process_zero = false;
    for (std::size_t i = 0; i < list.size(); ++i) {
      if (is_kind(i, OpObject::Kind::Scalar)) {
        if (list[i].obj.scalar.value == 0) {
          zero = true;
        } else {
          ++scalars;
          addresses = 0;
        }
      } else if (is_kind(i, OpObject::Kind::Address) && scalars == 0) {
        ++addresses;
        last_address = i;
      }
    }
    if (zero && scalars == 0 && addresses == 0 && primary == nullptr) {
      ++scalars;
      process_zero = true;
    }
    bool done = false, result = false;
    if (scalars == 0 && addresses == 1) {
      done = true;
      const Address a = list[last_address].obj.address;
      if (primary == nullptr) {
        if (const Register* r = program_->registers().at(a.space->is_overlay() ? a.space->overlay_base : a.space, a.offset, 0)) {
          replace(last_address, r->name, RK::Register);
          result = true;
        }
      }
      if (!result) {
        // markupAddressAsScalar.
        const unsigned unit = std::max(1u, a.space->word_size);
        if (unit == 1 || a.offset % unit == 0) {
          const Scalar s(a.space->bits, a.offset / unit, false);
          result = memory_scalar(s, last_address) || primary == nullptr;
        }
      }
    } else if (scalars == 0) {
      done = true;
    }
    if (!done) {
      const std::vector<std::pair<std::string, std::int64_t>>* equates = nullptr;
      for (std::size_t i = 0; i < list.size() && !done; ++i) {
        if (!is_kind(i, OpObject::Kind::Scalar)) continue;
        const Scalar s = list[i].obj.scalar;
        if (s.value == 0 && !process_zero) continue;
        // findAssociatedOperandRegister: a register the scalar is added to in the
        // operand's p-code.
        const Register* reg = nullptr;
        if (!regs.empty()) {
          const auto same = [&](const Instruction::PcodeInput& v) { return Scalar(v.size * 8, v.offset, s.is_signed).get() == s.get(); };
          const auto reg_of = [&](const Instruction::PcodeInput& v) -> const Register* {
            if (v.space == nullptr || v.space->type != SpaceType::Register) return nullptr;
            for (const auto& [r, idx] : regs) {
              if (r->space == v.space && r->offset == v.offset) return r;
            }
            return nullptr;
          };
          for (const auto& [a, b] : in.op_adds[op_index]) {
            if (a.space != nullptr && a.space->type == SpaceType::Constant && same(a)) {
              reg = reg_of(b);
            } else if (b.space != nullptr && b.space->type == SpaceType::Constant && same(b)) {
              reg = reg_of(a);
            }
            if (reg != nullptr) break;
          }
        }
        const auto drop_reg = [&] {
          std::erase_if(regs, [&](const auto& p) { return p.first == reg; });
        };
        if (reg == nullptr) {
          if (memory_scalar(s, i)) {
            primary = nullptr;
            var.reset();
            continue;
          }
        } else if (primary != nullptr && primary->to.valid() && primary->to.space->is_stack()) {
          // markupScalarWithStackReference, while Markup Stack Variable References is on; either
          // way nothing else of the operand is marked up.
          if (format_.stack_variables) {
            replace(i, variable_rep(*primary, var, s), RK::Variable);
            drop_reg();
            result = true;
          } else {
            result = false;
          }
          done = true;
          break;
        } else if (var && var->storage.kind == VariableStorage::Kind::Varnodes && var->storage.varnodes.size() == 1 &&
                   program_->registers().at(var->storage.varnodes[0].address.space, var->storage.varnodes[0].address.offset,
                                            var->storage.varnodes[0].size) == reg) {
          // markupScalarWithReferencedRegisterVariable, while Markup Register Variable References
          // is on.
          if (format_.register_variables) {
            replace(i, variable_rep(*primary, var, s), RK::Variable);
            primary = nullptr;
            var.reset();
            drop_reg();
            continue;
          }
        } else if (memory_scalar(s, i)) {
          primary = nullptr;
          var.reset();
          continue;
        } else if (auto implied = implied_register_variable(in, func, s, reg)) {
          // markupScalarWithImpliedRegisterVariable: an offset into what a pointer
          // variable in the register points to.
          replace(i, *implied, RK::Variable);
          drop_reg();
          continue;
        }
        if (equates == nullptr) {
          static const std::vector<std::pair<std::string, std::int64_t>> kNone;
          auto it = equates_.find({in.address, op});
          equates = it == equates_.end() ? &kNone : &it->second;
        }
        for (const auto& [name, value] : *equates) {
          if (value == s.signed_value() || value == s.get()) {
            replace(i, name, RK::Equate);
            break;
          }
        }
      }
      if (!done) result = primary == nullptr;
    }
    if (result) {
      primary = nullptr;
      var.reset();
    }
  }

  // performRegisterMarkup (register variables the instruction references, and with
  // inferred markup those it uses by register).
  if (func != nullptr && format_.register_variables) {
    const RegisterModel& model = program_->registers();
    const auto register_var = [&](const std::optional<Variable>& v) -> const Register* {
      if (!v || v->storage.kind != VariableStorage::Kind::Varnodes || v->storage.varnodes.size() != 1) return nullptr;
      const Varnode& vn = v->storage.varnodes[0];
      return model.at(vn.address.space, vn.address.offset, vn.size);
    };
    const Register* referenced = register_var(var);
    if (referenced == nullptr) {
      if (auto it = refs_->from().find(in.address); it != refs_->from().end()) {
        for (const Reference& r : it->second) {
          const int f = ref_flags_.contains(r.type) ? ref_flags_.at(r.type) : 0;
          if (r.op != -1 || (f & kWrite) == 0) continue;
          var = referenced_variable(r);
          if (const Register* rr = register_var(var)) {
            primary = &r;
            referenced = rr;
            break;
          }
        }
      }
    }
    // getInputObjects / getResultObjects: the registers the p-code reads (before writing
    // them) and writes.
    std::set<const Register*> reads, writes;
    bool have_io = false;
    const auto load_io = [&] {
      if (have_io || pcode == nullptr) return;
      have_io = true;
      const auto reg_of = [&](const lang::PcodeVarnode& v) -> const Register* {
        if (v.space_ref) return nullptr;
        const AddressSpace* sp = program_->addresses().find(v.space);
        if (sp == nullptr || sp->type == SpaceType::Constant || sp->type == SpaceType::Unique) return nullptr;
        return model.at(sp, v.offset, v.size);
      };
      for (const lang::PcodeOpData& o : *pcode) {
        const std::string_view code = o.opcode;
        if (code != "CALL" && code != "BRANCH") {
          std::size_t vi = (code == "CBRANCH" || code == "STORE" || code == "LOAD") ? 1 : 0;
          for (; vi < o.inputs.size(); ++vi) {
            const Register* r = reg_of(o.inputs[vi]);
            if (r != nullptr && !writes.contains(r)) reads.insert(r);
          }
        }
        if (code != "STORE" && o.output) {
          if (const Register* r = reg_of(*o.output)) writes.insert(r);
        }
      }
    };
    const auto has_write_reference = [&](const Register* reg) {
      auto it = refs_->from().find(in.address);
      if (it == refs_->from().end()) return false;
      for (const Reference& r : it->second) {
        const int f = ref_flags_.contains(r.type) ? ref_flags_.at(r.type) : 0;
        if ((f & kWrite) != 0 && r.to.space == reg->space && r.to.offset == reg->offset) return true;
      }
      return false;
    };
    for (const auto& [reg, idx] : regs) {
      // registersOverlap (with the first register's size for both, as Ghidra has it).
      bool overlap = false;
      if (referenced != nullptr && referenced->space == reg->space) {
        const int size = referenced->min_bytes();
        const auto a1 = referenced->offset, a2 = reg->offset;
        overlap = !(a2 > a1 + size - 1 || a1 > a2 + size - 1);
      }
      if (overlap) {
        replace(idx, variable_offset(primary, *var), RK::Variable);
        list[idx].auto_param = var->symbol == 0 && var->storage.auto_param != VariableStorage::Auto::None;
        primary = nullptr;
        var.reset();
        referenced = nullptr;
        continue;
      }
      if (!format_.inferred_variables || pcode == nullptr) continue;
      load_io();
      const bool is_read = reads.contains(reg);
      const bool only_reg = op_index < in.op_register.size() && in.op_register[op_index] != nullptr;
      const Address reg_addr{reg->space, reg->offset};
      auto reg_var = referenced_variable(in.address, reg_addr, is_read, reg->min_bytes());
      if (!reg_var) continue;
      if (is_read && writes.contains(reg) && !has_write_reference(reg) && only_reg) {
        auto write_var = referenced_variable(in.address, reg_addr, false, reg->min_bytes());
        if (!write_var || write_var->symbol != reg_var->symbol || write_var->name != reg_var->name) continue;
      }
      std::int64_t offset = 0;
      if (only_reg) {
        // VariableStorage.getRegisterOffset.
        offset = -1;
        std::int64_t at = 0;
        const auto& vns = reg_var->storage.varnodes;
        const auto contains = [&](const Varnode& vn) {
          return vn.address.space == reg->space && reg->offset >= vn.address.offset &&
                 reg->offset + static_cast<std::uint64_t>(reg->min_bytes()) <= vn.address.offset + static_cast<std::uint64_t>(vn.size);
        };
        if (program_->big_endian()) {
          for (const Varnode& vn : vns) {
            if (contains(vn)) {
              offset = at + static_cast<std::int64_t>(reg->offset - vn.address.offset);
              break;
            }
            at += vn.size;
          }
        } else {
          for (auto it = vns.rbegin(); it != vns.rend(); ++it) {
            if (contains(*it)) {
              offset = at + static_cast<std::int64_t>((it->address.offset + static_cast<std::uint64_t>(it->size) - 1) -
                                                     (reg->offset + static_cast<std::uint64_t>(reg->min_bytes()) - 1));
              break;
            }
            at += it->size;
          }
        }
        if (offset < 0) offset = 0;
      }
      replace(idx, variable_objects(*reg_var, offset, !only_reg, true), RK::Variable);
      list[idx].auto_param = reg_var->symbol == 0 && reg_var->storage.auto_param != VariableStorage::Auto::None;
    }
  }

  // performExtendedMarkup: an unused primary reference, added to the last element.
  std::optional<std::string> extended;
  if (format_.always_show_primary && primary != nullptr && !list.empty()) {
    extended = reference_representation(in.address, *primary, var);
  }

  std::vector<OperandRun> out;
  const auto add = [&](std::string text, RK kind, Address target = {}) {
    if (!out.empty() && out.back().kind == kind && out.back().target == target) {
      out.back().text += text;
    } else {
      out.push_back({std::move(text), kind, target});
    }
  };
  for (const Item& it : list) {
    if (it.text) {
      add(it.str, it.kind, it.target);
      continue;
    }
    switch (it.obj.kind) {
      case OpObject::Kind::Char: add(std::string(1, it.obj.ch), RK::Separator); break;
      case OpObject::Kind::Register: add(it.obj.reg->name, RK::Register); break;
      case OpObject::Kind::Scalar: add(it.obj.scalar.str(), RK::Scalar); break;
      case OpObject::Kind::Address: add(ghidra_address_string(it.obj.address), RK::Address, it.obj.address); break;
      case OpObject::Kind::Text: add(it.obj.text, RK::Text); break;
    }
  }
  if (extended) {
    add("=>", RK::Separator);
    add(*extended, var ? RK::Variable : RK::Label, var ? Address{} : primary->to);
    // OperandFieldHelper shows an auto-parameter (this) by the whole top-level element it's
    // in: extended markup wraps the last element, so its reference shows twice.
    if (as_field && !list.empty() && list.back().text && list.back().auto_param) {
      add("=>", RK::Separator);
      add(*extended, var ? RK::Variable : RK::Label, var ? Address{} : primary->to);
    }
  }
  return out;
}

}  // namespace geryon::program
