// DWARFProgram as Ghidra 12.2 has it: its DIEs, register mappings and evaluator, its parse helpers
// for values given as expressions, and DWARFName, NamespacePath and getName.

#include "program.hh"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdio>

#include "geryon/base/java_char.hh"

namespace geryon::analysis::dwarf {

namespace {

using formats::IoError;

constexpr std::size_t kMaxSymbolNameLength = 2000;  // SymbolUtilities.MAX_SYMBOL_NAME_LENGTH
constexpr std::size_t kNameHashReplacementSize = 8 + 2 + 2;
constexpr std::string_view kEllipses = "...";
constexpr int kLangRust = 0x1c;

std::string hex32(std::int32_t v) {
  char buf[16];
  std::snprintf(buf, sizeof buf, "%x", static_cast<std::uint32_t>(v));
  return buf;
}

std::string hex64(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// DWARFEncoding.getTypeName.
std::string encoding_name(int encoding) {
  static constexpr std::pair<int, std::string_view> kNames[] = {
      {0x0, "void"},     {0x1, "address"},       {0x2, "boolean"},  {0x3, "complex_float"}, {0x4, "float"},          {0x5, "signed"},
      {0x6, "signed_char"}, {0x7, "unsigned"},   {0x8, "unsigned_char"}, {0x9, "imaginary_float"}, {0xa, "packed_decimal"}, {0xb, "numeric_string"},
      {0xc, "edited"},   {0xd, "signed_fixed"},  {0xe, "unsigned_fixed"}, {0xf, "decimal_float"}, {0x10, "UTF"},         {0x80, "lo_user"},
      {0xff, "hi_user"}};
  for (const auto& [value, name] : kNames) {
    if (value == encoding) return std::string(name);
  }
  return "unknown_type_encoding";
}

/// GoSymbolName.fixGolangSpecialSymbolnameChars: '·' to '.', '∕' to '/'.
std::string fix_golang_chars(std::string s) {
  const auto replace = [&](std::string_view from, std::string_view to) {
    for (std::size_t at = s.find(from); at != std::string::npos; at = s.find(from, at + to.size())) s.replace(at, from.size(), to);
  };
  replace("\xc2\xb7", ".");
  replace("\xe2\x88\x95", "/");
  return s;
}

/// isAnonDWARFName.
bool anon_dwarf_name(const std::optional<std::string>& name) { return !name || name->starts_with("._") || name->starts_with("<anonymous"); }

std::string anon_name(std::string_view base, const Aggregate& a) { return std::string(base) + ".dwarf_" + hex64(a.offset()); }

bool lexical_block_tag(Tag tag) { return tag == Tag::DW_TAG_lexical_block || tag == Tag::DW_TAG_inlined_subroutine; }

}  // namespace

// --- Names ---------------------------------------------------------------------------------------

SymbolKind symbol_kind_of(Tag tag) {
  switch (tag) {
    case Tag::DW_TAG_subprogram: return SymbolKind::Function;
    case Tag::DW_TAG_structure_type:
    case Tag::DW_TAG_interface_type:
    case Tag::DW_TAG_class_type:
    case Tag::DW_TAG_union_type:
    case Tag::DW_TAG_enumeration_type: return SymbolKind::Class;
    case Tag::DW_TAG_namespace: return SymbolKind::Namespace;
    case Tag::DW_TAG_formal_parameter: return SymbolKind::Parameter;
    case Tag::DW_TAG_variable: return SymbolKind::LocalVariable;
    default: return SymbolKind::None;
  }
}

std::vector<std::string> DwarfName::category_path() const {
  std::vector<std::string> out = category;
  for (const Part& p : path) out.push_back(p.name);
  return out;
}

std::string DwarfName::formatted() const {
  std::string out;
  for (const Part& p : path) out += (out.empty() ? "" : "::") + p.name;
  return out;
}

bool DwarfName::operator==(const DwarfName& other) const {
  if (path != other.path || category != other.category || original != other.original) return false;
  if ((parent == nullptr) != (other.parent == nullptr)) return false;
  return parent == nullptr || parent == other.parent || *parent == *other.parent;
}

NamePtr root_name(std::vector<std::string> category) {
  auto out = std::make_shared<DwarfName>();
  out->category = std::move(category);
  return out;
}

NamePtr child_name(const NamePtr& parent, std::optional<std::string> original, const std::string& name, SymbolKind kind, const compat::Profile& profile) {
  auto out = std::make_shared<DwarfName>();
  out->parent = parent;
  out->category = parent->category;
  out->path = parent->path;
  out->path.push_back({profile.replace_invalid_symbol_chars(name), kind});
  out->original = std::move(original);
  return out;
}

std::vector<std::string> parse_mangled_nestings(const std::string& s) {
  // (.*_Z)?N([0-9]+.*), matched whole: the last "_Z" before an "N" and a digit, or a leading "N".
  std::optional<std::size_t> rest;
  for (std::size_t z = s.rfind("_ZN"); z != std::string::npos; z = z == 0 ? std::string::npos : s.rfind("_ZN", z - 1)) {
    if (z + 3 < s.size() && std::isdigit(static_cast<unsigned char>(s[z + 3])) != 0) {
      rest = z + 3;
      break;
    }
  }
  if (!rest && s.size() > 1 && s[0] == 'N' && std::isdigit(static_cast<unsigned char>(s[1])) != 0) rest = 1;
  std::vector<std::string> out;
  if (!rest) return out;
  const std::string t = s.substr(*rest);
  std::size_t cp = 0;
  while (cp < t.size()) {
    const std::size_t start = cp;
    // charAt before the bound: digits to the end are Java's StringIndexOutOfBoundsException.
    while (true) {
      if (cp >= t.size()) throw JavaRuntimeError("java.lang.StringIndexOutOfBoundsException", "index " + std::to_string(cp) + ", length " + std::to_string(t.size()));
      if (std::isdigit(static_cast<unsigned char>(t[cp])) == 0) break;
      ++cp;
    }
    if (start == cp) break;
    int length = 0;
    const auto [end, ec] = std::from_chars(t.data() + start, t.data() + cp, length);
    if (ec != std::errc() || end != t.data() + cp) throw JavaRuntimeError("java.lang.NumberFormatException", "For input string: \"" + t.substr(start, cp - start) + "\"");
    if (cp + static_cast<std::size_t>(length) <= t.size()) out.push_back(t.substr(cp, static_cast<std::size_t>(length)));
    cp += static_cast<std::size_t>(length);
  }
  return out;
}

// --- The program ---------------------------------------------------------------------------------

DwarfProgram::DwarfProgram(const program::Program& program, ImportOptions options, SectionSet sections)
    : program_(&program), options_(std::move(options)), sections_(std::move(sections)) {
  DieOptions die_options;
  die_options.little_endian = !program.language().endian.starts_with("big");
  die_options.default_int_size = program.pointer_size();
  die_options.charset = options_.charset.empty() ? "UTF-8" : options_.charset;
  dies_ = std::make_unique<Dies>(sections_.sections(), die_options);
  // DWARFRegisterMappingsManager: the language's mappings where it names a file.
  if (has_register_mappings(program)) {
    auto m = read_register_mappings(program);
    if (m) {
      mappings_ = std::move(*m);
    } else {
      mapping_error_ = m.error().message;
    }
  }
  root_ = root_name({"DWARF"});
  uncategorized_ = root_name({"DWARF", "_UNCATEGORIZED_"});
}

void DwarfProgram::init() {
  // DIEContainer.init: where nothing in .debug_info or .debug_ranges was relocated and the ELF
  // image base moved at import, static addresses move with it.
  bool relocated = false;
  if (auto relocations = program_->relocations()) {
    for (const char* name : {"debug_info", "debug_ranges"}) {
      const program::MemoryBlock* b = section_block(*program_, name);
      if (b == nullptr || b->length == 0 || !b->initialized()) continue;
      for (const program::Relocation& r : *relocations) {
        if (r.address.space == b->start.space && r.address.offset >= b->start.offset && r.address.offset <= b->end().offset) relocated = true;
      }
    }
  }
  if (!relocated) {
    if (const auto original = program_->option("Program Information", "ELF Original Image Base")) {
      const auto base = static_cast<std::int64_t>(std::stoull(*original, nullptr, 16));
      if (base != static_cast<std::int64_t>(program_->image_base().offset)) set_base_fixup(static_cast<std::int64_t>(program_->image_base().offset) - base);
    }
  }
  dies_->init();
}

void DwarfProgram::set_base_fixup(std::int64_t fixup) {
  base_fixup_ = fixup;
  // getCodeAddress(0 + fixup) adds the fixup again, as Java's does.
  const program::Address zero = code_address(fixup);
  bool executable = false;
  for (const program::MemoryBlock& b : program_->blocks()) {
    if ((b.flags & program::MemoryBlock::Execute) != 0 && b.start.space == zero.space && zero.offset >= b.start.offset && zero.offset <= b.end().offset) executable = true;
  }
  const_cast<DieOptions&>(dies_->options()).address_0_is_tombstone = !executable;
}

program::Address DwarfProgram::code_address(std::int64_t offset) const {
  // getAddress(offset, true): the offset is in the space's addressable words.
  const program::AddressSpace* space = program_->addresses().default_space();
  const auto at = static_cast<std::uint64_t>(offset + base_fixup_) * std::max<std::uint64_t>(1, space->word_size);
  if (at > space->max_offset()) throw JavaRuntimeError("ghidra.program.model.address.AddressOutOfBoundsException", "Offset must be between 0x0 and 0x" + hex64(space->max_offset()) + ", got 0x" + hex64(at) + " instead!");
  return {space, at};
}

EvaluatorContext DwarfProgram::evaluator_context(const CompUnit& unit) {
  const program::AddressFactory& spaces = program_->addresses();
  return EvaluatorContext{unit.pointer_size,
                          unit.int_size,
                          dies_->options().little_endian,
                          mappings(),
                          &program_->registers(),
                          spaces.stack_space(),
                          spaces.find("const"),
                          [this](std::int64_t offset) { return data_address(offset); },
                          [this, &unit](std::int64_t index) { return dies_->address_of(fd::Form::DW_FORM_addrx, static_cast<std::uint64_t>(index), unit); }};
}

int DwarfProgram::parse_int(const Aggregate& a, Attribute id, int fallback) {
  const auto attr = a.find(id);
  if (!attr) return fallback;
  std::int64_t v = 0;
  if (const auto* n = attr->get<fd::NumericValue>()) {
    v = n->value();
  } else if (const auto* blob = attr->get<fd::BlobValue>()) {
    ExpressionEvaluator e(evaluator_context(dies_->unit(a.unit())));
    const std::int64_t zero[] = {0};
    e.evaluate(blob->bytes, zero);
    v = e.pop_long();
  } else {
    throw IoError("Not integer attribute: " + attr->def->name());
  }
  if (v < INT32_MIN || v > INT32_MAX) throw fd::DwarfError("Value out of allowed range: " + std::to_string(v));
  return static_cast<int>(v);
}

std::int64_t DwarfProgram::parse_unsigned_long(const Aggregate& a, Attribute id, std::int64_t fallback) {
  const auto attr = a.find(id);
  if (!attr) return fallback;
  if (const auto* n = attr->get<fd::NumericValue>()) return n->unsigned_value();
  if (const auto* blob = attr->get<fd::BlobValue>()) {
    ExpressionEvaluator e(evaluator_context(dies_->unit(attr->die->unit)));
    const std::int64_t zero[] = {0};
    e.evaluate(blob->bytes, zero);
    return e.pop_long();
  }
  throw IoError("Not integer attribute: " + attr->def->name());
}

int DwarfProgram::parse_data_member_offset(const Aggregate& a, Attribute id, int fallback) {
  const auto attr = a.find(id);
  if (!attr) return fallback;
  if (const auto* n = attr->get<fd::NumericValue>()) return n->unsigned_int_exact();
  if (const auto* blob = attr->get<fd::BlobValue>()) {
    // The containing object's address is expected on the stack; zero stands in for it.
    ExpressionEvaluator e(evaluator_context(dies_->unit(a.unit())));
    const std::int64_t zero[] = {0};
    e.evaluate(blob->bytes, zero);
    const std::int64_t v = e.pop_long();
    if (v < 0 || v > INT32_MAX) throw fd::DwarfError("Value out of allowed range: " + std::to_string(v));
    return static_cast<int>(v);
  }
  throw fd::DwarfError("DWARF attribute form not valid for data member offset: " + std::string(fd::form_name(attr->form())));
}

std::optional<std::string> DwarfProgram::entry_name(const Aggregate& a) {
  if (auto name = a.get_string(Attribute::DW_AT_name)) return name;
  if (auto linkage = a.get_string(Attribute::DW_AT_linkage_name)) return linkage;
  return a.get_string(Attribute::DW_AT_MIPS_linkage_name);
}

NamePtr DwarfProgram::name_of(const Aggregate& a) {
  if (const auto it = names_.find(a.offset()); it != names_.end()) return it->second;
  NamePtr name = dwarf_name(a, uncategorized_);
  names_[a.offset()] = name;
  return name;
}

std::string DwarfProgram::safe_length(std::string s) const {
  // ensureSafeNameLength, in UTF-16 units as Java counts.
  const auto length = [](const std::string& t) {
    std::size_t n = 0;
    for (const char c : t) {
      const auto b = static_cast<unsigned char>(c);
      if ((b & 0xc0) != 0x80) n += b >= 0xf0 ? 2 : 1;
    }
    return n;
  };
  if (length(s) <= kMaxSymbolNameLength) return s;
  // abbrevTemplateName: the template's parameters as their hash.
  const std::size_t open = s.find('<'), close = s.rfind('>');
  if (open != std::string::npos && close != std::string::npos && open + kNameHashReplacementSize < close) {
    const std::string params = s.substr(open, close - open);
    s = s.substr(0, open + 1) + "$" + hex32(java_char::string_hash(params)) + "$" + s.substr(close);
  } else if (open == std::string::npos && close != std::string::npos && kNameHashReplacementSize - 1 < close) {
    // indexOf's -1 makes substring(-1, close) throw.
    throw JavaRuntimeError("java.lang.StringIndexOutOfBoundsException", "begin -1, end " + std::to_string(close) + ", length " + std::to_string(s.size()));
  }
  if (length(s) <= kMaxSymbolNameLength) return s;
  const std::size_t keep = kMaxSymbolNameLength - kEllipses.size() - kNameHashReplacementSize;
  return s.substr(0, keep) + std::string(kEllipses) + "$" + hex32(java_char::string_hash(s)) + "$";
}

std::string DwarfProgram::anon_base_type_name(const Aggregate& a) {
  try {
    const int size = parse_int(a, Attribute::DW_AT_byte_size, 0);
    const auto encoding = static_cast<int>(a.get_unsigned_long(Attribute::DW_AT_encoding, -1));
    return "anon_basetype_" + encoding_name(encoding) + "_" + std::to_string(size);
  } catch (const IoError&) {
    return anon_name("anon_basetype_unknown", a);
  } catch (const fd::ExpressionError&) {
    return anon_name("anon_basetype_unknown", a);
  }
}

std::string DwarfProgram::lexical_block_name(const Die& die) {
  if (!lexical_block_tag(die.tag())) return "";
  const Die* parent = dies_->parent_of(die.index);
  if (parent == nullptr) throw JavaRuntimeError("java.lang.NullPointerException", "a lexical block with no parent");
  return lexical_block_name(*parent) + "_" + std::to_string(dies_->position_in_parent(die, lexical_block_tag));
}

std::string DwarfProgram::referring_member_names(const std::vector<const Aggregate*>& members) {
  if (members.empty()) return "";
  const Aggregate* common = members.front()->parent();
  std::string out;
  for (const Aggregate* m : members) {
    if (m->parent() != common) return "";  // one from another parent
    std::optional<std::string> name = m->name();
    if (!name) {
      const int position = dies_->position_in_parent(m->head(), [](Tag) { return true; });
      if (position == -1) continue;
      name = name_of(*common)->name() + "_" + std::to_string(position);
    }
    if (!out.empty()) out += "_";
    out += *name;
  }
  return out;
}

std::string DwarfProgram::struct_fingerprint(const Aggregate& a) {
  const std::int64_t size = a.get_unsigned_long(Attribute::DW_AT_byte_size, 0);
  int count = 0;
  std::vector<std::string> names;
  for (const Die* child : dies_->children_of(a.head().index)) {
    if (child == nullptr || (child->tag() != Tag::DW_TAG_member && child->tag() != Tag::DW_TAG_inheritance)) continue;
    const Aggregate* member = dies_->aggregate(child);
    if (member->has(Attribute::DW_AT_external)) continue;
    ++count;
    std::optional<std::string> name = member->name();
    int offset = 0;
    try {
      offset = parse_data_member_offset(*member, Attribute::DW_AT_data_member_location, 0);
    } catch (const IoError&) {
    } catch (const fd::ExpressionError&) {
    }
    char buf[16];
    std::snprintf(buf, sizeof buf, "%04x_", static_cast<std::uint32_t>(offset));
    names.push_back(buf + name.value_or("UNNAMED_MEMBER_" + std::to_string(count)));
  }
  std::ranges::sort(names);
  std::uint32_t hash = 1;  // List.hashCode
  for (const std::string& n : names) hash = 31 * hash + static_cast<std::uint32_t>(java_char::string_hash(n));
  char buf[64];
  std::snprintf(buf, sizeof buf, "%lld_%d_%08x", static_cast<long long>(size), count, hash);
  return buf;
}

std::optional<std::string> DwarfProgram::anon_name_from_parent(const Aggregate& a) {
  // getAnonNameForMeFromParentContext2: named by the siblings that use it, else by its place.
  const Die* parent = dies_->parent_of(a.head().index);
  if (parent == nullptr) return std::nullopt;
  std::vector<std::string> users;
  const auto children = dies_->children_of(parent->index);
  for (const Die* child : children) {
    const Aggregate* c = dies_->aggregate(child);
    const auto name = c->name();
    if (c->type_ref() == &a && name) users.push_back(*name);
  }
  std::ranges::sort(users);
  if (users.empty()) {
    int named = 0;
    for (const Die* child : children) {
      const Aggregate* c = dies_->aggregate(child);
      if (c == &a || c->offset() == a.offset()) return "anon_" + std::string(fd::container_type_name(c->tag())) + "_" + std::to_string(named);
      if (fd::is_named_type(c->tag())) ++named;
    }
    throw JavaRuntimeError("java.lang.RuntimeException", "Could not find child in parent's list of children");
  }
  std::string joined;
  for (const std::string& u : users) joined += (joined.empty() ? "" : "_") + u;
  return "anon_" + std::string(fd::container_type_name(a.tag())) + "_for_" + joined;
}

NamePtr DwarfProgram::dwarf_name(const Aggregate& a, const NamePtr& local_root) {
  const compat::Profile& profile = program_->profile();
  NamePtr parent = local_root;
  const Aggregate* decl_parent = a.decl_parent();
  if (decl_parent != nullptr && decl_parent->tag() != Tag::DW_TAG_compile_unit) {
    if (const auto it = names_.find(decl_parent->offset()); it != names_.end()) {
      parent = it->second;
    } else {
      parent = dwarf_name(*decl_parent, local_root);
      names_[decl_parent->offset()] = parent;
    }
  }
  const Tag tag = a.tag();
  std::optional<std::string> name = entry_name(a);
  const auto from_list = [&](const NamePtr& start, const std::vector<std::string>& parts) {
    NamePtr out = start;
    for (const std::string& p : parts) out = child_name(out, p, p, SymbolKind::Namespace, profile);
    return out;
  };
  // A mangled name gives its own nesting.
  if (name && name->find("_Z") != std::string::npos && !name->starts_with("_GLOBAL_")) {
    std::vector<std::string> nestings = parse_mangled_nestings(*name);
    for (std::string& n : nestings) n = safe_length(std::move(n));
    if (!nestings.empty()) {
      name = nestings.back();
      nestings.pop_back();
      if (parent == local_root && !nestings.empty()) parent = from_list(local_root, nestings);
    }
  }
  // Namespaces squashed by the compiler, from the children's linkage names.
  if (*local_root == *parent) {
    for (const Die* child : a.children(Tag::DW_TAG_subprogram)) {
      const Aggregate* c = dies_->aggregate(child);
      std::optional<std::string> linkage = c->get_string(Attribute::DW_AT_linkage_name);
      if (!linkage) linkage = c->get_string(Attribute::DW_AT_MIPS_linkage_name);
      if (!linkage) continue;
      std::vector<std::string> nestings = parse_mangled_nestings(*linkage);
      if (nestings.empty()) continue;
      nestings.pop_back();
      if (!nestings.empty()) nestings.pop_back();  // findLinkageNameInChildren drops the name, getDWARFName the last again
      parent = from_list(local_root, nestings);
      break;
    }
  }
  if (!name) {
    // A single typedef referring to it names it.
    const auto referers = dies_->type_referers(a, Tag::DW_TAG_typedef);
    if (referers.size() == 1) return dwarf_name(*referers.front(), local_root);
  }
  if (!name && fd::is_structure_type(tag)) {
    const std::string fingerprint = struct_fingerprint(a);
    const auto members = dies_->type_referers(a, Tag::DW_TAG_member);
    std::string member_names = referring_member_names(members);
    if (!member_names.empty()) {
      parent = name_of(*members.front()->parent());
      member_names = "_for_" + member_names;
    }
    return child_name(parent, std::nullopt, "anon_" + std::string(fd::container_type_name(tag)) + "_" + fingerprint + member_names, symbol_kind_of(tag), profile);
  }
  bool anon = false;
  if (!name) {
    switch (tag) {
      case Tag::DW_TAG_base_type:
        name = anon_base_type_name(a);
        anon = true;
        break;
      case Tag::DW_TAG_enumeration_type: {
        const int size = std::max(1, static_cast<int>(a.get_unsigned_long(Attribute::DW_AT_byte_size, 1)));
        name = "anon_enum_" + std::to_string(size * 8);
        anon = true;
        break;
      }
      case Tag::DW_TAG_subroutine_type:
        name = "anon_subr";
        anon = true;
        break;
      case Tag::DW_TAG_lexical_block: name = "lexical_block" + lexical_block_name(a.head()); break;
      case Tag::DW_TAG_formal_parameter:
        name = "param_" + std::to_string(dies_->position_in_parent(a.head(), [](Tag t) { return t == Tag::DW_TAG_formal_parameter; }));
        anon = true;
        break;
      case Tag::DW_TAG_subprogram:
      case Tag::DW_TAG_inlined_subroutine:
        if (decl_parent != nullptr && fd::is_structure_type(decl_parent->tag()) && a.get_bool(Attribute::DW_AT_artificial, false)) {
          name = parent->name();
        } else {
          name = "anon_func";
          anon = true;
        }
        break;
      default:
        if (decl_parent != nullptr && fd::is_namespace_container(decl_parent->tag())) name = anon_name_from_parent(a);
        break;
    }
  }
  if (anon_dwarf_name(name)) {
    name = anon_name("anon_" + std::string(fd::container_type_name(tag)), a);
    anon = true;
  }
  std::optional<std::string> original = anon ? std::nullopt : name;
  const std::string working = fix_golang_chars(safe_length(*name));
  if (dies_->root_of(dies_->unit(a.unit())).get_unsigned_long(Attribute::DW_AT_language, -1) == kLangRust && working.starts_with("{impl#")) return parent;
  return child_name(parent, std::move(original), working, symbol_kind_of(tag), profile);
}

}  // namespace geryon::analysis::dwarf
