#include "debug_dump.hh"

#include <algorithm>
#include <cstdio>
#include <cstdlib>

#include "geryon/compat/compat.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/symbols.hh"
#include "type_encoder.hh"

namespace geryon::decomp {

namespace {

std::string hex(std::uint64_t value) {
  char text[32];
  std::snprintf(text, sizeof text, "0x%llx", static_cast<unsigned long long>(value));
  return text;
}

/// SpecXmlUtils.xmlEscapeAttribute's value.
std::string escaped(std::string_view text) {
  std::string out;
  for (const char c : text) {
    switch (c) {
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '&': out += "&amp;"; break;
      case '"': out += "&quot;"; break;
      case '\'': out += "&apos;"; break;
      default: out += c;
    }
  }
  return out;
}

void hex_bytes(std::string& out, std::span<const std::uint8_t> data) {
  static constexpr char kDigits[] = "0123456789abcdef";
  for (const std::uint8_t b : data) {
    out += kDigits[b >> 4];
    out += kDigits[b & 0xf];
  }
}

}  // namespace

DebugDump::DebugDump(Queries& inner, const listing::ListingModel& model, const Ids& ids, const TypeEncoder& types, program::InstructionReader& instructions,
                     const program::Function& function)
    : inner_(inner), model_(model), ids_(ids), types_(types), instructions_(instructions), function_(function) {}

std::string DebugDump::xml(const Encoder& result, bool format) const { return packed_xml(ids_, model_.program().addresses(), result.bytes(), format); }

std::uint64_t DebugDump::collapsed(std::uint64_t scope) const {
  // HighFunction.collapseToGlobal: a library counts as the global namespace.
  const program::Symbol* symbol = scope != 0 ? model_.symbols().find(static_cast<std::int64_t>(scope)) : nullptr;
  const auto library = compat::Profile::lookup(model_.program().profile().symbol_types, "LIBRARY");
  return symbol == nullptr || (library && symbol->type == *library) ? 0 : scope;
}

void DebugDump::record_bytes(program::Address a, std::span<const std::uint8_t> data) {
  std::size_t off = 0;
  while (off < data.size()) {
    const program::Address line{a.space, a.offset & ~std::uint64_t{15}};
    Chunk& chunk = bytes_[line];
    const int min = static_cast<int>(a.offset & 15);
    const int length = static_cast<int>(std::min<std::size_t>(data.size() - off, static_cast<std::size_t>(16 - min)));
    std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(off), length, chunk.value.begin() + min);
    chunk.min = std::min(chunk.min, min);
    chunk.max = std::max(chunk.max, min + length);
    off += static_cast<std::size_t>(length);
    a.offset += static_cast<std::uint64_t>(length);
  }
}

void DebugDump::record_mapped(std::uint64_t scope, std::string text) { database_.emplace_back(collapsed(scope), std::move(text)); }

void DebugDump::change_points(program::Address a) {
  const program::Register* base = nullptr;
  for (const program::Register& reg : model_.program().registers().all()) {
    if (reg.context && model_.program().registers().is_base(reg)) base = &reg;
  }
  if (base == nullptr) return;
  const auto [first, last] = model_.register_context().range_containing(*base, a);
  change_points_.insert(first);
  if (last.offset != a.space->max_offset()) change_points_.insert({a.space, last.offset + 1});
}

std::optional<std::vector<std::uint8_t>> DebugDump::bytes(program::Address a, int size) {
  auto out = inner_.bytes(a, size);
  if (out) record_bytes(a, *out);
  return out;
}

Result<void> DebugDump::comments(program::Address a, int types, Encoder& result) {
  auto r = inner_.comments(a, types, result);
  if (r) comments_ = xml(result);
  return r;
}

Result<void> DebugDump::pcode(program::Address a, Encoder& result) {
  auto r = inner_.pcode(a, result);
  // getPcode, and handleOverrides: the instruction's bytes, its context and how its flow's changed.
  const program::InstructionReader::Stored* it = instructions_.find(a);
  if (r && it != nullptr) {
    const int length = instructions_.length(*it);
    record_bytes(a, model_.bytes(a, length));
    change_points(a);
    if (auto facts = instructions_.flow_facts(*it); facts && (*facts)->delay_slot_bytes > 0) {
      record_bytes({a.space, a.offset + static_cast<std::uint64_t>(length)}, model_.bytes({a.space, a.offset + static_cast<std::uint64_t>(length)}, (*facts)->delay_slot_bytes));
    }
    const program::InstructionReader::Stored& stored = *it;
    const int override_kind = (stored.flags & 0x0e) >> 1;
    if (override_kind != 0) {
      static constexpr std::array<std::string_view, 5> kNames = {"none", "branch", "call", "callreturn", "return"};
      Encoder e(ids_);
      e.open("flow");
      e.string("type", kNames[static_cast<std::size_t>(override_kind)]);
      e.address(function_.entry);
      e.address(a);
      e.close("flow");
      overrides_.push_back(xml(e));
    }
  } else if (r) {
    if (const int length = inner_.unstored_length(a); length > 0) {
      record_bytes(a, model_.bytes(a, length));
      change_points(a);
    }
  }
  return r;
}

Result<void> DebugDump::pcode_inject(std::string_view name, Inject kind, Decoder& params, Encoder& result) {
  Decoder context = params;  // what it reads, read again for where it's from
  std::optional<program::Address> base;
  if (context.open("context")) {
    if (auto a = context.read_address()) base = *a;
  }
  auto r = inner_.pcode_inject(name, kind, params, result);
  if (r && base) {
    // Ghidra's InjectPayload types are one above Inject's order.
    Encoder e(ids_);
    e.open("inject");
    e.string("name", name);
    e.signed_integer("type", static_cast<int>(kind) + 1);
    e.address(*base);
    e.open("payload");
    e.string("XMLcontent", xml(result));
    e.close("payload");
    e.close("inject");
    injects_.push_back(xml(e));
  }
  return r;
}

Result<void> DebugDump::cpool_ref(const std::vector<std::uint64_t>& refs, Encoder& result) {
  auto r = inner_.cpool_ref(refs, result);
  if (r) {
    constants_.push_back("<ref a=\"" + hex(refs.empty() ? 0 : refs[0]) + "\" b=\"" + hex(refs.size() > 1 ? refs[1] : 0) + "\"/>\n" + xml(result));
  }
  return r;
}

Result<void> DebugDump::mapped_symbols(program::Address a, Encoder& result) {
  auto r = inner_.mapped_symbols(a, result);
  if (r && !result.bytes().empty()) {
    std::uint64_t scope = 0;
    std::string text = packed_xml(ids_, model_.program().addresses(), result.bytes(), true, &scope);
    record_mapped(scope, std::move(text));
  }
  return r;
}

Result<void> DebugDump::external_ref(program::Address a, Encoder& result) {
  auto r = inner_.external_ref(a, result);
  if (r && !result.bytes().empty()) {
    std::uint64_t scope = 0;
    std::string text = packed_xml(ids_, model_.program().addresses(), result.bytes(), true, &scope);
    record_mapped(scope, std::move(text));
  }
  return r;
}

Result<void> DebugDump::namespace_path(std::uint64_t id, Encoder& result) {
  auto r = inner_.namespace_path(id, result);
  // getNamespacePath: each scope on the way up has a <scope>, symbols or no.
  const program::SymbolTable& symbols = model_.symbols();
  for (std::uint64_t scope = id;;) {
    if (collapsed(scope) == 0) {
      database_.emplace_back(0, std::nullopt);
      break;
    }
    database_.emplace_back(scope, std::nullopt);
    const program::Symbol* symbol = symbols.find(static_cast<std::int64_t>(scope));
    scope = symbol != nullptr ? static_cast<std::uint64_t>(symbols.parent_namespace(*symbol)) : 0;
  }
  return r;
}

Result<bool> DebugDump::name_used(std::string_view name, std::uint64_t first, std::uint64_t last) {
  auto r = inner_.name_used(name, first, last);
  if (r && *r) record_mapped(first, "<collision name=\"" + escaped(name) + "\"/>\n");
  return r;
}

Result<void> DebugDump::tracked_registers(program::Address a, Encoder& result) {
  auto r = inner_.tracked_registers(a, result);
  if (r) tracked_.push_back(xml(result));
  return r;
}

Result<void> DebugDump::data_type(std::string_view name, std::int64_t id, Encoder& result) {
  types_used_.insert(id);
  return inner_.data_type(name, id, result);
}

std::string DebugDump::code_label(program::Address a) {
  std::string name = inner_.code_label(a);
  const program::Symbol* symbol = model_.primary_symbol(a);
  if (symbol != nullptr && !name.empty()) {
    Encoder e(ids_);
    e.open("mapsym");
    e.open("labelsym");
    e.string("name", name);
    e.unsigned_integer("id", static_cast<std::uint64_t>(symbol->id));
    e.close("labelsym");
    e.address(a);
    e.open("rangelist");
    e.close("rangelist");
    e.close("mapsym");
    record_mapped(static_cast<std::uint64_t>(model_.symbols().parent_namespace(*symbol)), xml(e));
  }
  return name;
}

std::optional<StringData> DebugDump::string_data(program::Address a, int max_chars, std::string_view type_name, std::uint64_t type_id) {
  auto out = inner_.string_data(a, max_chars, type_name, type_id);
  if (out) strings_[a] = *out;
  return out;
}

bool DebugDump::read_only(program::Address a) const {
  const program::MemoryBlock* block = model_.program().block_at(a);
  return block != nullptr && (block->flags & program::MemoryBlock::Write) == 0;
}

std::string DebugDump::dump_bytes() const {
  std::string out;
  const program::AddressSpace* last_space = nullptr;
  std::uint64_t last_offset = 0;
  bool last_read_only = false, open = false;
  for (const auto& [line, chunk] : bytes_) {
    const bool value = read_only(line);
    if (last_read_only != value) {
      last_space = nullptr;  // a break, for the new value
      last_read_only = value;
    }
    if (open && (chunk.min != 0 || last_space != line.space || last_offset != line.offset)) {
      out += "\n</bytechunk>\n";
      open = false;
    }
    if (!open) {
      out += "<bytechunk space=\"" + line.space->name + "\" offset=\"" + hex(line.offset + static_cast<std::uint64_t>(chunk.min)) + "\"";
      if (last_read_only) out += " readonly=\"true\"";
      out += ">\n";
      open = true;
    }
    out.append(static_cast<std::size_t>(chunk.min) * 2, ' ');
    hex_bytes(out, std::span(chunk.value).subspan(static_cast<std::size_t>(chunk.min), static_cast<std::size_t>(chunk.max - chunk.min)));
    out += '\n';
    if (chunk.max != 16) {
      out += "</bytechunk>\n";
      open = false;
    } else {
      last_offset = line.offset + 16;
      last_space = line.space;
    }
  }
  if (open) out += "</bytechunk>\n";
  return out;
}

std::string DebugDump::dump_types() {
  // DataTypeDependencyOrderer: what's referred to, each after what it needs, with the composites
  // named first so that they can refer to one another.
  const program::DataTypeManager& types = model_.types();
  std::vector<std::int64_t> order, composites;
  std::set<std::int64_t> seen;
  const auto visit = [&](auto&& self, std::int64_t id) -> void {
    const program::DataTypeRecord* t = id != 0 ? types.find(id) : nullptr;
    if (t == nullptr || t->kind == program::TypeKind::Builtin || !seen.insert(id).second) return;
    if (t->kind == program::TypeKind::Composite) composites.push_back(id);
    if (t->target >= 0) self(self, t->target);
    for (const program::TypeComponent& c : t->components) self(self, c.type);
    for (const program::TypeParameter& p : t->params) self(self, p.type);
    order.push_back(id);
  };
  for (const std::int64_t id : types_used_) visit(visit, id);
  Encoder e(ids_);
  e.open("typegrp");
  e.signed_integer("structalign", 4);
  for (const std::int64_t id : composites) types_.placeholder(e, id);
  // DataType.DEFAULT: nearly every function's prototype or locals come to it.
  e.open("type");
  e.string("name", "undefined");
  e.unsigned_integer("id", 0xc000000000000000ULL);
  e.string("metatype", "unknown");
  e.signed_integer("size", 1);
  e.close("type");
  for (const std::int64_t id : order) types_.full(e, id, types.length(id));
  e.close("typegrp");
  return xml(e);
}

std::string DebugDump::dump_database() const {
  // orderNamespaces: each scope after its parent.
  std::set<std::uint64_t> scopes;
  for (const auto& [scope, text] : database_) scopes.insert(scope);
  const program::SymbolTable& symbols = model_.symbols();
  const auto parent_of = [&](std::uint64_t scope) -> std::uint64_t {
    const program::Symbol* symbol = symbols.find(static_cast<std::int64_t>(scope));
    return symbol != nullptr ? collapsed(static_cast<std::uint64_t>(symbols.parent_namespace(*symbol))) : 0;
  };
  std::vector<std::uint64_t> ordered;
  while (!scopes.empty()) {
    std::uint64_t scope = *scopes.begin();
    while (scope != 0) {
      const std::uint64_t parent = parent_of(scope);
      if (!scopes.contains(parent)) break;
      scope = parent;
    }
    ordered.push_back(scope);
    scopes.erase(scope);
  }
  std::string out = "<db scopeidbyname=\"false\">\n";
  for (const std::uint64_t scope : ordered) {
    if (scope == 0) {
      out += "<scope name=\"\" id=\"0x0\">\n";
    } else {
      const program::Symbol* symbol = symbols.find(static_cast<std::int64_t>(scope));
      out += "<scope name=\"" + escaped(symbol != nullptr ? symbols.name(*symbol) : std::string()) + "\" id=\"" + hex(scope) + "\">\n";
      out += "<parent id=\"" + hex(parent_of(scope)) + "\"/>\n<rangeequalssymbols/>\n";
    }
    out += "<symbollist>\n";
    for (const auto& [owner, text] : database_) {
      if (owner == scope && text) out += *text;
    }
    out += "</symbollist>\n</scope>\n";
  }
  out += "</db>\n";
  return out;
}

std::string DebugDump::dump_context() const {
  // dumpPointsetContext: each change of context, by its fields.
  std::string out;
  const program::RegisterModel& registers = model_.program().registers();
  const std::vector<std::string> fields = model_.sleigh().context_fields();
  std::vector<std::pair<std::string, std::uint64_t>> last;
  for (const program::Address a : change_points_) {
    std::vector<std::pair<std::string, std::uint64_t>> values;
    for (const std::string& field : fields) {
      const program::Register* reg = registers.find(field);
      if (reg == nullptr) continue;
      const auto value = model_.register_context().value(*reg, a);
      values.emplace_back(field, value && value->has_value() ? std::strtoull(value->unsigned_hex().c_str(), nullptr, 16) : 0);
    }
    if (values == last) continue;
    last = values;
    Encoder e(ids_);
    e.open("context_pointset");
    e.address_attributes(a);
    for (const auto& [name, value] : values) {
      e.open("set");
      e.string("name", name);
      e.signed_integer("val", static_cast<std::int64_t>(value));
      e.close("set");
    }
    e.close("context_pointset");
    out += xml(e);
  }
  for (const std::string& doc : tracked_) out += doc;
  return out;
}

std::string DebugDump::dump_strings() const {
  if (strings_.empty()) return {};
  Encoder e(ids_);
  e.open("stringmanage");
  for (const auto& [a, data] : strings_) {
    e.open("string");
    e.address(a);
    e.open("bytes");
    e.boolean("trunc", data.truncated);
    std::string text;
    int count = 0;
    for (const std::uint8_t b : data.bytes) {
      hex_bytes(text, std::span(&b, 1));
      if (count++ % 20 == 19) text += "\n  ";
    }
    text += "00\n";
    e.string("XMLcontent", text);
    e.close("bytes");
    e.close("string");
  }
  e.close("stringmanage");
  return xml(e);
}

std::string DebugDump::finish(std::string_view core_types, std::string_view options) {
  const program::Program& program = model_.program();
  std::string out = "<xml_savefile name=\"" + escaped(model_.symbols().name(*function_.symbol)) + "\" target=\"default\" adjustvma=\"0\">\n";
  out += "<binaryimage arch=\"" + std::string(program.language().id) + ":" + program.compiler_spec_id() + "\">\n";
  out += dump_bytes();
  out += "</binaryimage>\n";
  out += core_types;
  out += "<save_state>\n";
  out += dump_types();
  out += dump_database();
  out += "<context_points>\n";
  out += dump_context();
  out += "</context_points>\n";
  out += comments_;
  out += dump_strings();
  if (!constants_.empty()) {
    out += "<constantpool>\n";
    for (const std::string& record : constants_) out += record;
    out += "</constantpool>\n";
  }
  out += options;
  if (!overrides_.empty()) {
    out += "<flowoverridelist>\n";
    for (const std::string& o : overrides_) out += o;
    out += "</flowoverridelist>\n";
  }
  if (!injects_.empty()) {
    out += "<injectdebug>\n";
    for (const std::string& i : injects_) out += i;
    out += "</injectdebug>\n";
  }
  out += "</save_state>\n</xml_savefile>\n";
  return out;
}

}  // namespace geryon::decomp
