#include "geryon/program/symbols.hh"

#include <algorithm>
#include <charconv>

#include "geryon/program/program.hh"

namespace geryon::program {

namespace {
constexpr int kMaxDepth = 64;  // namespace and thunk chains in real programs are short
}

std::string ghidra_address_string(const Address& a, std::optional<std::uint32_t> segment, bool show_space) {
  if (!a.valid()) return "NO ADDRESS";
  const AddressSpace& s = *a.space;
  std::string out;
  char buf[24];
  if (s.segmented) {
    // SegmentedAddress: the default segment is the flat address's top 4 bits (<< 12);
    // AddressMapDB normalizes to the memory block's segment when the offset stays 16-bit.
    const std::uint32_t seg = segment ? segment_within(s, a.offset, *segment) : default_segment(s, a.offset);
    std::snprintf(buf, sizeof buf, "%04x:%04x", seg, static_cast<unsigned>(segment_offset(s, a.offset, seg)));
    return (s.show_name && show_space ? s.name + ":" : std::string()) + buf;
  }
  if (s.is_stack()) {
    const auto v = static_cast<std::int64_t>(a.offset);
    std::snprintf(buf, sizeof buf, "%s0x%llx", v < 0 ? "-" : "",
                  static_cast<unsigned long long>(v < 0 ? -static_cast<std::uint64_t>(v) : static_cast<std::uint64_t>(v)));
    return "Stack[" + std::string(buf) + "]";
  }
  if (s.show_name && show_space) out = s.name + (s.is_overlay() ? "::" : ":");
  std::uint64_t display = a.offset;
  std::uint64_t mod = 0;
  if (s.word_size > 1) {
    mod = display % s.word_size;
    display /= s.word_size;
  }
  const int max_digits = ((s.bits - 1) / 4) + 1;
  const int pad = std::min(8, max_digits);
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(display));
  const std::string hex = buf;
  if (static_cast<int>(hex.size()) < pad) out += std::string(static_cast<std::size_t>(pad) - hex.size(), '0');
  out += hex;
  if (mod != 0) {
    std::snprintf(buf, sizeof buf, ".%llx", static_cast<unsigned long long>(mod));
    out += buf;
  }
  return out;
}

namespace {
Symbol decode(const Program& program, const db::Record& rec) {
  const auto& v = rec.values;
  Symbol s;
  s.id = rec.key.integer;
  s.stored_name = v.at(0).bytes;
  s.address = program.decode(v.at(1).integer);
  s.parent = v.at(2).integer;
  s.type = static_cast<int>(v.at(3).integer);
  const int flags = static_cast<int>(v.at(4).integer);
  s.source = (flags & 0x3) | ((flags & 0x8) ? 0x4 : 0);
  s.pinned = (flags & 0x4) != 0;
  s.primary_stored = !v.at(6).null;
  if (!v.at(7).null) s.data_type = v.at(7).integer;
  if (!v.at(8).null) s.variable_offset = static_cast<std::int32_t>(v.at(8).integer);
  if (!v.at(9).null) s.ext_original_name = v.at(9).bytes;
  if (!v.at(10).null) s.ext_program_address = v.at(10).bytes;
  if (!v.at(11).null) s.comment = v.at(11).bytes;
  if (!v.at(12).null) s.library_path = v.at(12).bytes;
  if (v.size() > 13 && !v.at(13).null) s.library_ordinal = static_cast<int>(v.at(13).integer);
  return s;
}
}  // namespace

void SymbolTable::apply(std::int64_t id, const db::Record* after) {
  marked_stale_ = true;
  const auto found = by_id_.find(id);
  if (after == nullptr) {
    if (found == by_id_.end()) return;
    symbols_.erase(found->second);
    by_id_.erase(found);
    return;
  }
  if (found != by_id_.end()) {
    *found->second = decode(*program_, *after);
    return;
  }
  const auto next = by_id_.upper_bound(id);
  const auto place = next == by_id_.end() ? symbols_.end() : next->second;
  by_id_[id] = symbols_.insert(place, decode(*program_, *after));
}

Result<SymbolTable> SymbolTable::load(const Program& program) {
  SymbolTable t;
  t.program_ = &program;
  const auto& prof = program.profile();
  auto id = [&](std::string_view n, int fallback) { return compat::Profile::lookup(prof.symbol_types, n).value_or(fallback); };
  t.label_type = id("LABEL", 0);
  t.library_type = id("LIBRARY", 1);
  t.namespace_type = id("NAMESPACE", 3);
  t.class_type = id("CLASS", 4);
  t.function_type = id("FUNCTION", 5);
  t.parameter_type = id("PARAMETER", 6);
  t.local_type = id("LOCAL_VAR", 7);
  t.default_source = compat::Profile::lookup(prof.source_types, "DEFAULT").value_or(2);
  t.analysis_source = compat::Profile::lookup(prof.source_types, "ANALYSIS").value_or(1);
  t.imported_source = compat::Profile::lookup(prof.source_types, "IMPORTED").value_or(3);
  t.user_source = compat::Profile::lookup(prof.source_types, "USER_DEFINED").value_or(1);
  t.ai_source = compat::Profile::lookup(prof.source_types, "AI").value_or(4);

  const db::Database& d = program.db();
  if (const db::TableInfo* st = d.find_table("Symbols")) {
    if (st->schema.version != 5) {
      // What a Ghidra before 12.0 saved isn't upgraded here.
      return fail(Errc::Unsupported, st->schema.version < 5 ? "it was saved by a Ghidra older than 12.0 (its symbol table is version " + std::to_string(st->schema.version) +
                                                                  "): open it in Ghidra 12 and save it there first"
                                                            : "it was saved by a newer Ghidra (its symbol table is version " + std::to_string(st->schema.version) + ")");
    }
    auto r = d.scan(*st, [&](const db::Record& rec) {
      t.symbols_.push_back(decode(program, rec));
      t.by_id_[rec.key.integer] = std::prev(t.symbols_.end());
      return true;
    });
    if (!r) return std::unexpected(r.error());
  }
  if (const db::TableInfo* th = d.find_table("Thunk Functions")) {
    auto r = d.scan(*th, [&](const db::Record& rec) {
      t.thunks_[rec.key.integer] = rec.values.at(0).integer;
      t.thunks_to_[rec.values.at(0).integer].push_back(rec.key.integer);
      return true;
    });
    if (!r) return std::unexpected(r.error());
  }
  return t;
}

const Symbol* SymbolTable::find(std::int64_t id) const {
  auto it = by_id_.find(id);
  return it == by_id_.end() ? nullptr : &*it->second;
}

std::optional<std::int64_t> SymbolTable::thunked(std::int64_t function_id) const {
  auto it = thunks_.find(function_id);
  if (it == thunks_.end()) return std::nullopt;
  const Symbol* target = find(it->second);
  if (target == nullptr || target->type != function_type) return std::nullopt;
  return it->second;
}

std::string SymbolTable::name(const Symbol& s) const { return name(s, 0); }
std::string SymbolTable::path(const Symbol& s) const { return path(s, 0); }

namespace {
constexpr std::string_view kAboutVariable = "var:";  ///< as about_variable() starts
}  // namespace

Provenance SymbolTable::provenance(const Symbol& s) const {
  // A record of the name as an AI applied it says which AI state it's in; one the name has
  // since moved on from says nothing.
  if (records_ != nullptr) {
    if (const ProvenanceRecord* r = records_->find(record_address(s), about_name(s.id)); r != nullptr && r->ai && r->hash == content_hash(s.stored_name)) {
      return r->reviewed ? Provenance::AiReviewed : Provenance::AiUnreviewed;
    }
    // A parameter's or a local's is kept at its function, by its storage: the one whose name it is.
    if (s.type == parameter_type || s.type == local_type) {
      if (const ProvenanceRecords::AtAddress* at = records_->at(record_address(s))) {
        const auto hash = content_hash(s.stored_name);
        for (auto it = at->lower_bound(kAboutVariable); it != at->end() && it->first.starts_with(kAboutVariable); ++it) {
          if (it->second.ai && it->second.hash == hash) return it->second.reviewed ? Provenance::AiReviewed : Provenance::AiUnreviewed;
        }
      }
    }
  }
  // With no record of it (made before records were kept of every change, or by a script), nothing
  // waits on a review that could never end.
  if (s.source == ai_source) return Provenance::AiReviewed;
  if (s.source == analysis_source) return Provenance::Analysis;
  if (s.source == imported_source) return Provenance::Imported;
  if (s.source == default_source) {
    if (auto t = s.type == function_type ? thunked(s.id) : std::nullopt) {
      if (const Symbol* target = find(*t); target != nullptr && target != &s && target->source != default_source) {
        return provenance(*target) == Provenance::Guess ? Provenance::Guess : Provenance::Default;
      }
    }
    return Provenance::Default;
  }
  if (s.stored_name.size() < 2 || !s.stored_name.ends_with('?')) return Provenance::Human;
  const auto plain = plain_names_.find(s.id);
  if (plain != plain_names_.end() && plain->second == s.stored_name) return Provenance::Human;
  if (records_ != nullptr) {
    if (const ProvenanceRecord* r = records_->find(record_address(s), about_plain(s.id)); r != nullptr && r->plain == s.stored_name) return Provenance::Human;
  }
  return Provenance::Guess;
}

std::string SymbolTable::shown_name(const Symbol& s) const {
  std::string text = name(s);
  if (show_guesses_ && provenance(s) == Provenance::Guess) text.pop_back();
  return text;
}

std::string SymbolTable::shown_path(const Symbol& s) const {
  std::string text = shown_name(s);
  const Symbol* at = &s;
  for (int depth = 0; depth < kMaxDepth; ++depth) {
    const std::int64_t parent = parent_namespace(*at);
    const Symbol* ns = parent == 0 || parent == at->id ? nullptr : find(parent);
    if (ns == nullptr) break;
    text = shown_name(*ns) + "::" + text;
    at = ns;
  }
  return text;
}

void SymbolTable::set_thunked(std::int64_t function_id, std::optional<std::int64_t> target) {
  if (const auto was = thunks_.find(function_id); was != thunks_.end()) {
    const auto list = thunks_to_.find(was->second);
    std::erase(list->second, function_id);
    if (list->second.empty()) thunks_to_.erase(list);
  }
  if (target) {
    thunks_[function_id] = *target;
    thunks_to_[*target].push_back(function_id);
  } else {
    thunks_.erase(function_id);
  }
}

const std::vector<std::int64_t>* SymbolTable::thunks_to(std::int64_t target) const {
  const auto it = thunks_to_.find(target);
  return it != thunks_to_.end() ? &it->second : nullptr;
}

void SymbolTable::set_plain_names(std::map<std::int64_t, std::string> names) {
  plain_names_ = std::move(names);
  marked_stale_ = true;
}

Address SymbolTable::record_address(const Symbol& s) const {
  if (s.type == parameter_type || s.type == local_type) {
    if (const Symbol* function = find(s.parent)) return function->address;
  }
  return s.address;
}

void SymbolTable::set_records(const ProvenanceRecords* records) {
  records_ = records;
  marked_stale_ = true;
}

const std::vector<const Symbol*>& SymbolTable::marked_symbols() const {
  if (marked_stale_) {
    marked_.clear();
    marked_names_.clear();
    for (const Symbol& s : symbols_) {
      if (!program::marked(provenance(s))) continue;
      marked_.push_back(&s);
      marked_names_.emplace(name(s), &s);
    }
    marked_stale_ = false;
  }
  return marked_;
}

const Symbol* SymbolTable::marked_named(const std::string& name) const {
  (void)marked_symbols();
  const auto it = marked_names_.find(name);
  return it != marked_names_.end() ? it->second : nullptr;
}

namespace {
/// MemorySymbol.getExternalProgramAddress: the stored "ExtProgAddr" text, "[space:]hex".
Address parse_external_address(const AddressFactory& f, std::string_view text) {
  const AddressSpace* space = f.default_space();
  if (const auto colon = text.rfind(':'); colon != std::string_view::npos) {
    std::string_view name = text.substr(0, colon);
    while (name.ends_with(':')) name.remove_suffix(1);
    space = f.find(name);
    text = text.substr(colon + 1);
  }
  std::uint64_t v = 0;
  auto [end, err] = std::from_chars(text.data(), text.data() + text.size(), v, 16);
  if (space == nullptr || err != std::errc{} || end != text.data() + text.size()) return {};
  return {space, v};
}
}  // namespace

std::string SymbolTable::name(const Symbol& s, int depth) const {
  if (s.source != default_source || depth > kMaxDepth) return s.stored_name;
  if ((s.type == function_type || s.type == label_type) && external(s)) {
    // ExternalManagerDB.getDefaultExternalName: from the address in the external program.
    const Address a = s.ext_program_address ? parse_external_address(program_->addresses(), *s.ext_program_address) : Address{};
    if (!a.valid()) return s.stored_name;
    std::string text = ghidra_address_string(a);
    std::ranges::replace(text, ':', '_');
    return (s.type == function_type ? "EXT_FUN_" : "EXT_") + text;
  }
  if (s.type != function_type) return s.stored_name;
  if (auto t = thunked(s.id)) {
    if (const Symbol* target = find(*t); target != nullptr && target->type == function_type) {
      std::string n = name(*target, depth + 1);
      if (target->source == default_source && !thunked(target->id)) n = "thunk_" + n;
      return n;
    }
  }
  return default_function_name(*program_, s.address);
}

std::string default_function_name(const Program& program, Address address) {
  std::optional<std::uint32_t> segment;
  if (const MemoryBlock* b = program.block_at(address); b != nullptr && address.space->segmented) segment = b->segment;
  std::string a = ghidra_address_string(address, segment);
  std::ranges::replace(a, ':', '_');
  return "FUN_" + a;
}

std::int64_t SymbolTable::effective_parent(const Symbol& s, int depth) const {
  // A default thunk lives in its thunked function's namespace (FunctionSymbol).
  if (s.type == function_type && s.source == default_source && depth <= kMaxDepth) {
    if (auto t = thunked(s.id)) {
      if (const Symbol* target = find(*t); target != nullptr && target->type == function_type) {
        return effective_parent(*target, depth + 1);
      }
    }
  }
  return s.parent;
}

std::string SymbolTable::path(const Symbol& s, int depth) const {
  const std::string n = name(s, 0);
  const std::int64_t parent = effective_parent(s, 0);
  if (parent == 0 || depth > kMaxDepth) return n;
  const Symbol* ns = find(parent);
  if (ns == nullptr) return n;
  return path(*ns, depth + 1) + "::" + n;
}

bool SymbolTable::primary(const Symbol& s) const {
  if (s.type == function_type) return true;
  if (s.type == label_type) return s.source == default_source || external(s) || s.primary_stored;
  return s.primary_stored;
}

bool SymbolTable::external(const Symbol& s) const {
  if (s.type == library_type) return true;
  if (s.address.valid()) return s.address.space->type == SpaceType::External;
  const Symbol* p = find(s.parent);
  return p != nullptr && p->id != s.id && external(*p);
}

std::string SymbolTable::type_name(const Symbol& s) const {
  const auto& prof = program_->profile();
  for (const auto& e : prof.symbol_types) {
    if (e.id != s.type) continue;
    for (const auto& d : prof.symbol_type_display) {
      if (d.name == e.name) return std::string(d.value);
    }
  }
  return "?";
}

std::string SymbolTable::source_name(int source) const {
  for (const auto& e : program_->profile().source_types) {
    if (e.id == source) return std::string(e.name);
  }
  return "?";
}

}  // namespace geryon::program
