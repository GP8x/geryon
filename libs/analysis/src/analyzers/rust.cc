// RustStringAnalyzer of Ghidra 12.2 (Features/Rust, "Rust String Analyzer"). rustc's string
// literals aren't terminated, so the string analyzers run neighboring ones together; this cuts
// each defined string where the next address something refers to falls inside it, the pieces made
// strings of their own. (Demangler Rust is with the other demanglers, in demangler.cc, and the
// Rust DWARF function fixup with DWARF's, in dwarf/functions.cc.)

#include <algorithm>
#include <optional>
#include <string>
#include <vector>

#include "analyzers.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"

namespace geryon::analysis {

namespace {

using program::Address;

constexpr int kMaxDepth = 64;  // how far into nested composites strings are looked for

/// A Java exception rather than a database failure.
bool refused(const Error& e) { return e.code != Errc::Io && e.code != Errc::Internal; }

/// A string the iterator gives: its address and length.
struct Piece {
  Address address;
  int length = 0;
};

class RustStringAnalyzer final : public Analyzer {
 public:
  RustStringAnalyzer() : Analyzer("Rust String Analyzer", "Analyzer to split rust static strings into slices", AnalyzerType::Byte) {
    set_priority(priority::kLow);
    set_default_enabled(true);
    set_one_time();
  }

  /// program.getSourceLanguageIDs().contains(RustSourceLanguage.RUST_ID).
  [[nodiscard]] bool can_analyze(const program::Program& program) const override {
    const std::string value = program.option("Program Information", "Source Languages").value_or("");
    std::size_t at = 0;
    while (at <= value.size()) {
      const std::size_t comma = std::min(value.find(',', at), value.size());
      std::string_view entry(value.data() + at, comma - at);
      while (!entry.empty() && static_cast<unsigned char>(entry.front()) <= ' ') entry.remove_prefix(1);
      while (!entry.empty() && static_cast<unsigned char>(entry.back()) <= ' ') entry.remove_suffix(1);
      if (entry == "Rust") return true;
      at = comma + 1;
    }
    return false;
  }

  /// added: every defined string of the program, whatever the set. Java's record iterator goes on
  /// after the last data it gave, so the pieces of a cut string are come to (and kept) in turn.
  [[nodiscard]] Result<bool> added(Manager& manager, const program::AddressSet&) override {
    mapped_.reset();
    std::optional<Address> last;
    while (true) {
      const auto& defined = manager.model().defined_data();
      const auto it = last ? defined.upper_bound(*last) : defined.begin();
      if (it == defined.end()) break;
      last = it->first;
      if (!initialized(manager, it->first)) continue;  // getDefinedData(getAllInitializedAddressSet())
      std::vector<Piece> strings;
      visit(manager, it->second.address, it->second.type, it->second.length, 0, strings);
      // A cut string inside a composite clears the composite, but Java's component iterators go
      // on over the components they had: these, found before any cut.
      for (const Piece& s : strings) {
        if (s.length == max_string_length(manager, s.address, s.length)) continue;
        if (auto r = recurse_string(manager, s.address, s.length); !r) return std::unexpected(r.error());
        if (manager.monitor().canceled()) return true;
      }
    }
    return true;
  }

 private:
  // --- DefinedStringIterator, as variadic.cc has it ----------------------------------------------

  /// What getAllInitializedAddressSet holds of the address (a mapped block as far as it shows
  /// loaded, initialized memory).
  [[nodiscard]] bool initialized(Manager& manager, Address a) {
    const program::MemoryBlock* b = manager.program().block_at(a);
    if (b == nullptr) return false;
    if (b->initialized()) return true;
    if (!b->mapped()) return false;
    if (!mapped_) mapped_ = manager.program().loaded_and_initialized();
    return mapped_->contains(a);
  }

  [[nodiscard]] static const program::DataTypeRecord* base_of(const program::DataTypeManager& types, std::int64_t type) {
    return types.find(types.typedef_base(type));
  }

  /// StringDataInstance.isStringDataType.
  [[nodiscard]] static bool string_type(const program::DataTypeManager& types, std::int64_t type) {
    const program::DataTypeRecord* t = base_of(types, type);
    if (t == nullptr) return false;
    if (t->builtin != nullptr && t->builtin->repr == "AbstractStringDataType") return true;
    if (t->kind != program::TypeKind::Array) return false;
    const program::DataTypeRecord* element = base_of(types, t->target);  // ArrayStringable
    return element != nullptr && element->builtin != nullptr && element->builtin->array_string >= 0;
  }

  /// containsStringDataType.
  [[nodiscard]] static bool contains_string(const program::DataTypeManager& types, std::int64_t type, int depth) {
    if (depth > kMaxDepth) return false;
    if (string_type(types, type)) return true;
    const program::DataTypeRecord* t = types.find(type);
    if (t == nullptr) return false;
    switch (t->kind) {
      case program::TypeKind::Array: return t->count != 0 && contains_string(types, t->target, depth + 1);
      case program::TypeKind::Composite:
        return std::ranges::any_of(t->components, [&](const program::TypeComponent& c) {
          return (t->is_union || c.length != 0) && contains_string(types, c.type, depth + 1);
        });
      case program::TypeKind::Typedef: return contains_string(types, types.typedef_base(type), depth + 1);
      default: return false;
    }
  }

  /// One data item: a string is given, an array, structure or union that may hold strings is gone
  /// through (DataComponentIterator, StructDtcIterator).
  void visit(Manager& manager, Address a, std::int64_t type, int length, int depth, std::vector<Piece>& out) {
    if (depth > kMaxDepth) return;
    const listing::ListingModel& model = manager.model();
    const program::DataTypeManager& types = model.types();
    const program::DefinedData data{a, type, length};
    if (initialized(manager, a) && program::string_data(manager.program(), types, model.data_settings(), data).is_string) {
      out.push_back(Piece{a, length});
      return;
    }
    const program::DataTypeRecord* t = base_of(types, type);
    if (t == nullptr) return;
    if (t->kind == program::TypeKind::Array) {
      if (!contains_string(types, t->target, 0)) return;
      // ArrayDB.getElementLength: a fixed-length element's aligned length, else the stored one.
      const int element = types.length(t->target) > 0 ? types.aligned_length(t->target) : t->length;
      for (int i = 0; i < t->count; ++i) {
        visit(manager, Address{a.space, a.offset + static_cast<std::uint64_t>(i) * static_cast<std::uint64_t>(element)}, t->target, element, depth + 1, out);
      }
    } else if (t->kind == program::TypeKind::Composite && contains_string(types, t->id, 0)) {
      for (const program::TypeComponent& c : t->components) {
        if (!t->is_union && (c.length == 0 || program::type_kind(c.type) == program::TypeKind::BitField || c.offset >= length)) continue;
        visit(manager, Address{a.space, a.offset + static_cast<std::uint64_t>(c.offset)}, c.type, c.length, depth + 1, out);
      }
    }
  }

  // --- The cutting ------------------------------------------------------------------------------

  /// getMaxStringLength: to the first address after this one something refers to (as
  /// getReferenceDestinationIterator(address.next()) has them, the memory and external spaces'),
  /// at most maxLen; -1 for none, or where Address.subtract throws for spaces of different bases.
  [[nodiscard]] static int max_string_length(Manager& manager, Address address, int max_len) {
    const auto& to = manager.model().references().to();
    // address.next() of a space's last address is null, which starts the iterator at the lowest.
    auto it = address.offset == address.space->max_offset() ? to.begin() : to.upper_bound(address);
    for (; it != to.end(); ++it) {
      const Address next = it->first;
      if (it->second.empty() || next.space == nullptr || (!next.space->is_memory() && next.space->type != program::SpaceType::External)) continue;
      const auto base = [](const program::AddressSpace* s) { return s->is_overlay() ? s->overlay_base : s; };
      if (base(next.space) != base(address.space)) return -1;
      auto len = static_cast<std::int64_t>(next.offset - address.offset);  // Java's long subtraction
      if (len > max_len) len = max_len;
      return static_cast<std::int32_t>(static_cast<std::uint32_t>(len));
    }
    return -1;
  }

  /// recurseString, as a loop: each piece cleared and made a string, then the rest. What Java
  /// throws on the way (a create's CodeUnitInsertionException, start.add past the space) ends it.
  [[nodiscard]] Result<void> recurse_string(Manager& manager, Address start, int max_len) {
    edit::Editor& ed = manager.editor();
    while (true) {
      const int length = max_string_length(manager, start, max_len);
      if (length <= 0) return {};
      bool cleared = false, made = false;
      auto r = manager.step(name(), [&]() -> Result<void> {
        auto done = ed.clear_code_units(start, start, false, manager.model());
        if (!done) return refused(done.error()) ? Result<void>{} : done;
        cleared = true;
        return {};
      });
      if (!r) return r;
      if (!cleared) return {};
      r = manager.step(name(), [&]() -> Result<void> {
        auto type = ed.builtin_type("string");
        if (!type) return std::unexpected(type.error());
        auto created = ed.apply_data(start, *type, manager.model(), edit::ClearData::All, length);
        if (!created) return refused(created.error()) ? Result<void>{} : created;
        made = true;
        return {};
      });
      if (!r) return r;
      if (!made || length >= max_len) return {};
      if (start.space->max_offset() - start.offset < static_cast<std::uint64_t>(length)) return {};  // AddressOutOfBoundsException
      start = Address{start.space, start.offset + static_cast<std::uint64_t>(length)};
      max_len -= length;
    }
  }

  std::optional<program::AddressSet> mapped_;
};

}  // namespace

void add_rust_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<RustStringAnalyzer>()); }

}  // namespace geryon::analysis
