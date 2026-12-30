#include "geryon/diff/program_diff.hh"

#include <algorithm>
#include <map>
#include <set>
#include <utility>

#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/references.hh"
#include "geryon/program/registers.hh"
#include "geryon/program/symbols.hh"
#include "type_equivalence.hh"

namespace geryon::diff {

using program::Address;
using program::AddressSet;

namespace {

constexpr std::array<std::string_view, kDiffKinds> kIds = {"program_context", "bytes",        "code_units",          "eol_comments", "pre_comments", "post_comments",
                                                           "plate_comments",  "repeatable_comments", "references", "equates",      "labels",       "functions",
                                                           "bookmarks",       "properties",   "function_tags",       "source_map"};
constexpr std::array<std::string_view, kDiffKinds> kGhidraNames = {
    "Program Context", "Bytes",      "Code Units", "EOL Comments", "Pre-Comments",     "Post-Comments", "Plate-Comments", "Repeatable-Comments",
    "References",      "Equates",    "Labels",     "Functions",    "Bookmarks",        "User Defined Properties", "Function Tags", "Source Map"};
/// Geryon's own property maps, whose records travel with what they describe.
constexpr std::array<std::string_view, 3> kGeryonMaps = {"Geryon Provenance", "Geryon Overwritten", "Geryon Decompiler Options"};
constexpr int kMaxOperands = 16;  // Program.MAX_OPERANDS

[[nodiscard]] AddressSet minus(AddressSet a, const AddressSet& b) {
  a.remove(b);
  return a;
}
[[nodiscard]] AddressSet joined(AddressSet a, const AddressSet& b) {
  a.add(b);
  return a;
}

/// A program's memory: all of it, or its blocks with bytes of their own, or those without.
[[nodiscard]] AddressSet memory_of(const program::Program& p, std::optional<bool> initialized) {
  AddressSet out;
  for (const program::MemoryBlock& b : p.blocks()) {
    if (b.length == 0 || (initialized && b.initialized() != *initialized)) continue;
    out.add(b.start, b.end());
  }
  return out;
}

[[nodiscard]] const program::MemoryBlock* block_at(const program::Program& p, Address a) {
  for (const program::MemoryBlock& b : p.blocks()) {
    if (b.length != 0 && b.start.space == a.space && b.start.offset <= a.offset && a.offset <= b.end().offset) return &b;
  }
  return nullptr;
}

[[nodiscard]] std::optional<std::int64_t> file_offset(const program::MemoryBlock& b) {
  for (const program::SubBlock& s : b.subs) {
    if (s.type == program::SubBlock::FileBytes) return s.long_data;
  }
  return std::nullopt;
}

/// ProgramMemoryComparator.similarPrograms: the same language, or the same address spaces.
[[nodiscard]] bool similar(const program::Program& a, const program::Program& b) {
  if (a.language_id() == b.language_id()) return true;
  std::vector<std::pair<std::string, int>> sa, sb;
  for (const auto& s : a.addresses().spaces()) sa.emplace_back(s->name, static_cast<int>(s->type));
  for (const auto& s : b.addresses().spaces()) sb.emplace_back(s->name, static_cast<int>(s->type));
  std::ranges::sort(sa);
  std::ranges::sort(sb);
  return sa == sb;
}

}  // namespace

std::string_view diff_kind_id(DiffKind kind) { return kIds[static_cast<std::size_t>(kind)]; }
std::string_view diff_kind_ghidra_name(DiffKind kind) { return kGhidraNames[static_cast<std::size_t>(kind)]; }
std::optional<DiffKind> diff_kind_named(std::string_view id) {
  for (int i = 0; i < kDiffKinds; ++i) {
    if (kIds[static_cast<std::size_t>(i)] == id) return static_cast<DiffKind>(i);
  }
  return std::nullopt;
}

AddressSet ProgramDiff::all() const {
  AddressSet out;
  for (const AddressSet& s : kinds) out.add(s);
  return out;
}

// --- AddressMap ------------------------------------------------------------------------------

Result<AddressMap> AddressMap::make(const program::Program& a, const program::Program& b, DiffAlign align) {
  AddressMap out;
  out.a_ = &a;
  out.b_ = &b;
  out.align_ = align;
  if (align == DiffAlign::ImageBase) {
    const Address ia = a.image_base(), ib = b.image_base();
    if (!ia.valid() || !ib.valid() || ia.space->name != ib.space->name) return fail(Errc::InvalidArgument, "the two programs' image bases aren't in the same space");
    out.delta_ = static_cast<std::int64_t>(ia.offset - ib.offset);
  } else if (align == DiffAlign::Blocks) {
    // Each of b's blocks to a's of its name (and file offset, where both have one), as far as both go.
    std::vector<bool> taken(a.blocks().size(), false);
    for (const program::MemoryBlock& bb : b.blocks()) {
      if (bb.length == 0) continue;
      for (std::size_t i = 0; i < a.blocks().size(); ++i) {
        const program::MemoryBlock& ab = a.blocks()[i];
        if (taken[i] || ab.length == 0 || ab.name != bb.name) continue;
        const auto fa = file_offset(ab), fb = file_offset(bb);
        if (fa && fb && *fa != *fb) continue;
        taken[i] = true;
        out.spans_.push_back({ab.start, bb.start, std::min(ab.length, bb.length)});
        break;
      }
    }
    std::ranges::sort(out.spans_, [](const Span& x, const Span& y) { return x.a < y.a; });
  }
  return out;
}

std::optional<Address> AddressMap::across(Address at, bool from_b) const {
  if (!at.valid()) return std::nullopt;
  const program::Program& to = from_b ? *a_ : *b_;
  if (align_ == DiffAlign::Blocks && at.space->is_memory()) {
    for (const Span& s : spans_) {
      const Address start = from_b ? s.b : s.a;
      if (start.space != at.space || at.offset < start.offset || at.offset - start.offset >= s.length) continue;
      const Address other = from_b ? s.a : s.b;
      return Address{other.space, other.offset + (at.offset - start.offset)};
    }
    return std::nullopt;
  }
  // SimpleDiffUtility.getCompatibleAddressSpace: the space of its name, of its type, an overlay
  // where it's one, over the same base space.
  const program::AddressSpace* space = to.addresses().find(at.space->name);
  if (space == nullptr || space->type != at.space->type || space->is_overlay() != at.space->is_overlay()) return std::nullopt;
  const int id = at.space->is_overlay() ? at.space->overlay_base->unique : at.space->unique;
  const int other_id = space->is_overlay() ? space->overlay_base->unique : space->unique;
  if (id != other_id) return std::nullopt;
  std::uint64_t offset = at.offset;
  if (align_ == DiffAlign::ImageBase && at.space->is_memory() && at.space == (from_b ? b_ : a_)->image_base().space) {
    offset = from_b ? offset + static_cast<std::uint64_t>(delta_) : offset - static_cast<std::uint64_t>(delta_);
  }
  if (offset > space->max_offset()) return std::nullopt;
  return Address{space, offset};
}

std::optional<Address> AddressMap::to_a(Address in_b) const { return across(in_b, true); }
std::optional<Address> AddressMap::to_b(Address in_a) const { return across(in_a, false); }

AddressSet AddressMap::set_across(const AddressSet& set, bool from_b) const {
  AddressSet out;
  for (const AddressSet::Range& r : set.ranges()) {
    if (align_ == DiffAlign::Blocks && r.first.space->is_memory()) {
      // Span by span: a range can cross from one block's span to another's.
      for (const Span& s : spans_) {
        const Address start = from_b ? s.b : s.a;
        if (start.space != r.first.space) continue;
        const std::uint64_t lo = std::max(r.first.offset, start.offset), hi = std::min(r.last.offset, start.offset + s.length - 1);
        if (lo > hi) continue;
        const Address other = from_b ? s.a : s.b;
        out.add(Address{other.space, other.offset + (lo - start.offset)}, Address{other.space, other.offset + (hi - start.offset)});
      }
      continue;
    }
    const auto lo = across(r.first, from_b), hi = across(r.last, from_b);
    if (lo && hi && lo->space == hi->space && lo->offset <= hi->offset) out.add(*lo, *hi);
  }
  return out;
}

AddressSet AddressMap::set_to_a(const AddressSet& in_b) const { return set_across(in_b, true); }
AddressSet AddressMap::set_to_b(const AddressSet& in_a) const { return set_across(in_a, false); }

// --- The differences -------------------------------------------------------------------------

namespace {

class Differ {
 public:
  Differ(listing::ListingModel& a, listing::ListingModel& b, const AddressMap& map, const std::function<bool()>& stop)
      : a_(a), b_(b), pa_(a.program()), pb_(b.program()), map_(map), stop_(stop), types_(a.types(), b.types()) {}

  Result<void> run(const ProgramDiffOptions& options, ProgramDiff& out);

  // Ghidra's equivalence tests, what Equivalence gives Apply.
  [[nodiscard]] bool equivalent_symbols(const program::Symbol* x, const program::Symbol* y, int depth = 0) const;
  [[nodiscard]] bool equivalent_references(const program::Reference& x, const program::Reference& y) const;
  [[nodiscard]] bool equivalent_functions(const program::Function& x, const program::Function& y);
  [[nodiscard]] bool equivalent_variables(const program::Variable& x, const program::Variable& y, bool parameter, bool check_storage);
  [[nodiscard]] bool equivalent_var_types(const program::VarType& x, const program::VarType& y);
  [[nodiscard]] bool equivalent_types(std::int64_t x, std::int64_t y) { return types_.equivalent(x, y); }
  [[nodiscard]] bool equivalent_externals(Address x, Address y) const;

 private:
  [[nodiscard]] bool stopped() const { return stop_ && stop_(); }

  /// ProgramDiffComparatorImpl.getObjectDiffs over two lists of things by where they are: a
  /// thing of one side alone is a difference, and one at the same place of both is where `same`
  /// says no. `span_a` and `span_b` are the addresses a thing covers (b's as a's).
  template <class SpanA, class SpanB, class Same>
  void walk(const std::vector<Address>& xs, const std::vector<Address>& ys, SpanA&& span_a, SpanB&& span_b, Same&& same, AddressSet& out) const {
    // b's things in a's addresses, in a's order.
    std::vector<std::pair<Address, std::size_t>> mapped;
    mapped.reserve(ys.size());
    for (std::size_t j = 0; j < ys.size(); ++j) {
      if (const auto at = map_.to_a(ys[j])) mapped.emplace_back(*at, j);
    }
    std::ranges::stable_sort(mapped, [](const auto& x, const auto& y) { return x.first < y.first; });
    std::size_t i = 0, k = 0;
    while (i < xs.size() && k < mapped.size()) {
      if (xs[i] < mapped[k].first) {
        span_a(i, out);
        ++i;
      } else if (mapped[k].first < xs[i]) {
        span_b(mapped[k].second, out);
        ++k;
      } else {
        if (!same(i, mapped[k].second)) {
          span_a(i, out);
          span_b(mapped[k].second, out);
        }
        ++i;
        ++k;
      }
    }
    for (; i < xs.size(); ++i) span_a(i, out);
    for (; k < mapped.size(); ++k) span_b(mapped[k].second, out);
  }

  /// A side's code unit containing an address, first and last.
  [[nodiscard]] static std::pair<Address, Address> unit_of(listing::ListingModel& m, Address at) {
    const auto start = m.containing(at);
    if (!start) return {at, at};
    return {*start, m.unit_end(*start)};
  }
  void add_unit(listing::ListingModel& m, Address at, bool of_b, AddressSet& out) const {
    const auto [first, last] = unit_of(m, at);
    add(first, last, of_b, out);
  }
  /// A range of a's, or of b's put in a's addresses.
  void add(Address first, Address last, bool of_b, AddressSet& out) const {
    if (!of_b) {
      out.add(first, last);
      return;
    }
    AddressSet one;
    one.add(first, last);
    out.add(map_.set_to_a(one));
  }
  /// adjustCodeUnitAddressSet: each range out to the code units at its ends.
  [[nodiscard]] static AddressSet adjusted(listing::ListingModel& m, const AddressSet& set) {
    AddressSet out;
    for (const AddressSet::Range& r : set.ranges()) {
      Address first = r.first, last = r.last;
      if (const auto start = m.containing(first)) first = *start;
      if (const auto start = m.containing(last)) last = m.unit_end(*start);
      out.add(first, last);
    }
    return out;
  }

  Result<void> bytes(AddressSet& out);
  void code_units(AddressSet& out);
  void instructions(AddressSet& out);
  void data(AddressSet& out);
  void context_registers(const program::Register* ra, const program::Register* rb, const AddressSet& within, AddressSet& out);
  void program_context(AddressSet& out);
  Result<void> comments(int kind, AddressSet& out);
  void references(AddressSet& out);
  Result<void> equates(AddressSet& out);
  void labels(AddressSet& out);
  void functions(AddressSet& out);
  void function_tags(AddressSet& out);
  Result<void> bookmarks(AddressSet& out);
  Result<void> properties(bool geryon_maps, AddressSet& out);
  Result<void> source_map(AddressSet& out);


  listing::ListingModel& a_;
  listing::ListingModel& b_;
  const program::Program& pa_;
  const program::Program& pb_;
  const AddressMap& map_;
  const std::function<bool()>& stop_;
  detail::TypeEquivalence types_;
  AddressSet check_;          ///< a's addresses to look at
  AddressSet check_b_;        ///< the same, as b's
  AddressSet in_common_;      ///< memory both have, as a's
  AddressSet init_common_;    ///< initialized in both
  AddressSet same_type_;      ///< initialized in both, or uninitialized in both
  AddressSet non_common_;     ///< memory one has alone, as a's
};

Result<void> Differ::run(const ProgramDiffOptions& options, ProgramDiff& out) {
  // ProgramMemoryComparator.determineAddressDiffs, b's memory as a's addresses.
  const AddressSet mem_a = memory_of(pa_, std::nullopt), mem_b = memory_of(pb_, std::nullopt);
  const AddressSet init_a = memory_of(pa_, true), uninit_a = memory_of(pa_, false);
  const AddressSet init_b = map_.set_to_a(memory_of(pb_, true)), uninit_b = map_.set_to_a(memory_of(pb_, false));
  const AddressSet mem_b_as_a = map_.set_to_a(mem_b);
  in_common_ = mem_a.intersection(mem_b_as_a);
  init_common_ = init_a.intersection(init_b);
  same_type_ = joined(init_common_, uninit_a.intersection(uninit_b));
  out.in_common = in_common_;
  out.only_a = minus(mem_a, in_common_);
  out.only_b = map_.set_to_a(minus(mem_b, map_.set_to_b(in_common_)));
  non_common_ = joined(out.only_a, out.only_b);
  // getCombinedAddressSet: both programs' memory, within what's asked.
  check_ = joined(mem_a, mem_b_as_a);
  if (options.within) check_ = check_.intersection(*options.within);
  non_common_ = non_common_.intersection(check_);
  check_b_ = map_.set_to_b(check_);
  // sameProgramContextRegisterNames.
  std::vector<std::string> names_a, names_b;
  for (const program::Register& r : pa_.registers().all()) names_a.push_back(r.name);
  for (const program::Register& r : pb_.registers().all()) names_b.push_back(r.name);
  const bool same_context = names_a == names_b;
  if (!same_context) out.warning = "Program Context Registers don't match between the programs.\nProgram Context Register differences will not be checked.";

  std::array<bool, kDiffKinds> wanted{};
  if (options.kinds.empty()) {
    wanted.fill(true);
  } else {
    for (const DiffKind k : options.kinds) wanted[static_cast<std::size_t>(k)] = true;
  }
  for (int i = 0; i < kDiffKinds; ++i) {
    if (!wanted[static_cast<std::size_t>(i)]) continue;
    if (stopped()) return fail(Errc::Canceled, "the comparison was stopped");
    AddressSet& s = out.kinds[static_cast<std::size_t>(i)];
    out.found[static_cast<std::size_t>(i)] = true;
    switch (static_cast<DiffKind>(i)) {
      case DiffKind::ProgramContext:
        if (same_context) program_context(s);
        break;
      case DiffKind::Bytes:
        if (auto r = bytes(s); !r) return r;
        break;
      case DiffKind::CodeUnits: code_units(s); break;
      case DiffKind::EolComments:
      case DiffKind::PreComments:
      case DiffKind::PostComments:
      case DiffKind::PlateComments:
      case DiffKind::RepeatableComments: {
        // CommentType's order: EOL, PRE, POST, PLATE, REPEATABLE; the kinds' is the same.
        if (auto r = comments(i - static_cast<int>(DiffKind::EolComments), s); !r) return r;
        break;
      }
      case DiffKind::References: references(s); break;
      case DiffKind::Equates:
        if (auto r = equates(s); !r) return r;
        break;
      case DiffKind::Labels: labels(s); break;
      case DiffKind::Functions: functions(s); break;
      case DiffKind::Bookmarks:
        if (auto r = bookmarks(s); !r) return r;
        break;
      case DiffKind::Properties:
        if (auto r = properties(options.geryon_maps, s); !r) return r;
        break;
      case DiffKind::FunctionTags: function_tags(s); break;
      case DiffKind::SourceMap:
        if (auto r = source_map(s); !r) return r;
        break;
    }
  }
  return {};
}

Result<void> Differ::bytes(AddressSet& out) {
  // getByteDifferences: memory one program has alone, initialized in one and not the other, and
  // each byte that differs where both have bytes.
  out.add(non_common_);
  out.add(minus(in_common_, same_type_).intersection(check_));
  for (const AddressSet::Range& range : in_common_.intersection(check_).ranges()) {
    if (stopped()) return fail(Errc::Canceled, "the comparison was stopped");
    // compareBytes, block by block; a block without bytes (getBytes' MemoryAccessException) ends
    // the range, as Ghidra's does.
    Address at = range.first;
    while (true) {
      const program::MemoryBlock* ba = block_at(pa_, at);
      const auto at_b = map_.to_b(at);
      const program::MemoryBlock* bb = at_b ? block_at(pb_, *at_b) : nullptr;
      if (ba == nullptr || bb == nullptr || !ba->initialized() || !bb->initialized()) break;
      std::uint64_t end = std::min(ba->end().offset, range.last.offset);
      if (const auto bend = map_.to_a(bb->end()); bend && bend->space == at.space) end = std::min(end, bend->offset);
      constexpr std::uint64_t kGrab = 0x10000;
      for (std::uint64_t from = at.offset; from <= end;) {
        const int n = static_cast<int>(std::min<std::uint64_t>(kGrab, end - from + 1));
        const std::vector<std::uint8_t> xa = a_.bytes({at.space, from}, n);
        const auto from_b = map_.to_b({at.space, from});
        const std::vector<std::uint8_t> xb = from_b ? b_.bytes(*from_b, n) : std::vector<std::uint8_t>();
        const std::size_t got = std::min(xa.size(), xb.size());
        std::optional<std::uint64_t> run;
        for (std::size_t i = 0; i < got; ++i) {
          if (xa[i] != xb[i]) {
            if (!run) run = from + i;
          } else if (run) {
            out.add({at.space, *run}, {at.space, from + i - 1});
            run.reset();
          }
        }
        if (run) out.add({at.space, *run}, {at.space, from + got - 1});
        if (got == 0) break;
        from += got;
      }
      if (end >= range.last.offset) break;
      at = {at.space, end + 1};
    }
  }
  return {};
}

void Differ::code_units(AddressSet& out) {
  // getCodeUnitDifferences: instructions (where both have memory), defined data, and the context
  // register's values.
  AddressSet instr;
  instructions(instr);
  out.add(instr.intersection(in_common_));
  data(out);
  const program::Register* ca = nullptr;
  const program::Register* cb = nullptr;
  for (const program::Register& r : pa_.registers().all()) {
    if (r.context && pa_.registers().is_base(r) && ca == nullptr) ca = &r;
  }
  for (const program::Register& r : pb_.registers().all()) {
    if (r.context && pb_.registers().is_base(r) && cb == nullptr) cb = &r;
  }
  if (ca != nullptr && cb != nullptr) context_registers(ca, cb, in_common_.intersection(check_), out);
}

void Differ::instructions(AddressSet& out) {
  const AddressSet common = in_common_.intersection(check_);
  const AddressSet set_a = adjusted(a_, common), set_b = adjusted(b_, map_.set_to_b(common));
  const auto gather = [](listing::ListingModel& m, const AddressSet& set) {
    std::vector<Address> out;
    const auto& all = m.instruction_reader().all();
    for (const AddressSet::Range& r : set.ranges()) {
      for (auto it = all.lower_bound(r.first); it != all.end() && it->first <= r.last && it->first.space == r.first.space; ++it) out.push_back(it->first);
    }
    return out;
  };
  const std::vector<Address> xs = gather(a_, set_a), ys = gather(b_, set_b);
  const bool same_language = pa_.language_id() == pb_.language_id();
  const auto span = [&](listing::ListingModel& m, const std::vector<Address>& list, bool of_b) {
    return [&, of_b](std::size_t i, AddressSet& s) {
      const Address at = list[i];
      add(at, {at.space, at.offset + static_cast<std::uint64_t>(std::max(1, m.instruction_length(at))) - 1}, of_b, s);
    };
  };
  walk(xs, ys, span(a_, xs, false), span(b_, ys, true),
       [&](std::size_t i, std::size_t j) {
         // InstructionComparator.isSame.
         const Address x = xs[i], y = ys[j];
         const auto* sx = a_.instruction_reader().find(x);
         const auto* sy = b_.instruction_reader().find(y);
         if (sx == nullptr || sy == nullptr) return sx == sy;
         // What can be told without parsing: getLength, the override flags and getParsedBytes,
         // each of which must agree; then, of one language, prototype records alike parse
         // alike, so that the prototypes and where they fall through agree too.
         program::InstructionReader& ra = a_.instruction_reader();
         program::InstructionReader& rb = b_.instruction_reader();
         if (ra.length(*sx) != rb.length(*sy) || (sx->flags & 0x0f) != (sy->flags & 0x0f)) return false;
         const int pa = ra.parsed_length(*sx), pb = rb.parsed_length(*sy);
         if (pa != pb || a_.bytes(x, pa) != b_.bytes(y, pb)) return false;
         if (same_language && ra.same_prototype(*sx, rb, *sy)) {
           if ((sx->flags & 0x01) != 0) {
             const auto fa = a_.fall_through(x), fb = b_.fall_through(y);
             return (fa ? map_.to_b(*fa) : std::nullopt) == fb;
           }
           const int len = ra.length(*sx);
           if (map_.to_b({x.space, x.offset + static_cast<std::uint64_t>(len)}) == std::optional(Address{y.space, y.offset + static_cast<std::uint64_t>(len)})) return true;
         }
         auto ix = a_.instruction_reader().view(*sx);
         auto iy = b_.instruction_reader().view(*sy);
         if (!ix || !iy) return false;
         const program::Instruction& ia = **ix;
         const program::Instruction& ib = **iy;
         if (ia.length != ib.length) return false;
         // equivalentInstructionPrototypes: of one language, the same constructors; else the same text.
         if (same_language ? ia.shape != ib.shape || ia.proto_length != ib.proto_length : ia.text() != ib.text()) return false;
         if (ia.flow_override() != ib.flow_override()) return false;
         // isSameFallthrough.
         if (ia.fallthrough_overridden() != ib.fallthrough_overridden()) return false;
         const auto fa = a_.fall_through(x), fb = b_.fall_through(y);
         const auto fa_b = fa ? map_.to_b(*fa) : std::nullopt;
         if (fa_b != fb) return false;
         // getParsedBytes.
         return a_.bytes(x, ia.proto_length) == b_.bytes(y, ib.proto_length);
       },
       out);
}

void Differ::data(AddressSet& out) {
  const AddressSet common = in_common_.intersection(check_);
  const AddressSet set_a = adjusted(a_, common), set_b = adjusted(b_, map_.set_to_b(common));
  const auto gather = [](listing::ListingModel& m, const AddressSet& set) {
    std::vector<Address> out;
    const auto& all = m.defined_data();
    for (const AddressSet::Range& r : set.ranges()) {
      for (auto it = all.lower_bound(r.first); it != all.end() && it->first <= r.last && it->first.space == r.first.space; ++it) out.push_back(it->first);
    }
    return out;
  };
  const std::vector<Address> xs = gather(a_, set_a), ys = gather(b_, set_b);
  const auto span = [&](listing::ListingModel& m, const std::vector<Address>& list, bool of_b) {
    return [&, of_b](std::size_t i, AddressSet& s) {
      const program::DefinedData& d = m.defined_data().at(list[i]);
      add(d.address, {d.address.space, d.address.offset + static_cast<std::uint64_t>(std::max(1, d.length)) - 1}, of_b, s);
    };
  };
  walk(xs, ys, span(a_, xs, false), span(b_, ys, true),
       [&](std::size_t i, std::size_t j) {
         // DefinedDataComparator.isSame.
         const program::DefinedData& x = a_.defined_data().at(xs[i]);
         const program::DefinedData& y = b_.defined_data().at(ys[j]);
         if (x.length != y.length) return false;
         if (!types_.equivalent(x.type, y.type)) return false;
         if (a_.types().path(x.type) != b_.types().path(y.type)) return false;
         const std::vector<std::string> nx = a_.data_settings().instance_names(x.address), ny = b_.data_settings().instance_names(y.address);
         if (nx != ny) return false;
         for (const std::string& name : nx) {
           const program::DataSettings::Value* vx = a_.data_settings().find(a_.types(), x, name);
           const program::DataSettings::Value* vy = b_.data_settings().find(b_.types(), y, name);
           if ((vx == nullptr) != (vy == nullptr)) return false;
           if (vx != nullptr && (vx->number != vy->number || vx->text != vy->text)) return false;
         }
         return true;
       },
       out);
}

void Differ::context_registers(const program::Register* ra, const program::Register* rb, const AddressSet& within, AddressSet& out) {
  // getProgramContextDifferences of one register: over the ranges either program stores values
  // for, split where either's change, the values at each piece's start compared.
  const program::ProgramContext& ca = a_.register_context();
  const program::ProgramContext& cb = b_.register_context();
  for (const AddressSet::Range& range : within.ranges()) {
    std::set<std::uint64_t> starts{range.first.offset};
    const auto bound = [&](Address first, Address last) {
      if (first.space != range.first.space || last.offset < range.first.offset || first.offset > range.last.offset) return;
      starts.insert(std::max(first.offset, range.first.offset));
      if (last.offset < range.last.offset) starts.insert(last.offset + 1);
    };
    AddressSet covered;  // where either stores a value: CombinedAddressRangeIterator's ranges
    for (const auto& [first, last] : ca.ranges(*ra)) {
      bound(first, last);
      if (first.space == range.first.space) covered.add(std::max(first, range.first), std::min(last, range.last));
    }
    for (const auto& [first, last] : cb.ranges(*rb)) {
      const auto f = map_.to_a(first), l = map_.to_a(last);
      if (!f || !l) continue;
      bound(*f, *l);
      if (f->space == range.first.space && *f <= range.last && *l >= range.first) covered.add(std::max(*f, range.first), std::min(*l, range.last));
    }
    std::vector<std::uint64_t> cuts(starts.begin(), starts.end());
    for (std::size_t i = 0; i < cuts.size(); ++i) {
      const std::uint64_t lo = cuts[i];
      const std::uint64_t hi = i + 1 < cuts.size() ? cuts[i + 1] - 1 : range.last.offset;
      if (lo > hi) continue;
      const Address at{range.first.space, lo};
      if (!covered.intersects(at, {at.space, hi})) continue;
      const auto at_b = map_.to_b(at);
      const auto va = ca.value(*ra, at);
      const auto vb = at_b ? cb.value(*rb, *at_b) : std::nullopt;
      const bool same = (!va || !vb) ? va.has_value() == vb.has_value() : va->bytes() == vb->bytes();
      if (!same) out.add(at, {at.space, hi});
    }
  }
}

void Differ::program_context(AddressSet& out) {
  // getProgramContextDifferences: each register but the processor context, a child register
  // skipped where both have its parent of the same name.
  const AddressSet within = in_common_.intersection(check_);
  for (const program::Register& ra : pa_.registers().all()) {
    const program::Register* rb = pb_.registers().find(ra.name);
    if (rb == nullptr || ra.context || rb->context) continue;
    if (ra.parent >= 0 && rb->parent >= 0 && pa_.registers().all()[static_cast<std::size_t>(ra.parent)].name == pb_.registers().all()[static_cast<std::size_t>(rb->parent)].name) {
      continue;
    }
    if (stopped()) return;
    context_registers(&ra, rb, within, out);
  }
}

Result<void> Differ::comments(int kind, AddressSet& out) {
  // getCommentAddressIterator over the combined memory: a comment where its own program has no
  // memory is still one, where the other program has.
  auto ca = pa_.comments(false);
  if (!ca) return std::unexpected(ca.error());
  auto cb = pb_.comments(false);
  if (!cb) return std::unexpected(cb.error());
  std::map<Address, std::string> ta, tb;
  for (const program::Comment& c : *ca) {
    if (c.kind == kind && check_.contains(c.address)) ta[c.address] = c.text;
  }
  for (const program::Comment& c : *cb) {
    if (c.kind == kind && check_b_.contains(c.address)) tb[c.address] = c.text;
  }
  std::vector<Address> xs, ys;
  for (const auto& [a, t] : ta) xs.push_back(a);
  for (const auto& [a, t] : tb) ys.push_back(a);
  walk(xs, ys, [&](std::size_t i, AddressSet& s) { s.add(xs[i]); }, [&](std::size_t j, AddressSet& s) { add(ys[j], ys[j], true, s); },
       [&](std::size_t i, std::size_t j) { return ta[xs[i]] == tb[ys[j]]; }, out);
  return {};
}

bool Differ::equivalent_symbols(const program::Symbol* x, const program::Symbol* y, int depth) const {
  // ProgramDiff.equivalentSymbols, a namespace's parents up to the global namespace (none).
  if (x == nullptr || y == nullptr) return x == y;
  if (depth > 64) return true;
  const program::SymbolTable& sa = a_.symbols();
  const program::SymbolTable& sb = b_.symbols();
  if (x->source != y->source) return false;
  if (x->source != sa.default_source && sa.name(*x) != sb.name(*y)) return false;
  // The address: a's, and b's as a's (a namespace has none).
  const Address xa = sa.record_address(*x), yb = sb.record_address(*y);
  if (xa.valid() != yb.valid()) return false;
  if (xa.valid() && xa.space->is_memory()) {
    if (map_.to_a(yb) != std::optional(xa)) return false;
  } else if (xa.valid() && (xa.space->name != yb.space->name || xa.offset != yb.offset)) {
    return false;
  }
  if (x->type != y->type) return false;
  if (sa.primary(*x) != sb.primary(*y)) return false;
  if (x->pinned != y->pinned) return false;
  // getParentSymbol: the stored parent, where a default thunk's getParentNamespace is its
  // thunked function's.
  const std::int64_t px = x->parent, py = y->parent;
  if (px == 0 || py == 0) return px == py;
  return equivalent_symbols(sa.find(px), sb.find(py), depth + 1);
}

/// The external location's symbol at an EXTERNAL address: the primary one there.
[[nodiscard]] const program::Symbol* external_symbol(listing::ListingModel& m, Address at) {
  const auto it = m.symbols_by_address().find(at);
  if (it == m.symbols_by_address().end()) return nullptr;
  const program::Symbol* out = nullptr;
  for (const program::Symbol* s : it->second) {
    if (out == nullptr || m.symbols().primary(*s)) out = s;
  }
  return out;
}

bool Differ::equivalent_externals(Address x, Address y) const {
  // ExternalLocationDB.isEquivalent: of one kind (a function's or a label's), then by the
  // original imported names where there are any, else by the full name and the address.
  const program::Symbol* sx = external_symbol(a_, x);
  const program::Symbol* sy = external_symbol(b_, y);
  if (sx == nullptr || sy == nullptr) return sx == sy;
  const program::SymbolTable& ta = a_.symbols();
  const program::SymbolTable& tb = b_.symbols();
  if ((ta.type_name(*sx) == "Function") != (tb.type_name(*sy) == "Function")) return false;
  const std::string name_x = ta.name(*sx), name_y = tb.name(*sy);
  const std::optional<std::string>& original_x = sx->ext_original_name;
  const std::optional<std::string>& original_y = sy->ext_original_name;
  if (original_x && original_x == original_y) return true;
  if (original_x && name_y == *original_x) return true;
  if (original_y && name_x == *original_y) return true;
  if (original_x || original_y) return false;
  if (ta.path(*sx) != tb.path(*sy)) return false;
  return sx->ext_program_address == sy->ext_program_address;
}

bool Differ::equivalent_references(const program::Reference& x, const program::Reference& y) const {
  // ProgramDiff.equivalentReferences.
  if (x.op != y.op || x.type != y.type || x.primary != y.primary) return false;
  if (map_.to_a(y.from) != std::optional(x.from)) return false;
  const bool ext_x = x.to.valid() && x.to.space->type == program::SpaceType::External;
  const bool ext_y = y.to.valid() && y.to.space->type == program::SpaceType::External;
  if (!ext_x) {
    // A stack or register reference's to-address is compatible by its space's name and offset.
    std::optional<Address> to_y = y.to.valid() && y.to.space->is_memory() ? map_.to_a(y.to) : std::optional<Address>();
    if (y.to.valid() && !y.to.space->is_memory()) {
      if (y.to.space->name != x.to.space->name || y.to.offset != x.to.offset) return false;
    } else if (to_y != std::optional(x.to)) {
      return false;
    }
  }
  const program::Symbol* sx = x.symbol_id ? a_.symbols().find(*x.symbol_id) : nullptr;
  const program::Symbol* sy = y.symbol_id ? b_.symbols().find(*y.symbol_id) : nullptr;
  if (!equivalent_symbols(sx, sy)) return false;
  if (ext_x) return ext_y && equivalent_externals(x.to, y.to);
  if (x.offset) return y.offset && x.offset_or_shift == y.offset_or_shift;
  if (x.shifted) return y.shifted && x.offset_or_shift == y.offset_or_shift;
  const bool stack_x = x.to.valid() && x.to.space->type == program::SpaceType::Stack;
  const bool stack_y = y.to.valid() && y.to.space->type == program::SpaceType::Stack;
  if (stack_x) return stack_y;
  const bool reg_x = x.to.valid() && x.to.space->type == program::SpaceType::Register;
  const bool reg_y = y.to.valid() && y.to.space->type == program::SpaceType::Register;
  if (reg_x && !reg_y) return false;
  if (x.to.valid() && x.to.space->is_memory()) return y.to.valid() && y.to.space->is_memory();
  return true;
}

void Differ::references(AddressSet& out) {
  // getReferenceDifferences: where references come from, each address's own (fall-throughs left
  // out, which the instructions say), compared in order; each difference its code unit; only
  // where both have memory of one kind.
  const auto fallthrough = [](listing::ListingModel& m, int type) { return m.ref_type_name(type) == "FALL_THROUGH"; };
  const auto from_of = [&](listing::ListingModel& m, const AddressSet& set) {
    std::vector<Address> out;
    for (const auto& [at, refs] : m.references().from()) {
      if (at.space->is_memory() && set.contains(at)) out.push_back(at);
    }
    return out;
  };
  const std::vector<Address> xs = from_of(a_, check_), ys = from_of(b_, check_b_);
  const auto refs_of = [&](listing::ListingModel& m, Address at) {
    std::vector<program::Reference> out;
    const auto it = m.references().from().find(at);
    if (it == m.references().from().end()) return out;
    for (const program::Reference& r : it->second) {
      if (!fallthrough(m, r.type)) out.push_back(r);
    }
    return out;
  };
  AddressSet found;
  walk(xs, ys, [&](std::size_t i, AddressSet& s) { add_unit(a_, xs[i], false, s); }, [&](std::size_t j, AddressSet& s) { add_unit(b_, ys[j], true, s); },
       [&](std::size_t i, std::size_t j) {
         std::vector<program::Reference> rx = refs_of(a_, xs[i]), ry = refs_of(b_, ys[j]);
         if (rx.size() != ry.size()) return false;
         // Reference.compareTo: by where they come from, operand and where they go.
         const auto key_a = [&](const program::Reference& r) { return std::tuple(r.op, r.to, r.type, r.primary); };
         std::ranges::stable_sort(rx, [&](const auto& p, const auto& q) { return key_a(p) < key_a(q); });
         const auto key_b = [&](const program::Reference& r) {
           const Address to = r.to.valid() && r.to.space->is_memory() ? map_.to_a(r.to).value_or(r.to) : r.to;
           return std::tuple(r.op, to, r.type, r.primary);
         };
         std::ranges::stable_sort(ry, [&](const auto& p, const auto& q) { return key_b(p) < key_b(q); });
         for (std::size_t k = 0; k < rx.size(); ++k) {
           if (!equivalent_references(rx[k], ry[k])) return false;
         }
         return true;
       },
       found);
  out.add(found.intersection(same_type_));
}

Result<void> Differ::equates(AddressSet& out) {
  auto ea = pa_.equates();
  if (!ea) return std::unexpected(ea.error());
  auto eb = pb_.equates();
  if (!eb) return std::unexpected(eb.error());
  // Each address's equates by operand, as (name, value).
  using ByOperand = std::map<int, std::vector<std::pair<std::string, std::int64_t>>>;
  std::map<Address, ByOperand> qa, qb;
  for (const program::Equate& e : *ea) {
    for (const program::EquateRef& r : e.refs) {
      if (check_.contains(r.address)) qa[r.address][r.operand].emplace_back(e.name, e.value);
    }
  }
  for (const program::Equate& e : *eb) {
    for (const program::EquateRef& r : e.refs) {
      if (check_b_.contains(r.address)) qb[r.address][r.operand].emplace_back(e.name, e.value);
    }
  }
  std::vector<Address> xs, ys;
  for (const auto& [a, e] : qa) xs.push_back(a);
  for (const auto& [a, e] : qb) ys.push_back(a);
  walk(xs, ys, [&](std::size_t i, AddressSet& s) { s.add(xs[i]); }, [&](std::size_t j, AddressSet& s) { add(ys[j], ys[j], true, s); },
       [&](std::size_t i, std::size_t j) {
         // isSameOperandEquates of each operand: the same equates, in order (EquateDB.equals: value and name).
         ByOperand& x = qa[xs[i]];
         ByOperand& y = qb[ys[j]];
         for (int op = 0; op < kMaxOperands; ++op) {
           std::vector<std::pair<std::string, std::int64_t>> lx = x.contains(op) ? x[op] : std::vector<std::pair<std::string, std::int64_t>>();
           std::vector<std::pair<std::string, std::int64_t>> ly = y.contains(op) ? y[op] : std::vector<std::pair<std::string, std::int64_t>>();
           std::ranges::sort(lx);
           std::ranges::sort(ly);
           if (lx != ly) return false;
         }
         return true;
       },
       out);
  return {};
}

void Differ::labels(AddressSet& out) {
  // getLabelDifferences: the addresses of memory primary symbols; at each, every symbol there,
  // the primary first then by name with its namespaces, and whether it's an external entry point.
  const auto primaries = [](listing::ListingModel& m, const AddressSet& set) {
    std::vector<Address> out;
    for (const auto& [at, symbols] : m.symbols_by_address()) {
      if (!at.space->is_memory() || !set.contains(at)) continue;
      if (std::ranges::any_of(symbols, [&](const program::Symbol* s) { return m.symbols().primary(*s); })) out.push_back(at);
    }
    return out;
  };
  const std::vector<Address> xs = primaries(a_, check_), ys = primaries(b_, check_b_);
  const auto sorted = [](listing::ListingModel& m, Address at) {
    std::vector<const program::Symbol*> list = m.symbols_by_address().at(at);
    const program::SymbolTable& t = m.symbols();
    std::ranges::stable_sort(list, [&](const program::Symbol* x, const program::Symbol* y) {
      if (t.primary(*x) != t.primary(*y)) return t.primary(*x);
      return t.path(*x) < t.path(*y);
    });
    return list;
  };
  walk(xs, ys, [&](std::size_t i, AddressSet& s) { s.add(xs[i]); }, [&](std::size_t j, AddressSet& s) { add(ys[j], ys[j], true, s); },
       [&](std::size_t i, std::size_t j) {
         if (a_.is_entry_point(xs[i]) != b_.is_entry_point(ys[j])) return false;
         const std::vector<const program::Symbol*> sx = sorted(a_, xs[i]), sy = sorted(b_, ys[j]);
         if (sx.size() != sy.size()) return false;
         for (std::size_t k = 0; k < sx.size(); ++k) {
           if (!equivalent_symbols(sx[k], sy[k])) return false;
         }
         return true;
       },
       out);
}

bool Differ::equivalent_var_types(const program::VarType& x, const program::VarType& y) {
  using K = program::VarType::Kind;
  // An undefined type made up from storage is the undefinedN of its size.
  const auto size_of = [](const program::DataTypeManager& m, const program::VarType& t) -> int {
    if (t.kind == K::Undefined) return t.size;
    if (t.kind == K::Stored) {
      const program::DataTypeRecord* r = m.find(t.id);
      if (t.id == 0) return 1;
      if (r != nullptr && r->builtin != nullptr && r->builtin->class_name.find("Undefined") != std::string_view::npos) return m.length(t.id);
    }
    return -1;
  };
  if (x.kind == K::Stored && y.kind == K::Stored) return types_.same_or_equivalent(x.id, y.id);
  if (x.kind == K::Undefined || y.kind == K::Undefined) {
    const int sx = size_of(a_.types(), x), sy = size_of(b_.types(), y);
    return sx >= 0 && sx == sy;
  }
  if (x.kind != y.kind) return false;
  if (x.kind == K::Pointer) {
    if (x.size != y.size) return false;
    if (x.target == nullptr || y.target == nullptr) return x.target == y.target;
    return equivalent_var_types(*x.target, *y.target);
  }
  return true;
}

bool Differ::equivalent_variables(const program::Variable& x, const program::Variable& y, bool parameter, bool check_storage) {
  // ProgramDiff.equivalentVariables: VariableDB.equals (isEquivalent, the name and the comment),
  // the type, and the storage where asked.
  if (parameter) {
    if (x.ordinal != y.ordinal) return false;
  } else if (x.first_use != y.first_use) {
    return false;
  }
  const program::Symbol* sx = x.symbol != 0 ? a_.symbols().find(x.symbol) : nullptr;
  const program::Symbol* sy = y.symbol != 0 ? b_.symbols().find(y.symbol) : nullptr;
  const std::optional<std::string> cx = sx != nullptr ? sx->comment : std::nullopt;
  const std::optional<std::string> cy = sy != nullptr ? sy->comment : std::nullopt;
  if (x.name != y.name || cx != cy) return false;
  if (!equivalent_var_types(x.type, y.type)) return false;
  if (check_storage && program::serialize_storage(x.storage) != program::serialize_storage(y.storage)) return false;
  return true;
}

bool Differ::equivalent_functions(const program::Function& x, const program::Function& y) {
  // ProgramDiff.equivalentFunctions.
  const program::FunctionManager& fa = a_.functions();
  const program::FunctionManager& fb = b_.functions();
  const bool thunk_x = x.thunked.has_value(), thunk_y = y.thunked.has_value();
  if (thunk_x != thunk_y || x.external != y.external) return false;
  if (!x.external) {
    if (map_.to_a(y.entry) != std::optional(x.entry)) return false;
    AddressSet bx, by;
    for (const auto& [f, l] : x.body) bx.add(f, l);
    for (const auto& [f, l] : y.body) by.add(f, l);
    const AddressSet by_a = map_.set_to_a(by);
    if (bx.ranges() != by_a.ranges()) return false;
  }
  const program::SymbolTable& sa = a_.symbols();
  const program::SymbolTable& sb = b_.symbols();
  if (thunk_x) {
    // isEquivalentThunk.
    const program::Function* tx = fa.find(*x.thunked);
    const program::Function* ty = fb.find(*y.thunked);
    if (tx == nullptr || ty == nullptr) return tx == ty;
    if (tx->external != ty->external) return false;
    const bool defaults = x.symbol->source == sa.default_source && y.symbol->source == sb.default_source;
    if (!defaults) {
      // sameFunctionNames.
      if ((x.symbol->source == sa.default_source) != (y.symbol->source == sb.default_source)) return false;
      if (sa.name(*x.symbol) != sb.name(*y.symbol)) return false;
    }
    if (!tx->external) return map_.to_a(ty->entry) == std::optional(tx->entry);
    // ExternalLocation.isEquivalent: the same library, label and address.
    return equivalent_symbols(tx->symbol, ty->symbol);
  }
  const program::FunctionManager::Frame frame_x = fa.frame(x), frame_y = fb.frame(y);
  if (sa.name(*x.symbol) != sb.name(*y.symbol) || x.purge != y.purge || fa.signature_source(x) != fb.signature_source(y) || x.varargs() != y.varargs() ||
      x.is_inline() != y.is_inline() || x.noreturn() != y.noreturn() || fa.convention_name(x) != fb.convention_name(y) ||
      frame_x.return_offset != frame_y.return_offset || x.custom_storage() != y.custom_storage()) {
    return false;
  }
  // equivalentTagSets: the tags by name and comment.
  if (x.tags != y.tags) return false;
  const bool custom = x.custom_storage();
  const program::Variable rx = fa.return_value(x), ry = fb.return_value(y);
  if (!equivalent_var_types(rx.type, ry.type)) return false;
  if (custom && program::serialize_storage(rx.storage) != program::serialize_storage(ry.storage)) return false;
  const std::vector<program::Variable> px = fa.parameters(x), py = fb.parameters(y);
  if (px.size() != py.size()) return false;
  for (std::size_t i = 0; i < px.size(); ++i) {
    if (!equivalent_variables(px[i], py[i], true, custom)) return false;
  }
  if (!x.external) {
    if (x.locals.size() != y.locals.size()) return false;
    for (std::size_t i = 0; i < x.locals.size(); ++i) {
      if (!equivalent_variables(x.locals[i], y.locals[i], false, true)) return false;
    }
  }
  return true;
}

void Differ::functions(AddressSet& out) {
  const auto entries = [](listing::ListingModel& m, const AddressSet& set) {
    std::vector<Address> out;
    for (const program::Function& f : m.functions().all()) {
      if (!f.external && set.contains(f.entry)) out.push_back(f.entry);
    }
    std::ranges::sort(out);
    return out;
  };
  const std::vector<Address> xs = entries(a_, check_), ys = entries(b_, check_b_);
  walk(xs, ys, [&](std::size_t i, AddressSet& s) { s.add(xs[i]); }, [&](std::size_t j, AddressSet& s) { add(ys[j], ys[j], true, s); },
       [&](std::size_t i, std::size_t j) {
         const program::Function* x = a_.function_at(xs[i]);
         const program::Function* y = b_.function_at(ys[j]);
         if (x == nullptr || y == nullptr) return x == y;
         return equivalent_functions(*x, *y);
       },
       out);
}

void Differ::function_tags(AddressSet& out) {
  std::map<std::string, std::string> comments_a, comments_b;
  if (auto t = pa_.function_tags()) {
    for (const program::FunctionTag& tag : *t) comments_a[tag.name] = tag.comment;
  }
  if (auto t = pb_.function_tags()) {
    for (const program::FunctionTag& tag : *t) comments_b[tag.name] = tag.comment;
  }
  const auto entries = [](listing::ListingModel& m, const AddressSet& set) {
    std::vector<Address> out;
    for (const program::Function& f : m.functions().all()) {
      if (!f.external && set.contains(f.entry)) out.push_back(f.entry);
    }
    std::ranges::sort(out);
    return out;
  };
  const std::vector<Address> xs = entries(a_, check_), ys = entries(b_, check_b_);
  walk(xs, ys, [&](std::size_t i, AddressSet& s) { s.add(xs[i]); }, [&](std::size_t j, AddressSet& s) { add(ys[j], ys[j], true, s); },
       [&](std::size_t i, std::size_t j) {
         // FunctionTagComparator.isSame: the same tags, each by name and comment (FunctionTagDB.equals).
         const program::Function* x = a_.function_at(xs[i]);
         const program::Function* y = b_.function_at(ys[j]);
         if (x == nullptr || y == nullptr) return x == y;
         if (x->tags != y->tags) return false;
         return std::ranges::all_of(x->tags, [&](const std::string& t) { return comments_a[t] == comments_b[t]; });
       },
       out);
}

Result<void> Differ::bookmarks(AddressSet& out) {
  auto ba = pa_.bookmarks();
  if (!ba) return std::unexpected(ba.error());
  auto bb = pb_.bookmarks();
  if (!bb) return std::unexpected(bb.error());
  std::set<std::string> types;
  for (const program::Bookmark& b : *ba) types.insert(b.type);
  for (const program::Bookmark& b : *bb) types.insert(b.type);
  for (const std::string& type : types) {
    std::map<Address, std::vector<std::pair<std::string, std::string>>> ma, mb;
    for (const program::Bookmark& b : *ba) {
      if (b.type == type && check_.contains(b.address)) ma[b.address].emplace_back(b.category, b.comment);
    }
    for (const program::Bookmark& b : *bb) {
      if (b.type == type && check_b_.contains(b.address)) mb[b.address].emplace_back(b.category, b.comment);
    }
    std::vector<Address> xs, ys;
    for (const auto& [a, l] : ma) xs.push_back(a);
    for (const auto& [a, l] : mb) ys.push_back(a);
    walk(xs, ys, [&](std::size_t i, AddressSet& s) { add_unit(a_, xs[i], false, s); }, [&](std::size_t j, AddressSet& s) { add_unit(b_, ys[j], true, s); },
         [&](std::size_t i, std::size_t j) {
           auto lx = ma[xs[i]], ly = mb[ys[j]];
           std::ranges::sort(lx);
           std::ranges::sort(ly);
           return lx == ly;
         },
         out);
  }
  return {};
}

Result<void> Differ::properties(bool geryon_maps, AddressSet& out) {
  auto va = pa_.property_values();
  if (!va) return std::unexpected(va.error());
  auto vb = pb_.property_values();
  if (!vb) return std::unexpected(vb.error());
  // Each map but Bookmarks, one either program can't read (UnsupportedMapDB), and Geryon's own.
  std::set<std::string> maps, unsupported;
  for (const auto* values : {&*va, &*vb}) {
    for (const program::PropertyValue& v : *values) {
      maps.insert(v.map);
      if (v.kind == program::PropertyValue::Object && v.class_name.empty()) unsupported.insert(v.map);
    }
  }
  for (const std::string& map : maps) {
    if (map == "Bookmarks" || unsupported.contains(map)) continue;
    if (!geryon_maps && std::ranges::find(kGeryonMaps, map) != kGeryonMaps.end()) continue;
    std::map<Address, const program::PropertyValue*> ma, mb;
    for (const program::PropertyValue& v : *va) {
      if (v.map == map) ma[v.address] = &v;
    }
    for (const program::PropertyValue& v : *vb) {
      if (v.map == map) mb[v.address] = &v;
    }
    // getCodeUnitIterator(property): CodeUnitKeyIterator's getCodeUnitAt of each address the
    // property is at, so only a value at a code unit's start is seen; each compared by it.
    const auto units = [](listing::ListingModel& m, const std::map<Address, const program::PropertyValue*>& values, const AddressSet& set) {
      std::vector<Address> out;
      for (const auto& [at, v] : values) {
        if (set.contains(at) && m.containing(at) == std::optional(at)) out.push_back(at);
      }
      return out;
    };
    const std::vector<Address> xs = units(a_, ma, check_), ys = units(b_, mb, check_b_);
    const auto same_value = [](const program::PropertyValue* x, const program::PropertyValue* y) {
      if (x == nullptr || y == nullptr) return x == y;
      return x->kind == y->kind && x->number == y->number && x->text == y->text && x->class_name == y->class_name;
    };
    walk(xs, ys, [&](std::size_t i, AddressSet& s) { add_unit(a_, xs[i], false, s); }, [&](std::size_t j, AddressSet& s) { add_unit(b_, ys[j], true, s); },
         [&](std::size_t i, std::size_t j) {
           const auto ix = ma.find(xs[i]);
           const auto iy = mb.find(ys[j]);
           return same_value(ix != ma.end() ? ix->second : nullptr, iy != mb.end() ? iy->second : nullptr);
         },
         out);
  }
  return {};
}

Result<void> Differ::source_map(AddressSet& out) {
  // getSourceMapDifferences.
  auto fa = pa_.source_files();
  if (!fa) return std::unexpected(fa.error());
  auto fb = pb_.source_files();
  if (!fb) return std::unexpected(fb.error());
  auto ea = pa_.source_map();
  if (!ea) return std::unexpected(ea.error());
  auto eb = pb_.source_map();
  if (!eb) return std::unexpected(eb.error());
  const auto file_of = [](const std::vector<program::SourceFile>& files, std::int64_t id) -> const program::SourceFile* {
    for (const program::SourceFile& f : files) {
      if (f.id == id) return &f;
    }
    return nullptr;
  };
  // getMappedSourceFiles: those with an entry.
  const auto mapped = [&](const std::vector<program::SourceFile>& files, const std::vector<program::SourceMapEntry>& entries) {
    std::vector<const program::SourceFile*> out;
    for (const program::SourceMapEntry& e : entries) {
      const program::SourceFile* f = file_of(files, e.file_id);
      if (f != nullptr && std::ranges::none_of(out, [&](const program::SourceFile* g) { return g->same(*f); })) out.push_back(f);
    }
    return out;
  };
  const auto files_a = mapped(*fa, *ea), files_b = mapped(*fb, *eb);
  const auto in = [](const std::vector<const program::SourceFile*>& list, const program::SourceFile& f) {
    return std::ranges::any_of(list, [&](const program::SourceFile* g) { return g->same(f); });
  };
  // SourceMapEntry.compareTo's sameness: file, line, base and length.
  struct Entry {
    const program::SourceFile* file;
    int line;
    Address base;
    std::uint64_t length;
  };
  const auto entries_at = [&](const std::vector<program::SourceFile>& files, const std::vector<program::SourceMapEntry>& entries, Address at) {
    std::vector<Entry> out;
    for (const program::SourceMapEntry& e : entries) {
      // getSourceMapEntries(addr): those that hold the address.
      const bool holds = e.length == 0 ? e.base == at : (e.base.space == at.space && e.base.offset <= at.offset && at.offset - e.base.offset < e.length);
      if (holds) out.push_back({file_of(files, e.file_id), e.line, e.base, e.length});
    }
    return out;
  };
  const auto same_entry = [&](const Entry& x, const Entry& y) {
    return x.file != nullptr && y.file != nullptr && x.file->same(*y.file) && x.line == y.line && map_.to_a(y.base) == std::optional(x.base) && x.length == y.length;
  };
  // processDifferingSourceFiles: each entry of a file one program has alone, where the check holds it.
  const auto alone = [&](const std::vector<program::SourceFile>& files, const std::vector<program::SourceMapEntry>& entries,
                         const std::vector<const program::SourceFile*>& mine, const std::vector<const program::SourceFile*>& theirs, bool of_b) {
    for (const program::SourceMapEntry& e : entries) {
      const program::SourceFile* f = file_of(files, e.file_id);
      if (f == nullptr || !in(mine, *f) || in(theirs, *f)) continue;
      const auto base = of_b ? map_.to_a(e.base) : std::optional(e.base);
      if (!base) continue;
      if (e.length == 0) {
        if (check_.contains(*base)) out.add(*base);
        continue;
      }
      const Address end{base->space, base->offset + e.length - 1};
      if (check_.contains(*base, end)) out.add(*base);
    }
  };
  alone(*fa, *ea, files_a, files_b, false);
  alone(*fb, *eb, files_b, files_a, true);
  // The entries of files both have: each base of a's, its entries against b's there.
  AddressSet checked_a, checked_b;
  for (const program::SourceMapEntry& e : *ea) {
    const program::SourceFile* f = file_of(*fa, e.file_id);
    if (f == nullptr || !in(files_b, *f)) continue;
    if (checked_a.contains(e.base)) continue;
    const auto base_b = map_.to_b(e.base);
    if (!base_b) {
      checked_a.add(e.base);
      continue;
    }
    if (e.length != 0 && !check_.contains(e.base, {e.base.space, e.base.offset + e.length - 1})) continue;
    checked_a.add(e.base);
    checked_b.add(*base_b);
    const std::vector<Entry> xa = entries_at(*fa, *ea, e.base), xb = entries_at(*fb, *eb, *base_b);
    if (xa.size() != xb.size()) {
      out.add(e.base);
      continue;
    }
    for (const Entry& x : xa) {
      if (std::ranges::none_of(xb, [&](const Entry& y) { return same_entry(x, y); })) {
        out.add(e.base);
        break;
      }
    }
  }
  // findUnmatchedP2Addrs.
  for (const program::SourceMapEntry& e : *eb) {
    const program::SourceFile* f = file_of(*fb, e.file_id);
    if (f == nullptr || !in(files_a, *f) || checked_b.contains(e.base)) continue;
    checked_b.add(e.base);
    const auto base_a = map_.to_a(e.base);
    if (!base_a || !check_.contains(*base_a)) continue;
    const std::vector<Entry> xa = entries_at(*fa, *ea, *base_a);
    if (std::ranges::none_of(xa, [&](const Entry& x) { return x.base == *base_a; })) out.add(*base_a);
  }
  return {};
}

}  // namespace

struct Equivalence::Impl {
  std::function<bool()> never;
  Differ differ;
  Impl(listing::ListingModel& a, listing::ListingModel& b, const AddressMap& map) : differ(a, b, map, never) {}
};

Equivalence::Equivalence(listing::ListingModel& a, listing::ListingModel& b, const AddressMap& map) : impl_(std::make_unique<Impl>(a, b, map)) {}
Equivalence::~Equivalence() = default;
bool Equivalence::functions(const program::Function& x, const program::Function& y) { return impl_->differ.equivalent_functions(x, y); }
bool Equivalence::variables(const program::Variable& x, const program::Variable& y, bool parameter, bool check_storage) {
  return impl_->differ.equivalent_variables(x, y, parameter, check_storage);
}
bool Equivalence::var_types(const program::VarType& x, const program::VarType& y) { return impl_->differ.equivalent_var_types(x, y); }
bool Equivalence::types(std::int64_t x, std::int64_t y) { return impl_->differ.equivalent_types(x, y); }
bool Equivalence::symbols(const program::Symbol* x, const program::Symbol* y) { return impl_->differ.equivalent_symbols(x, y); }
bool Equivalence::references(const program::Reference& x, const program::Reference& y) { return impl_->differ.equivalent_references(x, y); }
bool Equivalence::external_locations(program::Address x, program::Address y) { return impl_->differ.equivalent_externals(x, y); }

Result<ProgramDiff> diff_programs(listing::ListingModel& a, listing::ListingModel& b, const ProgramDiffOptions& options, const std::function<bool()>& stop) {
  if (!similar(a.program(), b.program())) return fail(Errc::InvalidArgument, "Address spaces conflict between the two programs.");
  auto map = AddressMap::make(a.program(), b.program(), options.align);
  if (!map) return std::unexpected(map.error());
  ProgramDiff out;
  Differ differ(a, b, *map, stop);
  if (auto r = differ.run(options, out); !r) return std::unexpected(r.error());
  return out;
}

}  // namespace geryon::diff
