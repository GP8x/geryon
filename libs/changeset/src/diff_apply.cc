#include "diff_apply.hh"

#include <algorithm>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string_view>
#include <tuple>
#include <vector>

#include "geryon/decomp/high.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/references.hh"
#include "geryon/program/registers.hh"
#include "geryon/program/symbols.hh"

namespace geryon::changeset::detail {

namespace {

using program::Address;
using program::AddressSet;

constexpr std::string_view kConflictSuffix = ".conflict";  // ProgramMerge.SYMBOL_CONFLICT_SUFFIX
constexpr int kMaxOperands = 16;

/// What a merge can't go on from: the database's own failures. Java's DuplicateNameException,
/// InvalidInputException and the like are reported and the merge goes on.
[[nodiscard]] bool fatal(const Error& e) { return e.code == Errc::Io || e.code == Errc::Internal || e.code == Errc::Canceled; }

[[nodiscard]] AddressSet minus(AddressSet a, const AddressSet& b) {
  a.remove(b);
  return a;
}

/// StringUtilities.mergeStrings.
[[nodiscard]] std::optional<std::string> merge_strings(const std::optional<std::string>& one, const std::optional<std::string>& two) {
  if (!one && !two) return std::nullopt;
  const bool has1 = one && !one->empty(), has2 = two && !two->empty();
  if (has1 && has2) {
    if (two->size() <= one->size() && one->find(*two) != std::string::npos) return one;
    if (one->size() <= two->size() && two->find(*one) != std::string::npos) return two;
    return *one + "\n" + *two;
  }
  if (has1) return one;
  if (has2) return two;
  return std::string();
}

/// Every address of a set, in order: what Ghidra's AddressIterator over it gives.
template <class F>
void each_address(const AddressSet& set, F&& f) {
  for (const AddressSet::Range& r : set.ranges()) {
    for (std::uint64_t o = r.first.offset;; ++o) {
      f(Address{r.first.space, o});
      if (o == r.last.offset) break;
    }
  }
}

class Merger {
 public:
  Merger(edit::Editor& e, listing::ListingModel& result, listing::ListingModel& origin, const diff::AddressMap& map, const diff::ProgramDiff& diff,
         const MergeChoices& choices, const MergeStep& step)
      : e_(e), r_(result), o_(origin), map_(map), diff_(diff), choices_(choices), step_(step), eq_(result, origin, map) {}
  ~Merger() { edit::release_archive_types(made_); }
  Merger(const Merger&) = delete;
  Merger& operator=(const Merger&) = delete;

  Result<std::string> run(const AddressSet& p1) {
    // hasMergeAddresses: the result has memory everywhere it's asked to change.
    AddressSet memory;
    for (const program::MemoryBlock& b : r_.program().blocks()) {
      if (b.length != 0) memory.add(b.start, b.end());
    }
    if (!minus(p1, memory).empty()) {
      return std::string("The Difference cannot be applied.\nThe program does not have memory defined\nfor some of the indicated addresses.\n");
    }
    // The order ProgramMergeManager.merge keeps: code units after the context, functions after
    // code units, labels after functions, references after labels.
    for (auto part : {&Merger::bytes, &Merger::program_context, &Merger::code_units, &Merger::comments, &Merger::functions, &Merger::labels,
                      &Merger::references, &Merger::bookmarks, &Merger::properties, &Merger::function_tags, &Merger::source_map}) {
      if (auto r = (this->*part)(p1); !r) return std::unexpected(r.error());
    }
    if (auto r = step_([&] { return reapply_duplicate_equates(); }); !r) return std::unexpected(r.error());
    if (auto r = step_([&] { return reapply_duplicate_symbols(); }); !r) return std::unexpected(r.error());
    return errors_ + info_;
  }

 private:
  // --- Addresses -----------------------------------------------------------------------------

  [[nodiscard]] std::optional<Address> to_r(Address in_o) const { return map_.to_a(in_o); }
  [[nodiscard]] std::optional<Address> to_o(Address in_r) const { return map_.to_b(in_r); }
  [[nodiscard]] AddressSet set_to_r(const AddressSet& in_o) const { return map_.set_to_a(in_o); }
  [[nodiscard]] AddressSet set_to_o(const AddressSet& in_r) const { return map_.set_to_b(in_r); }
  /// p1MergeSet ∩ the kind's differences, as the origin's addresses.
  [[nodiscard]] AddressSet origin_set(const AddressSet& p1, diff::DiffKind kind) const { return set_to_o(p1.intersection(diff_.of(kind))); }

  [[nodiscard]] static AddressSet memory_of(const program::Program& p, std::optional<bool> initialized, bool loaded_only = false) {
    AddressSet out;
    for (const program::MemoryBlock& b : p.blocks()) {
      if (b.length == 0 || (initialized && b.initialized() != *initialized)) continue;
      if (loaded_only && !b.start.space->is_loaded()) continue;
      out.add(b.start, b.end());
    }
    return out;
  }

  // --- Code units ----------------------------------------------------------------------------

  [[nodiscard]] static std::shared_ptr<const program::Instruction> instruction(listing::ListingModel& m, Address at) {
    const auto* s = m.instruction_reader().find(at);
    if (s == nullptr) return nullptr;
    auto v = m.instruction_reader().view(*s);
    return v ? *v : nullptr;
  }
  /// The instruction holding `at`.
  [[nodiscard]] static std::shared_ptr<const program::Instruction> instruction_containing(listing::ListingModel& m, Address at) {
    const auto start = m.containing(at);
    return start ? instruction(m, *start) : nullptr;
  }
  [[nodiscard]] static Address last_of(const program::Instruction& i) { return {i.address.space, i.address.offset + static_cast<std::uint64_t>(std::max(1, i.length)) - 1}; }
  /// The instructions starting in [first, last], in order.
  [[nodiscard]] static std::vector<Address> instructions_in(listing::ListingModel& m, Address first, Address last) {
    std::vector<Address> out;
    const auto& all = m.instruction_reader().all();
    for (auto it = all.lower_bound(first); it != all.end() && it->first.space == first.space && it->first <= last; ++it) out.push_back(it->first);
    return out;
  }

  /// getInstructionSet: each instruction the bytes touch, whole.
  [[nodiscard]] static AddressSet instruction_set(listing::ListingModel& m, const AddressSet& bytes) {
    AddressSet out;
    for (const AddressSet::Range& r : bytes.ranges()) {
      if (auto i = instruction_containing(m, r.first)) out.add(i->address, last_of(*i));
      for (const Address at : instructions_in(m, r.first, r.last)) {
        if (auto i = instruction(m, at)) out.add(i->address, last_of(*i));
      }
    }
    return out;
  }

  /// Listing.getCodeUnits(set) (CodeUnitRecordIterator): each code unit that starts at an address
  /// of the set, an undefined one at each address nothing covers.
  struct Unit {
    Address first, last;
    bool instruction = false;
    const program::DefinedData* data = nullptr;
  };
  [[nodiscard]] static std::vector<Unit> units_in(listing::ListingModel& m, const AddressSet& set) {
    std::vector<Unit> out;
    for (const AddressSet::Range& r : set.ranges()) {
      Address at = r.first;
      while (true) {
        std::uint64_t next = at.offset + 1;
        const auto start = m.containing(at);
        if (start && *start == at) {
          const Address last = m.unit_end(at);
          Unit u{at, last, m.is_instruction(at), nullptr};
          if (!u.instruction) {
            const auto it = m.defined_data().find(at);
            if (it != m.defined_data().end()) u.data = &it->second;
          }
          out.push_back(u);
          if (last.offset >= r.last.offset) break;
          next = last.offset + 1;
        } else if (start) {
          // Inside a unit that starts before: none of its addresses starts one.
          const Address last = m.unit_end(*start);
          if (last.offset >= r.last.offset) break;
          next = last.offset + 1;
        }
        if (at.offset == r.last.offset || next > r.last.offset) break;
        at = {at.space, next};
      }
    }
    return out;
  }

  // --- Bytes ---------------------------------------------------------------------------------

  Result<void> bytes(const AddressSet& p1) {
    if (choices_.bytes == MergeChoice::Ignore) return {};
    AddressSet origin = origin_set(p1, diff::DiffKind::Bytes);
    if (origin.empty()) return {};
    // ProgramMerge.mergeBytes, instructions overwritten unless code units are replaced.
    const bool overwrite = choices_.code_units != MergeChoice::Replace;
    origin = minus(origin, memory_of(o_.program(), false));
    if (origin.empty()) return {};
    const AddressSet result_bytes = set_to_r(origin);
    const AddressSet result_instructions = instruction_set(r_, result_bytes);
    if (overwrite) {
      if (auto r = step_([&]() -> Result<void> {
            for (const AddressSet::Range& range : result_instructions.ranges()) {
              if (auto c = e_.clear_code_units(range.first, range.last, false, r_); !c) return c;
            }
            return {};
          });
          !r) {
        return r;
      }
    } else {
      origin = minus(origin, set_to_o(result_instructions));
      if (origin.empty()) return {};
    }
    origin = origin.intersection(set_to_o(memory_of(r_.program(), true, true)));
    if (auto r = step_([&] { return copy_bytes(origin); }); !r) return r;
    if (overwrite) {
      return step_([&]() -> Result<void> {
        for (const AddressSet::Range& range : result_instructions.ranges()) {
          AddressSet restricted;
          restricted.add(range.first, range.last);
          if (auto d = e_.disassemble(range.first, r_, &restricted, false); !d) return std::unexpected(d.error());
        }
        return {};
      });
    }
    return {};
  }

  /// copyBytesInRanges: the origin's bytes over the result's.
  Result<void> copy_bytes(const AddressSet& origin) {
    for (const AddressSet::Range& range : origin.ranges()) {
      const auto at = to_r(range.first);
      if (!at) continue;
      const std::uint64_t n = range.last.offset - range.first.offset + 1;
      for (std::uint64_t done = 0; done < n;) {
        const int chunk = static_cast<int>(std::min<std::uint64_t>(n - done, 0x10000));
        const std::vector<std::uint8_t> got = o_.bytes({range.first.space, range.first.offset + done}, chunk);
        if (got.empty()) break;
        const auto* p = reinterpret_cast<const std::byte*>(got.data());
        if (auto w = e_.write_bytes({at->space, at->offset + done}, std::span(p, got.size()), r_); !w) return w;
        done += got.size();
      }
    }
    return {};
  }

  // --- Program context -----------------------------------------------------------------------

  /// The origin's registers as getRegisters gives them, widest first.
  [[nodiscard]] std::vector<const program::Register*> origin_registers() const {
    std::vector<const program::Register*> out;
    for (const program::Register& r : o_.program().registers().all()) out.push_back(&r);
    std::ranges::stable_sort(out, [](const program::Register* a, const program::Register* b) { return a->bit_length > b->bit_length; });
    return out;
  }

  /// ProgramMerge.mergeProgramContext of one register over a range.
  Result<void> merge_register(const program::Register& reg, Address o_first, Address o_last, Address r_first, Address r_last) {
    const program::Register* result_reg = r_.program().registers().find(reg.name);
    if (result_reg == nullptr) return {};
    // getRegisterValueAddressRanges: where the origin stores a value, within the range.
    std::vector<std::pair<Address, Address>> ranges;
    for (const auto& [first, last] : o_.register_context().ranges(reg)) {
      if (first.space != o_first.space || last < o_first || first > o_last) continue;
      ranges.emplace_back(std::max(first, o_first), std::min(last, o_last));
    }
    if (auto r = e_.set_register_value(result_reg->name, r_first, r_last, std::nullopt); !r) return r;
    for (const auto& [first, last] : ranges) {
      const auto f = to_r(first), l = to_r(last);
      if (!f || !l) continue;
      const auto value = o_.register_context().stored(reg, first);
      if (!value || !value->has_any_value()) continue;
      if (auto r = e_.set_register_bits(result_reg->name, *f, *l, value->bytes()); !r) return r;
    }
    return {};
  }

  Result<void> program_context(const AddressSet& p1) {
    if (choices_.program_context == MergeChoice::Ignore) return {};
    const AddressSet origin = origin_set(p1, diff::DiffKind::ProgramContext);
    if (origin.empty()) return {};
    const std::vector<const program::Register*> registers = origin_registers();
    const program::RegisterModel& model = o_.program().registers();
    return step_([&]() -> Result<void> {
      for (const AddressSet::Range& range : origin.ranges()) {
        const auto f = to_r(range.first), l = to_r(range.last);
        if (!f || !l) continue;
        for (const program::Register* reg : registers) {
          if (!model.is_base(*reg) || reg->context) continue;
          if (auto r = merge_register(*reg, range.first, range.last, *f, *l); !r) return r;
        }
      }
      return {};
    });
  }

  // --- Code units ----------------------------------------------------------------------------

  /// shouldClearInstruction: where the result's instruction isn't the origin's, of the same bytes.
  [[nodiscard]] bool should_clear(const program::Instruction& origin, const program::Instruction* result) {
    if (result == nullptr) return true;
    const bool same_language = o_.program().language_id() == r_.program().language_id();
    // equivalentInstructionPrototypes.
    if (same_language ? origin.shape != result->shape || origin.proto_length != result->proto_length : origin.text() != result->text()) return true;
    return o_.bytes(origin.address, origin.proto_length) != r_.bytes(result->address, result->proto_length);
  }

  /// expandAddressSetToIncludeFullDelaySlots.
  [[nodiscard]] AddressSet with_delay_slots(const AddressSet& set) {
    AddressSet out = set;
    for (const AddressSet::Range& range : set.ranges()) {
      if (auto i = instruction(o_, range.first); i && i->in_delay_slot) {
        // getStartOfDelaySlots.
        Address first = i->address;
        std::shared_ptr<const program::Instruction> previous = i;
        while (previous != nullptr && previous->in_delay_slot) {
          first = previous->address;
          if (first.offset == 0) break;
          previous = instruction_containing(o_, {first.space, first.offset - 1});
        }
        if (previous != nullptr) first = previous->address;
        if (first != range.first) out.add(first, last_of(*i));
      }
      if (auto i = instruction_containing(o_, range.last); i && (i->in_delay_slot || i->delay_slot_bytes != 0)) {
        const Address last = end_of_delay_slots(*i);
        if (last != range.last) out.add(i->address, last);
      }
    }
    return out;
  }
  /// getEndOfDelaySlots.
  [[nodiscard]] Address end_of_delay_slots(const program::Instruction& i) {
    Address last = last_of(i);
    while (true) {
      auto next = instruction(o_, {last.space, last.offset + 1});
      if (next == nullptr || !next->in_delay_slot) break;
      last = last_of(*next);
    }
    return last;
  }

  /// The origin's type, brought into the result as Listing.createData resolves it.
  Result<std::int64_t> resolved_type(std::int64_t origin_type) {
    if (origin_type == 0) return 0;
    if (const auto it = resolved_.find(origin_type); it != resolved_.end()) return it->second;
    auto made = edit::archive_type(o_.types(), origin_type, made_);
    if (!made) return std::unexpected(made.error());
    auto id = e_.resolve(*made);
    if (!id) return std::unexpected(id.error());
    resolved_[origin_type] = *id;
    return *id;
  }

  Result<void> code_units(const AddressSet& p1) {
    if (choices_.code_units != MergeChoice::Replace) return {};
    // With bytes ignored, the bytes under an instruction come across only where they differ.
    std::optional<AddressSet> byte_diffs;
    if (choices_.bytes == MergeChoice::Ignore) byte_diffs = set_to_o(diff_.of(diff::DiffKind::Bytes));
    const AddressSet equates = origin_set(p1, diff::DiffKind::Equates);
    const AddressSet units = origin_set(p1, diff::DiffKind::CodeUnits);
    if (auto r = merge_code_units(units, byte_diffs); !r) return r;
    // The references wherever code units were replaced, merged so that what was kept keeps its
    // own; the source's defaults alone where references are ignored.
    if (auto r = step_([&] { return merge_references(units, choices_.references == MergeChoice::Ignore); }); !r) return r;
    return step_([&] { return merge_equates(equates); });
  }

  /// ProgramMerge.mergeCodeUnits(set, byteDiffs, false).
  Result<void> merge_code_units(const AddressSet& given, const std::optional<AddressSet>& byte_diffs) {
    if (given.empty()) return {};
    const AddressSet origin = with_delay_slots(given);
    const program::Register* origin_context = o_.instruction_reader().context_register();
    const program::Register* result_context = r_.instruction_reader().context_register();
    // What's cleared: each range but the instructions that are the same already.
    AddressSet cleared;
    for (const AddressSet::Range& range : origin.ranges()) {
      AddressSet here;
      here.add(range.first, range.last);
      for (const Address at : instructions_in(o_, range.first, range.last)) {
        auto i = instruction(o_, at);
        const auto ra = to_r(at);
        if (i == nullptr || !ra) continue;
        auto ri = instruction(r_, *ra);
        if (!should_clear(*i, ri.get())) here.remove(i->address, last_of(*i));
      }
      cleared.add(here);
    }
    if (auto r = step_([&]() -> Result<void> {
          for (const AddressSet::Range& range : cleared.ranges()) {
            const auto f = to_r(range.first), l = to_r(range.last);
            if (!f || !l) continue;
            if (auto c = e_.clear_code_units(*f, *l, false, r_); !c) return c;
          }
          return {};
        });
        !r) {
      return r;
    }
    // The processor context of what was cleared, once the context lock sees it cleared.
    if (auto r = step_([&]() -> Result<void> {
          for (const AddressSet::Range& range : cleared.ranges()) {
            const auto f = to_r(range.first), l = to_r(range.last);
            if (!f || !l) continue;
            if (result_context == nullptr) continue;
            if (origin_context != nullptr) {
              if (auto m = merge_register(*origin_context, range.first, range.last, *f, *l); !m) return m;
            } else if (auto m = e_.set_register_value(result_context->name, *f, *l, std::nullopt); !m) {
              return m;
            }
          }
          return {};
        });
        !r) {
      return r;
    }
    // Each code unit of the origin's: an instruction the result hasn't got is parsed again from
    // the origin's bytes, defined data made with its type and settings.
    struct Placed {
      std::shared_ptr<const program::Instruction> origin;
      Address at;
      bool made = false;
    };
    std::vector<Placed> placed;
    std::vector<Unit> data;
    const std::vector<Unit> all = units_in(o_, origin);
    // The bytes first, so that what's parsed reads them.
    if (auto r = step_([&]() -> Result<void> {
          for (const Unit& u : all) {
            const auto ra = to_r(u.first);
            if (!ra) continue;
            if (u.instruction) {
              auto i = instruction(o_, u.first);
              if (i == nullptr) continue;
              auto ri = instruction(r_, *ra);
              const bool same_prototype = ri != nullptr && ri->shape == i->shape && ri->proto_length == i->proto_length &&
                                          o_.program().language_id() == r_.program().language_id();
              if (ri != nullptr && same_prototype) {
                placed.push_back({i, *ra, false});
                continue;
              }
              // performMergeInstruction.
              if (i->in_delay_slot) {
                if (ri != nullptr && ri->in_delay_slot) placed.push_back({i, *ra, false});
                continue;
              }
              const Address origin_last = i->delay_slot_bytes != 0 ? end_of_delay_slots(*i) : Address{u.first.space, u.first.offset + static_cast<std::uint64_t>(i->proto_length) - 1};
              const int length = static_cast<int>(origin_last.offset - u.first.offset + (i->delay_slot_bytes != 0 ? 0 : 1));
              const program::MemoryBlock* block = r_.program().block_at(*ra);
              if (block == nullptr || !block->initialized()) {
                info_ += "Diff/Merge can't apply instruction from " + u.first.str() + " to " + ra->str() + " since it needs initialized memory";
                continue;
              }
              // bytesMayDiffer.
              const bool may_differ = !byte_diffs || set_to_r(*byte_diffs).intersects(*ra, {ra->space, ra->offset + static_cast<std::uint64_t>(length)});
              if (may_differ) {
                AddressSet span;
                span.add(u.first, origin_last);
                if (auto c = copy_bytes(span); !c) return c;
              }
              placed.push_back({i, *ra, true});
            } else if (u.data != nullptr) {
              data.push_back(u);
            }
          }
          return {};
        });
        !r) {
      return r;
    }
    if (auto r = step_([&]() -> Result<void> {
          for (const Placed& p : placed) {
            if (!p.made) continue;
            AddressSet restricted;
            restricted.add(p.at);
            auto d = e_.disassemble(p.at, r_, &restricted, false);
            if (!d) return std::unexpected(d.error());
          }
          for (const Unit& u : data) {
            // performMergeData.
            const auto ra = to_r(u.first);
            if (!ra || u.data->type == 0) continue;
            // CodeManager.createCodeUnit checks the room before it resolves the type, so a type
            // whose data can't go here doesn't come into the result.
            const Address end{ra->space, ra->offset + static_cast<std::uint64_t>(std::max(1, u.data->length)) - 1};
            if (!memory_of(r_.program(), std::nullopt).contains(*ra, end)) {
              info_ += "Diff/Merge can't apply data from " + u.first.str() + ". Insufficent memory at address " + ra->str() + " (length: " +
                       std::to_string(std::max(1, u.data->length)) + " bytes)";
              continue;
            }
            auto type = resolved_type(u.data->type);
            if (!type) return std::unexpected(type.error());
            auto made = e_.create_data(*ra, edit::TypeSpec::stored(*type), r_, false, u.data->length);
            if (!made) {
              if (fatal(made.error())) return made;
              info_ += "Diff/Merge can't apply data from " + u.first.str() + ". " + made.error().message;
            }
          }
          return {};
        });
        !r) {
      return r;
    }
    // What's now there takes the origin's attributes: its length override, fall-through and flow
    // override, and the data its settings.
    return step_([&]() -> Result<void> {
      for (const Placed& p : placed) {
        auto now = instruction(r_, p.at);
        if (now == nullptr) continue;
        if (p.made && p.origin->length != p.origin->proto_length && p.origin->length < now->proto_length) {
          if (auto r = e_.set_length_override(p.at, p.origin->length, r_); !r) return r;
        }
        if (auto r = copy_instruction_attributes(*p.origin, *now); !r) return r;
      }
      for (const Unit& u : data) {
        const auto ra = to_r(u.first);
        if (!ra || u.data->type == 0 || !r_.defined_data().contains(*ra)) continue;
        for (const std::string& name : o_.data_settings().instance_names(u.first)) {
          const program::DataSettings::Value* v = o_.data_settings().find(o_.types(), *u.data, name);
          if (v == nullptr) continue;
          std::optional<std::variant<std::int64_t, std::string>> value;
          if (v->number) value = *v->number;
          else if (v->text) value = *v->text;
          if (!value) continue;
          if (auto r = e_.set_data_setting_value(*ra, name, value); !r) return r;
        }
      }
      return {};
    });
  }

  /// copyInstructionAttributes.
  Result<void> copy_instruction_attributes(const program::Instruction& origin, const program::Instruction& target) {
    const auto origin_fall = o_.fall_through(origin.address);
    const std::optional<Address> wanted = origin_fall ? to_r(*origin_fall) : std::nullopt;
    if (r_.fall_through(target.address) != wanted) {
      if (origin.fallthrough_overridden()) {
        if (auto r = e_.set_fall_through(target.address, wanted, r_); !r) return r;
      } else if (auto r = e_.clear_fall_through_override(target.address); !r) {
        return r;
      }
    }
    if (origin.flow_override() != target.flow_override()) {
      if (auto r = e_.set_flow_override(target.address, origin.flow_override(), r_); !r) return r;
    }
    return {};
  }

  // --- Equates -------------------------------------------------------------------------------

  struct EquateUse {
    std::string name;
    std::int64_t value = 0;
    std::uint64_t hash = 0;
  };
  /// Each address's equates by operand, in the order getEquates lists them.
  using EquatesAt = std::map<Address, std::map<int, std::vector<EquateUse>>>;
  [[nodiscard]] static Result<EquatesAt> equates_of(const program::Program& p) {
    auto all = p.equates();
    if (!all) return std::unexpected(all.error());
    EquatesAt out;
    for (const program::Equate& e : *all) {
      for (const program::EquateRef& r : e.refs) out[r.address][r.operand].push_back({e.name, e.value, r.hash});
    }
    return out;
  }

  Result<void> merge_equates(const AddressSet& origin) {
    if (origin.empty()) return {};
    auto oe = equates_of(o_.program());
    if (!oe) return std::unexpected(oe.error());
    auto re = equates_of(r_.program());
    if (!re) return std::unexpected(re.error());
    auto all = r_.program().equates();
    if (!all) return std::unexpected(all.error());
    for (const program::Equate& e : *all) {
      equate_values_[e.name] = e.value;
      equate_uses_[e.name] = static_cast<int>(e.refs.size());
    }
    Result<void> out;
    each_address(origin, [&](Address at) {
      if (!out) return;
      const auto ra = to_r(at);
      if (!ra) return;
      const auto& ohere = (*oe)[at];
      const auto& rhere = (*re)[*ra];
      for (int op = 0; op < kMaxOperands && out; ++op) {
        const auto oi = ohere.find(op);
        const auto ri = rhere.find(op);
        const EquateUse* oq = oi != ohere.end() && !oi->second.empty() ? &oi->second.back() : nullptr;
        const EquateUse* rq = ri != rhere.end() && !ri->second.empty() ? &ri->second.back() : nullptr;
        if ((oq == nullptr && rq == nullptr) || (rq != nullptr && oq != nullptr && rq->name == oq->name && rq->value == oq->value)) continue;
        if (oq != nullptr) {
          out = merge_equate(*ra, op, oq->value, rhere, ohere);
        } else {
          out = remove_equate_use(*ra, op, rq->name);
        }
      }
    });
    return out;
  }

  Result<void> remove_equate_use(Address at, int op, const std::string& name) {
    auto gone = e_.remove_equate_reference(at, op);
    if (!gone) return std::unexpected(gone.error());
    if (--equate_uses_[name] <= 0) {
      auto removed = e_.remove_equate(name);
      if (!removed) return std::unexpected(removed.error());
      equate_values_.erase(name);
    }
    return {};
  }

  /// mergeEquate: the result's equate of this value on the operand gives way to the origin's.
  Result<void> merge_equate(Address at, int op, std::int64_t value, const std::map<int, std::vector<EquateUse>>& result_here,
                            const std::map<int, std::vector<EquateUse>>& origin_here) {
    const auto find = [&](const std::map<int, std::vector<EquateUse>>& here) -> const EquateUse* {
      const auto it = here.find(op);
      if (it == here.end()) return nullptr;
      for (const EquateUse& u : it->second) {
        if (u.value == value) return &u;
      }
      return nullptr;
    };
    const EquateUse* result_equate = find(result_here);
    const EquateUse* origin_equate = find(origin_here);
    if (result_equate != nullptr && origin_equate != nullptr && result_equate->name == origin_equate->name) return {};
    if (result_equate != nullptr) {
      if (auto r = remove_equate_use(at, op, result_equate->name); !r) return r;
    }
    if (origin_equate == nullptr) return {};
    // getUniqueEquate: the name, or name.conflict, name.conflict1 … of this value.
    std::string name;
    for (int count = -1;; ++count) {
      name = origin_equate->name + (count >= 0 ? std::string(kConflictSuffix) : "") + (count > 0 ? std::to_string(count) : "");
      const auto it = equate_values_.find(name);
      if (it == equate_values_.end()) {
        auto made = e_.create_equate(name, value);
        if (!made) return std::unexpected(made.error());
        equate_values_[name] = value;
        equate_ids_[name] = *made;
        if (name != origin_equate->name) duplicate_equates_[name] = origin_equate->name;
        break;
      }
      if (it->second == value) break;
    }
    // Equate.addReference(address, operand): DynamicHash.calcConstantHash of the instruction
    // there, where it holds the value once.
    std::uint64_t hash = 0;
    if (r_.is_instruction(at)) {
      if (auto pcode = r_.pcode_ops(at, true)) hash = decomp::single_constant_hash(*pcode, at, value);
    }
    if (auto r = e_.set_equate(at, op, value, name, hash); !r) return r;
    ++equate_uses_[name];
    return {};
  }

  /// reApplyDuplicateEquates.
  Result<void> reapply_duplicate_equates() {
    for (auto it = duplicate_equates_.begin(); it != duplicate_equates_.end();) {
      if (equate_values_.contains(it->second)) {
        ++it;
        continue;
      }
      if (auto r = e_.rename_equate(it->first, it->second); !r) {
        if (fatal(r.error())) return r;
        ++it;
        continue;
      }
      equate_values_[it->second] = equate_values_[it->first];
      equate_values_.erase(it->first);
      it = duplicate_equates_.erase(it);
    }
    for (const auto& [name, preferred] : duplicate_equates_) {
      info_ += "Equate '" + preferred + "' with value of " + std::to_string(equate_values_[name]) + " renamed to '" + name + "' due to merge conflict.\n";
    }
    return {};
  }

  // --- References ----------------------------------------------------------------------------

  [[nodiscard]] bool fallthrough(listing::ListingModel& m, const program::Reference& r) const { return m.ref_type_name(r.type) == "FALL_THROUGH"; }
  [[nodiscard]] static bool memory_ref(const program::Reference& r) { return r.to.valid() && r.to.space->is_memory(); }
  [[nodiscard]] static bool external_ref(const program::Reference& r) { return r.to.valid() && r.to.space->type == program::SpaceType::External; }

  /// Where the origin's references come from and the result's do, as the origin's addresses.
  [[nodiscard]] std::vector<Address> reference_sources(const AddressSet& origin) const {
    std::set<Address> out;
    for (const auto& [at, refs] : o_.references().from()) {
      if (origin.contains(at)) out.insert(at);
    }
    const AddressSet result = set_to_r(origin);
    for (const auto& [at, refs] : r_.references().from()) {
      if (!result.contains(at)) continue;
      if (const auto oa = to_o(at)) out.insert(*oa);
    }
    return {out.begin(), out.end()};
  }

  /// DiffUtility.getReference: the result's reference that stands for the origin's.
  [[nodiscard]] std::optional<program::Reference> result_reference(const program::Reference& origin) const {
    const auto from = to_r(origin.from);
    if (!from) return std::nullopt;
    const auto it = r_.references().from().find(*from);
    if (it == r_.references().from().end()) return std::nullopt;
    if (memory_ref(origin)) {
      const auto to = to_r(origin.to);
      if (!to) return std::nullopt;
      for (const program::Reference& r : it->second) {
        if (r.to == *to && r.op == origin.op) return r;
      }
      return std::nullopt;
    }
    // getPrimaryReferenceFrom(from, op), of the same kind of space.
    for (const program::Reference& r : it->second) {
      if (r.op == origin.op && r.primary && r.to.valid() && origin.to.valid() && r.to.space->type == origin.to.space->type && r.to.space->name == origin.to.space->name) return r;
    }
    return std::nullopt;
  }

  /// MemReferenceDB.equals (or ExternalReferenceDB's) of the origin's reference and the result's.
  [[nodiscard]] bool equal_references(const program::Reference& o, const program::Reference& r) const {
    if (external_ref(o) || external_ref(r)) {
      // ExternalReferenceDB.equals: and the locations ExternalLocation.isEquivalent.
      if (!external_ref(o) || !external_ref(r)) return false;
      return to_r(o.from) == std::optional(r.from) && o.op == r.op && o.source == r.source && o.type == r.type && eq_.external_locations(r.to, o.to);
    }
    return to_r(o.from) == std::optional(r.from) && o.op == r.op && o.source == r.source && o.type == r.type && o.to.offset == r.to.offset &&
           o.primary == r.primary && o.shifted == r.shifted && o.offset == r.offset;
  }

  /// The external location an origin's external reference goes to: its library, label and
  /// address there.
  struct ExternalLocation {
    std::string library, label;
    std::optional<Address> address;
    int source = 0;
  };
  [[nodiscard]] std::optional<ExternalLocation> external_location(const program::Reference& ref) const {
    const auto at = o_.symbols_by_address().find(ref.to);
    if (at == o_.symbols_by_address().end()) return std::nullopt;
    const program::Symbol* s = nullptr;
    for (const program::Symbol* x : at->second) {
      if (o_.symbols().primary(*x)) s = x;
    }
    if (s == nullptr && !at->second.empty()) s = at->second.front();
    if (s == nullptr) return std::nullopt;
    ExternalLocation out;
    out.label = o_.symbols().name(*s);
    out.source = s->source;
    if (s->ext_program_address) out.address = o_.program().addresses().parse(*s->ext_program_address);
    // The library: the namespace it's in, its parents up to one.
    const program::Symbol* parent = s->parent != 0 ? o_.symbols().find(s->parent) : nullptr;
    for (int depth = 0; parent != nullptr && depth < 64; ++depth) {
      if (o_.symbols().type_name(*parent) == "Library") {
        out.library = o_.symbols().name(*parent);
        break;
      }
      parent = parent->parent != 0 ? o_.symbols().find(parent->parent) : nullptr;
    }
    if (out.library.empty()) out.library = "<EXTERNAL>";
    return out;
  }

  /// DiffUtility.createReference: the origin's reference, made in the result.
  Result<void> add_reference(const program::Reference& ref) {
    const auto from = to_r(ref.from);
    if (!from) return {};
    if (external_ref(ref)) {
      const auto loc = external_location(ref);
      if (!loc) return {};
      auto made = e_.add_external_reference(*from, loc->library, loc->label, loc->address, ref.source, ref.op, ref.type);
      if (!made) return std::unexpected(made.error());
      return {};
    }
    const bool stack = ref.to.valid() && ref.to.space->type == program::SpaceType::Stack;
    const bool reg = ref.to.valid() && ref.to.space->type == program::SpaceType::Register;
    Address to = ref.to;
    if (ref.to.valid() && ref.to.space->is_memory()) {
      const auto mapped = to_r(ref.to);
      if (!mapped) return {};
      to = *mapped;
    } else if (!stack && ref.to.valid()) {
      const program::AddressSpace* space = r_.program().addresses().find(ref.to.space->name);
      if (space == nullptr) return {};
      to = {space, ref.to.offset};
    }
    if (ref.offset) {
      // OffsetReferenceDB.getBaseAddress: into the origin's EXTERNAL block, the reference itself.
      const program::MemoryBlock* block = o_.program().block_at(ref.to);
      const bool external_block = block != nullptr && block->name == "EXTERNAL";
      const Address base = external_block ? to : Address{to.space, (to.offset - static_cast<std::uint64_t>(ref.offset_or_shift)) & to.space->max_offset()};
      if (auto r = e_.add_offset_reference(*from, base, true, ref.offset_or_shift, ref.type, ref.source, ref.op); !r) return r;
    } else if (ref.shifted) {
      if (auto r = e_.add_shifted_reference(*from, to, static_cast<int>(ref.offset_or_shift), ref.type, ref.source, ref.op); !r) return r;
    } else if (stack) {
      // A stack reference needs a function to be in.
      if (r_.function_containing(*from) == nullptr) return {};
      return e_.add_stack_reference(*from, ref.op, static_cast<int>(static_cast<std::int64_t>(ref.to.offset)), ref.type, ref.source);
    } else if (reg) {
      if (auto r = e_.add_register_reference(*from, ref.op, to, ref.type, ref.source); !r) return r;
    } else if (memory_ref(ref)) {
      if (auto r = e_.add_memory_reference(*from, to, ref.type, ref.source, ref.op); !r) return r;
    } else {
      return {};
    }
    // Its symbol, where the result has the same one.
    if (ref.symbol_id) {
      if (const program::Symbol* s = o_.symbols().find(*ref.symbol_id)) {
        if (const auto mine = result_symbol(s); mine && *mine != 0) {
          if (auto r = e_.set_reference_association(*from, to, ref.op, *mine); !r) return r;
        }
      }
    }
    // addMemoryReference makes the first of an operand primary; what the origin says wins.
    return e_.set_reference_primary(*from, to, ref.op, ref.primary);
  }

  Result<void> delete_reference(const program::Reference& r) { return e_.remove_reference(r.from, r.to, r.op); }

  /// ProgramMerge.replaceRefs: the result's references from here, but the fall-throughs, become
  /// the origin's.
  Result<void> replace_refs(Address origin_at, bool defaults_only) {
    const auto result_at = to_r(origin_at);
    if (!result_at) return {};
    std::vector<program::Reference> origin_refs, result_refs;
    if (const auto it = o_.references().from().find(origin_at); it != o_.references().from().end()) origin_refs = it->second;
    if (const auto it = r_.references().from().find(*result_at); it != r_.references().from().end()) result_refs = it->second;
    std::vector<std::pair<program::Reference, std::optional<program::Reference>>> kept;
    for (const program::Reference& ref : origin_refs) {
      if (defaults_only && ref.source != e_.default_source()) continue;
      kept.emplace_back(ref, result_reference(ref));
    }
    for (const program::Reference& ref : result_refs) {
      if (fallthrough(r_, ref)) continue;
      const bool in_origin = std::ranges::any_of(kept, [&](const auto& k) { return equal_references(k.first, ref); });
      if (!in_origin) {
        if (auto r = delete_reference(ref); !r) return r;
      }
    }
    return replace_kept(kept);
  }

  /// replaceReference of each: the result's gone, the origin's made.
  Result<void> replace_kept(const std::vector<std::pair<program::Reference, std::optional<program::Reference>>>& kept) {
    for (const auto& [origin, result] : kept) {
      if (fallthrough(o_, origin)) continue;
      if (result) {
        if (auto r = delete_reference(*result); !r && r.error().code != Errc::NotFound) return r;
      }
      if (auto r = add_reference(origin); !r) return r;
    }
    return {};
  }

  /// ProgramMerge.mergeRefs: the origin's references from here made in the result, which keeps
  /// its others.
  Result<void> merge_refs(Address origin_at, bool defaults_only) {
    std::vector<std::pair<program::Reference, std::optional<program::Reference>>> kept;
    if (const auto it = o_.references().from().find(origin_at); it != o_.references().from().end()) {
      for (const program::Reference& ref : it->second) {
        if (defaults_only && ref.source != e_.default_source()) continue;
        kept.emplace_back(ref, result_reference(ref));
      }
    }
    return replace_kept(kept);
  }

  Result<void> merge_references(const AddressSet& origin, bool defaults_only) {
    for (const Address at : reference_sources(origin)) {
      if (auto r = merge_refs(at, defaults_only); !r) return r;
    }
    return {};
  }

  Result<void> references(const AddressSet& p1) {
    if (choices_.references != MergeChoice::Replace) return {};
    const AddressSet origin = origin_set(p1, diff::DiffKind::References);
    if (origin.empty()) return {};
    return step_([&]() -> Result<void> {
      for (const Address at : reference_sources(origin)) {
        if (auto r = replace_refs(at, false); !r) return r;
      }
      return {};
    });
  }

  // --- Comments ------------------------------------------------------------------------------

  Result<void> comments(const AddressSet& p1) {
    // mergeComments' order: plate, pre, EOL, repeatable, post.
    const std::pair<diff::DiffKind, MergeChoice> kinds[] = {{diff::DiffKind::PlateComments, choices_.plate_comments},
                                                            {diff::DiffKind::PreComments, choices_.pre_comments},
                                                            {diff::DiffKind::EolComments, choices_.eol_comments},
                                                            {diff::DiffKind::RepeatableComments, choices_.repeatable_comments},
                                                            {diff::DiffKind::PostComments, choices_.post_comments}};
    for (const auto& [kind, choice] : kinds) {
      if (choice == MergeChoice::Ignore) continue;
      const AddressSet origin = origin_set(p1, kind);
      if (origin.empty()) continue;
      const int column = static_cast<int>(kind) - static_cast<int>(diff::DiffKind::EolComments);  // EOL, PRE, POST, PLATE, REPEATABLE
      auto done = step_([&]() -> Result<void> {
        Result<void> out;
        each_address(origin, [&](Address at) {
          if (!out) return;
          const auto ra = to_r(at);
          if (!ra) return;
          const std::optional<std::string> theirs = o_.comment_at(at, column);
          const std::optional<std::string> text = choice == MergeChoice::Merge ? merge_strings(r_.comment_at(*ra, column), theirs) : theirs;
          out = e_.set_comment(*ra, static_cast<edit::CommentKind>(column), text);
        });
        return out;
      });
      if (!done) return done;
    }
    return {};
  }

  // --- Symbols -------------------------------------------------------------------------------

  [[nodiscard]] std::string type_of(listing::ListingModel& m, const program::Symbol& s) const { return m.symbols().type_name(s); }

  /// The symbol of this name at an address in a namespace (SymbolTable.getSymbol(name, address,
  /// namespace)), of either program.
  [[nodiscard]] static const program::Symbol* symbol_at(listing::ListingModel& m, Address at, std::string_view name, std::int64_t parent) {
    const auto it = m.symbols_by_address().find(at);
    if (it == m.symbols_by_address().end()) return nullptr;
    for (const program::Symbol* s : it->second) {
      if (m.symbols().name(*s) == name && m.symbols().parent_namespace(*s) == parent) return s;
    }
    return nullptr;
  }

  /// A namespace, class or library by name and parent: the result's, one made this step or one
  /// its model has; the origin's, its model's.
  [[nodiscard]] std::optional<std::int64_t> namespace_id(listing::ListingModel& m, std::string_view name, std::int64_t parent, std::string_view type) const {
    if (&m == &r_) {
      if (const auto it = made_namespaces_.find({parent, std::string(name), std::string(type)}); it != made_namespaces_.end()) return it->second;
    }
    if (const program::Symbol* s = namespace_of(m, name, parent, type)) return s->id;
    return std::nullopt;
  }
  [[nodiscard]] const program::Symbol* namespace_of(listing::ListingModel& m, std::string_view name, std::int64_t parent, std::string_view type) const {
    for (const program::Symbol& s : m.symbols().all()) {
      if (s.parent == parent && type_of(m, s) == type && m.symbols().name(s) == name) return &s;
    }
    return nullptr;
  }
  [[nodiscard]] const program::Symbol* result_namespace(std::string_view name, std::int64_t parent, std::string_view type) const {
    return namespace_of(r_, name, parent, type);
  }
  [[nodiscard]] std::optional<std::int64_t> result_namespace_id(std::string_view name, std::int64_t parent, std::string_view type) const {
    return namespace_id(r_, name, parent, type);
  }

  /// SimpleDiffUtility.getSymbol(symbol, other program): the equivalent in `to` of `from`'s
  /// symbol, its parents' equivalents first; 0 for the global namespace's.
  [[nodiscard]] std::optional<std::int64_t> equivalent_symbol(listing::ListingModel& from, listing::ListingModel& to, const program::Symbol* s, int depth = 0) const {
    if (s == nullptr) return 0;
    if (depth > 64) return std::nullopt;
    const std::string type = type_of(from, *s);
    const std::string name = from.symbols().name(*s);
    const program::Symbol* parent = s->parent != 0 ? from.symbols().find(s->parent) : nullptr;
    const auto other_parent = equivalent_symbol(from, to, parent, depth + 1);
    if (!other_parent) return std::nullopt;
    const auto across = [&](Address at) { return &to == &r_ ? to_r(at) : to_o(at); };
    if (type == "Library") return namespace_id(to, name, 0, "Library");
    if (type == "Class" || type == "Namespace") return namespace_id(to, name, *other_parent, type);
    if (type == "Function") {
      const program::Function* f = from.functions().find(s->id);
      if (f == nullptr) return std::nullopt;
      if (f->external) {
        const program::Symbol* x = namespace_of(to, name, *other_parent, "Function");
        return x != nullptr ? std::optional(x->id) : std::nullopt;
      }
      const auto entry = across(f->entry);
      const program::Function* mine = entry ? to.function_at(*entry) : nullptr;
      return mine != nullptr && mine->symbol != nullptr ? std::optional(mine->symbol->id) : std::nullopt;
    }
    if (type == "Label") {
      const Address at = from.symbols().record_address(*s);
      if (at.valid() && at.space->type == program::SpaceType::External) {
        for (const program::Symbol& x : to.symbols().all()) {
          if (x.parent == *other_parent && type_of(to, x) == "Label" && to.symbols().name(x) == name) return x.id;
        }
        return std::nullopt;
      }
      const auto mine = across(at);
      if (!mine) return std::nullopt;
      const program::Symbol* x = symbol_at(to, *mine, name, *other_parent);
      return x != nullptr && type_of(to, *x) == type ? std::optional(x->id) : std::nullopt;
    }
    return std::nullopt;
  }
  [[nodiscard]] std::optional<std::int64_t> result_symbol(const program::Symbol* s) const { return equivalent_symbol(o_, r_, s); }

  /// SymbolMerge.resolveNamespace: the result's namespace for the origin's, made where it's not.
  Result<std::int64_t> resolve_namespace(std::int64_t origin_namespace, int depth = 0) {
    if (origin_namespace == 0) return 0;
    if (depth > 64) return 0;
    const program::Symbol* ns = o_.symbols().find(origin_namespace);
    if (ns == nullptr) return 0;
    if (const auto mine = result_symbol(ns)) return *mine;
    const auto parent = resolve_namespace(ns->parent, depth + 1);
    if (!parent) return std::unexpected(parent.error());
    const std::string name = o_.symbols().name(*ns);
    const std::string type = type_of(o_, *ns);
    const auto address = o_.symbols().record_address(*ns).valid() ? to_r(o_.symbols().record_address(*ns)) : std::nullopt;
    // One of the result's of this name and kind at the same place is it.
    for (const program::Symbol& x : r_.symbols().all()) {
      if (x.parent != *parent || r_.symbols().name(x) != name || type_of(r_, x) != type) continue;
      const Address xa = r_.symbols().record_address(x);
      if ((address && xa == *address) || (!address && !xa.valid())) return x.id;
    }
    auto made = create_namespace(name, type, address, *parent, ns->source);
    if (!made) return std::unexpected(made.error());
    if (const program::Symbol* now = r_.symbols().find(*made); now == nullptr || r_.symbols().name(*now) != name) conflicts_[ns->id] = *made;
    return *made;
  }

  /// SymbolMerge.createNamespace: of the name, or name.conflict1 … where that's another's.
  Result<std::int64_t> create_namespace(const std::string& name, const std::string& type, std::optional<Address> address, std::int64_t parent, int source) {
    for (int i = 0; i < 1000; ++i) {
      const std::string unique = i == 0 ? name : name + std::string(kConflictSuffix) + std::to_string(i);
      if (const program::Symbol* existing = result_namespace(unique, parent, type)) {
        const Address xa = r_.symbols().record_address(*existing);
        if ((address && xa == *address) || (!address && !xa.valid())) return existing->id;
        continue;
      }
      Result<std::int64_t> made = std::unexpected(Error{Errc::InvalidArgument, "no namespace"});
      if (type == "Class") {
        made = e_.create_class(parent, unique, source);
      } else if (type == "Library") {
        made = e_.add_external_library(unique, std::nullopt, source);
      } else {
        made = e_.create_namespace(parent, unique, source);
      }
      if (made) made_namespaces_[{parent, unique, type}] = *made;
      if (made || fatal(made.error())) return made;
    }
    return fail(Errc::InvalidArgument, "Couldn't create namespace '" + name + "'.");
  }

  /// The result's namespace a label of the origin's goes in (determineToNamespace).
  Result<std::int64_t> to_namespace(Address result_at, std::int64_t origin_namespace) {
    const program::Symbol* ns = origin_namespace != 0 ? o_.symbols().find(origin_namespace) : nullptr;
    if (ns != nullptr && type_of(o_, *ns) == "Function") {
      const program::Function* f = r_.function_containing(result_at);
      return f != nullptr && f->symbol != nullptr ? f->symbol->id : 0;
    }
    auto resolved = resolve_namespace(origin_namespace);
    return resolved ? *resolved : 0;
  }

  /// getUserSymbols: the stored symbols at an address.
  [[nodiscard]] static std::vector<const program::Symbol*> user_symbols(listing::ListingModel& m, Address at) {
    const auto it = m.symbols_by_address().find(at);
    return it == m.symbols_by_address().end() ? std::vector<const program::Symbol*>() : it->second;
  }

  [[nodiscard]] static bool default_thunk(listing::ListingModel& m, const program::Function& f, int default_source) {
    return f.thunked.has_value() && f.symbol != nullptr && f.symbol->source == default_source;
  }

  /// SymbolMerge.addFromSymbols.
  Result<void> add_from_symbols(Address origin_at, bool replace) {
    const auto to = to_r(origin_at);
    if (!to) return {};
    for (const program::Symbol* s : user_symbols(o_, origin_at)) {
      if (type_of(o_, *s) == "Function") continue;
      const std::string name = o_.symbols().name(*s);
      auto ns = to_namespace(*to, o_.symbols().parent_namespace(*s));
      if (!ns) return std::unexpected(ns.error());
      auto found = e_.find_symbol(*to, name, *ns);
      if (!found) return std::unexpected(found.error());
      std::int64_t id = 0;
      int source = 0;
      bool pinned = false;
      if (!*found) {
        auto made = e_.create_label(*to, name, *ns, s->source);
        if (!made) return std::unexpected(made.error());
        id = *made;
        source = s->source;
        pinned = false;
      } else {
        id = **found;
        const program::Symbol* mine = r_.symbols().find(id);
        source = mine != nullptr ? mine->source : s->source;
        pinned = mine != nullptr && mine->pinned;
        if (replace && source != s->source) {
          if (auto r = e_.set_symbol_source(id, s->source); !r && r.error().code != Errc::InvalidArgument) return r;
        }
      }
      if (replace && pinned != s->pinned) {
        if (auto r = e_.set_pinned(id, s->pinned); !r) return r;
      }
    }
    return {};
  }

  /// SymbolMerge.replaceFunctionSymbol.
  Result<void> replace_function_symbol(Address origin_entry, Address result_entry) {
    const program::Function* from = o_.function_at(origin_entry);
    if (from == nullptr || from->symbol == nullptr) return {};
    const program::Function* to = r_.function_at(result_entry);
    const program::Symbol& fs = *from->symbol;
    const std::string name = o_.symbols().name(fs);
    const std::int64_t from_ns = default_thunk(o_, *from, e_.default_source()) ? 0 : o_.symbols().parent_namespace(fs);
    std::optional<std::int64_t> symbol;
    if (to == nullptr) {
      if (fs.source == e_.default_source()) return {};
      std::int64_t ns = 0;
      if (const program::Function* containing = r_.function_containing(result_entry); containing != nullptr && containing->symbol != nullptr) ns = containing->symbol->id;
      auto made = e_.create_label(result_entry, name, ns, fs.source);
      if (!made) return std::unexpected(made.error());
      symbol = *made;
    } else {
      symbol = to->symbol->id;
      if (eq_.symbols(to->symbol, &fs)) {
        if (fs.source != e_.default_source() && to->symbol->source != fs.source) {
          if (auto r = e_.set_symbol_source(*symbol, fs.source); !r && r.error().code != Errc::InvalidArgument) return r;
        }
        if (to->symbol->pinned != fs.pinned) return e_.set_pinned(*symbol, fs.pinned);
        return {};
      }
      auto ns = resolve_namespace(from_ns);
      if (!ns) return std::unexpected(ns.error());
      if (auto r = e_.move_symbol(*symbol, *ns); !r && fatal(r.error())) return r;
      const program::Symbol* now = r_.symbols().find(*symbol);
      if (now == nullptr || now->source != fs.source || r_.symbols().name(*now) != name) {
        if (auto r = e_.rename_symbol(*symbol, name, fs.source); !r) return r;
      }
    }
    const program::Symbol* now = r_.symbols().find(*symbol);
    if (now != nullptr && now->pinned != fs.pinned) return e_.set_pinned(*symbol, fs.pinned);
    if (now == nullptr && fs.pinned) return e_.set_pinned(*symbol, fs.pinned);
    return {};
  }

  /// SymbolMerge.addFunctionAsLabel.
  Result<void> add_function_as_label(Address entry, int source, const std::string& name, std::int64_t ns) {
    if (source == e_.default_source()) return {};
    auto found = e_.find_symbol(entry, name, ns);
    if (!found) return std::unexpected(found.error());
    if (*found) return {};
    auto made = e_.create_label(entry, name, ns, source);
    if (!made) return std::unexpected(made.error());
    return {};
  }

  /// SymbolMerge.mergeFunctionSymbol.
  Result<void> merge_function_symbol(Address origin_entry, bool replace_primary) {
    const auto to_entry = to_r(origin_entry);
    if (!to_entry) return {};
    const program::Function* from = o_.function_at(origin_entry);
    const program::Function* to = r_.function_at(*to_entry);
    if (from == nullptr || from->symbol == nullptr) return {};
    const program::Symbol& fs = *from->symbol;
    const std::string name = o_.symbols().name(fs);
    const bool from_default = fs.source == e_.default_source();
    const bool from_default_thunk = default_thunk(o_, *from, e_.default_source());
    const std::int64_t from_ns = from_default_thunk ? 0 : o_.symbols().parent_namespace(fs);
    auto resolved = resolve_namespace(from_ns);
    if (!resolved) return std::unexpected(resolved.error());
    if (to != nullptr && replace_primary && !from_default) {
      const std::string to_name = r_.symbols().name(*to->symbol);
      const int to_source = to->symbol->source;
      const std::int64_t to_ns = r_.symbols().parent_namespace(*to->symbol);
      if (auto r = replace_function_symbol(origin_entry, *to_entry); !r) return r;
      if (to_source != e_.default_source() && to_name != name) return add_function_as_label(*to_entry, to_source, to_name, to_ns);
      return {};
    }
    if (to != nullptr) {
      if (from_default_thunk && default_thunk(r_, *to, e_.default_source())) return {};
      if (to->symbol->source == e_.default_source()) return replace_function_symbol(origin_entry, *to_entry);
      if (!from_default) return add_function_as_label(*to_entry, fs.source, name, *resolved);
      return {};
    }
    if (!from_default_thunk) return add_function_as_label(*to_entry, fs.source, name, *resolved);
    return {};
  }

  /// SymbolMerge.removeUniqueToSymbols: the result's symbols here the origin hasn't, or has in
  /// another namespace, go; a function's stays.
  Result<void> remove_unique_to_symbols(Address result_at) {
    for (const program::Symbol* s : user_symbols(r_, result_at)) {
      const std::string type = type_of(r_, *s);
      const auto theirs_id = equivalent_symbol(r_, o_, s);
      const program::Symbol* theirs = theirs_id && *theirs_id != 0 ? o_.symbols().find(*theirs_id) : nullptr;
      if (theirs == nullptr) {
        if (type != "Function") {
          if (auto r = e_.remove_symbol(s->id); !r) return std::unexpected(r.error());
        }
        continue;
      }
      if (type_of(o_, *theirs) == "Function") continue;
      // DiffUtility.getNamespace of the origin's namespace, against this one's.
      const std::int64_t from_namespace = o_.symbols().parent_namespace(*theirs);
      const auto expected = equivalent_symbol(o_, r_, from_namespace != 0 ? o_.symbols().find(from_namespace) : nullptr);
      if (!expected || *expected != r_.symbols().parent_namespace(*s)) {
        if (auto r = e_.remove_symbol(s->id); !r) return std::unexpected(r.error());
      }
    }
    return {};
  }

  /// SymbolMerge.replacePrimary.
  Result<void> replace_primary(Address origin_at) {
    const program::Symbol* primary = nullptr;
    for (const program::Symbol* s : user_symbols(o_, origin_at)) {
      if (o_.symbols().primary(*s)) primary = s;
    }
    if (primary == nullptr) return {};
    std::optional<std::int64_t> mine;
    if (const auto it = conflicts_.find(primary->id); it != conflicts_.end()) mine = it->second;
    else mine = result_symbol(primary);
    if (!mine || *mine == 0) return {};
    const program::Symbol* now = r_.symbols().find(*mine);
    if (now != nullptr && r_.symbols().primary(*now)) return {};
    auto r = e_.set_primary(*mine);
    if (!r) return std::unexpected(r.error());
    return {};
  }

  Result<void> entry_point(Address origin_at, Address result_at, bool replace) {
    const bool theirs = o_.is_entry_point(origin_at), mine = r_.is_entry_point(result_at);
    if (theirs && !mine) return e_.add_entry_point(result_at);
    if (replace && mine && !theirs) return e_.remove_entry_point(result_at);
    return {};
  }

  Result<void> labels(const AddressSet& p1) {
    const MergeChoice setting = choices_.labels;
    const bool replace_primary = choices_.primary_label;
    const bool replace_function = choices_.functions != MergeChoice::Ignore;
    const AddressSet origin = origin_set(p1, diff::DiffKind::Labels);
    if (origin.empty()) return {};
    if (setting == MergeChoice::Ignore) {
      if (replace_function) return replace_function_names(origin);
      return {};
    }
    // SymbolMerge.mergeLabels: each address of each code unit of the set, a step each where
    // there's a symbol.
    for (const Unit& u : units_in(o_, origin)) {
      for (std::uint64_t o = u.first.offset;; ++o) {
        const Address at{u.first.space, o};
        const auto to = to_r(at);
        if (to && (o_.symbols_by_address().contains(at) || r_.symbols_by_address().contains(*to))) {
          auto r = step_([&]() -> Result<void> {
            if (setting == MergeChoice::Merge) {
              // copySymbols.
              if (auto x = add_from_symbols(at, false); !x) return x;
              if (auto x = merge_function_symbol(at, replace_primary || replace_function); !x) return x;
              return {};
            }
            // replaceSymbols.
            if (auto x = remove_unique_to_symbols(*to); !x) return x;
            if (auto x = replace_function_symbol(at, *to); !x) return x;
            return add_from_symbols(at, true);
          });
          if (!r) return r;
          if (auto x = step_([&]() -> Result<void> {
                if ((setting == MergeChoice::Merge && replace_primary) || setting == MergeChoice::Replace) {
                  if (auto y = replace_primary_at(at); !y) return y;
                }
                return entry_point(at, *to, setting == MergeChoice::Replace);
              });
              !x) {
            return x;
          }
        }
        if (o == u.last.offset) break;
      }
    }
    return {};
  }
  Result<void> replace_primary_at(Address origin_at) { return replace_primary(origin_at); }

  /// FunctionMerge.replaceFunctionsNames.
  Result<void> replace_function_names(const AddressSet& origin) {
    for (const program::Function& f : o_.functions().all()) {
      if (f.external || !origin.contains(f.entry) || f.symbol == nullptr) continue;
      const auto entry = to_r(f.entry);
      const program::Function* mine = entry ? r_.function_at(*entry) : nullptr;
      if (mine == nullptr || mine->symbol == nullptr) continue;
      if (mine->symbol->source == e_.default_source() && f.symbol->source == e_.default_source()) continue;
      if (r_.symbols().name(*mine->symbol) == o_.symbols().name(*f.symbol)) continue;
      auto r = step_([&]() -> Result<void> {
        const bool from_default_thunk = default_thunk(o_, f, e_.default_source());
        // isToDefaultThunk is the origin's too, as FunctionMerge has it.
        if (from_default_thunk) return {};
        const std::string name = o_.symbols().name(*f.symbol);
        const std::int64_t from_ns = o_.symbols().parent_namespace(*f.symbol);
        const auto expected = result_symbol(o_.symbols().find(from_ns));
        if (expected) {
          auto existing = e_.find_symbol(*entry, name, *expected);
          if (!existing) return std::unexpected(existing.error());
          if (*existing) {
            const program::Symbol* s = r_.symbols().find(**existing);
            if (s != nullptr && !r_.symbols().primary(*s)) {
              if (auto x = e_.set_label_primary(**existing); !x && fatal(x.error())) return x;
            }
            return {};
          }
        }
        const std::int64_t current = r_.symbols().parent_namespace(*mine->symbol);
        const bool same_namespace = expected && *expected == current;
        if (f.symbol->source == mine->symbol->source && name == r_.symbols().name(*mine->symbol) && same_namespace) return {};
        std::int64_t desired = current;
        if (!same_namespace) {
          auto resolved = resolve_namespace(from_ns);
          if (!resolved) return std::unexpected(resolved.error());
          desired = *resolved;
        }
        auto x = e_.rename_and_move_symbol(mine->symbol->id, name, desired, f.symbol->source);
        if (!x && !fatal(x.error())) return {};
        return x;
      });
      if (!r) return r;
    }
    return {};
  }

  /// reApplyDuplicateSymbols: each symbol renamed for a conflict takes the origin's name, where it
  /// can now.
  Result<void> reapply_duplicate_symbols() {
    for (auto it = conflicts_.begin(); it != conflicts_.end();) {
      const program::Symbol* from = o_.symbols().find(it->first);
      if (from == nullptr) {
        it = conflicts_.erase(it);
        continue;
      }
      auto r = e_.rename_symbol(it->second, o_.symbols().name(*from), from->source);
      if (!r) {
        if (fatal(r.error())) return r;
        ++it;
        continue;
      }
      it = conflicts_.erase(it);
    }
    for (const auto& [from, to] : conflicts_) {
      const program::Symbol* f = o_.symbols().find(from);
      const program::Symbol* t = r_.symbols().find(to);
      if (f != nullptr && t != nullptr) info_ += "Symbol '" + o_.symbols().path(*f) + "' renamed to '" + r_.symbols().path(*t) + "' due to a merge conflict.\n";
    }
    return {};
  }

  // --- Functions -----------------------------------------------------------------------------

  /// overlapsOtherFunctions.
  [[nodiscard]] bool overlaps_others(const program::Function& f) const {
    AddressSet body;
    for (const auto& [first, last] : f.body) body.add(first, last);
    const AddressSet mine = set_to_r(body);
    const auto entry = to_r(f.entry);
    for (const program::Function* other : edit::Editor::functions_overlapping(mine, r_)) {
      if (!entry || other->entry != *entry) return true;
    }
    return false;
  }

  /// The origin's variable, as the result's update_function and add_local take it.
  Result<edit::NewVariable> new_variable(const program::Variable& v, bool custom) {
    edit::NewVariable out;
    out.name = v.name;
    out.source = v.source;
    out.first_use = v.first_use;
    if (v.symbol != 0) {
      if (const program::Symbol* s = o_.symbols().find(v.symbol)) out.comment = s->comment;
    }
    const edit::CaptureSource source{o_.program().profile(), o_.symbols(), o_.functions(), o_.types()};
    auto type = edit::variable_type(source, v.type, made_);
    if (!type) return std::unexpected(type.error());
    if (*type != nullptr) {
      auto id = e_.resolve(*type);
      if (!id) return std::unexpected(id.error());
      out.type = edit::TypeSpec::stored(*id);
    }
    if (custom || v.symbol != 0) out.storage = translated_storage(v.storage);
    return out;
  }

  /// getCompatibleVariableStorage: the same varnodes, the result's address spaces.
  [[nodiscard]] program::VariableStorage translated_storage(const program::VariableStorage& storage) const {
    program::VariableStorage out = storage;
    for (program::Varnode& v : out.varnodes) {
      if (v.address.valid()) {
        if (const program::AddressSpace* space = r_.program().addresses().find(v.address.space->name)) v.address = {space, v.address.offset};
      }
    }
    return out;
  }

  /// ProgramMerge.replaceFunction.
  Result<void> replace_function(Address origin_entry) {
    const auto result_entry = to_r(origin_entry);
    if (!result_entry) return {};
    const program::Function* from = o_.function_at(origin_entry);
    const program::Function* to = r_.function_at(*result_entry);
    if (from == nullptr) {
      if (to != nullptr) {
        auto r = e_.remove_function(*result_entry);
        if (!r) return std::unexpected(r.error());
      }
      return {};
    }
    if (to != nullptr && eq_.functions(*to, *from)) return {};
    bool default_thunk_from = false;
    if (from->thunked) {
      default_thunk_from = from->symbol->source == e_.default_source();
      const program::Function* thunked = o_.functions().find(*from->thunked);
      const auto thunked_entry = thunked != nullptr ? to_r(thunked->entry) : std::nullopt;
      if (!thunked_entry) {
        errors_ += "Can't replace thunk function @ " + origin_entry.str() + ". Can't determine equivalent thunked function entry point address for thunked function @ " +
                   (thunked != nullptr ? thunked->entry.str() : std::string("?")) + ".\n";
        return {};
      }
      if (r_.function_at(*thunked_entry) == nullptr) {
        errors_ += "Can't replace thunk function @ " + origin_entry.str() + ". No function at pointed to address " + thunked->entry.str() + ".\n";
        return {};
      }
    }
    AddressSet origin_body;
    for (const auto& [first, last] : from->body) origin_body.add(first, last);
    const AddressSet new_body = set_to_r(origin_body);
    if (overlaps_others(*from)) {
      errors_ += "Can't replace function @ " + origin_entry.str() + ". It would overlap another function.\n";
      return {};
    }
    const std::string name = o_.symbols().name(*from->symbol);
    std::int64_t desired = 0;
    if (!default_thunk_from) {
      auto ns = resolve_namespace(o_.symbols().parent_namespace(*from->symbol));
      if (!ns) return std::unexpected(ns.error());
      desired = *ns;
    }
    AddressSet old_body;
    if (to != nullptr) {
      for (const auto& [first, last] : to->body) old_body.add(first, last);
    }
    std::int64_t id = to != nullptr ? to->symbol->id : 0;
    if (to == nullptr || !(new_body == old_body) || new_body.ranges() != old_body.ranges()) {
      edit::Editor::Ranges ranges;
      for (const AddressSet::Range& r : new_body.ranges()) ranges.emplace_back(r.first, r.last);
      if (to != nullptr) {
        if (auto r = e_.set_function_body(id, ranges); !r) {
          errors_ += "Address = " + result_entry->str() + ": " + r.error().message + "\n";
          return {};
        }
      } else {
        auto made = e_.create_function(*result_entry, ranges, name, desired, from->symbol->source);
        if (!made) {
          if (fatal(made.error())) return std::unexpected(made.error());
          errors_ += "Error creating function \"" + name + "\" at " + origin_entry.str() + ".\n  " + made.error().message;
          return {};
        }
        id = *made;
      }
    }
    return step_after(id, *from);
  }

  /// What replaceFunction does once the function's there with its body: its thunk, signature,
  /// frame, flags and locals; a step of its own, since it reads what's there now.
  Result<void> step_after(std::int64_t id, const program::Function& from) {
    pending_.push_back({id, &from});
    return {};
  }

  Result<void> finish_function(std::int64_t id, const program::Function& from) {
    const program::Function* now = r_.functions().find(id);
    if (now == nullptr) return {};
    if (from.thunked) {
      const program::Function* thunked = o_.functions().find(*from.thunked);
      const auto entry = thunked != nullptr ? to_r(thunked->entry) : std::nullopt;
      const program::Function* mine = entry ? r_.function_at(*entry) : nullptr;
      if (mine == nullptr) {
        errors_ += "Thunked function not found at " + (thunked != nullptr ? thunked->entry.str() : std::string("?")) + " for function at " + from.entry.str() + ".\n";
        return {};
      }
      if (now->thunked != std::optional(mine->id)) return e_.set_thunked(id, mine->id);
      return {};
    }
    if (now->thunked) {
      // No longer a thunk: it goes on to take the signature and the rest.
      if (auto r = e_.set_thunked(id, std::nullopt); !r) return r;
    }
    const program::FunctionManager& fm = o_.functions();
    const bool custom = from.custom_storage();
    program::Variable ret = fm.return_value(from);
    std::vector<program::Variable> origin_params = fm.parameters(from);
    if (!custom) {
      // FunctionVariables.updateFunction drops these before it resolves anything: an explicit
      // `this` of a __thiscall, the return storage pointer (the return taking what it points
      // to), the auto-parameters, and a __thiscall's inferred unnamed `this`.
      const auto pointer = [&](const program::VarType& t) {
        if (t.kind == program::VarType::Kind::Pointer) return true;
        const program::DataTypeRecord* r = t.kind == program::VarType::Kind::Stored && t.id != 0 ? o_.types().find(t.id) : nullptr;
        return r != nullptr && r->kind == program::TypeKind::Pointer;
      };
      const auto named = [&](std::string_view name) {
        return std::ranges::find_if(origin_params, [&](const program::Variable& v) { return v.name == name && pointer(v.type); });
      };
      const std::string convention = fm.convention_name(from);
      bool this_removed = false;
      if (convention == "__thiscall") {
        if (const auto it = named("this"); it != origin_params.end()) {
          origin_params.erase(it);
          this_removed = true;
        }
      }
      if (const auto it = named("__return_storage_ptr__"); it != origin_params.end()) {
        if (it->type.kind == program::VarType::Kind::Pointer && it->type.target != nullptr) ret.type = *it->type.target;
        origin_params.erase(it);
      }
      std::erase_if(origin_params, [](const program::Variable& v) { return v.symbol == 0; });
      if (!this_removed && convention == "__thiscall" && !origin_params.empty() && origin_params.front().source == e_.default_source() &&
          origin_params.front().storage.size() == o_.program().pointer_size()) {
        origin_params.erase(origin_params.begin());
      }
    }
    auto result = new_variable(ret, custom);
    if (!result) return std::unexpected(result.error());
    std::vector<edit::NewVariable> params;
    for (const program::Variable& p : origin_params) {
      auto v = new_variable(p, custom);
      if (!v) return std::unexpected(v.error());
      params.push_back(std::move(*v));
    }
    if (auto r = e_.update_function(id, fm.convention_name(from), *result, std::move(params),
                                    custom ? edit::FunctionUpdate::CustomStorage : edit::FunctionUpdate::DynamicAllParams, true, fm.signature_source(from));
        !r) {
      if (fatal(r.error())) return r;
      errors_ += "Address = " + from.entry.str() + ": " + r.error().message + "\n";
    }
    const program::FunctionManager::Frame frame = fm.frame(from);
    if (auto r = e_.set_local_size(id, frame.local_size); !r) return r;
    if (auto r = e_.set_return_offset(id, frame.return_offset); !r) return r;
    if (auto r = e_.set_stack_purge(id, from.purge); !r) return r;
    if (auto r = e_.set_varargs(id, from.varargs()); !r) return r;
    if (auto r = e_.set_inline(id, from.is_inline()); !r) return r;
    if (auto r = e_.set_noreturn(id, from.noreturn()); !r) return r;
    pending_locals_.push_back({id, &from});
    return {};
  }

  /// replaceLocals, and then the signature source.
  Result<void> replace_locals(std::int64_t id, const program::Function& from) {
    const program::Function* to = r_.functions().find(id);
    if (to == nullptr) return {};
    bool same = to->locals.size() == from.locals.size();
    for (std::size_t i = 0; same && i < to->locals.size(); ++i) same = eq_.variables(to->locals[i], from.locals[i], false, true);
    if (!same) {
      // getVariable: the origin's local of the same kind, first use and storage.
      const auto match = [&](const program::Variable& v, const std::vector<program::Variable>& among) -> const program::Variable* {
        for (const program::Variable& x : among) {
          if (x.first_use == v.first_use && program::serialize_storage(translated_storage(x.storage)) == program::serialize_storage(v.storage)) return &x;
        }
        return nullptr;
      };
      for (const program::Variable& local : to->locals) {
        if (match(local, from.locals) == nullptr && local.symbol != 0) {
          if (auto r = e_.remove_variable(local.symbol); !r) return r;
        }
      }
      for (const program::Variable& theirs : from.locals) {
        if (auto r = replace_variable(id, theirs, from); !r) return r;
      }
    }
    return e_.set_signature_source(id, o_.functions().signature_source(from));
  }

  /// ProgramMerge.replaceVariable, of a local of `from_function`'s.
  Result<void> replace_variable(std::int64_t id, const program::Variable& from, const program::Function& from_function) {
    const program::Function* to = r_.functions().find(id);
    if (to == nullptr) return {};
    const program::Variable* mine = nullptr;
    const std::string storage = program::serialize_storage(translated_storage(from.storage));
    for (const program::Variable& x : to->locals) {
      if (x.first_use == from.first_use && program::serialize_storage(x.storage) == storage) mine = &x;
    }
    if (mine != nullptr && eq_.variables(*mine, from, false, true)) return {};
    auto v = new_variable(from, true);
    if (!v) return std::unexpected(v.error());
    if (mine != nullptr) {
      if (auto r = e_.set_variable_comment(mine->symbol, v->comment); !r) return r;
      if (!eq_.var_types(mine->type, from.type) && v->type) {
        if (auto r = e_.retype_variable(mine->symbol, *v->type, v->storage, true, o_.functions().signature_source(from_function)); !r) {
          if (fatal(r.error())) return r;
        }
      }
      if (auto r = e_.rename_symbol(mine->symbol, from.name, from.source); !r) {
        if (fatal(r.error())) return r;
        errors_ += "Can't replace variable " + from.name + "\n" + r.error().message + "\n";
      }
      return {};
    }
    auto made = e_.add_local(id, *v, from.source);
    if (!made) {
      if (fatal(made.error())) return std::unexpected(made.error());
      errors_ += "Can't replace variable " + from.name + "\n" + made.error().message + "\n";
    }
    return {};
  }

  Result<void> functions(const AddressSet& p1) {
    if (choices_.functions == MergeChoice::Ignore) return {};
    const AddressSet origin = origin_set(p1, diff::DiffKind::Functions);
    if (origin.empty()) return {};
    const AddressSet result = set_to_r(origin);
    // removeFunctionsNotInProgram2.
    std::set<Address> keep;
    for (const program::Function& f : o_.functions().all()) {
      if (!f.external && origin.contains(f.entry)) {
        if (const auto at = to_r(f.entry)) keep.insert(*at);
      }
    }
    std::vector<Address> gone;
    for (const program::Function& f : r_.functions().all()) {
      if (!f.external && result.contains(f.entry) && !keep.contains(f.entry)) gone.push_back(f.entry);
    }
    if (!gone.empty()) {
      if (auto r = step_([&]() -> Result<void> {
            for (const Address at : gone) {
              if (auto x = e_.remove_function(at); !x) return std::unexpected(x.error());
            }
            return {};
          });
          !r) {
        return r;
      }
    }
    // replaceFunctions: each entry either has, the thunks last.
    std::set<Address> entries;
    for (const program::Function& f : r_.functions().all()) {
      if (!f.external && result.contains(f.entry)) entries.insert(f.entry);
    }
    for (const Address at : keep) entries.insert(at);
    std::vector<Address> thunks;
    for (const Address at : entries) {
      const auto origin_at = to_o(at);
      if (!origin_at) continue;
      const program::Function* f = o_.function_at(*origin_at);
      if (f != nullptr && f->thunked) {
        thunks.push_back(*origin_at);
        continue;
      }
      if (auto r = one_function(*origin_at); !r) return r;
    }
    for (const Address at : thunks) {
      if (auto r = one_function(at); !r) return r;
    }
    return {};
  }

  Result<void> one_function(Address origin_entry) {
    pending_.clear();
    pending_locals_.clear();
    if (auto r = step_([&] { return replace_function(origin_entry); }); !r) return r;
    for (const auto& [id, from] : std::vector(pending_)) {
      if (auto r = step_([&] { return finish_function(id, *from); }); !r) return r;
    }
    for (const auto& [id, from] : std::vector(pending_locals_)) {
      if (auto r = step_([&] { return replace_locals(id, *from); }); !r) return r;
    }
    return {};
  }

  // --- Function tags -------------------------------------------------------------------------

  Result<void> function_tags(const AddressSet& p1) {
    const MergeChoice setting = choices_.function_tags;
    if (setting == MergeChoice::Ignore) return {};
    // The function differences' addresses, as mergeFunctionTags takes them.
    const AddressSet origin = origin_set(p1, diff::DiffKind::Functions);
    if (origin.empty()) return {};
    return step_([&]() -> Result<void> {
      Result<void> out;
      each_address(origin, [&](Address at) {
        if (!out) return;
        const auto ra = to_r(at);
        if (!ra) return;
        const program::Function* mine = r_.function_containing(*ra);
        if (mine == nullptr) return;
        const program::Function* theirs = o_.function_containing(at);
        std::vector<std::string> tags = mine->tags;
        if (setting == MergeChoice::Replace) {
          for (const std::string& t : tags) {
            if (out) out = e_.remove_function_tag(mine->id, t);
          }
          tags.clear();
        }
        if (theirs == nullptr) return;
        for (const std::string& t : theirs->tags) {
          if (std::ranges::find(tags, t) != tags.end()) continue;
          if (out) out = e_.add_function_tag(mine->id, t);
          tags.push_back(t);
        }
      });
      return out;
    });
  }

  // --- Bookmarks, properties and the source map ---------------------------------------------

  Result<void> bookmarks(const AddressSet& p1) {
    if (choices_.bookmarks == MergeChoice::Ignore) return {};
    const AddressSet origin = origin_set(p1, diff::DiffKind::Bookmarks);
    if (origin.empty()) return {};
    auto theirs = o_.program().bookmarks();
    if (!theirs) return std::unexpected(theirs.error());
    auto mine = r_.program().bookmarks();
    if (!mine) return std::unexpected(mine.error());
    std::map<Address, std::vector<const program::Bookmark*>> by_o, by_r;
    for (const program::Bookmark& b : *theirs) by_o[b.address].push_back(&b);
    for (const program::Bookmark& b : *mine) by_r[b.address].push_back(&b);
    return step_([&]() -> Result<void> {
      Result<void> out;
      each_address(origin, [&](Address at) {
        if (!out) return;
        const auto ra = to_r(at);
        if (!ra) return;
        // mergeBookmarksAtAddress: the result's here go, the origin's come.
        for (const program::Bookmark* b : by_r[*ra]) {
          if (!out) return;
          auto gone = e_.remove_bookmark(*ra, b->type, b->category);
          if (!gone) out = std::unexpected(gone.error());
        }
        for (const program::Bookmark* b : by_o[at]) {
          if (out) out = e_.set_bookmark(*ra, b->type, b->category, b->comment);
        }
      });
      return out;
    });
  }

  Result<void> properties(const AddressSet& p1) {
    if (choices_.properties == MergeChoice::Ignore) return {};
    const AddressSet origin = origin_set(p1, diff::DiffKind::Properties);
    if (origin.empty()) return {};
    auto theirs = o_.program().property_values();
    if (!theirs) return std::unexpected(theirs.error());
    auto mine = r_.program().property_values();
    if (!mine) return std::unexpected(mine.error());
    std::set<std::string> maps;
    for (const program::PropertyValue& v : *mine) maps.insert(v.map);
    std::map<Address, std::vector<const program::PropertyValue*>> by_o;
    std::set<std::string> unsupported;
    for (const program::PropertyValue& v : *theirs) {
      by_o[v.address].push_back(&v);
      if (v.kind == program::PropertyValue::Object && v.class_name.empty()) unsupported.insert(v.map);
    }
    std::map<Address, std::vector<const program::PropertyValue*>> by_r;
    for (const program::PropertyValue& v : *mine) by_r[v.address].push_back(&v);
    const AddressSet memory = memory_of(r_.program(), std::nullopt);
    return step_([&]() -> Result<void> {
      Result<void> out;
      each_address(origin, [&](Address at) {
        if (!out) return;
        const auto ra = to_r(at);
        if (!ra || !memory.contains(*ra)) return;
        // mergePropertiesAtAddress: every map's value here goes; the origin's come, but its
        // Bookmarks and maps Ghidra can't read.
        for (const program::PropertyValue* v : by_r[*ra]) {
          if (!out) return;
          auto gone = e_.remove_property(*ra, v->map);
          if (!gone) out = std::unexpected(gone.error());
        }
        for (const program::PropertyValue* v : by_o[at]) {
          if (!out) return;
          if (v->map == "Bookmarks" || unsupported.contains(v->map)) continue;
          if (v->kind == program::PropertyValue::Object) {
            errors_ += "Property merge failed at " + ra->str() + " '" + v->map + "': its values aren't read\n";
            continue;
          }
          program::PropertyValue copy = *v;
          copy.address = *ra;
          out = e_.set_property(*ra, copy);
        }
      });
      return out;
    });
  }

  Result<void> source_map(const AddressSet& p1) {
    if (choices_.source_map != MergeChoice::Replace) return {};
    const AddressSet origin = origin_set(p1, diff::DiffKind::SourceMap);
    if (origin.empty()) return {};
    auto files_o = o_.program().source_files();
    if (!files_o) return std::unexpected(files_o.error());
    auto map_o = o_.program().source_map();
    if (!map_o) return std::unexpected(map_o.error());
    auto files_r = r_.program().source_files();
    if (!files_r) return std::unexpected(files_r.error());
    auto map_r = r_.program().source_map();
    if (!map_r) return std::unexpected(map_r.error());
    const auto file_of = [](const std::vector<program::SourceFile>& files, std::int64_t id) -> const program::SourceFile* {
      for (const program::SourceFile& f : files) {
        if (f.id == id) return &f;
      }
      return nullptr;
    };
    return step_([&]() -> Result<void> {
      Result<void> out;
      each_address(origin, [&](Address at) {
        if (!out) return;
        const auto ra = to_r(at);
        if (!ra) return;
        // applySourceMapDifferences: the result's entries based here go, the origin's come.
        for (const program::SourceMapEntry& e : *map_r) {
          if (!out || e.base != *ra) continue;
          const program::SourceFile* f = file_of(*files_r, e.file_id);
          if (f == nullptr) continue;
          auto gone = e_.remove_source_map_entry(*f, e.line, e.base, static_cast<std::int64_t>(e.length));
          if (!gone) out = std::unexpected(gone.error());
        }
        for (const program::SourceMapEntry& e : *map_o) {
          if (!out || e.base != at) continue;
          const program::SourceFile* f = file_of(*files_o, e.file_id);
          if (f == nullptr) continue;
          auto added = e_.add_source_file(*f);
          if (!added) {
            out = std::unexpected(added.error());
            return;
          }
          out = e_.add_source_map_entry(*f, e.line, *ra, static_cast<std::int64_t>(e.length));
        }
      });
      return out;
    });
  }

  edit::Editor& e_;
  listing::ListingModel& r_;
  listing::ListingModel& o_;
  const diff::AddressMap& map_;
  const diff::ProgramDiff& diff_;
  const MergeChoices& choices_;
  const MergeStep& step_;
  mutable diff::Equivalence eq_;
  std::string errors_, info_;
  std::map<std::int64_t, std::int64_t> resolved_;  ///< the origin's type ids as the result's
  std::map<std::int64_t, edit::DataTypePtr> made_;
  std::map<std::int64_t, std::int64_t> conflicts_;  ///< conflictSymbolIDMap: origin symbol to result symbol
  std::map<std::string, std::int64_t> equate_values_, equate_ids_;
  std::map<std::string, int> equate_uses_;
  std::map<std::string, std::string> duplicate_equates_;  ///< a conflict's name to the name it wanted
  std::vector<std::pair<std::int64_t, const program::Function*>> pending_, pending_locals_;
  std::map<std::tuple<std::int64_t, std::string, std::string>, std::int64_t> made_namespaces_;  ///< (parent, name, type)
};

}  // namespace

Result<std::string> merge_differences(edit::Editor& editor, listing::ListingModel& result, listing::ListingModel& origin, const diff::AddressMap& map,
                                      const diff::ProgramDiff& diff, const program::AddressSet& merge_set, const MergeChoices& choices, const MergeStep& step) {
  Merger merger(editor, result, origin, map, diff, choices, step);
  auto out = merger.run(merge_set);
  return out;
}

}  // namespace geryon::changeset::detail
