#pragma once

#include <algorithm>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "geryon/listing/model.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/references.hh"

namespace geryon::analysis {

/// A run of code that's entered at the top and left at the bottom, or a piece of data.
struct CodeBlock {
  std::vector<program::Address> starts;  ///< the lowest first
  program::Address first, last;
  bool external = false;  ///< ExtCodeBlockImpl: an external address, as a model with externals has one
};

/// A flow in or out of a block.
struct BlockFlow {
  program::Address from, to;
  std::string type;
  /// The destination's block where Ghidra finds it as it goes (what a followed pointer points
  /// to), else none: it's found when asked.
  const CodeBlock* block = nullptr;
};

/// AddressObjectMap as the block models keep what they've found in it: what's added over a range
/// joins what's there already, so the blocks holding an address come in the order they were
/// added, and one equal to a block already there (`Same`) isn't added there twice.
template <class Block, class Same>
class BlockCache {
 public:
  void add(const Block* block, program::Address first, program::Address last) {
    split(first);
    if (last.offset != max_offset(last)) split(program::Address{last.space, last.offset + 1});
    program::Address at = first;
    auto it = segments_.lower_bound(first);
    while (true) {
      if (it != segments_.end() && it->first == at) {
        std::vector<const Block*>& held = it->second.blocks;
        if (std::ranges::none_of(held, [&](const Block* b) { return Same{}(*b, *block); })) held.push_back(block);
        if (!(it->second.last < last) || it->second.last.offset == max_offset(it->second.last)) return;
        at = program::Address{it->second.last.space, it->second.last.offset + 1};
        ++it;
        continue;
      }
      // A gap, up to the next segment or the range's end.
      program::Address end = last;
      if (it != segments_.end() && it->first.space == at.space && !(last < it->first)) end = program::Address{it->first.space, it->first.offset - 1};
      it = segments_.emplace_hint(it, at, Segment{end, {block}});
      if (end == last || end.offset == max_offset(end)) return;
      at = program::Address{end.space, end.offset + 1};
      ++it;
    }
  }
  void add(const Block* block, const program::AddressSet& set) {
    for (const program::AddressSet::Range& r : set.ranges()) add(block, r.first, r.last);
  }
  /// getObjects: the blocks holding `a`, in the order they came.
  [[nodiscard]] const std::vector<const Block*>& at(program::Address a) const {
    static const std::vector<const Block*> none;
    auto it = segments_.upper_bound(a);
    if (it == segments_.begin()) return none;
    --it;
    if (it->first.space != a.space || it->second.last < a) return none;
    return it->second.blocks;
  }
  [[nodiscard]] const Block* first(program::Address a) const {
    const std::vector<const Block*>& held = at(a);
    return held.empty() ? nullptr : held.front();
  }

 private:
  struct Segment {
    program::Address last;
    std::vector<const Block*> blocks;
  };
  [[nodiscard]] static std::uint64_t max_offset(program::Address a) { return a.space != nullptr ? a.space->max_offset() : ~std::uint64_t{0}; }
  /// A segment holding `a` after its start becomes two, at `a`.
  void split(program::Address a) {
    auto it = segments_.upper_bound(a);
    if (it == segments_.begin()) return;
    --it;
    if (it->first == a || it->first.space != a.space || it->second.last < a) return;
    Segment tail{it->second.last, it->second.blocks};
    it->second.last = program::Address{a.space, a.offset - 1};
    segments_.emplace_hint(std::next(it), a, std::move(tail));
  }
  std::map<program::Address, Segment> segments_;  ///< disjoint, by their first address
};

/// SimpleBlockModel, of what the listing holds now. One lasts as long as nothing changes. With
/// `basic` it's BasicBlockModel, where only what jumps or ends a block ends one; with
/// `include_externals` an external address is a block of its own (ExtCodeBlockImpl).
class SimpleBlockModel {
 public:
  explicit SimpleBlockModel(listing::ListingModel& model, bool basic = false, bool include_externals = false)
      : model_(model), basic_(basic), include_externals_(include_externals) {}

  [[nodiscard]] const CodeBlock* block_at(program::Address a);
  [[nodiscard]] const CodeBlock* first_containing(program::Address a);
  /// getFlowType.
  [[nodiscard]] std::string flow_type(const CodeBlock& block);
  /// SimpleDestReferenceIterator and SimpleSourceReferenceIterator.
  [[nodiscard]] std::vector<BlockFlow> destinations(const CodeBlock& block);
  [[nodiscard]] std::vector<BlockFlow> sources(const CodeBlock& block);
  /// CodeBlockReference.getDestinationBlock and getSourceBlock: the block holding where it goes
  /// (or comes from), else one made up there, which is kept as a found block is.
  [[nodiscard]] const CodeBlock* destination_of(const BlockFlow& flow);
  [[nodiscard]] const CodeBlock* source_of(const BlockFlow& flow);
  [[nodiscard]] CodeBlock destination_block(const BlockFlow& flow) { return *destination_of(flow); }
  /// createSimpleDataBlock(a, a): a block of one address where nothing else is.
  [[nodiscard]] const CodeBlock* made_up(program::Address a);
  [[nodiscard]] bool basic() const { return basic_; }
  [[nodiscard]] bool include_externals() const { return include_externals_; }
  [[nodiscard]] listing::ListingModel& listing() { return model_; }

 private:
  struct Same {
    bool operator()(const CodeBlock& a, const CodeBlock& b) const { return a.external == b.external && a.starts == b.starts; }
  };
  [[nodiscard]] bool has_symbol(program::Address a) const;
  [[nodiscard]] bool has_end_of_block_flow(program::Address a);
  [[nodiscard]] bool is_block_start(program::Address a, std::optional<program::Address> fall_from);
  [[nodiscard]] const CodeBlock* make_block(program::Address a);
  [[nodiscard]] const CodeBlock* remember(CodeBlock block);
  [[nodiscard]] int delay_slot_depth(program::Address a);
  int follow_indirection(const program::Reference& ref, const std::string& type, std::vector<BlockFlow>& out);
  void follow_indirection_in(program::Address entry, program::Address from, std::vector<BlockFlow>& out);

  listing::ListingModel& model_;
  bool basic_ = false;
  bool include_externals_ = false;
  std::deque<CodeBlock> blocks_;  ///< every block made, for as long as the model lasts
  BlockCache<CodeBlock, Same> found_;
};

/// SimpleBlockIterator: from the block holding the set's lowest address, then a block at each
/// instruction after the last block that's in the set, else the first instruction block of the
/// next range ("modified to only return instruction blocks", though the first may be one with
/// no code unit at its start, as an external one).
class SimpleBlockIterator {
 public:
  SimpleBlockIterator(SimpleBlockModel& blocks, program::AddressSet set);
  /// The next block, or none at the end.
  [[nodiscard]] const CodeBlock* next();

 private:
  void advance();
  [[nodiscard]] const CodeBlock* first_in(program::Address first, program::Address last);

  SimpleBlockModel& blocks_;
  program::AddressSet set_;
  std::vector<program::AddressSet::Range> ranges_;
  const CodeBlock* next_ = nullptr;
  std::optional<program::Address> next_addr_;
  std::size_t range_ = 0;
};

/// A subroutine of MultEntSubModel: all that flows together, however many ways in.
struct Subroutine {
  std::vector<program::Address> starts;  ///< in order, as CodeBlockImpl keeps them
  program::AddressSet body;
};

/// MultEntSubModel.getCodeBlocksContaining: the subroutines the instructions in `set` are in.
[[nodiscard]] std::vector<Subroutine> subroutines_containing(listing::ListingModel& model, program::AddressSet set);

/// UndefinedFunction.findFunctionUsingSimpleBlockModel's entry: up through what flows in, to a
/// block that only calls reach, which is as good as a function's entry gets with no function there.
[[nodiscard]] std::optional<program::Address> simple_undefined_entry(listing::ListingModel& model, program::Address location);
/// UndefinedFunction.findFunctionUsingIsolatedBlockModel's entry: IsolatedEntrySubModel's
/// subroutine holding `location`, its first start.
[[nodiscard]] std::optional<program::Address> isolated_undefined_entry(listing::ListingModel& model, program::Address location);
/// UndefinedFunction.findFunction's entry: the simple model's, else the isolated one's.
[[nodiscard]] std::optional<program::Address> undefined_function_entry(listing::ListingModel& model, program::Address location);

}  // namespace geryon::analysis
