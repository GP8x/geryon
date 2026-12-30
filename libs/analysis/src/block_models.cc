#include "geryon/analysis/block_models.hh"

#include <algorithm>
#include <map>
#include <set>

#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

/// CodeBlockImpl.equals: the same model (by name) and the same starts; an ExtCodeBlockImpl is
/// equal only to one of the same address.
struct SameBlock {
  bool operator()(const ModelBlock& a, const ModelBlock& b) const {
    return a.external == b.external && a.starts == b.starts && a.model->name() == b.model->name();
  }
};
using Cache = BlockCache<ModelBlock, SameBlock>;

/// CodeBlockCache.getBlockAt: of the blocks kept at `a`, the first that starts there.
const ModelBlock* cached_at(const Cache& cache, Address a) {
  for (const ModelBlock* b : cache.at(a)) {
    if (b->first_start() == a) return b;
  }
  return nullptr;
}

/// CodeBlockCache.getFirstBlockContaining: of the blocks kept at `a`, the one whose first start is
/// lowest (the first kept of those).
const ModelBlock* cached_first(const Cache& cache, Address a) {
  const ModelBlock* out = nullptr;
  for (const ModelBlock* b : cache.at(a)) {
    if (out == nullptr || b->first_start() < out->first_start()) out = b;
  }
  return out;
}

bool intersects(const AddressSet& a, const AddressSet& b) {
  return std::ranges::any_of(a.ranges(), [&](const AddressSet::Range& r) { return b.intersects(r.first, r.last); });
}

bool has(const std::vector<Address>& list, Address a) { return std::ranges::find(list, a) != list.end(); }

std::string address_text(Address a) { return program::ghidra_address_string(a); }

std::vector<BlockReference> subroutine_sources(BlockModel& model, const ModelBlock& block);
std::vector<BlockReference> subroutine_destinations(BlockModel& model, const ModelBlock& block);

// The simple and basic models (SimpleBlockModel, BasicBlockModel), over analysis::SimpleBlockModel.
class SimpleModel final : public BlockModel {
 public:
  SimpleModel(listing::ListingModel& listing, bool basic, bool include_externals) : BlockModel(listing), simple_(listing, basic, include_externals) {}

  [[nodiscard]] std::string_view name() const override { return simple_.basic() ? kBasicBlockModel : kSimpleBlockModel; }
  [[nodiscard]] const ModelBlock* block_at(Address a) override { return wrap(simple_.block_at(a)); }
  [[nodiscard]] std::vector<const ModelBlock*> blocks_containing(Address a) override {
    const ModelBlock* b = first_block_containing(a);
    if (b == nullptr) return {};
    return {b};
  }
  [[nodiscard]] const ModelBlock* first_block_containing(Address a) override { return wrap(simple_.first_containing(a)); }
  [[nodiscard]] std::unique_ptr<BlockIterator> blocks() override { return blocks_overlapping(listing_.memory()); }
  [[nodiscard]] std::unique_ptr<BlockIterator> blocks_overlapping(const AddressSet& set) override { return std::make_unique<Iterator>(*this, set); }
  [[nodiscard]] std::string block_name(const ModelBlock& b) override {
    // ExtCodeBlockImpl.getName gives the symbol's namespaces too.
    return symbol_name(b.first_start(), b.external).value_or(address_text(b.first_start()));
  }
  [[nodiscard]] std::string flow_type(const ModelBlock& b) override { return b.external ? "INVALID" : simple_.flow_type(*b.simple); }
  [[nodiscard]] std::vector<BlockReference> sources(const ModelBlock& b) override {
    std::vector<BlockReference> out;
    for (const BlockFlow& f : simple_.sources(*b.simple)) out.push_back({nullptr, &b, f.type, f.from, f.to});
    return out;
  }
  [[nodiscard]] std::vector<BlockReference> destinations(const ModelBlock& b) override {
    std::vector<BlockReference> out;
    if (b.external) return out;
    for (const BlockFlow& f : simple_.destinations(*b.simple)) out.push_back({&b, wrap(f.block), f.type, f.from, f.to});
    return out;
  }
  [[nodiscard]] BlockModel& basic_block_model() override { return *this; }
  [[nodiscard]] bool allows_overlap() const override { return false; }
  [[nodiscard]] bool externals_included() const override { return simple_.include_externals(); }
  [[nodiscard]] const ModelBlock* made_up(Address a) override { return wrap(simple_.made_up(a)); }

 private:
  class Iterator final : public BlockIterator {
   public:
    Iterator(SimpleModel& model, const AddressSet& set) : model_(model), it_(model.simple_, set) {}
    [[nodiscard]] bool has_next() override {
      if (next_ == nullptr && !done_) {
        next_ = it_.next();
        done_ = next_ == nullptr;
      }
      return next_ != nullptr;
    }
    [[nodiscard]] const ModelBlock* next() override {
      if (!has_next()) return nullptr;
      const CodeBlock* out = next_;
      next_ = nullptr;
      return model_.wrap(out);
    }

   private:
    SimpleModel& model_;
    SimpleBlockIterator it_;
    const CodeBlock* next_ = nullptr;
    bool done_ = false;
  };

  const ModelBlock* wrap(const CodeBlock* b) {
    if (b == nullptr) return nullptr;
    auto [it, added] = wrapped_.try_emplace(b, nullptr);
    if (added) {
      AddressSet body;
      body.add(b->first, b->last);
      it->second = make(b->starts, std::move(body), b->external, b);
    }
    return it->second;
  }

  SimpleBlockModel simple_;
  std::unordered_map<const CodeBlock*, const ModelBlock*> wrapped_;
};

// MultEntSubModel: what flows together by jumps and falls, forwards and back, however many ways in.
class MultEntSubModel final : public BlockModel {
 public:
  MultEntSubModel(listing::ListingModel& listing, bool include_externals) : BlockModel(listing), include_externals_(include_externals) {}

  [[nodiscard]] std::string_view name() const override { return kMultipleEntryModel; }
  [[nodiscard]] const ModelBlock* block_at(Address a) override {
    if (!a.valid()) return nullptr;
    const ModelBlock* b = first_block_containing(a);
    return b != nullptr && has(b->starts, a) ? b : nullptr;
  }
  [[nodiscard]] std::vector<const ModelBlock*> blocks_containing(Address a) override {
    const ModelBlock* b = first_block_containing(a);
    if (b == nullptr) return {};
    return {b};
  }
  [[nodiscard]] const ModelBlock* first_block_containing(Address a) override {
    if (const ModelBlock* b = found_.first(a)) return b;
    return containing(a);
  }
  [[nodiscard]] std::unique_ptr<BlockIterator> blocks() override { return std::make_unique<Iterator>(*this, listing_.memory()); }
  [[nodiscard]] std::unique_ptr<BlockIterator> blocks_overlapping(const AddressSet& set) override { return std::make_unique<Iterator>(*this, set); }
  [[nodiscard]] std::string block_name(const ModelBlock& b) override {
    if (b.external) return symbol_name(b.first_start(), true).value_or(address_text(b.first_start()));
    return symbol_name(b.first_start()).value_or("SOURCE_SUB" + address_text(b.first_start()));
  }
  [[nodiscard]] std::string flow_type(const ModelBlock& b) override { return b.external ? "INVALID" : "FLOW"; }
  [[nodiscard]] std::vector<BlockReference> sources(const ModelBlock& b) override { return subroutine_sources(*this, b); }
  [[nodiscard]] std::vector<BlockReference> destinations(const ModelBlock& b) override {
    if (b.external) return {};
    return subroutine_destinations(*this, b);
  }
  /// The simple model the last subroutine was made with (a new one each time, so that only its
  /// blocks are kept), or one without externals before any was.
  [[nodiscard]] BlockModel& basic_block_model() override {
    if (bb_ == nullptr) bb_ = new_basic_model(false);
    return *bb_;
  }
  [[nodiscard]] bool allows_overlap() const override { return false; }
  [[nodiscard]] bool externals_included() const override { return include_externals_; }

 private:
  // MultEntSubIterator: from the first instruction left in the set, whose subroutine goes from it.
  class Iterator final : public BlockIterator {
   public:
    Iterator(MultEntSubModel& model, AddressSet set) : model_(model), set_(std::move(set)) {}
    [[nodiscard]] bool has_next() override {
      if (pending_) return true;
      if (set_.empty()) return false;
      Address addr = set_.first();
      listing::ListingModel& listing = model_.listing();
      if (addr.space->type == program::SpaceType::External) {
        next_ = model_.block_at(addr);
        set_.remove(addr, addr);
        return pending_ = true;
      }
      bool none = !listing.is_instruction(addr);
      if (none) set_.remove(addr, addr);
      while (none) {
        // As Ghidra has it: after the first time round, the instruction at the set's lowest
        // address isn't looked at, only the one after it.
        const std::optional<Address> after = listing.next_instruction(addr);
        if (!after) {
          set_.clear();
          return false;
        }
        const bool had = set_.contains(*after);
        set_.remove(addr, *after);
        if (had) set_.add(*after);
        addr = *after;
        none = !set_.contains(addr);
        if (none) {
          if (set_.empty()) return false;
          addr = set_.first();
        }
      }
      next_ = model_.first_block_containing(addr);
      // Ghidra would fail where there's none; here the address goes.
      if (next_ != nullptr) {
        set_.remove(next_->body);
      } else {
        set_.remove(addr, addr);
      }
      return pending_ = true;
    }
    [[nodiscard]] const ModelBlock* next() override {
      if (!has_next()) return nullptr;
      pending_ = false;
      return next_;
    }

   private:
    MultEntSubModel& model_;
    AddressSet set_;
    const ModelBlock* next_ = nullptr;
    bool pending_ = false;
  };

  SimpleModel* new_basic_model(bool include_externals) {
    basic_models_.push_back(std::make_unique<SimpleModel>(listing_, false, include_externals));
    return basic_models_.back().get();
  }

  /// getAddressSetContaining: the subroutine holding `addr`, found and kept.
  const ModelBlock* containing(Address addr) {
    if (addr.space->type == program::SpaceType::External) {
      if (!include_externals_) return nullptr;
      AddressSet body;
      body.add(addr);
      const ModelBlock* block = make({addr}, std::move(body), true);
      found_.add(block, addr, addr);
      return block;
    }
    AddressSet set;
    SimpleModel* bb = bb_ = new_basic_model(include_externals_);
    std::vector<Address> entries;
    std::deque<Address> todo{addr};
    std::deque<const ModelBlock*> sources;
    while (!todo.empty() || !sources.empty()) {
      // It's easiest to follow flow forwards; what flows in is looked at once that's done.
      if (todo.empty()) {
        while (todo.empty() && !sources.empty()) {
          const ModelBlock* b = sources.front();
          sources.pop_front();
          bool source = true, entry = false;
          for (const BlockReference& ref : b->model->sources(*b)) {
            source = false;
            const program::FlowTypeInfo info = program::flow_type_info(ref.type);
            if (info.jump || ref.type == "FALL_THROUGH") {
              todo.push_back(source_address(ref));
            } else if (info.call) {
              entry = true;
            }
          }
          if (source || entry) entries.push_back(b->min());
        }
        continue;
      }
      const Address a = todo.front();
      todo.pop_front();
      if (set.contains(a)) continue;
      const ModelBlock* b = bb->first_block_containing(a);
      if (b == nullptr || !listing_.is_instruction(b->min())) continue;
      set.add(b->body);
      for (const BlockReference& ref : b->model->destinations(*b)) {
        const Address to = destination_address(ref);
        if (!to.space->is_memory()) continue;
        if (program::flow_type_info(ref.type).jump) {
          todo.push_back(to);
        } else if (ref.type == "FALL_THROUGH") {
          todo.push_front(to);
        }
      }
      sources.push_back(b);
    }
    if (set.empty()) return nullptr;
    if (entries.empty()) entries.push_back(set.first());  // "Failed to find entry point"
    const ModelBlock* block = make(std::move(entries), set);
    found_.add(block, set);
    return block;
  }

  bool include_externals_ = false;
  Cache found_;
  std::vector<std::unique_ptr<SimpleModel>> basic_models_;  ///< each kept, as a block may still be asked of its own
  SimpleModel* bb_ = nullptr;
};

// OverlapCodeSubModel, and IsolatedEntrySubModel: from each way into a Multiple Entry subroutine,
// what it flows to by jumps and falls (up to the other ways in, for Isolated Entry).
class OverlapCodeSubModel final : public BlockModel {
 public:
  OverlapCodeSubModel(listing::ListingModel& listing, bool include_externals, bool isolated)
      : BlockModel(listing), m_(listing, include_externals), isolated_(isolated) {}

  [[nodiscard]] std::string_view name() const override { return isolated_ ? kIsolatedEntryModel : kOverlappedCodeModel; }
  [[nodiscard]] const ModelBlock* block_at(Address a) override {
    if (const ModelBlock* b = cached_at(found_, a)) return b;
    const ModelBlock* whole = m_.block_at(a);
    if (whole == nullptr) return nullptr;
    if (whole->starts.size() == 1) return create_sub(whole->body, a);
    return subroutine(a);
  }
  [[nodiscard]] std::vector<const ModelBlock*> blocks_containing(Address a) override {
    // What's kept here, if anything is, however many more there might be.
    if (const auto& kept = found_.at(a); !kept.empty()) return kept;
    const ModelBlock* whole = m_.first_block_containing(a);
    if (whole == nullptr) return {};
    std::vector<const ModelBlock*> out;
    if (whole->starts.size() == 1) {
      if (const ModelBlock* b = create_sub(whole->body, whole->starts.front())) out.push_back(b);
      return out;
    }
    const std::vector<Address> starts = whole->starts;
    for (const Address& start : starts) {
      const ModelBlock* b = subroutine(start);
      if (b != nullptr && b->contains(a)) out.push_back(b);
    }
    return out;
  }
  [[nodiscard]] const ModelBlock* first_block_containing(Address a) override {
    if (const ModelBlock* b = cached_first(found_, a)) return b;
    const ModelBlock* whole = m_.first_block_containing(a);
    if (whole == nullptr) return nullptr;
    if (whole->starts.size() == 1) return create_sub(whole->body, whole->starts.front());
    const std::vector<Address> starts = whole->starts;
    for (const Address& start : starts) {
      const ModelBlock* b = subroutine(start);
      if (b != nullptr && b->contains(a)) return b;
    }
    return nullptr;
  }
  [[nodiscard]] std::unique_ptr<BlockIterator> blocks() override { return std::make_unique<Iterator>(*this, m_.blocks(), std::nullopt); }
  [[nodiscard]] std::unique_ptr<BlockIterator> blocks_overlapping(const AddressSet& set) override {
    return std::make_unique<Iterator>(*this, m_.blocks_overlapping(set), set);
  }
  [[nodiscard]] std::string block_name(const ModelBlock& b) override {
    return symbol_name(b.first_start()).value_or("SOURCE_SUB" + address_text(b.first_start()));
  }
  [[nodiscard]] std::string flow_type(const ModelBlock&) override { return "FLOW"; }
  [[nodiscard]] std::vector<BlockReference> sources(const ModelBlock& b) override { return subroutine_sources(*this, b); }
  [[nodiscard]] std::vector<BlockReference> destinations(const ModelBlock& b) override { return subroutine_destinations(*this, b); }
  [[nodiscard]] BlockModel& basic_block_model() override { return m_.basic_block_model(); }
  [[nodiscard]] bool allows_overlap() const override { return true; }
  [[nodiscard]] bool externals_included() const override { return m_.externals_included(); }

 private:
  // SingleEntSubIterator: each Multiple Entry subroutine's, one for each way in. As Ghidra's, it
  // stops at the first whose subroutines are all left out.
  class Iterator final : public BlockIterator {
   public:
    Iterator(OverlapCodeSubModel& model, std::unique_ptr<BlockIterator> whole, std::optional<AddressSet> set)
        : model_(model), whole_(std::move(whole)), set_(std::move(set)) {}
    [[nodiscard]] bool has_next() override {
      if (next_ != nullptr) return true;
      if (!list_.empty()) {
        next_ = list_.front();
        list_.pop_front();
        return true;
      }
      if (whole_->has_next()) {
        const ModelBlock* whole = whole_->next();
        if (whole == nullptr) return false;
        const std::vector<Address> starts = whole->starts;
        for (const Address& start : starts) {
          const ModelBlock* sub = model_.block_at(start);
          if (sub == nullptr) continue;
          if (set_ && !intersects(sub->body, *set_)) continue;
          list_.push_back(sub);
        }
        if (!list_.empty()) {
          next_ = list_.front();
          list_.pop_front();
          return true;
        }
      }
      return false;
    }
    [[nodiscard]] const ModelBlock* next() override {
      if (next_ == nullptr) (void)has_next();
      const ModelBlock* out = next_;
      next_ = nullptr;
      return out;
    }

   private:
    OverlapCodeSubModel& model_;
    std::unique_ptr<BlockIterator> whole_;
    std::optional<AddressSet> set_;
    std::deque<const ModelBlock*> list_;
    const ModelBlock* next_ = nullptr;
  };

  /// getSubroutine: from `start`, by jumps and falls; for Isolated Entry, not into another of the
  /// Multiple Entry subroutine's ways in.
  const ModelBlock* subroutine(Address start) {
    std::vector<Address> others;
    if (isolated_) {
      const ModelBlock* whole = m_.block_at(start);
      if (whole == nullptr) return nullptr;
      for (const Address& s : whole->starts) {
        if (s != start) others.push_back(s);
      }
    }
    AddressSet set;
    std::vector<Address> todo{start};
    BlockModel& bb = m_.basic_block_model();
    while (!todo.empty()) {
      const Address a = todo.back();
      todo.pop_back();
      if (set.contains(a) || has(others, a)) continue;
      const ModelBlock* b = bb.first_block_containing(a);
      if (b == nullptr || !listing_.is_instruction(a)) continue;
      set.add(b->body);
      for (const BlockReference& ref : b->model->destinations(*b)) {
        if (program::flow_type_info(ref.type).jump || ref.type == "FALL_THROUGH") todo.push_back(destination_address(ref));
      }
    }
    return create_sub(set, start);
  }

  const ModelBlock* create_sub(const AddressSet& set, Address entry) {
    if (set.empty()) return nullptr;
    const ModelBlock* block = make({entry}, set);
    found_.add(block, set);
    return block;
  }

  MultEntSubModel m_;
  bool isolated_ = false;
  Cache found_;
};

// PartitionCodeSubModel: a Multiple Entry subroutine split where what's reached from one way in
// meets what's reached from another, the meeting place a way in of its own.
class PartitionCodeSubModel final : public BlockModel {
 public:
  PartitionCodeSubModel(listing::ListingModel& listing, bool include_externals) : BlockModel(listing), m_(listing, include_externals) {}

  [[nodiscard]] std::string_view name() const override { return kPartitionedCodeModel; }
  [[nodiscard]] const ModelBlock* block_at(Address a) override {
    if (const ModelBlock* b = cached_at(found_, a)) return b;
    const ModelBlock* b = first_block_containing(a);
    return b != nullptr && b->first_start() == a ? b : nullptr;
  }
  [[nodiscard]] std::vector<const ModelBlock*> blocks_containing(Address a) override {
    if (const ModelBlock* b = cached_first(found_, a)) return {b};
    const ModelBlock* whole = m_.first_block_containing(a);
    if (whole == nullptr) return {};
    if (whole->starts.size() == 1) {
      const ModelBlock* b = create_sub(whole->body, whole->starts.front());
      if (b == nullptr) return {};
      return {b};
    }
    for (const ModelBlock* sub : partition(*whole)) {
      if (sub != nullptr && sub->contains(a)) return {sub};
    }
    return {};
  }
  [[nodiscard]] const ModelBlock* first_block_containing(Address a) override {
    const std::vector<const ModelBlock*> found = blocks_containing(a);
    return found.empty() ? nullptr : found.front();
  }
  [[nodiscard]] std::unique_ptr<BlockIterator> blocks() override { return std::make_unique<Iterator>(*this, std::nullopt); }
  [[nodiscard]] std::unique_ptr<BlockIterator> blocks_overlapping(const AddressSet& set) override { return std::make_unique<Iterator>(*this, set); }
  [[nodiscard]] std::string block_name(const ModelBlock& b) override {
    const Address start = b.first_start();
    if (auto name = symbol_name(start)) return *name;
    // Fallen into from the instruction before: "SUB", whatever dynamic names would say.
    if (start.offset != 0) {
      if (const auto before = listing_.instruction_over(Address{start.space, start.offset - 1}); before && listing_.fall_through(*before) == start) {
        return "SUB" + address_text(start);
      }
    }
    return "SOURCE_SUB" + address_text(start);
  }
  [[nodiscard]] std::string flow_type(const ModelBlock& b) override {
    // A terminator, unless something but a call leaves it.
    for (const BlockReference& ref : subroutine_destinations(*this, b)) {
      if (!program::flow_type_info(ref.type).call) return "FLOW";
    }
    return "TERMINATOR";
  }
  [[nodiscard]] std::vector<BlockReference> sources(const ModelBlock& b) override { return subroutine_sources(*this, b); }
  [[nodiscard]] std::vector<BlockReference> destinations(const ModelBlock& b) override { return subroutine_destinations(*this, b); }
  [[nodiscard]] BlockModel& basic_block_model() override { return m_.basic_block_model(); }
  [[nodiscard]] bool allows_overlap() const override { return false; }
  [[nodiscard]] bool externals_included() const override { return m_.externals_included(); }

 private:
  // PartitionCodeSubIterator: the subroutine of each instruction (of the set's) not yet covered.
  class Iterator final : public BlockIterator {
   public:
    Iterator(PartitionCodeSubModel& model, std::optional<AddressSet> set) : model_(model), set_(std::move(set)) {
      if (set_) {
        ranges_ = set_->ranges();
      } else if (const AddressSet memory = model.listing().memory(); !memory.empty()) {
        ranges_ = {{memory.first(), memory.last()}};
      }
      whole_ = !set_;
    }
    [[nodiscard]] bool has_next() override {
      while (next_ == nullptr) {
        const std::optional<Address> at = next_instruction();
        if (!at) break;
        if (covered_.contains(*at)) continue;
        if (const ModelBlock* b = model_.first_block_containing(*at)) {
          covered_.add(b->body);
          next_ = b;
        }
      }
      return next_ != nullptr;
    }
    [[nodiscard]] const ModelBlock* next() override {
      if (next_ == nullptr) (void)has_next();
      const ModelBlock* out = next_;
      next_ = nullptr;
      return out;
    }

   private:
    /// Listing.getInstructions: from the program's lowest address on, or those starting in the set.
    std::optional<Address> next_instruction() {
      listing::ListingModel& listing = model_.listing();
      while (range_ < ranges_.size()) {
        const AddressSet::Range& r = ranges_[range_];
        std::optional<Address> a;
        if (!cursor_) {
          a = listing.is_instruction(r.first) ? std::optional(r.first) : listing.next_instruction(r.first);
        } else {
          a = listing.next_instruction(*cursor_);
        }
        if (a && (whole_ || (a->space == r.first.space && !(r.last < *a)))) {
          cursor_ = a;
          return a;
        }
        if (whole_) return std::nullopt;
        ++range_;
        cursor_.reset();
      }
      return std::nullopt;
    }

    PartitionCodeSubModel& model_;
    std::optional<AddressSet> set_;
    std::vector<AddressSet::Range> ranges_;
    std::size_t range_ = 0;
    std::optional<Address> cursor_;
    bool whole_ = false;
    AddressSet covered_;
    const ModelBlock* next_ = nullptr;
  };

  /// getModelPSubs: createBlockGraph, partitionGraph and fromGraphToSubs.
  std::vector<const ModelBlock*> partition(const ModelBlock& whole) {
    const std::vector<Address> entries = whole.starts;
    BlockModel& bb = m_.basic_block_model();
    std::vector<const ModelBlock*> vertices;
    std::map<std::vector<Address>, int> index;  // a vertex for each block (getVerticesHavingReferent)
    std::vector<int> tags;
    std::vector<std::pair<int, int>> edges;
    const auto vertex = [&](const ModelBlock* b) {
      auto [it, added] = index.try_emplace(b->starts, static_cast<int>(vertices.size()));
      if (added) {
        vertices.push_back(b);
        tags.push_back(-1);
      }
      return it->second;
    };
    auto it = bb.blocks_overlapping(whole.body);
    while (it->has_next()) {
      const ModelBlock* b = it->next();
      if (b == nullptr) continue;
      const int from = vertex(b);
      for (std::size_t i = 0; i < b->starts.size(); ++i) {
        if (has(entries, b->starts[i])) {
          tags[from] = static_cast<int>(i);
          break;
        }
      }
      for (const BlockReference& ref : b->model->destinations(*b)) {
        const program::FlowTypeInfo info = program::flow_type_info(ref.type);
        if (info.call || info.terminal) continue;
        const ModelBlock* target = bb.first_block_containing(destination_address(ref));
        if (target == nullptr) continue;
        // Not into a way in.
        if (std::ranges::any_of(target->starts, [&](const Address& s) { return has(entries, s); })) continue;
        edges.emplace_back(from, vertex(target));
      }
    }
    std::vector<bool> tagged(tags.size());
    for (std::size_t v = 0; v < tags.size(); ++v) tagged[v] = tags[v] >= 0;
    std::vector<const ModelBlock*> subs;
    for (const Partition& part : partition_graph(static_cast<int>(vertices.size()), edges, tagged)) {
      AddressSet set;
      for (int v : part.vertices) set.add(vertices[v]->body);
      Address entry = set.first();  // "fabricating entry point"
      if (part.entry >= 0) entry = vertices[part.entry]->starts[tags[part.entry] >= 0 ? tags[part.entry] : 0];
      subs.push_back(create_sub(set, entry));
    }
    return subs;
  }

  const ModelBlock* create_sub(const AddressSet& set, Address entry) {
    if (const ModelBlock* kept = cached_at(found_, entry)) return kept;
    const ModelBlock* block = make({entry}, set);
    found_.add(block, set);
    return block;
  }

  MultEntSubModel m_;
  Cache found_;
};

// SubroutineSourceReferenceIterator: the calls into the subroutine's blocks, and the jumps and
// falls into them from outside it that come from another of the model's subroutines.
std::vector<BlockReference> subroutine_sources(BlockModel& model, const ModelBlock& block) {
  std::vector<BlockReference> out;
  if (block.body.empty()) return out;
  const auto queue = [&](Address to, Address from, const std::string& type) {
    if (model.allows_overlap()) {
      const std::vector<const ModelBlock*> found = model.blocks_containing(from);
      for (const ModelBlock* b : found) out.push_back({b, &block, type, from, to});
      if (!found.empty()) return;
    }
    out.push_back({nullptr, &block, type, from, to});
  };
  BlockModel& bb = model.basic_block_model();
  auto it = bb.blocks_overlapping(block.body);
  while (it->has_next()) {
    const ModelBlock* b = it->next();
    if (b == nullptr) continue;
    for (const BlockReference& ref : b->model->sources(*b)) {
      const program::FlowTypeInfo info = program::flow_type_info(ref.type);
      if (info.call) {
        queue(ref.reference, ref.referent, ref.type);
      } else if (info.jump || ref.type == "FALL_THROUGH") {
        if (!block.contains(ref.referent) && model.first_block_containing(ref.referent) != nullptr) queue(ref.reference, ref.referent, ref.type);
      }
    }
  }
  return out;
}

// SubroutineDestReferenceIterator: the calls out of the subroutine's blocks, the jumps and falls
// out of it, and (with externals) whatever goes to an external address.
std::vector<BlockReference> subroutine_destinations(BlockModel& model, const ModelBlock& block) {
  std::vector<BlockReference> out;
  if (block.body.empty()) return out;
  const bool externals = model.externals_included();
  BlockModel& bb = model.basic_block_model();
  auto it = bb.blocks_overlapping(block.body);
  while (it->has_next()) {
    const ModelBlock* b = it->next();
    if (b == nullptr) continue;
    for (const BlockReference& ref : b->model->destinations(*b)) {
      const Address to = ref.reference;
      const program::FlowTypeInfo info = program::flow_type_info(ref.type);
      bool add = false;
      if (to.space->type == program::SpaceType::External) {
        add = externals;
      } else if (info.call) {
        add = true;
      } else if (info.jump || ref.type == "FALL_THROUGH") {
        add = !block.contains(to);
      }
      if (add) out.push_back({&block, nullptr, ref.type, ref.referent, to});
    }
  }
  return out;
}

const ModelBlock* resolve(const ModelBlock* known, const ModelBlock* have, Address a) {
  if (known != nullptr) return known;
  if (have == nullptr) return nullptr;
  BlockModel* model = have->model;
  if (const ModelBlock* b = model->first_block_containing(a)) return b;
  return model->made_up(a);
}

bool has_references(listing::ListingModel& listing, const ModelBlock& block) {
  const auto& to = listing.references().to();
  return std::ranges::any_of(block.starts, [&](const Address& s) {
    // isMemoryReference: what's referred to is in memory. An entry point's counts.
    const auto refs = to.find(s);
    return s.space->is_memory() && refs != to.end() && !refs->second.empty();
  });
}

}  // namespace

const ModelBlock* source_block(const BlockReference& ref) { return resolve(ref.source, ref.destination, ref.referent); }

const ModelBlock* destination_block(const BlockReference& ref) { return resolve(ref.destination, ref.source, ref.reference); }

Address source_address(const BlockReference& ref) {
  const ModelBlock* b = source_block(ref);
  return b != nullptr ? b->first_start() : ref.referent;
}

Address destination_address(const BlockReference& ref) {
  const ModelBlock* b = destination_block(ref);
  return b != nullptr ? b->first_start() : ref.reference;
}

const ModelBlock* BlockModel::make(std::vector<Address> starts, AddressSet body, bool external, const CodeBlock* simple) {
  std::ranges::sort(starts);
  return &blocks_.emplace_back(ModelBlock{this, std::move(starts), std::move(body), external, simple});
}

std::optional<std::string> BlockModel::symbol_name(Address a, bool full) const {
  if (const program::Symbol* s = listing_.primary_symbol(a)) return full ? listing_.symbols().path(*s) : listing_.symbols().name(*s);
  if (listing_.has_dynamic_symbol(a)) return listing_.dynamic_name(a);
  return std::nullopt;
}

const std::vector<std::string_view>& block_model_names() {
  static const std::vector<std::string_view> names{kSimpleBlockModel,    kBasicBlockModel,     kMultipleEntryModel,
                                                   kOverlappedCodeModel, kIsolatedEntryModel, kPartitionedCodeModel};
  return names;
}

std::vector<std::string_view> subroutine_model_names() { return {kMultipleEntryModel, kIsolatedEntryModel, kOverlappedCodeModel, kPartitionedCodeModel}; }

std::vector<std::string_view> service_block_model_names() { return {kSimpleBlockModel}; }

bool is_subroutine_model(std::string_view name) {
  const std::vector<std::string_view> names = subroutine_model_names();
  return std::ranges::find(names, name) != names.end();
}

std::unique_ptr<BlockModel> make_block_model(listing::ListingModel& listing, std::string_view name, bool include_externals) {
  if (name == kSimpleBlockModel) return std::make_unique<SimpleModel>(listing, false, include_externals);
  if (name == kBasicBlockModel) return std::make_unique<SimpleModel>(listing, true, include_externals);
  if (name == kMultipleEntryModel) return std::make_unique<MultEntSubModel>(listing, include_externals);
  if (name == kOverlappedCodeModel) return std::make_unique<OverlapCodeSubModel>(listing, include_externals, false);
  if (name == kIsolatedEntryModel) return std::make_unique<OverlapCodeSubModel>(listing, include_externals, true);
  if (name == kPartitionedCodeModel) return std::make_unique<PartitionCodeSubModel>(listing, include_externals);
  return nullptr;
}

AddressSet select_subroutines(BlockModel& model, const AddressSet& start) {
  AddressSet out;
  if (start.empty()) return out;
  auto it = model.blocks_overlapping(start);
  while (it->has_next()) {
    // Ghidra fails on an external address with a model that leaves them out; here it's passed.
    if (const ModelBlock* b = it->next()) out.add(b->body);
  }
  return out;
}

AddressSet select_dead_subroutines(BlockModel& model, const AddressSet& start) {
  AddressSet out;
  if (start.empty()) return out;
  auto it = model.blocks_overlapping(start);
  while (it->has_next()) {
    const ModelBlock* b = it->next();
    if (b != nullptr && !has_references(model.listing(), *b)) out.add(b->body);
  }
  return out;
}

std::vector<int> scoped_flow_vertices(int n, const std::vector<std::pair<int, int>>& edges, int from, int entry, bool forward, std::optional<std::string>* fails) {
  // Successors and predecessors the way the flow is followed: backwards for Reverse.
  std::vector<std::vector<int>> succ(n + 1), pred(n + 1);
  std::vector<bool> has_in(n), has_out(n);
  for (const auto& [a, b] : edges) {
    has_out[a] = true;
    has_in[b] = true;
    if (forward) {
      succ[a].push_back(b);
      pred[b].push_back(a);
    } else {
      succ[b].push_back(a);
      pred[a].push_back(b);
    }
  }
  std::vector<int> roots, ends;
  for (int v = 0; v < n; ++v) {
    if (forward ? !has_in[v] : !has_out[v]) roots.push_back(v);
    if (forward ? !has_out[v] : !has_in[v]) ends.push_back(v);
  }
  const auto reach = [&](const std::vector<int>& from_roots) {
    std::vector<bool> seen(n);
    std::vector<int> todo = from_roots;
    for (int r : from_roots) seen[r] = true;
    while (!todo.empty()) {
      const int v = todo.back();
      todo.pop_back();
      for (int w : succ[v]) {
        if (!seen[w]) {
          seen[w] = true;
          todo.push_back(w);
        }
      }
    }
    return seen;
  };
  // Where Ghidra throws: unifySources finds no source (for Reverse, its sources are the sinks),
  // unifySinks no sink, or computeDominance meets a vertex its walk from the root missed (and
  // then the root itself isn't last in post order, so it's looked at, and has no predecessor).
  std::optional<std::string> failed;
  if (roots.empty()) {
    failed = forward ? "no source" : "no sink";
  } else if (ends.empty()) {
    failed = forward ? "no sink" : "no source";
  } else if (const std::vector<bool> seen = reach(roots); std::ranges::find(seen, false) != seen.end()) {
    failed = "unreachable";
  }
  if (fails != nullptr) *fails = failed;
  // The sensible thing there: a function's entry is where it starts, flowed to or not.
  if (failed && forward && entry >= 0 && !reach(roots)[entry]) roots.push_back(entry);

  // Cooper, Harvey and Kennedy's dominators, as ChkDominanceAlgorithm, from a root before the
  // roots (vertex n).
  const int root = n;
  succ[root] = roots;
  for (int r : roots) pred[r].push_back(root);
  std::vector<int> post(n + 1, -1), order;
  {
    std::vector<std::pair<int, std::size_t>> stack{{root, 0}};
    std::vector<bool> seen(n + 1);
    seen[root] = true;
    while (!stack.empty()) {
      auto& [v, i] = stack.back();
      if (i < succ[v].size()) {
        const int w = succ[v][i++];
        if (!seen[w]) {
          seen[w] = true;
          stack.emplace_back(w, 0);
        }
        continue;
      }
      post[v] = static_cast<int>(order.size());
      order.push_back(v);
      stack.pop_back();
    }
  }
  std::vector<int> idom(n + 1, -1);
  idom[root] = root;
  const auto intersect = [&](int a, int b) {
    while (a != b) {
      while (post[a] < post[b]) a = idom[a];
      while (post[b] < post[a]) b = idom[b];
    }
    return a;
  };
  for (bool changed = true; changed;) {
    changed = false;
    for (auto v = order.rbegin(); v != order.rend(); ++v) {
      if (*v == root) continue;
      int found = -1;
      for (int p : pred[*v]) {
        if (post[p] < 0 || idom[p] < 0) continue;
        found = found < 0 ? p : intersect(p, found);
      }
      if (found >= 0 && idom[*v] != found) {
        idom[*v] = found;
        changed = true;
      }
    }
  }
  std::vector<int> out;
  for (int v = 0; v < n; ++v) {
    if (v == from) {
      out.push_back(v);
      continue;
    }
    if (post[v] < 0 || post[from] < 0) continue;
    for (int d = v; d != root; d = idom[d]) {
      if (d == from) {
        out.push_back(v);
        break;
      }
    }
  }
  return out;
}

std::vector<Partition> partition_graph(int n, const std::vector<std::pair<int, int>>& edges, std::vector<bool> tagged) {
  std::vector<std::vector<int>> out_edges(n), in_edges(n);
  for (std::size_t e = 0; e < edges.size(); ++e) {
    out_edges[edges[e].first].push_back(static_cast<int>(e));
    in_edges[edges[e].second].push_back(static_cast<int>(e));
  }
  std::vector<bool> alive(edges.size(), true);
  std::vector<int> entries;
  for (int v = 0; v < n; ++v) {
    if (in_edges[v].empty()) entries.push_back(v);
  }
  // Each pass labels what each entry reaches; what another's already labeled becomes an entry,
  // nothing flowing to it any more, until a pass finds none.
  for (bool growing = true; growing;) {
    growing = false;
    std::vector<int> label(n, 0);
    const std::size_t count = entries.size();
    for (std::size_t i = 0; i < count; ++i) {
      const int mark = static_cast<int>(i) + 1;
      std::vector<int> todo{entries[i]};
      while (!todo.empty()) {
        const int v = todo.back();
        todo.pop_back();
        label[v] = mark;
        std::set<int> children;
        for (int e : out_edges[v]) {
          if (alive[e]) children.insert(edges[e].second);
        }
        for (int c : children) {
          if (label[c] == mark) continue;
          if (label[c] == 0) {
            todo.push_back(c);
            continue;
          }
          for (int e : in_edges[c]) alive[e] = false;
          entries.push_back(c);
          tagged[c] = true;
          growing = true;
        }
      }
    }
  }
  // The weakly connected parts, by their lowest vertex.
  std::vector<int> part(n, -1);
  std::vector<Partition> parts;
  for (int v = 0; v < n; ++v) {
    if (part[v] >= 0) continue;
    const int p = static_cast<int>(parts.size());
    parts.emplace_back();
    std::vector<int> todo{v};
    part[v] = p;
    while (!todo.empty()) {
      const int u = todo.back();
      todo.pop_back();
      parts[p].vertices.push_back(u);
      const auto visit = [&](int w) {
        if (part[w] < 0) {
          part[w] = p;
          todo.push_back(w);
        }
      };
      for (int e : out_edges[u]) {
        if (alive[e]) visit(edges[e].second);
      }
      for (int e : in_edges[u]) {
        if (alive[e]) visit(edges[e].first);
      }
    }
    std::ranges::sort(parts[p].vertices);
    for (int u : parts[p].vertices) {
      if (tagged[u]) parts[p].entry = u;
    }
  }
  return parts;
}

std::optional<ScopedFlow> select_scoped_flow(listing::ListingModel& listing, Address location, bool forward) {
  const program::Function* f = listing.function_containing(location);
  if (f == nullptr || !listing.is_instruction(location)) return std::nullopt;
  // createGraph: the basic blocks over the body, and an edge for each destination that's one.
  SimpleBlockModel blocks(listing, true);
  AddressSet body;
  for (const auto& [first, last] : f->body) body.add(first, last);
  std::vector<const CodeBlock*> vertices;
  std::map<std::vector<Address>, int> index;
  SimpleBlockIterator it(blocks, body);
  while (const CodeBlock* b = it.next()) {
    if (index.try_emplace(b->starts, static_cast<int>(vertices.size())).second) vertices.push_back(b);
  }
  std::vector<std::pair<int, int>> edges;
  int from = -1, entry = -1;
  for (int v = 0; v < static_cast<int>(vertices.size()); ++v) {
    for (const BlockFlow& flow : blocks.destinations(*vertices[v])) {
      const auto to = index.find(blocks.destination_of(flow)->starts);
      if (to != index.end()) edges.emplace_back(v, to->second);
    }
    const CodeBlock& b = *vertices[v];
    if (from < 0 && b.first.space == location.space && b.first <= location && location <= b.last) from = v;
    if (entry < 0 && b.first.space == f->entry.space && b.first <= f->entry && f->entry <= b.last) entry = v;
  }
  ScopedFlow out;
  if (from < 0) {
    out.ghidra_fails = "no block";  // getVertex's AssertException
    return out;
  }
  for (int v : scoped_flow_vertices(static_cast<int>(vertices.size()), edges, from, entry, forward, &out.ghidra_fails)) {
    out.set.add(vertices[v]->first, vertices[v]->last);
  }
  return out;
}

}  // namespace geryon::analysis
