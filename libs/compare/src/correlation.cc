#include "geryon/compare/correlation.hh"

#include <cstdint>
#include <deque>
#include <list>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>

#include "geryon/analysis/block_models.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "crc.hh"

namespace geryon::compare {

namespace {

using program::Address;

using detail::crc_byte;

constexpr std::int32_t kSeed = 22222;
constexpr std::int32_t kAlternateSeed = 11111;
constexpr std::int32_t kEntryBlockHash = static_cast<std::int32_t>(0x9a8b7c6du);
constexpr std::int32_t kExitBlockHash = 0x6a7b8c9d;

struct Hash {
  std::int32_t value = 0;
  int size = 0;  ///< instructions in the n-gram
  friend bool operator==(const Hash&, const Hash&) = default;
  /// Hash.compareTo: the value, then the size.
  friend bool operator<(const Hash& a, const Hash& b) { return a.value != b.value ? a.value < b.value : a.size < b.size; }
};
struct HashOf {
  std::size_t operator()(const Hash& h) const { return std::hash<std::int64_t>{}((static_cast<std::int64_t>(h.value) << 8) ^ h.size); }
};

/// An instruction as the hashes read it.
struct Instr {
  Address address;
  std::string mnemonic;             ///< getMnemonicString
  std::vector<std::uint8_t> bytes;  ///< getParsedBytes
};

/// HashCalculator: MnemonicHashCalculator, or AllBytesHashCalculator.
enum class Calc { Mnemonic, Bytes };

std::int32_t calc_hash(Calc calc, std::int32_t start, const Instr& in) {
  if (calc == Calc::Mnemonic) {
    for (const char c : in.mnemonic) start = crc_byte(start, static_cast<unsigned char>(c));
  } else {
    for (const std::uint8_t b : in.bytes) start = crc_byte(start, static_cast<std::int8_t>(b));
  }
  return start;
}

struct Block;
struct HashEntry;

/// InstructHash.
struct InstructHash {
  bool matched = false;
  int index = 0;
  Block* block = nullptr;
  const Instr* instruction = nullptr;
  std::vector<std::optional<Hash>> ngrams;
  std::unordered_map<Hash, HashEntry*, HashOf> entries;  ///< hashEntries
};

/// Block: a basic block of the function and its instructions.
struct Block {
  bool matched = false, visited = false;
  const analysis::ModelBlock* orig = nullptr;
  std::int32_t match_hash = 0;
  std::vector<InstructHash> insts;

  void set_matched(int index) {
    matched = true;
    std::uint32_t m = static_cast<std::uint32_t>(index) * 7919u;
    m += 511;
    m *= 4691;
    match_hash = static_cast<std::int32_t>(m);
  }
  [[nodiscard]] bool all_unknown(int start, int length) const {
    for (int i = 0; i < length; ++i) {
      if (insts[static_cast<std::size_t>(start + i)].matched) return false;
    }
    return true;
  }
  [[nodiscard]] std::int32_t hash_gram(int size, const InstructHash& from, Calc calc) const {
    std::int32_t h = kSeed;
    for (int i = 0; i < size; ++i) h = calc_hash(calc, h, *insts[static_cast<std::size_t>(from.index + i)].instruction);
    return h;
  }
  void clear_sort() {
    for (InstructHash& i : insts) i.entries.clear();
  }
  void calc_hashes(int min_length, int max_length, bool whole_block, bool match_only, Calc calc) {
    const int n = static_cast<int>(insts.size());
    if (whole_block && n < min_length) {
      min_length = n;  // exactly one whole-block n-gram
      max_length = n;
    } else if (match_only && match_hash == 0 && n > 8) {
      for (InstructHash& i : insts) {
        if (!i.matched) i.ngrams.assign(0, std::nullopt);  // no matching with tiny pieces
      }
      return;
    }
    for (int i = 0; i < n; ++i) {
      InstructHash& at = insts[static_cast<std::size_t>(i)];
      if (at.matched) continue;
      if (i + min_length > n) {
        at.ngrams.assign(0, std::nullopt);
        continue;
      }
      const int max_index = std::min(i + max_length, n);
      const int count = max_index - i - min_length + 1;
      at.ngrams.assign(static_cast<std::size_t>(count), std::nullopt);
      std::int32_t accum = (i == 0 && n > 8) ? kSeed : kAlternateSeed;  // a big block's first instruction is marked
      for (int j = 0; j < min_length - 1; ++j) {
        if (accum != 0) {
          const InstructHash& w = insts[static_cast<std::size_t>(i + j)];
          if (w.matched) {
            accum = 0;
            break;
          }
          accum = calc_hash(calc, accum, *w.instruction);
        }
      }
      for (int j = 0; j < count; ++j) {
        if (accum != 0) {
          const InstructHash& w = insts[static_cast<std::size_t>(i + j + min_length - 1)];
          accum = w.matched ? 0 : calc_hash(calc, accum, *w.instruction);
        }
        if (accum != 0) at.ngrams[static_cast<std::size_t>(j)] = Hash{accum ^ match_hash, min_length + j};
      }
    }
  }
};

/// HashEntry: the n-grams sharing a hash, by their first instruction.
struct HashEntry {
  Hash hash;
  std::list<InstructHash*> list;

  [[nodiscard]] bool has_duplicate_blocks() const {
    bool res = false;
    for (InstructHash* i : list) {
      if (i->block->visited) {
        res = true;
        break;
      }
      i->block->visited = true;
    }
    for (InstructHash* i : list) i->block->visited = false;
    return res;
  }
  void remove(InstructHash* i) {
    if (const auto it = std::ranges::find(list, i); it != list.end()) list.erase(it);
  }
};

/// HashOrderComparator: the fewest n-grams first, then the longest, then by value.
struct MatchOrder {
  bool operator()(const HashEntry* a, const HashEntry* b) const {
    const std::size_t x = a->list.size(), y = b->list.size();
    if (x != y) return x < y;
    if (a->hash.size != b->hash.size) return a->hash.size > b->hash.size;
    return a->hash.value < b->hash.value;
  }
};

/// HashStore: one function's blocks and the n-grams not yet matched.
class HashStore {
 public:
  struct NgramMatch {
    Block* block = nullptr;
    int start = 0, end = 0;
  };

  Result<void> init(listing::ListingModel& listing, const program::Function& f) {
    model_ = analysis::make_block_model(listing, analysis::kBasicBlockModel);
    if (model_ == nullptr) return fail(Errc::Internal, "no Basic Block model");
    program::AddressSet body;
    for (const auto& [first, last] : f.body) body.add(first, last);
    program::InstructionReader& reader = listing.instruction_reader();
    const program::Program& p = listing.program();
    std::unique_ptr<analysis::BlockIterator> it = model_->blocks_overlapping(body);
    while (it->has_next()) {
      const analysis::ModelBlock* mb = it->next();
      if (mb == nullptr) continue;
      Block& block = blocks_[mb->first_start()];
      block.orig = mb;
      for (const program::AddressSet::Range& r : mb->body.ranges()) {
        for (Address cur = r.first; cur <= r.last;) {
          const program::InstructionReader::Stored* s = reader.find(cur);
          if (s == nullptr) {
            if (cur.offset == r.last.offset) break;
            cur.offset += 1;
            continue;
          }
          auto in = reader.view(*s);
          if (!in) return std::unexpected(in.error());
          Instr& made = instrs_.emplace_back();
          made.address = cur;
          made.mnemonic = (*in)->mnemonic;
          made.bytes.resize(static_cast<std::size_t>(std::max((*in)->proto_length, 0)));
          if (!made.bytes.empty()) (void)p.read(cur, std::as_writable_bytes(std::span(made.bytes)));
          InstructHash& ih = block.insts.emplace_back();
          ih.index = static_cast<int>(block.insts.size()) - 1;
          ih.instruction = &made;
          ++total_;
          const std::uint64_t next = cur.offset + static_cast<std::uint64_t>(std::max((*in)->length, 1));
          if (next <= cur.offset || next > r.last.offset) break;
          cur.offset = next;
        }
      }
      for (InstructHash& ih : block.insts) ih.block = &block;
    }
    return {};
  }

  [[nodiscard]] int total() const { return total_; }
  [[nodiscard]] int matched() const { return matched_instructions_; }
  [[nodiscard]] bool empty() const { return match_sort_.empty(); }
  [[nodiscard]] HashEntry* first() const { return *match_sort_.begin(); }
  [[nodiscard]] HashEntry* entry(const Hash& h) const {
    const auto it = hash_sort_.find(h);
    return it == hash_sort_.end() ? nullptr : it->second;
  }
  [[nodiscard]] Block* block(Address a) {
    const auto it = blocks_.find(a);
    return it == blocks_.end() ? nullptr : &it->second;
  }
  [[nodiscard]] analysis::BlockModel& model() { return *model_; }
  /// getUnmatchedInstructions: the blocks by start, each block's in order.
  void unmatched(std::vector<Address>& out) const {
    for (const auto& [a, b] : blocks_) {
      for (const InstructHash& ih : b.insts) {
        if (!ih.matched) out.push_back(ih.instruction->address);
      }
    }
  }

  void calc_hashes(int min_length, int max_length, bool whole_block, bool match_only, Calc calc) {
    for (auto& [a, b] : blocks_) b.calc_hashes(min_length, max_length, whole_block, match_only, calc);
  }
  void insert_hashes() {
    for (auto& [a, b] : blocks_) {
      for (InstructHash& ih : b.insts) {
        if (ih.matched) continue;
        for (const std::optional<Hash>& h : ih.ngrams) {
          if (!h) break;
          insert(*h, &ih);
        }
      }
    }
  }
  void clear_sort() {
    hash_sort_.clear();
    match_sort_.clear();
    arena_.clear();
    for (auto& [a, b] : blocks_) b.clear_sort();
  }
  void remove_hash(HashEntry* e) {
    match_sort_.erase(e);
    hash_sort_.erase(e->hash);
    for (InstructHash* i : e->list) i->entries.erase(e->hash);
  }
  /// matchHash: the n-gram's instructions matched, and if its block is newly matched, its other
  /// instructions' hashes mixed with the block's.
  void match(const NgramMatch& m, std::vector<const Instr*>& out) {
    Block& block = *m.block;
    for (int index = m.start; index <= m.end; ++index) {
      InstructHash& cur = block.insts[static_cast<std::size_t>(index)];
      out.push_back(cur.instruction);
      ++matched_instructions_;
      cur.matched = true;
      remove_instruction_ngrams(cur);
      cur.ngrams.clear();
    }
    if (block.matched) return;
    ++matched_blocks_;
    block.set_matched(matched_blocks_);
    for (InstructHash& cur : block.insts) {
      if (cur.matched) continue;
      for (std::optional<Hash>& slot : cur.ngrams) {
        if (!slot) continue;
        if (!cur.entries.contains(*slot)) continue;
        remove_ngram(cur, *slot);
        slot = Hash{slot->value ^ block.match_hash, slot->size};
        insert(*slot, &cur);
      }
    }
  }

 private:
  void insert(const Hash& h, InstructHash* ih) {
    HashEntry* e = entry(h);
    if (e == nullptr) {
      e = &arena_.emplace_back();
      e->hash = h;
      hash_sort_.emplace(h, e);
    } else {
      match_sort_.erase(e);
    }
    e->list.push_back(ih);
    ih->entries[h] = e;
    match_sort_.insert(e);
  }
  void remove_ngram(InstructHash& ih, const Hash& h) {
    const auto it = ih.entries.find(h);
    HashEntry* e = it->second;
    ih.entries.erase(it);
    match_sort_.erase(e);
    e->remove(&ih);
    if (e->list.empty()) {
      hash_sort_.erase(h);
    } else {
      match_sort_.insert(e);
    }
  }
  void remove_instruction_ngrams(InstructHash& ih) {
    for (const std::optional<Hash>& h : ih.ngrams) {
      if (!h) continue;
      const auto it = ih.entries.find(*h);
      if (it == ih.entries.end()) continue;
      HashEntry* e = it->second;
      match_sort_.erase(e);
      e->remove(&ih);
      if (e->list.empty()) {
        hash_sort_.erase(*h);
      } else {
        match_sort_.insert(e);
      }
    }
  }

  std::unique_ptr<analysis::BlockModel> model_;
  std::map<Address, Block> blocks_;  ///< by first start
  std::deque<Instr> instrs_;
  std::map<Hash, HashEntry*> hash_sort_;
  std::set<HashEntry*, MatchOrder> match_sort_;
  std::deque<HashEntry> arena_;  ///< every entry made since the sort was cleared (Java's garbage)
  int matched_blocks_ = 0, matched_instructions_ = 0, total_ = 0;
};

/// extendMatch: the n-gram grown both ways within the blocks while the mnemonics agree.
void extend_match(int size, const InstructHash& a, HashStore::NgramMatch& am, const InstructHash& b, HashStore::NgramMatch& bm) {
  am = {a.block, a.index, a.index + size - 1};
  bm = {b.block, b.index, b.index + size - 1};
  const auto same = [](const InstructHash& x, const InstructHash& y) {
    if (x.matched || y.matched) return false;
    return calc_hash(Calc::Mnemonic, kAlternateSeed, *x.instruction) == calc_hash(Calc::Mnemonic, kAlternateSeed, *y.instruction);
  };
  while (am.start > 0 && bm.start > 0) {
    if (!same(am.block->insts[static_cast<std::size_t>(am.start - 1)], bm.block->insts[static_cast<std::size_t>(bm.start - 1)])) break;
    --am.start;
    --bm.start;
  }
  const int a_max = static_cast<int>(am.block->insts.size()) - 1;
  const int b_max = static_cast<int>(bm.block->insts.size()) - 1;
  while (am.end < a_max && bm.end < b_max) {
    if (!same(am.block->insts[static_cast<std::size_t>(am.end + 1)], bm.block->insts[static_cast<std::size_t>(bm.end + 1)])) break;
    ++am.end;
    ++bm.end;
  }
}

/// The disambiguation strategies.
enum class Strategy { Parent, Child, Bytes, ParentWithOrder };

std::vector<Hash> strategy_hashes(Strategy s, InstructHash& ih, int size, HashStore& store) {
  std::vector<Hash> res;
  Block& block = *ih.block;
  analysis::BlockModel& model = store.model();
  switch (s) {
    case Strategy::Parent: {
      int count = 0;
      for (const analysis::BlockReference& ref : model.sources(*block.orig)) {
        ++count;
        Block* parent = store.block(analysis::source_address(ref));
        if (parent != nullptr && parent->match_hash != 0) res.push_back({parent->match_hash, 1});
      }
      if (count == 0) res.push_back({kEntryBlockHash, 1});
      break;
    }
    case Strategy::Child: {
      int count = 0;
      for (const analysis::BlockReference& ref : model.destinations(*block.orig)) {
        ++count;
        Block* child = store.block(analysis::destination_address(ref));
        if (child != nullptr && child->match_hash != 0) res.push_back({child->match_hash, 1});
      }
      if (count == 0) res.push_back({kExitBlockHash, 1});
      break;
    }
    case Strategy::Bytes: res.push_back({block.hash_gram(size, ih, Calc::Bytes), 1}); break;
    case Strategy::ParentWithOrder: {
      const Address start = block.orig->min();
      for (const analysis::BlockReference& ref : model.sources(*block.orig)) {
        Block* parent = store.block(analysis::source_address(ref));
        if (parent == nullptr || parent->match_hash == 0) continue;
        int total = 0, earlier = 0;
        for (const analysis::BlockReference& d : model.destinations(*parent->orig)) {
          ++total;
          if (analysis::destination_address(d) < start) ++earlier;
        }
        if (total <= 1) continue;  // no siblings: no better than the parent alone
        res.push_back({crc_byte(parent->match_hash, earlier), 1});
      }
      break;
    }
  }
  return res;
}

class Correlator {
 public:
  Correlator(HashStore& a, HashStore& b, Correlation& out, const std::function<bool()>& stop) : a_(a), b_(b), out_(out), stop_(stop) {}

  Result<void> calculate() {
    a_.calc_hashes(5, 10, false, false, Calc::Mnemonic);
    a_.insert_hashes();
    b_.calc_hashes(5, 10, false, false, Calc::Mnemonic);
    b_.insert_hashes();
    if (auto r = find_matches(); !r) return r;
    if (done()) return {};
    if (auto r = run_passes(3, 4, true, true, 10); !r) return r;
    if (done()) return {};
    const int matched = a_.matched();
    if (auto r = run_passes(5, 10, false, false, 3); !r) return r;
    if (a_.matched() == matched) return {};
    if (done()) return {};
    return run_passes(3, 4, true, true, 10);
  }

 private:
  struct Disambiguator {
    Hash hash;
    int count = 1;
    InstructHash* instruct = nullptr;
  };

  [[nodiscard]] bool done() const { return a_.matched() == a_.total() || b_.matched() == b_.total(); }

  Result<void> check() const {
    if (stop_ && stop_()) return fail(Errc::Canceled, "the comparison was stopped");
    return {};
  }

  void declare_match(HashEntry* ae, InstructHash& ai, HashEntry* be, InstructHash& bi) {
    const int size = ae->hash.size;
    bool cancel = false;
    if (!ai.block->all_unknown(ai.index, size)) {
      a_.remove_hash(ae);
      cancel = true;
    }
    if (!bi.block->all_unknown(bi.index, size)) {
      b_.remove_hash(be);
      cancel = true;
    }
    if (cancel) return;
    HashStore::NgramMatch am, bm;
    extend_match(size, ai, am, bi, bm);
    std::vector<const Instr*> as, bs;
    a_.match(am, as);
    b_.match(bm, bs);
    for (std::size_t i = 0; i < as.size() && i < bs.size(); ++i) out_.a_to_b[as[i]->address] = bs[i]->address;
  }

  std::map<Hash, Disambiguator> disambiguator_tree(HashEntry* e, HashStore& store, Strategy s) {
    std::map<Hash, Disambiguator> tree;
    const int size = e->hash.size;
    for (InstructHash* i : e->list) {
      for (const Hash& h : strategy_hashes(s, *i, size, store)) {
        auto [it, made] = tree.try_emplace(h, Disambiguator{h, 1, i});
        if (!made) it->second.count += 1;
      }
    }
    return tree;
  }

  int disambiguate_with(Strategy s, HashEntry* ae, HashEntry* be) {
    const std::map<Hash, Disambiguator> at = disambiguator_tree(ae, a_, s);
    const std::map<Hash, Disambiguator> bt = disambiguator_tree(be, b_, s);
    int count = 0;
    for (const auto& [h, ad] : at) {
      if (ad.count != 1 || ad.instruct->matched) continue;
      const auto it = bt.find(h);
      if (it == bt.end()) continue;
      const Disambiguator& bd = it->second;
      if (bd.count != 1 || bd.instruct->matched) continue;
      declare_match(ae, *ad.instruct, be, *bd.instruct);
      ++count;
    }
    return count;
  }

  bool disambiguate(HashEntry* ae, HashEntry* be) {
    if (ae->has_duplicate_blocks() || be->has_duplicate_blocks()) return false;
    if (ae->hash.size != be->hash.size) return false;
    for (const Strategy s : {Strategy::Parent, Strategy::Child, Strategy::Bytes, Strategy::ParentWithOrder}) {
      if (disambiguate_with(s, ae, be) != 0) return true;
    }
    return false;
  }

  Result<void> find_matches() {
    int steps = 0;
    while (!a_.empty() && !b_.empty()) {
      if ((++steps & 0xff) == 0) {
        if (auto r = check(); !r) return r;
      }
      HashEntry* ae = a_.first();
      HashEntry* be = b_.entry(ae->hash);
      if (be == nullptr) {
        a_.remove_hash(ae);
      } else if (ae->list.size() == 1 && be->list.size() == 1) {
        declare_match(ae, *ae->list.front(), be, *be->list.front());
      } else {
        HashEntry* be2 = b_.first();
        HashEntry* ae2 = a_.entry(be2->hash);
        if (ae2 == nullptr) {
          b_.remove_hash(be2);
        } else if (ae2->list.size() == 1 && be2->list.size() == 1) {
          declare_match(ae2, *ae2->list.front(), be2, *be2->list.front());
        } else if (!disambiguate(ae, be)) {
          a_.remove_hash(ae);
        }
      }
    }
    return {};
  }

  Result<void> run_passes(int min_length, int max_length, bool whole_block, bool match_block, int max_passes) {
    a_.calc_hashes(min_length, max_length, whole_block, match_block, Calc::Mnemonic);
    b_.calc_hashes(min_length, max_length, whole_block, match_block, Calc::Mnemonic);
    for (int pass = 0; pass < max_passes; ++pass) {
      const int matched = a_.matched();
      if (matched == a_.total()) break;
      a_.clear_sort();
      b_.clear_sort();
      a_.insert_hashes();
      b_.insert_hashes();
      if (auto r = find_matches(); !r) return r;
      if (matched == a_.matched()) break;
    }
    return {};
  }

  HashStore& a_;
  HashStore& b_;
  Correlation& out_;
  const std::function<bool()>& stop_;
};

}  // namespace

Result<Correlation> correlate(const Side& a, const Side& b, const std::function<bool()>& stop) {
  if (a.model == nullptr || a.function == nullptr || b.model == nullptr || b.function == nullptr) return fail(Errc::InvalidArgument, "Functions can't be null!");
  HashStore as, bs;
  if (auto r = as.init(*a.model, *a.function); !r) return std::unexpected(r.error());
  if (auto r = bs.init(*b.model, *b.function); !r) return std::unexpected(r.error());
  Correlation out;
  Correlator c(as, bs, out, stop);
  if (auto r = c.calculate(); !r) return std::unexpected(r.error());
  for (const auto& [x, y] : out.a_to_b) out.b_to_a[y] = x;
  out.total_a = as.total();
  out.total_b = bs.total();
  out.matched_a = as.matched();
  out.matched_b = bs.matched();
  as.unmatched(out.unmatched_a);
  bs.unmatched(out.unmatched_b);
  return out;
}

}  // namespace geryon::compare
