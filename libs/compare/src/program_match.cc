#include "geryon/compare/program_match.hh"

#include <algorithm>
#include <cctype>
#include <map>
#include <set>
#include <string>
#include <utility>

#include "geryon/analysis/flow_graph.hh"
#include "geryon/compare/correlation.hh"
#include "geryon/formats/fid/fid.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::compare {

using program::Address;

namespace {

constexpr std::array<std::string_view, kMatchers + 2> kIds = {"exact_bytes", "exact_instructions", "names", "references", "calls", "structure", "manual", "imported"};
/// How sure each matcher is of a pair it finds: the exact ones and names outright, the rest
/// as much as the pair is alike too.
constexpr std::array<double, kMatchers> kBase = {1.0, 0.98, 0.95, 0.9, 0.8, 0.6};

/// One side's functions as the matchers see them.
struct Side {
  listing::ListingModel& m;
  std::vector<const program::Function*> functions;  ///< not external, by entry
  std::map<Address, const program::Function*> by_entry;
  std::set<Address> matched;

  explicit Side(listing::ListingModel& model) : m(model) {
    for (const program::Function& f : m.functions().all()) {
      if (f.external || f.symbol == nullptr) continue;
      functions.push_back(&f);
      by_entry[f.entry] = &f;
    }
    std::ranges::sort(functions, {}, &program::Function::entry);
  }
  [[nodiscard]] std::vector<const program::Function*> unmatched() const {
    std::vector<const program::Function*> out;
    for (const program::Function* f : functions) {
      if (!matched.contains(f->entry)) out.push_back(f);
    }
    return out;
  }
  [[nodiscard]] std::uint64_t body_size(const program::Function& f) const {
    std::uint64_t n = 0;
    for (const auto& [first, last] : f.body) n += last.offset - first.offset + 1;
    return n;
  }
  /// getCodeUnits(body): the code units that start in the body, in address order.
  [[nodiscard]] std::vector<std::pair<Address, int>> units(const program::Function& f) const {
    std::vector<std::pair<Address, int>> out;
    std::vector<std::pair<Address, Address>> body = f.body;
    std::ranges::sort(body);
    for (const auto& [first, last] : body) {
      for (Address at = first;;) {
        const auto start = m.containing(at);
        std::uint64_t next = at.offset + 1;
        if (start && *start == at) {
          const Address end = m.unit_end(at);
          out.emplace_back(at, static_cast<int>(end.offset - at.offset + 1));
          next = end.offset + 1;
        } else if (start) {
          next = m.unit_end(*start).offset + 1;
        }
        if (next > last.offset || next <= at.offset) break;
        at = {at.space, next};
      }
    }
    return out;
  }
  /// A linker stub: at most six instructions, the last a computed jump.
  [[nodiscard]] bool stub(const program::Function& f) const {
    const std::vector<Address> list = instructions(f);
    if (list.empty() || list.size() > 6) return false;
    const auto* stored = m.instruction_reader().find(list.back());
    if (stored == nullptr) return false;
    auto i = m.instruction_reader().view(*stored);
    // The prototype's own flow too: a stub's jump is often overridden to a call-return.
    return i && ((*i)->flow_type().find("COMPUTED_JUMP") != std::string::npos || (*i)->proto_flow.find("COMPUTED_JUMP") != std::string::npos);
  }
  /// The import a thunk or a stub leads to: the external function's name, else empty. A stub
  /// that isn't a thunk leads there by its last instruction's computed flow.
  [[nodiscard]] std::string import_of(const program::Function& f, int depth = 0) const {
    const program::Function* at = &f;
    for (int i = 0; at != nullptr && at->thunked && i < 8; ++i) at = m.functions().find(*at->thunked);
    if (at != nullptr && at != &f && at->external && at->symbol != nullptr) return m.symbols().name(*at->symbol);
    // A function in the EXTERNAL block a loader makes stands for the import it's named for.
    if (depth > 0 && f.symbol != nullptr) {
      const program::MemoryBlock* block = m.program().block_at(f.entry);
      if (block != nullptr && block->name == "EXTERNAL") return m.symbols().name(*f.symbol);
    }
    if (depth > 2 || f.thunked || !stub(f)) return {};
    const auto it = m.references().from().find(instructions(f).back());
    if (it == m.references().from().end()) return {};
    for (const program::Reference& r : it->second) {
      if (m.ref_type_name(r.type).find("COMPUTED") == std::string::npos || !r.to.valid()) continue;
      if (const program::Function* g = m.function_at(r.to)) {
        if (g->external && g->symbol != nullptr) return m.symbols().name(*g->symbol);
        if (std::string name = import_of(*g, depth + 1); !name.empty()) return name;
      }
    }
    return {};
  }
  /// The instructions in the body, in address order.
  [[nodiscard]] std::vector<Address> instructions(const program::Function& f) const {
    std::vector<Address> out;
    const auto& all = m.instruction_reader().all();
    for (const auto& [first, last] : f.body) {
      for (auto it = all.lower_bound(first); it != all.end() && it->first.space == first.space && it->first <= last; ++it) out.push_back(it->first);
    }
    std::ranges::sort(out);
    return out;
  }
};

/// ExactBytesFunctionHasher, and ExactInstructionsFunctionHasher with each instruction's bytes
/// masked by its prototype's instruction mask: FNV-1a 64 over the body's code units.
[[nodiscard]] std::int64_t function_hash(Side& s, const program::Function& f, bool masked) {
  formats::fid::Fnv1a64 digest;
  for (const auto& [at, length] : s.units(f)) {
    std::vector<std::uint8_t> bytes = s.m.bytes(at, length);
    bytes.resize(static_cast<std::size_t>(length), 0);
    if (masked) {
      if (const auto* stored = s.m.instruction_reader().find(at)) {
        if (auto masks = s.m.instruction_reader().masks(*stored)) {
          for (std::size_t i = 0; i < bytes.size() && i < masks->instruction.size(); ++i) bytes[i] &= masks->instruction[i];
        }
      }
    }
    digest.update(bytes);
  }
  return digest.digest_long();
}

/// Pairs the keys each side has once and only once.
template <class Key>
[[nodiscard]] std::vector<std::pair<Address, Address>> unique_pairs(const std::map<Key, std::vector<Address>>& a, const std::map<Key, std::vector<Address>>& b) {
  std::vector<std::pair<Address, Address>> out;
  for (const auto& [key, xs] : a) {
    if (xs.size() != 1) continue;
    const auto it = b.find(key);
    if (it != b.end() && it->second.size() == 1) out.emplace_back(xs.front(), it->second.front());
  }
  return out;
}

/// A default name: FUN_…, thunk_FUN_… and the like, which stripped programs are full of.
[[nodiscard]] bool default_name(const std::string& name) {
  for (const std::string_view prefix : {"FUN_", "thunk_FUN_", "LAB_", "SUB_", "UNK_", "DAT_"}) {
    if (name.starts_with(prefix)) return true;
  }
  return false;
}

/// A name without the linker's stub group in front ("0000001a.plt_call.puts@@GLIBC_2.17"): that
/// differs from build to build, the rest doesn't.
[[nodiscard]] std::string stub_group_dropped(const std::string& name) {
  if (name.size() > 9 && name[8] == '.' && std::all_of(name.begin(), name.begin() + 8, [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; })) {
    return name.substr(9);
  }
  return name;
}

class Matching {
 public:
  Matching(listing::ListingModel& a, listing::ListingModel& b, const MatchOptions& options, const std::function<bool()>& stop)
      : a_(a), b_(b), options_(options), stop_(stop) {}

  Result<ProgramMatch> run() {
    excluded_.insert(options_.excluded.begin(), options_.excluded.end());
    for (const FunctionMatch& f : options_.fixed) {
      if (!a_.by_entry.contains(f.a) || !b_.by_entry.contains(f.b) || a_.matched.contains(f.a) || b_.matched.contains(f.b)) continue;
      current_ = f.by;
      if (f.by == Matcher::Imported) imported_[{f.a, f.b}] = f.confidence;
      fixing_ = true;
      if (pair(f.a, f.b)) ++out_.fixed;
      fixing_ = false;
    }
    using Step = void (Matching::*)();
    const std::array<Step, kMatchers> steps = {&Matching::exact_bytes, &Matching::exact_instructions, &Matching::names,
                                               &Matching::references, &Matching::calls, &Matching::structure};
    for (int i = 0; i < kMatchers; ++i) {
      if (stopped()) return fail(Errc::Canceled, "the match was stopped");
      if (!options_.enabled[static_cast<std::size_t>(i)]) continue;
      current_ = static_cast<Matcher>(i);
      (this->*steps[static_cast<std::size_t>(i)])();
    }
    if (stopped()) return fail(Errc::Canceled, "the match was stopped");
    if (auto r = finish(); !r) return std::unexpected(r.error());
    return std::move(out_);
  }

 private:
  [[nodiscard]] bool stopped() const { return stop_ && stop_(); }

  /// Pairs them where neither is matched yet and the pair isn't excluded; whether it did.
  bool pair(Address x, Address y) {
    if (a_.matched.contains(x) || b_.matched.contains(y) || excluded_.contains({x, y})) return false;
    a_.matched.insert(x);
    b_.matched.insert(y);
    FunctionMatch m;
    m.a = x;
    m.b = y;
    m.by = current_;
    out_.functions.push_back(m);
    if (current_ < Matcher::Manual && !fixing_) ++out_.found[static_cast<std::size_t>(current_)];
    return true;
  }

  void exact(bool masked) {
    std::map<std::int64_t, std::vector<Address>> ha, hb;
    for (Side* s : {&a_, &b_}) {
      auto& into = s == &a_ ? ha : hb;
      for (const program::Function* f : s->unmatched()) {
        if (f->thunked || s->body_size(*f) < static_cast<std::uint64_t>(options_.min_function_size)) continue;
        if (options_.skip_stubs && s->stub(*f)) continue;
        into[function_hash(*s, *f, masked)].push_back(f->entry);
      }
    }
    for (const auto& [x, y] : unique_pairs(ha, hb)) pair(x, y);
  }
  void exact_bytes() { exact(false); }
  void exact_instructions() { exact(true); }

  /// The same name, not a default one: the function's full name with its namespaces.
  void names() {
    std::map<std::string, std::vector<Address>> na, nb;
    for (Side* s : {&a_, &b_}) {
      auto& into = s == &a_ ? na : nb;
      for (const program::Function* f : s->unmatched()) {
        const std::string name = s->m.symbols().name(*f->symbol);
        if (default_name(name)) continue;
        into[stub_group_dropped(s->m.symbols().path(*f->symbol))].push_back(f->entry);
      }
    }
    for (const auto& [x, y] : unique_pairs(na, nb)) pair(x, y);
  }

  /// What a function's code refers to that a program keeps whatever its build: the strings it
  /// reads (their bytes) and the imports it calls (their names), as a sorted list.
  [[nodiscard]] std::vector<std::string> referred(Side& s, const program::Function& f) {
    std::vector<std::string> out;
    int strings = 0, imports = 0;
    for (const Address at : s.instructions(f)) {
      const auto it = s.m.references().from().find(at);
      if (it == s.m.references().from().end()) continue;
      for (const program::Reference& r : it->second) {
        if (!r.to.valid()) continue;
        if (const program::Function* g = s.m.function_at(r.to)) {
          // An import: an external function, or a thunk of one.
          const program::Function* target = g;
          if (g->thunked) target = s.m.functions().find(*g->thunked);
          if (target != nullptr && target->external && target->symbol != nullptr) {
            out.push_back("i:" + s.m.symbols().name(*target->symbol));
            ++imports;
          }
          continue;
        }
        const auto data = s.m.defined_data().find(r.to);
        if (data == s.m.defined_data().end()) continue;
        const program::DataTypeRecord* t = s.m.types().find(data->second.type);
        if (t == nullptr || t->builtin == nullptr) continue;
        const std::string_view cls = t->builtin->class_name;
        if (cls.find("String") == std::string_view::npos && cls.find("Unicode") == std::string_view::npos) continue;
        const std::vector<std::uint8_t> bytes = s.m.bytes(r.to, std::min(data->second.length, 512));
        if (bytes.size() < 4) continue;
        out.push_back("s:" + std::string(bytes.begin(), bytes.end()));
        ++strings;
      }
    }
    std::ranges::sort(out);
    // Too little to tell functions apart by: no string and at most one import.
    if (strings == 0 && imports < 2) out.clear();
    return out;
  }

  void references() {
    std::map<std::vector<std::string>, std::vector<Address>> ra, rb;
    for (Side* s : {&a_, &b_}) {
      auto& into = s == &a_ ? ra : rb;
      for (const program::Function* f : s->unmatched()) {
        std::vector<std::string> key = referred(*s, *f);
        if (!key.empty()) into[std::move(key)].push_back(f->entry);
      }
    }
    for (const auto& [x, y] : unique_pairs(ra, rb)) pair(x, y);
  }

  /// The functions a function calls, in the order of the calls, each once.
  [[nodiscard]] std::vector<Address> callees(Side& s, const program::Function& f) {
    std::vector<Address> out;
    for (const Address at : s.instructions(f)) {
      const auto it = s.m.references().from().find(at);
      if (it == s.m.references().from().end()) continue;
      for (const program::Reference& r : it->second) {
        if (s.m.ref_type_name(r.type).find("CALL") == std::string::npos || !r.to.valid()) continue;
        if (s.by_entry.contains(r.to) && std::ranges::find(out, r.to) == out.end()) out.push_back(r.to);
      }
    }
    return out;
  }

  /// Whether two functions a call puts side by side could be one: both thunks or neither, and
  /// neither more than four times the other's size.
  [[nodiscard]] bool alike(Address x, Address y) const {
    const program::Function* fx = a_.by_entry.at(x);
    const program::Function* fy = b_.by_entry.at(y);
    if (fx->thunked.has_value() != fy->thunked.has_value()) return false;
    // Two imports of other names aren't one.
    const std::string ix = a_.import_of(*fx), iy = b_.import_of(*fy);
    if (!ix.empty() && !iy.empty() && ix != iy) return false;
    const double sx = static_cast<double>(a_.body_size(*fx)), sy = static_cast<double>(b_.body_size(*fy));
    return sx <= 4 * sy && sy <= 4 * sx;
  }

  /// Propagation along the call graph from the matched pairs: the callees still unmatched of a
  /// pair, in call order, where both sides have as many; a pair's one unmatched caller each.
  void calls() {
    std::map<Address, std::vector<Address>> calls_a, calls_b, callers_a, callers_b;
    for (Side* s : {&a_, &b_}) {
      auto& calls = s == &a_ ? calls_a : calls_b;
      auto& callers = s == &a_ ? callers_a : callers_b;
      for (const program::Function* f : s->functions) {
        calls[f->entry] = callees(*s, *f);
        for (const Address c : calls[f->entry]) callers[c].push_back(f->entry);
      }
    }
    for (bool changed = true; changed && !stopped();) {
      changed = false;
      const std::vector<FunctionMatch> pairs = out_.functions;
      for (const FunctionMatch& p : pairs) {
        const auto open = [](const Side& s, const std::vector<Address>& list) {
          std::vector<Address> out;
          for (const Address x : list) {
            if (!s.matched.contains(x)) out.push_back(x);
          }
          return out;
        };
        const std::vector<Address> ca = open(a_, calls_a[p.a]), cb = open(b_, calls_b[p.b]);
        if (!ca.empty() && ca.size() == cb.size()) {
          for (std::size_t i = 0; i < ca.size(); ++i) {
            if (alike(ca[i], cb[i]) && pair(ca[i], cb[i])) changed = true;
          }
        }
        const std::vector<Address> ua = open(a_, callers_a[p.a]), ub = open(b_, callers_b[p.b]);
        if (ua.size() == 1 && ub.size() == 1 && alike(ua.front(), ub.front()) && pair(ua.front(), ub.front())) changed = true;
      }
    }
  }

  /// A function's shape: its blocks, edges, loops (back edges) and instructions, and its
  /// mnemonics, as a key.
  [[nodiscard]] std::string shape(Side& s, const program::Function& f) {
    const auto g = analysis::function_flow_graph(s.m, f);
    if (!g) return {};
    const int blocks = static_cast<int>(g->graph.size());
    const int edges = static_cast<int>(g->graph.edge_count());
    // Back edges by a depth-first walk from the entry.
    int back = 0;
    if (g->entry != graph::kNoVertex) {
      std::vector<int> state(static_cast<std::size_t>(blocks), 0);  // 0 new, 1 on the path, 2 done
      std::vector<std::pair<graph::Vertex, std::size_t>> stack{{g->entry, 0}};
      state[g->entry] = 1;
      while (!stack.empty()) {
        auto& [v, i] = stack.back();
        const auto out = g->graph.out(v);
        if (i < out.size()) {
          const graph::Vertex w = g->graph.edge(out[i++]).to;
          if (state[w] == 1) ++back;
          else if (state[w] == 0) {
            state[w] = 1;
            stack.emplace_back(w, 0);
          }
        } else {
          state[v] = 2;
          stack.pop_back();
        }
      }
    }
    std::vector<std::string> mnemonics;
    for (const Address at : s.instructions(f)) {
      const auto* stored = s.m.instruction_reader().find(at);
      if (stored == nullptr) continue;
      if (auto i = s.m.instruction_reader().view(*stored)) mnemonics.push_back((*i)->mnemonic);
    }
    if (mnemonics.size() < 3) return {};
    std::ranges::sort(mnemonics);
    std::string out = std::to_string(blocks) + "/" + std::to_string(edges) + "/" + std::to_string(back) + "/" + std::to_string(mnemonics.size());
    for (const std::string& m : mnemonics) out += " " + m;
    return out;
  }

  void structure() {
    std::map<std::string, std::vector<Address>> sa, sb;
    for (Side* s : {&a_, &b_}) {
      auto& into = s == &a_ ? sa : sb;
      for (const program::Function* f : s->unmatched()) {
        if (f->thunked || (options_.skip_stubs && s->stub(*f))) continue;
        std::string key = shape(*s, *f);
        if (!key.empty()) into[std::move(key)].push_back(f->entry);
      }
    }
    for (const auto& [x, y] : unique_pairs(sa, sb)) pair(x, y);
  }

  /// Each pair's similarity and confidence, the data matched instructions refer to alike, and
  /// what's left.
  Result<void> finish() {
    std::map<std::pair<Address, Address>, int> data_votes;
    for (FunctionMatch& m : out_.functions) {
      if (stopped()) return fail(Errc::Canceled, "the match was stopped");
      const program::Function* fa = a_.by_entry.at(m.a);
      const program::Function* fb = b_.by_entry.at(m.b);
      if (options_.similarity && !fa->thunked && !fb->thunked) {
        auto c = correlate({&a_.m, fa}, {&b_.m, fb});
        if (c && c->total_a + c->total_b > 0) {
          m.similarity = static_cast<double>(c->matched_a + c->matched_b) / static_cast<double>(c->total_a + c->total_b);
          // Data the matched instructions refer to at the same operand, once each.
          for (const auto& [x, y] : c->a_to_b) {
            const auto ra = a_.m.references().from().find(x);
            const auto rb = b_.m.references().from().find(y);
            if (ra == a_.m.references().from().end() || rb == b_.m.references().from().end()) continue;
            for (const program::Reference& r : ra->second) {
              if (r.op < 0 || !r.to.valid() || !r.to.space->is_memory() || a_.m.is_instruction(r.to) || a_.m.function_at(r.to) != nullptr) continue;
              const program::Reference* partner = nullptr;
              int count = 0;
              for (const program::Reference& q : rb->second) {
                if (q.op == r.op && q.to.valid() && q.to.space->is_memory() && !b_.m.is_instruction(q.to) && b_.m.function_at(q.to) == nullptr) {
                  partner = &q;
                  ++count;
                }
              }
              if (count == 1) ++data_votes[{r.to, partner->to}];
            }
          }
        }
      } else if (options_.similarity && fa->thunked && fb->thunked) {
        m.similarity = 1;
      }
      if (m.by == Matcher::Imported) {
        // What the other tool said of it.
        if (const auto it = imported_.find({m.a, m.b}); it != imported_.end()) m.confidence = it->second;
      } else {
        const double base = m.by == Matcher::Manual ? 1.0 : kBase[static_cast<std::size_t>(m.by)];
        m.confidence = m.by <= Matcher::Names || m.by == Matcher::Manual ? base : base * (0.6 + 0.4 * m.similarity);
      }
    }
    std::ranges::sort(out_.functions, {}, &FunctionMatch::a);
    // A datum's partner: the one most votes give it, where that's no other's.
    std::map<Address, std::pair<Address, int>> best;
    for (const auto& [p, votes] : data_votes) {
      auto& b = best[p.first];
      if (votes > b.second) b = {p.second, votes};
    }
    std::map<Address, int> taken;
    for (const auto& [x, b] : best) ++taken[b.first];
    for (const auto& [x, b] : best) {
      if (taken[b.first] == 1) out_.data.push_back({x, b.first});
    }
    for (const program::Function* f : a_.unmatched()) out_.only_a.push_back(f->entry);
    for (const program::Function* f : b_.unmatched()) out_.only_b.push_back(f->entry);
    return {};
  }

  Side a_, b_;
  const MatchOptions& options_;
  const std::function<bool()>& stop_;
  Matcher current_ = Matcher::ExactBytes;
  bool fixing_ = false;  ///< taking the fixed pairs, which no matcher found
  std::set<std::pair<Address, Address>> excluded_;
  std::map<std::pair<Address, Address>, double> imported_;  ///< an imported fixed pair's confidence
  ProgramMatch out_;
};

}  // namespace

std::string_view matcher_id(Matcher m) { return kIds[static_cast<std::size_t>(m)]; }

std::optional<Matcher> matcher_named(std::string_view id) {
  for (std::size_t i = 0; i < kIds.size(); ++i) {
    if (kIds[i] == id) return static_cast<Matcher>(i);
  }
  return std::nullopt;
}

Result<ProgramMatch> match_programs(listing::ListingModel& a, listing::ListingModel& b, const MatchOptions& options, const std::function<bool()>& stop) {
  Matching m(a, b, options, stop);
  return m.run();
}

}  // namespace geryon::compare
