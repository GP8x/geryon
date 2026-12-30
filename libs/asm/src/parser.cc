#include "geryon/asm/parser.hh"

#include <algorithm>
#include <functional>
#include <set>
#include <unordered_set>
#include <sstream>

namespace geryon::assembler {

namespace {

struct JavaLess {
  bool operator()(const std::string& a, const std::string& b) const { return java_compare(std::string_view(a), std::string_view(b)) < 0; }
};

std::string escape(std::u16string_view s) { return utf8(s); }

}  // namespace

// --- trees -------------------------------------------------------------------------------------

std::int32_t ParseNode::hash() const {
  if (hash_) return *hash_;
  std::int32_t h = 0;
  if (branch()) {
    h = prod->hash();
    for (const Node& c : children) h = jfold(h, c->hash());
  } else {
    h = token.hash();
  }
  hash_ = h;
  return h;
}

void ParseNode::print(const Grammar& grammar, std::string& out, const std::string& indent) const {
  if (!branch()) {
    out += indent + token.term->key + " := '" + escape(token.str) + "'";
    if (token.numeric()) out += "=>" + std::to_string(token.value);
    out += "\n";
    return;
  }
  out += indent + prod->lhs->key + " := " + prod->str();
  const std::vector<const Semantic*> sems = grammar.semantics(*prod);
  if (!sems.empty()) {
    out += " (";
    for (std::size_t i = 0; i < sems.size(); ++i) out += (i != 0 ? ", " : "") + sems[i]->location();
    out += ")";
  }
  out += "\n";
  for (const Node& c : children) c->print(grammar, out, "  " + indent);
}

std::string ParseResult::describe() const {
  std::string list = "[";
  const std::size_t n = std::min<std::size_t>(suggestions.size(), 10);
  for (std::size_t i = 0; i < n; ++i) list += (i != 0 ? ", " : "") + suggestions[i];
  if (suggestions.size() > 10) list += ", ...";
  list += "]";
  return "Syntax Error: Expected " + list + ". Got " + escape(got);
}

// --- building ----------------------------------------------------------------------------------

const std::vector<Parser::Item>& Parser::closure(int state) const {
  const State& s = states_[static_cast<std::size_t>(state)];
  if (s.closure) return *s.closure;
  std::vector<Item> c = s.kernel;
  const auto code = [](const Item& i) { return (static_cast<std::uint64_t>(static_cast<std::uint32_t>(i.prod)) << 32) | static_cast<std::uint32_t>(i.pos); };
  std::unordered_set<std::uint64_t> in_c;
  for (const Item& i : c) in_c.insert(code(i));
  static const std::vector<int> kNone;
  while (true) {
    std::vector<Item> fresh;  // newItems: insertion order, no repeats
    std::unordered_set<std::uint64_t> in_fresh;
    for (const Item& item : c) {
      const Production& p = production(item.prod);
      if (item.pos >= static_cast<int>(p.rhs.size())) continue;
      const GSymbol* next = p.rhs[static_cast<std::size_t>(item.pos)];
      if (next->terminal()) continue;
      const auto it = by_lhs_.find(next->name);
      for (const int i : it == by_lhs_.end() ? kNone : it->second) {
        const Item n{i, 0};
        if (in_fresh.insert(code(n)).second) fresh.push_back(n);
      }
    }
    bool changed = false;
    for (const Item& n : fresh) {
      if (in_c.insert(code(n)).second) {
        c.push_back(n);
        changed = true;
      }
    }
    if (!changed) break;
  }
  s.closure = std::move(c);
  return *s.closure;
}

void Parser::add_action(int state, const GSymbol* sym, Action a) {
  auto& cell = actions_[{state, sym->key}];
  if (std::ranges::any_of(cell, [&](const Action& x) { return x.name == a.name; })) return;
  cell.push_back(std::move(a));
  if (sym->terminal()) {
    auto& terms = expected_[static_cast<std::size_t>(state)];
    if (std::ranges::none_of(terms, [&](const GSymbol* t) { return t->key == sym->key; })) terms.push_back(sym);
  }
}

const std::vector<Parser::Action>* Parser::cell(int state, const std::string& key) const {
  const auto it = actions_.find({state, key});
  return it == actions_.end() ? nullptr : &it->second;
}

Result<std::unique_ptr<Parser>> Parser::build(Grammar& grammar) {
  auto p = std::make_unique<Parser>();
  p->grammar_ = &grammar;
  // Augment: $S => [instruction] $.
  std::string name = "$S";
  while (grammar.contains(name)) name = "$" + name;
  GSymbol s;
  s.kind = GSymbol::Kind::NonTerminal;
  s.name = name;
  s.key = "[" + name + "]";
  p->start_ = grammar.add_symbol(s);
  const GSymbol* old_start = grammar.non_terminal(grammar.start_name());
  if (old_start == nullptr) return fail(Errc::Unsupported, "The grammar has no start");
  grammar.add_production(p->start_, {old_start, grammar.eoi()});
  grammar.set_start_name(name);
  const std::vector<const Production*> starts = grammar.productions_of(name);
  if (starts.empty()) return fail(Errc::Unsupported, "The grammar has no start production");
  for (const Production* prod : grammar.productions()) p->by_lhs_[prod->lhs->name].push_back(prod->idx);  // ascending already

  // The LR(0) machine.
  std::unordered_map<std::string, int> by_kernel;
  const auto kernel_key = [](std::vector<Item> k) {
    std::ranges::sort(k, [](const Item& a, const Item& b) { return a.prod != b.prod ? a.prod < b.prod : a.pos < b.pos; });
    std::string key;
    for (const Item& i : k) key += std::to_string(i.prod) + "." + std::to_string(i.pos) + ";";
    return key;
  };
  p->states_.push_back({{Item{starts.front()->idx, 0}}, std::nullopt});
  by_kernel.emplace(kernel_key(p->states_.front().kernel), 0);
  for (std::size_t cur = 0; cur < p->states_.size(); ++cur) {
    std::vector<std::pair<const GSymbol*, std::vector<Item>>> go;  // insertion order, by symbol key
    std::map<std::string, std::size_t> go_index;
    for (const Item& item : p->closure(static_cast<int>(cur))) {
      const Production& prod = p->production(item.prod);
      if (item.pos >= static_cast<int>(prod.rhs.size())) continue;
      const GSymbol* sym = prod.rhs[static_cast<std::size_t>(item.pos)];
      auto [it, fresh] = go_index.try_emplace(sym->key, go.size());
      if (fresh) go.emplace_back(sym, std::vector<Item>{});
      std::vector<Item>& kernel = go[it->second].second;
      const Item next{item.prod, item.pos + 1};
      if (std::ranges::find(kernel, next) == kernel.end()) kernel.push_back(next);
    }
    for (auto& [sym, kernel] : go) {
      const std::string key = kernel_key(kernel);
      auto [it, fresh] = by_kernel.try_emplace(key, static_cast<int>(p->states_.size()));
      if (fresh) p->states_.push_back({std::move(kernel), std::nullopt});
      p->transitions_[{static_cast<int>(cur), sym->key}] = {sym, it->second};
    }
  }
  p->expected_.resize(p->states_.size());

  // The extended grammar (one production per state and production at its start).
  struct ExtProduction {
    const GSymbol* lhs;
    std::vector<const GSymbol*> rhs;
    int final_state;
    const Production* ancestor;
  };
  std::vector<ExtProduction> ext;
  std::set<std::string> ext_seen;
  std::map<std::string, const GSymbol*> ext_symbols;
  const auto ext_nt = [&](int start, const GSymbol* nt, int end) {
    const std::string nm = std::to_string(start) + "[" + nt->name + "]" + std::to_string(end);
    const std::string key = end == -1 ? nt->key : nm;
    auto it = ext_symbols.find(key);
    if (it != ext_symbols.end()) return it->second;
    GSymbol e;
    e.kind = GSymbol::Kind::ExtNonTerminal;
    e.name = end == -1 ? nt->name : nm;
    e.key = key;
    e.start = start;
    e.end = end;
    return ext_symbols.emplace(key, grammar.add_symbol(e)).first->second;
  };
  const auto transition = [&](int state, const GSymbol* sym) -> std::optional<int> {
    const auto it = p->transitions_.find({state, sym->key});
    if (it == p->transitions_.end()) return std::nullopt;
    return it->second.second;
  };
  for (std::size_t cur = 0; cur < p->states_.size(); ++cur) {
    for (const Item& item : p->closure(static_cast<int>(cur))) {
      if (item.pos != 0) continue;
      const Production& prod = p->production(item.prod);
      ExtProduction e;
      e.ancestor = &prod;
      int at = static_cast<int>(cur);
      for (const GSymbol* sym : prod.rhs) {
        const std::optional<int> next = transition(at, sym);
        if (!next) return fail(Errc::Unsupported, "The parser's table has no transition it needs");
        e.rhs.push_back(sym->terminal() ? sym : ext_nt(at, sym, *next));
        at = *next;
      }
      int end = -1;
      if (prod.lhs->key != p->start_->key) {
        const std::optional<int> next = transition(static_cast<int>(cur), prod.lhs);
        if (!next) return fail(Errc::Unsupported, "The parser's table has no transition it needs");
        end = *next;
      }
      e.lhs = ext_nt(static_cast<int>(cur), prod.lhs, end);
      e.final_state = at;
      std::string identity = e.lhs->key;
      for (const GSymbol* r : e.rhs) identity += '\0' + r->key;
      if (ext_seen.insert(identity).second) ext.push_back(std::move(e));
    }
  }

  // FIRST and FOLLOW over the extended grammar, as bitsets over the terminals.
  std::map<std::string, int> nt_id, t_id;
  std::vector<const GSymbol*> terminal_by_id;
  const auto nt_of = [&](const GSymbol* x) { return nt_id.try_emplace(x->key, static_cast<int>(nt_id.size())).first->second; };
  const auto t_of = [&](const GSymbol* x) {
    auto [it, fresh] = t_id.try_emplace(x->key, static_cast<int>(terminal_by_id.size()));
    if (fresh) terminal_by_id.push_back(x);
    return it->second;
  };
  struct Sym {
    bool terminal;
    int id;
  };
  std::vector<int> ext_lhs;
  std::vector<std::vector<Sym>> ext_rhs;
  for (const ExtProduction& e : ext) {
    ext_lhs.push_back(nt_of(e.lhs));
    std::vector<Sym> r;
    for (const GSymbol* x : e.rhs) r.push_back(x->terminal() ? Sym{true, t_of(x)} : Sym{false, nt_of(x)});
    ext_rhs.push_back(std::move(r));
  }
  const std::size_t words = (terminal_by_id.size() + 63) / 64;
  using Bits = std::vector<std::uint64_t>;
  std::vector<char> nullable(nt_id.size(), 0);
  std::vector<Bits> first(nt_id.size(), Bits(words, 0)), follow(nt_id.size(), Bits(words, 0));
  const auto unite = [&](Bits& into, const Bits& from) {
    bool changed = false;
    for (std::size_t w = 0; w < words; ++w) {
      const std::uint64_t n = into[w] | from[w];
      changed |= n != into[w];
      into[w] = n;
    }
    return changed;
  };
  const auto set_bit = [](Bits& b, int i) {
    const std::uint64_t bit = std::uint64_t{1} << (i % 64);
    const bool changed = (b[static_cast<std::size_t>(i / 64)] & bit) == 0;
    b[static_cast<std::size_t>(i / 64)] |= bit;
    return changed;
  };
  for (bool changed = true; changed;) {
    changed = false;
    for (std::size_t k = 0; k < ext_rhs.size(); ++k) {
      if (nullable[static_cast<std::size_t>(ext_lhs[k])] != 0) continue;
      if (std::ranges::all_of(ext_rhs[k], [&](const Sym& x) { return !x.terminal && nullable[static_cast<std::size_t>(x.id)] != 0; })) {
        nullable[static_cast<std::size_t>(ext_lhs[k])] = 1;
        changed = true;
      }
    }
  }
  for (bool changed = true; changed;) {
    changed = false;
    for (std::size_t k = 0; k < ext_rhs.size(); ++k) {
      Bits& f = first[static_cast<std::size_t>(ext_lhs[k])];
      for (const Sym& x : ext_rhs[k]) {
        if (!x.terminal) {
          changed |= unite(f, first[static_cast<std::size_t>(x.id)]);
          if (nullable[static_cast<std::size_t>(x.id)] == 0) break;
        } else {
          changed |= set_bit(f, x.id);
          break;
        }
      }
    }
  }
  for (bool changed = true; changed;) {
    changed = false;
    for (std::size_t k = 0; k < ext_rhs.size(); ++k) {
      const std::vector<Sym>& r = ext_rhs[k];
      for (std::size_t i = 0; i < r.size(); ++i) {
        if (r[i].terminal) continue;
        Bits& fx = follow[static_cast<std::size_t>(r[i].id)];
        bool to_end = true;
        for (std::size_t j = i + 1; j < r.size(); ++j) {
          if (!r[j].terminal) {
            changed |= unite(fx, first[static_cast<std::size_t>(r[j].id)]);
            if (nullable[static_cast<std::size_t>(r[j].id)] == 0) {
              to_end = false;
              break;
            }
          } else {
            changed |= set_bit(fx, r[j].id);
            to_end = false;
            break;
          }
        }
        if (to_end) changed |= unite(fx, follow[static_cast<std::size_t>(ext_lhs[k])]);
      }
    }
  }

  // The action and goto table.
  for (const auto& [k, v] : p->transitions_) {
    const auto& [state, key] = k;
    const auto& [sym, next] = v;
    if (sym->terminal()) {
      p->add_action(state, sym, Action{"S" + std::to_string(next), 'S', next});
    } else {
      p->add_action(state, sym, Action{"G" + std::to_string(next), 'G', next});
    }
  }
  std::vector<std::pair<std::pair<int, const Production*>, Bits>> mergers;  // insertion order
  std::map<std::pair<int, int>, std::size_t> merger_index;
  for (std::size_t k = 0; k < ext.size(); ++k) {
    const ExtProduction& e = ext[k];
    auto [it, fresh] = merger_index.try_emplace({e.final_state, e.ancestor->idx}, mergers.size());
    if (fresh) mergers.push_back({{e.final_state, e.ancestor}, Bits(words, 0)});
    unite(mergers[it->second].second, follow[static_cast<std::size_t>(ext_lhs[k])]);
  }
  for (const auto& [mk, terms] : mergers) {
    const auto& [final_state, prod] = mk;
    if (prod->lhs->key == p->start_->key) continue;
    for (std::size_t t = 0; t < terminal_by_id.size(); ++t) {
      if ((terms[t / 64] >> (t % 64) & 1) == 0) continue;
      p->add_action(final_state, terminal_by_id[t], Action{"R" + std::to_string(prod->idx), 'R', prod->idx});
    }
  }
  for (std::size_t i = 0; i < p->states_.size(); ++i) {
    for (const Item& item : p->states_[i].kernel) {
      const Production& prod = p->production(item.prod);
      if (item.pos == static_cast<int>(prod.rhs.size()) && prod.lhs->name == "$S") {
        p->add_action(static_cast<int>(i), grammar.eoi(), Action{"acc", 'A', 0});
        break;
      }
    }
  }
  // Each cell's actions by name (TreeSet<Action>), each state's terminals by key.
  for (auto& [k, cell] : p->actions_) {
    std::ranges::sort(cell, [](const Action& x, const Action& y) { return java_compare(std::string_view(x.name), std::string_view(y.name)) < 0; });
  }
  for (auto& terms : p->expected_) {
    std::ranges::sort(terms, [](const GSymbol* x, const GSymbol* y) { return java_compare(std::string_view(x->key), std::string_view(y->key)) < 0; });
  }
  return p;
}

// --- parsing ------------------------------------------------------------------------------------

struct Parser::Machine {
  std::vector<int> stack{0};
  std::vector<Node> tree;
  std::vector<int> output;
  std::size_t pos = 0;
  std::optional<Token> last_tok;
  bool accepted = false;
  int error = 0;
  std::u16string got;
  std::vector<const GSymbol*> expected;

  [[nodiscard]] std::int32_t hash() const {
    std::int32_t h = static_cast<std::int32_t>(pos);
    for (const int s : output) h = jfold(h, s);
    for (const Node& n : tree) h = jfold(h, n->hash());
    h = jfold(h, accepted ? 1 : 0);
    return jfold(h, error);
  }
  [[nodiscard]] bool equals(const Machine& m) const { return pos == m.pos && output == m.output && stack == m.stack && accepted == m.accepted && error == m.error; }
};

Result<std::vector<ParseResult>> Parser::parse(std::u16string_view line, const NumericSymbols& symbols, std::size_t limit) const {
  const auto hash = [](const Machine& m) { return m.hash(); };
  const auto equal = [](const Machine& a, const Machine& b) { return a.equals(b); };
  JavaLinkedSet<Machine, decltype(hash), decltype(equal)> results(hash, equal);
  std::vector<const Machine*> visited;
  std::size_t steps = 0;
  bool too_many = false, no_actions = false;

  std::function<void(const Machine&)> exhaust;
  const auto do_action = [&](const Machine& m, const Action& a, const Token& tok) {
    if (a.kind == 'S') {
      Machine c = m;
      c.stack.push_back(a.target);
      auto leaf = std::make_shared<ParseNode>();
      leaf->token = tok;
      c.tree.push_back(leaf);
      c.last_tok = tok;
      c.pos += tok.str.size();
      exhaust(c);
    } else if (a.kind == 'R') {
      const Production& prod = production(a.target);
      Machine c = m;
      c.output.push_back(prod.idx);
      auto branch = std::make_shared<ParseNode>();
      branch->prod = &prod;
      branch->children.resize(prod.rhs.size());
      for (std::size_t k = prod.rhs.size(); k > 0; --k) {
        c.stack.pop_back();
        branch->children[k - 1] = c.tree.back();
        c.tree.pop_back();
      }
      const std::vector<Action>* gotos = cell(c.stack.back(), prod.lhs->key);
      if (gotos == nullptr) return;
      for (const Action& g : *gotos) {
        Machine n = c;
        n.stack.push_back(g.target);
        n.tree.push_back(branch);
        exhaust(n);
      }
    } else if (a.kind == 'A') {
      Machine c = m;
      c.accepted = true;
      results.add(std::move(c));
    }
  };
  exhaust = [&](const Machine& m) {
    if (too_many) return;
    if (++steps > limit) {
      too_many = true;
      return;
    }
    // findLoop: a machine on the path here at the same place with the same stack.
    for (const Machine* v : visited) {
      if (v != &m && v->pos == m.pos && v->stack == m.stack) return;
    }
    visited.push_back(&m);
    const std::vector<const GSymbol*>& terms = expected_[static_cast<std::size_t>(m.stack.back())];
    if (terms.empty()) {
      no_actions = true;  // Java's RuntimeException
      visited.pop_back();
      return;
    }
    std::vector<const GSymbol*> unmatched = terms;
    for (const GSymbol* t : terms) {
      const std::vector<Token> toks = match_terminal(*t, line, m.pos, symbols);
      for (const Token& tok : toks) {
        std::erase(unmatched, t);
        if (const std::vector<Action>* as = cell(m.stack.back(), t->key)) {
          for (const Action& a : *as) do_action(m, a, tok);
        }
      }
    }
    if (!unmatched.empty()) {
      Machine e = m;
      e.error = 1;
      e.got = std::u16string(line.substr(m.pos));
      if (m.last_tok && m.last_tok->kind == Token::Kind::TruncatedWhiteSpace) {
        e.expected = {grammar_->white_space()};
      } else {
        e.expected = unmatched;
      }
      results.add(std::move(e));
    }
    visited.pop_back();
  };
  exhaust(Machine{});
  if (too_many) return fail(Errc::Unsupported, "The line has too many ways to parse");
  if (no_actions) return fail(Errc::Unsupported, "Encountered a state with no actions");

  std::vector<ParseResult> out;
  for (const Machine& m : results) {
    ParseResult r;
    if (m.accepted) {
      r.accepted = true;
      // getTree: the end-of-input token on top, the instruction under it.
      if (m.tree.size() != 2) return fail(Errc::Unsupported, "An accepted parse left more than its tree");
      r.tree = m.tree.front();
    } else {
      r.got = m.got;
      std::set<std::string, JavaLess> suggestions;
      for (const GSymbol* t : m.expected) {
        for (std::string& s2 : terminal_suggestions(*t, m.got, symbols)) suggestions.insert(std::move(s2));
      }
      r.suggestions.assign(suggestions.begin(), suggestions.end());
    }
    out.push_back(std::move(r));
  }
  return out;
}

std::string Parser::dump() const {
  std::ostringstream o;
  o << "states " << states_.size() << "\n";
  for (std::size_t i = 0; i < states_.size(); ++i) {
    o << "state " << i;
    for (const Item& item : states_[i].kernel) o << " " << item.prod << "." << item.pos;
    o << "\n";
  }
  for (const auto& [k, v] : actions_) {
    o << "action " << k.first << " " << k.second;
    for (const Action& a : v) o << " " << a.name;
    o << "\n";
  }
  return o.str();
}

}  // namespace geryon::assembler
