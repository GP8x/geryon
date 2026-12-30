#include "geryon/asm/resolver.hh"

#include <algorithm>
#include <deque>
#include <map>
#include <set>
#include <sstream>

#include "geryon/asm/context_graph.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/address.hh"
#include "geryon/program/symbols.hh"

namespace geryon::assembler {

namespace {

std::string long_hex(std::int64_t v) {
  std::ostringstream o;
  o << std::hex << static_cast<std::uint64_t>(v);
  return o.str();
}

/// A state of the resolver's tree (AssemblyConstructState, AssemblyOperandState, AssemblyNopState).
struct AsmState;
using StatePtr = std::shared_ptr<const AsmState>;
struct AsmState {
  enum class Kind : std::uint8_t { Construct, Operand, Nop };
  Kind kind = Kind::Nop;
  std::vector<const Semantic*> path;
  int shift = 0, length = 0;
  const Semantic* sem = nullptr;  ///< a construct's
  std::vector<StatePtr> children;
  const GSymbol* terminal = nullptr;  ///< an operand's
  std::int64_t value = 0;
  const Operand* op = nullptr;
  /// WildAssemblyNopState and WildAssemblyOperandState: the wildcard, and the value it was given.
  std::optional<std::string> wildcard;
  std::optional<std::variant<std::int64_t, std::string>> choice;
};

bool state_equals(const AsmState& a, const AsmState& b) {
  if (a.kind != b.kind || a.shift != b.shift) return false;
  if (a.wildcard != b.wildcard || a.choice != b.choice) return false;  // the wild states' class and parts
  switch (a.kind) {
    case AsmState::Kind::Construct:
      if (a.sem != b.sem || a.children.size() != b.children.size()) return false;
      for (std::size_t i = 0; i < a.children.size(); ++i) {
        if (!state_equals(*a.children[i], *b.children[i])) return false;
      }
      return true;
    case AsmState::Kind::Operand: return a.value == b.value && a.op == b.op;
    case AsmState::Kind::Nop: return true;
  }
  return false;
}

std::string path_string(const std::vector<const Semantic*>& path) {
  std::string s = "[";
  for (std::size_t i = 0; i < path.size(); ++i) s += (i != 0 ? ", " : "") + path[i]->location();
  return s + "]";
}

struct GenCtx {
  std::vector<const Semantic*> path;
  int shift = 0;
  [[nodiscard]] GenCtx push(const Semantic* sem, int more) const {
    GenCtx g{path, shift + more};
    g.path.push_back(sem);
    return g;
  }
};

struct Proto {
  StatePtr state;
  Res patterns;
};

[[noreturn]] void limit_exceeded() { throw JavaError("LimitExceeded", "The line has too many encodings to try"); }

/// PatternUtils.collectLocation: the bits an expression reads from the instruction, ones.
PatternBlock collect_location(const Expr* e) {
  if (e == nullptr) return PatternBlock::nop();
  switch (e->kind) {
    case Expr::Kind::Plus:
    case Expr::Kind::Sub:
    case Expr::Kind::Mult:
    case Expr::Kind::LeftShift:
    case Expr::Kind::RightShift:
    case Expr::Kind::And:
    case Expr::Kind::Or:
    case Expr::Kind::Xor:
    case Expr::Kind::Div: {
      const std::optional<PatternBlock> both = collect_location(e->left).combine(collect_location(e->right));
      if (!both) throw JavaException("NullPointerException", "two fields' locations conflict");
      return *both;
    }
    case Expr::Kind::Minus:
    case Expr::Kind::Not: return collect_location(e->left);
    case Expr::Kind::TokenField: return PatternBlock::from_field(e->place(), MaskedLong::ONES);
    case Expr::Kind::OperandValue: {
      // Its operand's own expression, where that operand is in the constructor.
      const Constructor& cons = *e->constructor;
      const Operand& sym = cons.operands.at(static_cast<std::size_t>(e->operand));
      return collect_location(defining_expression(sym)).shift(compute_offset(sym, cons));
    }
    default: return PatternBlock::nop();  // context fields, constants, inst_start and the like
  }
}

class Resolver {
 public:
  Resolver(const ResolveSetup& setup) : s_(setup), grammar_(*setup.grammar) {
    const program::AddressSpace* space = setup.language->default_space();
    word_ = space != nullptr ? std::max(1U, space->word_size) : 1;
    vals_["inst_start"] = static_cast<std::int64_t>(setup.at / word_);
    context_ = setup.context.fill_mask();
  }

  Results resolve(const Node& tree);

 private:
  // Generation (AssemblyConstructStateGenerator and friends).
  void branch(const ParseNode& node, const Res& from_left, const GenCtx& gc, std::vector<Proto>& out, int depth);
  void hidden(const Table& table, const Res& from_left, const GenCtx& gc, std::vector<Proto>& out, int depth, const ParseNode* filler = nullptr);
  void apply_constructor(const GenCtx& gc, const Semantic* sem, const Res& from_left, const std::vector<const ParseNode*>& op_nodes, std::vector<Proto>& out,
                         int depth);
  void remaining(const GenCtx& parent, std::vector<std::optional<GenCtx>> child_gcs, const Res& from_left, const Semantic* sem,
                 const std::vector<const ParseNode*>& op_nodes, std::vector<StatePtr> children, std::vector<Proto>& out, int depth);
  void operand(const Operand& op, const ParseNode* node, const Res& from_left, const GenCtx& gc, std::vector<Proto>& out, int depth);
  // The wildcard assembler's (WildAssemblyTreeResolver.getStateGenerator).
  bool wild_operand(const Operand& op, const ParseNode* node, const Res& from_left, const GenCtx& gc, std::vector<Proto>& out, int depth);
  void wild_hidden(const Operand& op, const std::string& wildcard, const Res& from_left, const GenCtx& gc, std::vector<Proto>& out, int depth);
  /// A WildAssemblyParseHiddenNode: what a wild table's operands are given.
  const ParseNode* hidden_node(const std::string& wildcard);
  // Resolution, as Java's lazy streams run it: each result goes all the way through before the
  // next is made, so errors come in Java's order.
  using Emit = std::function<void(const Res&)>;
  void resolve_state(const AsmState& s, const Res& from_right, const Emit& emit);
  void resolve_children(const Res& from_right, const std::vector<StatePtr>& children, std::size_t k, const Emit& emit);
  // Post-processing.
  Results root_recursion(const Results& temp, const Node& tree);
  Results apply_recursion_path(std::vector<const Semantic*> path, const Res& child);
  Results resolve_patterns(const Semantic& sem, int shift, const Results& from_children);
  Results try_resolve_backfills(const Results& in);
  Results select_context(const Results& in);
  Results pending_backfills(const Results& in);
  Results filter_forbidden(const Results& in);
  Results filter_by_disassembly(const Results& in);
  bool equivalent(const Res& rec, const lang::ConstructorNode& state);

  void count() {
    if (++made_ > s_.limit) limit_exceeded();
    if (s_.stop != nullptr && (made_ & 255) == 0 && s_.stop->load(std::memory_order_relaxed)) throw JavaError("Canceled", "Stopped");
  }

  const ResolveSetup& s_;
  const Grammar& grammar_;
  unsigned word_ = 1;
  Vals vals_;
  PatternBlock context_;
  std::vector<Res> errors_;
  std::size_t made_ = 0;
  std::deque<ParseNode> hidden_store_;
  std::map<const ParseNode*, std::string> hidden_wildcards_;
};

// --- generation -----------------------------------------------------------------------------------

void Resolver::branch(const ParseNode& node, const Res& from_left, const GenCtx& gc, std::vector<Proto>& out, int depth) {
  for (const Semantic* sem : grammar_.semantics(*node.prod)) {
    // orderOpNodes: the parse's children in the constructor's operand order.
    const Constructor& cons = *sem->constructor();
    std::vector<const ParseNode*> op_nodes(cons.operands.size(), nullptr);
    std::size_t index = 0;
    for (std::size_t i = 0; i < node.prod->rhs.size(); ++i) {
      if (!node.prod->rhs[i]->takes_operand_index()) continue;
      if (index >= sem->indices().size()) throw JavaException("IndexOutOfBoundsException", "an operand index past the constructor's");
      const auto at = static_cast<std::size_t>(sem->indices()[index]);
      if (at >= op_nodes.size()) throw JavaException("ArrayIndexOutOfBoundsException", "an operand past the constructor's");
      op_nodes[at] = node.children[i].get();
      ++index;
    }
    apply_constructor(gc, sem, from_left, op_nodes, out, depth);
  }
}

void Resolver::hidden(const Table& table, const Res& from_left, const GenCtx& gc, std::vector<Proto>& out, int depth, const ParseNode* filler) {
  if (depth > 64) throw JavaError("StackOverflowError", "hidden tables nest too deeply");
  for (const Constructor* cons : table.constructors) {
    const Semantic* sem = grammar_.semantic(cons);
    if (sem == nullptr) throw JavaException("NullPointerException", "a constructor with no semantic");
    // getFiller: every operand the hidden node (a wild one: with the wildcard).
    apply_constructor(gc, sem, from_left, std::vector<const ParseNode*>(cons->operands.size(), filler), out, depth + 1);
  }
}

void Resolver::apply_constructor(const GenCtx& gc, const Semantic* sem, const Res& from_left, const std::vector<const ParseNode*>& op_nodes,
                                 std::vector<Proto>& out, int depth) {
  for (const Res& pat : sem->patterns()) {
    Res c = rec::combine(from_left, rec::shift(pat, gc.shift));
    if (c == nullptr) continue;
    c = apply_context_changes_forward(*sem, vals_, c);
    remaining(gc, std::vector<std::optional<GenCtx>>(sem->constructor()->operands.size()), c, sem, op_nodes, {}, out, depth);
  }
}

void Resolver::remaining(const GenCtx& parent, std::vector<std::optional<GenCtx>> child_gcs, const Res& from_left, const Semantic* sem,
                         const std::vector<const ParseNode*>& op_nodes, std::vector<StatePtr> children, std::vector<Proto>& out, int depth) {
  const Constructor& cons = *sem->constructor();
  const std::size_t i = children.size();
  if (i == cons.operands.size()) {
    auto st = std::make_shared<AsmState>();
    st->kind = AsmState::Kind::Construct;
    st->path = parent.path;
    st->shift = parent.shift;
    st->sem = sem;
    int end = 0;
    for (const StatePtr& c : children) end = std::max(end, c->shift + c->length);
    st->length = std::max(end - parent.shift, cons.min_length);
    st->children = std::move(children);
    count();
    out.push_back({std::move(st), from_left});
    return;
  }
  const Operand& op = cons.operands[i];
  int offset = op.rel_offset;
  if (op.offset_base != -1) {
    const auto base = static_cast<std::size_t>(op.offset_base);
    if (base >= i || !child_gcs[base]) throw JavaException("NullPointerException", "an operand placed after one not yet placed");
    offset += child_gcs[base]->shift - parent.shift + children[base]->length;
  }
  const GenCtx op_gc = parent.push(sem, offset);
  child_gcs[i] = op_gc;
  std::vector<Proto> protos;
  operand(op, op_nodes[i], from_left, op_gc, protos, depth);
  for (Proto& prot : protos) {
    std::vector<StatePtr> more = children;
    more.push_back(prot.state);
    remaining(parent, child_gcs, prot.patterns, sem, op_nodes, std::move(more), out, depth);
  }
}

const ParseNode* Resolver::hidden_node(const std::string& wildcard) {
  ParseNode& n = hidden_store_.emplace_back();
  hidden_wildcards_.emplace(&n, wildcard);
  return &n;
}

void Resolver::wild_hidden(const Operand& op, const std::string& wildcard, const Res& from_left, const GenCtx& gc, std::vector<Proto>& out, int depth) {
  // getWildHiddenStateGenerator: a table's constructors with the wildcard throughout
  // (WildAssemblyConstructStateGenerator), else the operand left open (WildAssemblyNopState).
  if (op.defining != nullptr && op.defining->kind == Symbol::Kind::Subtable) return hidden(*op.defining->table, from_left, gc, out, depth, hidden_node(wildcard));
  auto st = std::make_shared<AsmState>();
  st->kind = AsmState::Kind::Nop;
  st->path = gc.path;
  st->shift = gc.shift;
  st->length = op.min_length;
  st->op = &op;
  st->wildcard = wildcard;
  count();
  out.push_back({std::move(st), from_left});
}

bool Resolver::wild_operand(const Operand& op, const ParseNode* node, const Res& from_left, const GenCtx& gc, std::vector<Proto>& out, int depth) {
  if (node == nullptr) return false;
  if (const auto h = hidden_wildcards_.find(node); h != hidden_wildcards_.end()) {
    wild_hidden(op, h->second, from_left, gc, out, depth);
    return true;
  }
  // A wild non-terminal's branch: what it stands for.
  if (node->branch() && node->prod->wild) {
    if (node->children.size() != 1) throw AssertionFailed("a wild production with more than one symbol");
    operand(op, node->children[0].get(), from_left, gc, out, depth);
    return true;
  }
  if (node->branch() || node->token.kind != Token::Kind::Wild || node->token.wildcard == nullptr) return false;
  const GSymbol& term = *node->token.term;
  const Wildcard& w = *node->token.wildcard;
  const auto state = [&](AsmState::Kind kind, std::int64_t value, std::optional<std::variant<std::int64_t, std::string>> choice) {
    auto st = std::make_shared<AsmState>();
    st->kind = kind;
    st->path = gc.path;
    st->shift = gc.shift;
    st->length = op.min_length;
    st->terminal = &term;
    st->value = value;
    st->op = &op;
    st->wildcard = w.name;
    st->choice = std::move(choice);
    count();
    out.push_back({std::move(st), from_left});
  };
  switch (term.kind) {
    case GSymbol::Kind::WildSubtable: wild_hidden(op, w.name, from_left, gc, out, depth); return true;
    case GSymbol::Kind::WildNumericMap:
      // Each value the map has (in its HashMap's order) the wildcard takes, as its index.
      if (w.kind == Wildcard::Kind::Regex) return true;
      for (const std::int64_t key : term.number_keys) {
        if (w.test(key, nullptr)) state(AsmState::Kind::Operand, term.number_map.at(key), key);
      }
      return true;
    case GSymbol::Kind::WildStringMap:
      if (w.kind == Wildcard::Kind::Ranges || w.kind == Wildcard::Kind::Numeric) return true;
      for (const auto& [name, index] : term.string_map) {
        if (w.test(std::nullopt, &name)) state(AsmState::Kind::Operand, index, name);
      }
      return true;
    case GSymbol::Kind::WildString:
      if (w.test(std::nullopt, &term.str)) state(AsmState::Kind::Operand, 0, term.str);
      return true;
    case GSymbol::Kind::WildNumeric:
      if (w.kind == Wildcard::Kind::Regex) return true;
      if (w.kind == Wildcard::Kind::Ranges) {
        for (const std::int64_t v : w.values(s_.limit)) state(AsmState::Kind::Operand, v, v);
        return true;
      }
      state(AsmState::Kind::Nop, 0, std::nullopt);
      return true;
    default: return false;
  }
}

void Resolver::operand(const Operand& op, const ParseNode* node, const Res& from_left, const GenCtx& gc, std::vector<Proto>& out, int depth) {
  if (grammar_.wild() && wild_operand(op, node, from_left, gc, out, depth)) return;
  const auto leaf = [&](AsmState::Kind kind, const GSymbol* terminal, std::int64_t value) {
    auto st = std::make_shared<AsmState>();
    st->kind = kind;
    st->path = gc.path;
    st->shift = gc.shift;
    st->length = op.min_length;
    st->terminal = terminal;
    st->value = value;
    st->op = &op;
    count();
    out.push_back({std::move(st), from_left});
  };
  if (node == nullptr) {
    if (op.defining != nullptr && op.defining->kind == Symbol::Kind::Subtable) return hidden(*op.defining->table, from_left, gc, out, depth);
    return leaf(AsmState::Kind::Nop, nullptr, 0);
  }
  if (!node->branch() && node->token.numeric()) return leaf(AsmState::Kind::Operand, node->token.term, node->token.value);
  if (node->branch()) return branch(*node, from_left, gc, out, depth + 1);
  if (node->token.term->takes_operand_index()) return leaf(AsmState::Kind::Operand, node->token.term, 0);
  throw AssertionFailed("a parse node the generator doesn't take");
}

// --- resolution -------------------------------------------------------------------------------------

void Resolver::resolve_children(const Res& from_right, const std::vector<StatePtr>& children, std::size_t k, const Emit& emit) {
  if (k == 0) {
    emit(from_right);
    return;
  }
  resolve_state(*children[k - 1], from_right, [&](const Res& r) { resolve_children(r, children, k - 1, emit); });
}

void Resolver::resolve_state(const AsmState& s, const Res& from_right, const Emit& emit) {
  if (s.wildcard && s.kind != AsmState::Kind::Construct) {
    // WildAssemblyNopState and WildAssemblyOperandState: as their bases resolve, each with where
    // the wildcard's bits are (PatternUtils.collectLocation of the operand's expression).
    AsmState base = s;
    base.wildcard.reset();
    const Expr* exp = defining_expression(*s.op);
    WildInfo info;
    info.wildcard = *s.wildcard;
    for (const Semantic* sem : s.path) info.path.push_back(sem->constructor());
    info.location = collect_location(exp).shift(s.shift);
    info.expression = exp;
    info.choice = s.choice;
    resolve_state(base, from_right, [&](const Res& r) { emit(rec::with_wild_info(r, info)); });
    return;
  }
  switch (s.kind) {
    case AsmState::Kind::Nop: emit(rec::nop_left_sibling(from_right)); return;
    case AsmState::Kind::Operand: {
      const Operand& op = *s.op;
      const int bits = s.terminal->kind == GSymbol::Kind::Numeric || s.terminal->kind == GSymbol::Kind::NumericMap ? s.terminal->bits : 0;
      const Expr* exp = op.expression;
      if (exp == nullptr) {
        if (op.defining == nullptr) throw JavaException("NullPointerException", "an operand with no expression");
        exp = defining_expression(op);
      }
      const std::string desc = "Solution to " + op.name + " : " + std::to_string(op.symbol_id) + " in " + long_hex(s.value) + " = " + (exp != nullptr ? exp->str() : "null");
      const Res sol = rec::shift(solve_or_backfill(exp, s.value, bits, vals_, nullptr, desc), s.shift);
      if (sol->is_error()) {
        errors_.push_back(sol);
        return;
      }
      if (sol->is_backfill()) {
        emit(rec::with_right(rec::combine_backfill(from_right, sol), from_right));
        return;
      }
      const Res combined = rec::combine(from_right, sol);
      if (combined == nullptr) {
        errors_.push_back(rec::error("Pattern/operand conflict", "Resolving " + s.terminal->key));
        return;
      }
      count();
      emit(rec::with_constructor(rec::with_right(combined, from_right), nullptr));
      return;
    }
    case AsmState::Kind::Construct: break;
  }
  const Semantic& sem = *s.sem;
  const std::string desc = "Resolving constructor: " + sem.location();
  resolve_children(from_right, s.children, s.children.size(), [&](const Res& from_children) {
    const Res ar = solve_context_changes(sem, from_children, vals_);
    if (ar->is_error()) {
      errors_.push_back(ar);
      return;
    }
    if (ar->is_backfill()) throw AssertionFailed("a backfill from solving context changes");
    const Res pat = solve_context_changes_for_forbids(ar, sem, vals_);
    for (const Res& p : sem.upatterns()) {
      const Res combined = rec::combine(pat, rec::shift(p, s.shift));
      if (combined == nullptr) {
        errors_.push_back(rec::error("Pattern conflict", "Resolving " + sem.location() + " in " + path_string(s.path)));
        continue;
      }
      count();
      emit(rec::with_constructor(rec::parent(combined, desc, static_cast<int>(s.children.size())), sem.constructor()));
    }
  });
}

// --- post-processing ----------------------------------------------------------------------------------

/// ResultSet.apply over the results that aren't errors (named so ADL can't find std::apply, which
/// GCC 13 tries and fails to instantiate).
template <typename F>
Results map_results(const Results& in, F&& f) {
  Results out;
  for (const Res& r : in) {
    if (r->is_backfill()) throw AssertionFailed("a backfill among the results");
    out.add(r->is_error() ? r : f(r));
  }
  return out;
}

Results Resolver::root_recursion(const Results& temp, const Node& tree) {
  if (s_.graph == nullptr || grammar_.pure_recursion(tree->prod->lhs->name) == nullptr) return temp;
  Results out;
  for (const Res& ar : temp) {
    if (ar->is_error()) {
      out.add(ar);
      continue;
    }
    // A record with no path is dropped (Q17).
    for (const std::vector<const Semantic*>& path : s_.graph->optimal_applications(context_, ar->ctx)) out.absorb(apply_recursion_path(path, ar));
  }
  return out;
}

Results Resolver::apply_recursion_path(std::vector<const Semantic*> path, const Res& child) {
  Results results;
  results.add(child);
  while (!path.empty()) {
    const Semantic* sem = path.back();
    path.pop_back();
    if (sem->indices().empty()) throw JavaException("IndexOutOfBoundsException", "a prefix with no operand");
    const Constructor& cons = *sem->constructor();
    const Operand& op = cons.operands[static_cast<std::size_t>(sem->indices()[0])];
    if (op.offset_base != -1) throw AssertionFailed("TODO");
    const int offset = op.rel_offset;
    Results parented;
    for (const Res& r : results) parented.add(rec::parent(r, "Resolving recursive constructor: " + cons.loc(), 1));
    results = map_results(parented, [&](const Res& rp) { return rec::shift(rp, offset); });
    results = map_results(resolve_patterns(*sem, 0, results), [&](const Res& rp) { return rec::with_constructor(rp, &cons); });
  }
  return results;
}

Results Resolver::resolve_patterns(const Semantic& sem, int shift, const Results& from_children) {
  Results r = map_results(from_children, [&](const Res& rp) { return solve_context_changes(sem, rp, vals_); });
  r = map_results(r, [&](const Res& rp) { return solve_context_changes_for_forbids(rp, sem, vals_); });
  std::vector<Res> patterns;
  for (const Res& p : sem.upatterns()) patterns.push_back(rec::shift(p, shift));
  Results out;
  for (const Res& rp : r) {
    if (rp->is_error()) {
      out.add(rp);
      continue;
    }
    for (const Res& p : patterns) {
      const Res combined = rec::combine(rp, p);
      if (combined == nullptr) {
        out.add(rec::error_from("The patterns conflict " + p->line(), p));
        continue;
      }
      count();
      out.add(rec::check_not_forbidden(rec::with_description(combined, p->description)));
    }
  }
  return try_resolve_backfills(out);
}

Results Resolver::try_resolve_backfills(const Results& in) {
  Results out;
  for (Res ar : in) {
    while (true) {
      if (ar->is_error() || ar->backfills.empty()) {
        out.add(ar);
        break;
      }
      const Res next = backfill_all(ar, vals_);
      if (next->is_error() || next->is_backfill() || resolution_equals(next, ar)) {
        out.add(next);
        break;
      }
      ar = next;
    }
  }
  return out;
}

Results Resolver::select_context(const Results& in) {
  const Res ctx = rec::context_only(context_, "Selecting context");
  return map_results(in, [&](const Res& rp) -> Res {
    Res check = rec::combine(rp, ctx);
    if (check == nullptr) return rec::error("Incompatible context", "resolving", {rp});
    return check;
  });
}

Results Resolver::pending_backfills(const Results& in) {
  const program::AddressSpace* space = s_.language->default_space();
  Results first = map_results(in, [&](const Res& rp) -> Res {
    if (rp->backfills.empty()) return rp;
    // at.add(length): past the space's end, Java's AddressOutOfBoundsException.
    const auto len = static_cast<std::uint64_t>(rp->instruction_length());
    if (space != nullptr && (s_.at + len < s_.at || s_.at + len - 1 > space->max_offset())) {
      throw JavaException("AddressOutOfBoundsException", "inst_next is past the space's end");
    }
    const auto next = static_cast<std::int64_t>((s_.at + len) / word_);
    vals_["inst_next"] = next;
    vals_["inst_next2"] = next;
    return backfill_all(rp, vals_);
  });
  return map_results(first, [](const Res& rp) -> Res {
    if (!rp->backfills.empty()) return rec::error("Solution is incomplete", "failed backfill", {rp});
    return rp;
  });
}

Results Resolver::filter_forbidden(const Results& in) {
  return map_results(in, [](const Res& rp) { return rec::check_not_forbidden(rp); });
}

bool Resolver::equivalent(const Res& rec, const lang::ConstructorNode& state) {
  const Language& L = *s_.language;
  const auto constructor_of = [&](const lang::ConstructorNode& n) -> const Constructor* {
    if (n.table < 0) return nullptr;
    const Table* t = L.table_by_symbol_id(n.table);
    if (t == nullptr || n.constructor < 0 || static_cast<std::size_t>(n.constructor) >= t->constructors.size()) return nullptr;
    return t->constructors[static_cast<std::size_t>(n.constructor)];
  };
  const Constructor* ct = constructor_of(state);
  if (ct == nullptr) throw JavaException("NullPointerException", "a disassembled state without a constructor");
  // getPureRecursion: one piece, an operand, whose state is a constructor of the same table.
  const lang::ConstructorNode* sub = nullptr;
  if (ct->pieces.size() == 1 && !ct->pieces[0].empty() && ct->pieces[0][0] == '\n') {
    const auto idx = static_cast<std::size_t>(ct->pieces[0][1] - 'A');
    if (idx < state.operands.size()) {
      const Constructor* sc = constructor_of(state.operands[idx]);
      if (sc != nullptr && sc->table == ct->table) sub = &state.operands[idx];
    }
  }
  const auto as_patterns = [](const Res& r) {
    if (r == nullptr || !r->is_patterns()) throw JavaException("ClassCastException", "a child that isn't patterns");
    return r;
  };
  if (sub != nullptr) {
    if (ct == rec->cons) {
      if (rec->children.empty()) throw JavaException("IndexOutOfBoundsException", "no child for a recursion");
      return equivalent(as_patterns(rec->children[0]), *sub);
    }
    return equivalent(rec, *sub);
  }
  if (ct != rec->cons) return false;
  const std::vector<int> printed = ct->ops_print_order();
  for (std::size_t i = 0; i < ct->operands.size(); ++i) {
    const Operand& op = ct->operands[i];
    if (op.defining == nullptr || op.defining->kind != Symbol::Kind::Subtable) continue;
    if (std::ranges::find(printed, static_cast<int>(i)) == printed.end()) continue;
    if (i >= rec->children.size()) throw JavaException("IndexOutOfBoundsException", "a child past the record's");
    if (i >= state.operands.size()) return false;
    if (!equivalent(as_patterns(rec->children[i]), state.operands[i])) return false;
  }
  return true;
}

Results Resolver::filter_by_disassembly(const Results& in) {
  const Language& L = *s_.language;
  auto* sleigh = const_cast<lang::SleighDisassembler*>(L.disassembler());
  // The input context as the disassembler's context words (big-endian bytes, four a word).
  std::vector<std::uint8_t> bytes = context_.to_bytes(L.context_bytes());
  while (bytes.size() % 4 != 0) bytes.push_back(0);
  std::vector<std::uint32_t> words;
  for (std::size_t i = 0; i < bytes.size(); i += 4) {
    words.push_back((static_cast<std::uint32_t>(bytes[i]) << 24) | (static_cast<std::uint32_t>(bytes[i + 1]) << 16) | (static_cast<std::uint32_t>(bytes[i + 2]) << 8) | bytes[i + 3]);
  }
  return map_results(in, [&](const Res& rp) -> Res {
    if (L.alignment() != 1 && s_.at % static_cast<std::uint64_t>(L.alignment()) != 0) {
      return rec::error_from("Disassembly failed: Instructions must be aligned on " + std::to_string(L.alignment()) + "byte boundary.", rp);
    }
    const std::vector<std::int8_t>& v = rp->ins.vals();
    if (v.empty()) return rec::error_from("Disassembly failed: invalid memory", rp);
    std::vector<std::byte> ins(v.size());
    for (std::size_t i = 0; i < v.size(); ++i) ins[i] = static_cast<std::byte>(v[i]);
    if (sleigh == nullptr) return rp;
    auto tree = sleigh->constructor_tree(ins, s_.at, words);
    if (!tree) {
      const program::Address a{L.default_space(), s_.at};
      return rec::error_from("Disassembly failed: Unable to resolve constructor at " + program::ghidra_address_string(a), rp);
    }
    if (!equivalent(rp, *tree)) return rec::error_from("Disassembly prototype mismatch", rp);
    return rp;
  });
}

Results Resolver::resolve(const Node& tree) {
  const Res empty = rec::nop("Empty");
  std::vector<Proto> protos;
  branch(*tree, empty, GenCtx{}, protos, 0);
  // distinct: the first of equal states, in order.
  std::vector<StatePtr> states;
  for (const Proto& p : protos) {
    if (std::ranges::none_of(states, [&](const StatePtr& s) { return state_equals(*s, *p.state); })) states.push_back(p.state);
  }
  Results results;
  for (const StatePtr& s : states) resolve_state(*s, empty, [&](const Res& r) { results.add(r); });
  results = root_recursion(results, tree);
  results = select_context(results);
  results = pending_backfills(results);
  results = filter_forbidden(results);
  results = filter_by_disassembly(results);
  for (const Res& e : errors_) results.add(e);
  return results;
}

}  // namespace

Res solve_context_changes(const Semantic& sem, Res res, const Vals& vals) {
  const std::vector<ContextChange>& changes = sem.constructor()->changes;
  for (auto it = changes.rbegin(); it != changes.rend(); ++it) {
    if (!it->op) continue;
    const MaskedLong req = res->ctx.read_context_op(it->place);
    if (req == MaskedLong::UNKS) continue;
    res = rec::mask_out(res, it->place);
    const Res sol = solve_or_backfill(it->expression, req, vals, res, "Solution to " + it->str());
    if (sol->is_error()) return rec::error_from(sol->error, res);
    if (sol->is_patterns()) {
      const Res check = rec::combine(res, sol);
      if (check == nullptr) return rec::error_from("A context change caused a conflict: " + sol->str(), res);
      res = check;
    } else {
      res = rec::combine_backfill(res, sol);
    }
  }
  return res;
}

Res apply_context_changes_forward(const Semantic& sem, const Vals& vals, Res from_left) {
  for (const ContextChange& c : sem.constructor()->changes) {
    if (!c.op) continue;
    const MaskedLong v = value_for_resolution(c.expression, vals, from_left);
    from_left = rec::write_context_op(from_left, c.place, v);
  }
  return from_left;
}

Res solve_context_changes_for_forbids(const Res& r, const Semantic& sem, const Vals& vals) {
  if (r->forbids.empty()) return r;
  std::vector<Res> kept;
  for (const Res& f : rec::forbids_in_order(r)) {
    const Res t = solve_context_changes(sem, f, vals);
    if (t->is_patterns()) kept.push_back(t);
  }
  auto out = std::make_shared<Resolution>(*r);
  out->forget_hash();
  out->forbids.clear();
  return rec::with_forbids(out, kept);
}

Res backfill_all(const Res& r, const Vals& vals) {
  if (r->backfills.empty()) return r;
  Res res = r;
  bool again = true;
  while (again) {
    again = false;
    for (const Res& bf : res->backfills) {
      // bf.solve(solver, vals, this): against the original record.
      Res ar;
      try {
        const Res sol = solve(bf->exp, bf->goal, vals, rec::truncate(r, bf->offset), 0, bf->description);
        ar = sol->is_error() ? sol : rec::shift(sol, bf->offset);
      } catch (const NeedsBackfill&) {
        ar = rec::error("Solution still requires backfill", bf->description);
      } catch (const UnsupportedOp& e) {
        ar = rec::error(std::string("Unsupported: ") + e.what(), bf->description);
      }
      if (ar->is_error()) continue;
      const Res check = rec::combine_less_backfill(res, ar, bf);
      if (check == nullptr) return rec::error_from("Conflict: Backfill " + bf->description, res);
      res = check;
      again = true;
      break;
    }
  }
  return res;
}

Results resolve_tree(const ResolveSetup& setup, const Node& tree) {
  const rec::WildScope wild_records(setup.grammar->wild());
  Resolver r(setup);
  return r.resolve(tree);
}

Results resolve_line(const ResolveSetup& setup, const Parser& parser, const NumericSymbols& symbols, std::u16string_view line) {
  if (!setup.context.is_full_mask() || (setup.language->context_bytes() != 0 && setup.context.length() < setup.language->context_bytes())) {
    throw JavaException("AssemblyError", "Context must be fully-specified (full length, no shift, no unknowns)");
  }
  auto parsed = parser.parse(line, symbols);
  if (!parsed) throw JavaError("LimitExceeded", parsed.error().message);
  if (std::ranges::none_of(*parsed, [](const ParseResult& p) { return p.accepted; })) throw JavaException("AssemblySyntaxException", "no accepted parse");
  Results results;
  for (const ParseResult& p : *parsed) {
    if (!p.accepted) {
      results.add(rec::error(p.describe(), "Parsing"));
      continue;
    }
    results.absorb(resolve_tree(setup, p.tree));
  }
  return results;
}

}  // namespace geryon::assembler
