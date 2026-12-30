#include "geryon/asm/solver.hh"

#include <deque>
#include <set>

namespace geryon::assembler {

namespace {

using K = Expr::Kind;

[[noreturn]] void npe(const std::string& what) { throw JavaException("NullPointerException", what); }

const Expr& need(const Expr* e) {
  if (e == nullptr) npe("a null expression");
  return *e;
}

std::int64_t need_val(const Vals& vals, std::string_view name) {
  const auto it = vals.find(name);
  if (it == vals.end()) npe(std::string(name) + " has no value");
  return it->second;
}

/// ConstantValueSolver.checkConstAgrees.
Res check_const_agrees(const MaskedLong& value, const MaskedLong& goal, const std::string& description) {
  if (!value.agrees(goal)) return rec::error("Constant value " + value.str() + " does not agree with child requirements", description);
  return rec::nop(description);
}

// --- binary operators ---------------------------------------------------------------------

MaskedLong compute(K k, const MaskedLong& l, const MaskedLong& r) {
  switch (k) {
    case K::Plus: return l.add(r);
    case K::Sub: return l.subtract(r);
    case K::Mult: return l.multiply(r);
    case K::Div: return l.divide_signed(r);
    case K::LeftShift: return l.shift_left(r);
    case K::RightShift: return l.shift_right(r);
    case K::And: return l.and_(r);
    case K::Or: return l.or_(r);
    case K::Xor: return l.xor_(r);
    default: throw AssertionFailed("not a binary expression");
  }
}

MaskedLong compute_unary(K k, const MaskedLong& v) { return k == K::Minus ? v.negate() : v.not_(); }

/// computeLeft: solve `X op r = goal` for X.
MaskedLong compute_left(K k, const MaskedLong& r, const MaskedLong& goal) {
  switch (k) {
    case K::Plus: return goal.subtract(r);
    case K::Sub: return r.add(goal);
    case K::Mult: {
      const MaskedLong l = goal.inv_multiply_unsigned(r);
      if (l.multiply(r).agrees(goal)) return l;
      throw SolverError("Encountered unsolvable multiplication: " + r.str() + "*x = " + goal.str());
    }
    case K::Div: return goal.multiply(r);
    case K::LeftShift: return goal.inv_shift_left(r);
    case K::RightShift: return goal.inv_shift_right(r);
    case K::And: return goal.inv_and(r);
    case K::Or: return goal.inv_or(r);
    case K::Xor: return goal.xor_(r);
    default: throw AssertionFailed("not a binary expression");
  }
}

/// computeRight: solve `l op X = goal` for X.
MaskedLong compute_right(K k, const MaskedLong& l, const MaskedLong& goal) {
  switch (k) {
    case K::Sub: return l.subtract(goal);
    case K::Div:
      if (l == goal) return MaskedLong::from_long(1);
      throw SolverError("Encountered a division of the form A / x = B, where A != B. x has many solutions not easily expressed with masking.");
    case K::LeftShift:
    case K::RightShift: {
      std::int64_t acc = 0, bit = 1;
      for (int i = 0; i < 64; ++i) {
        const MaskedLong shifted = k == K::LeftShift ? l.shift_left(std::int64_t{i}) : l.shift_right(std::int64_t{i});
        if (shifted.agrees(goal)) acc |= bit;
        bit = jshl(bit, 1);
      }
      if (jbitcount(acc) == 1) return MaskedLong::from_long(jntz(acc));
      throw SolverError(k == K::LeftShift ? "Cannot solve for the left shift amount: " + goal.str() + " = " + l.str() + " << L"
                                          : "Cannot solve for the right shift amount: " + goal.str() + " = " + l.str() + " >> R");
    }
    default: return compute_left(k, l, goal);
  }
}

Res solve_impl(const Expr& e, const MaskedLong& goal, const Vals& vals, const Res& cur, unsigned hints, const std::string& description);

Res solve_left_side_default(const Expr& e, const MaskedLong& r, const MaskedLong& goal, const Vals& vals, const Res& cur, unsigned hints,
                            const std::string& description) {
  return solve(e.left, compute_left(e.kind, r, goal), vals, cur, hints, description);
}

Res solve_right_side_default(const Expr& e, const MaskedLong& l, const MaskedLong& goal, const Vals& vals, const Res& cur, unsigned hints,
                             const std::string& description) {
  return solve(e.right, compute_right(e.kind, l, goal), vals, cur, hints, description);
}

// --- multiplication (MultExpressionSolver) -------------------------------------------------

/// ResultTracker: the first backfill and the first error, thrown or returned.
struct Tracker {
  Res backfill_res, error_res;
  std::optional<std::string> backfill_exc;  ///< its symbol
  enum class Err : std::uint8_t { None, Solver, Unsupported } error_exc = Err::None;
  std::string error_msg;

  /// trySolverFunc: a patterns record, or nothing (what it was is remembered).
  template <typename F>
  Res attempt(F&& f) {
    try {
      Res sol = f();
      if (sol == nullptr) return nullptr;
      if (sol->is_backfill()) {
        if (backfill_res == nullptr && !backfill_exc) backfill_res = sol;
      } else if (sol->is_error()) {
        if (error_res == nullptr && error_exc == Err::None) error_res = sol;
      } else {
        return sol;
      }
    } catch (const NeedsBackfill& e) {
      if (backfill_res == nullptr && !backfill_exc) backfill_exc = e.symbol;
    } catch (const SolverError& e) {
      if (error_res == nullptr && error_exc == Err::None) {
        error_exc = Err::Solver;
        error_msg = e.what();
      }
    } catch (const UnsupportedOp& e) {
      if (error_res == nullptr && error_exc == Err::None) {
        error_exc = Err::Unsupported;
        error_msg = e.what();
      }
    }
    return nullptr;
  }

  Res best(const MaskedLong& r, const MaskedLong& goal) const {
    if (backfill_exc) throw NeedsBackfill(*backfill_exc);
    if (backfill_res != nullptr) return backfill_res;
    if (error_exc == Err::Solver) throw SolverError(error_msg);
    if (error_exc == Err::Unsupported) throw UnsupportedOp(error_msg);
    if (error_res != nullptr) return error_res;
    throw SolverError("Encountered unsolvable multiplication: " + r.str() + "*x = " + goal.str());
  }
};

/// solveLeftSide (and, with the sides swapped, solveRightSide): the known side `r`, the other
/// expression `x`.
Res mult_solve_side(const Expr& x, const MaskedLong& r, const MaskedLong& goal, const Vals& vals, const Res& cur, unsigned hints,
                    const std::string& description) {
  Tracker tracker;
  Res sol = tracker.attempt([&] { return solve(&x, compute_left(K::Mult, r, goal), vals, cur, hints, description); });
  if (sol != nullptr) return sol;
  if ((hints & hint::kRepetition) != 0) return tracker.best(r, goal);
  const int unks_right = jntz(goal.mask());
  const int unks_left = jnlz(goal.mask());
  const int known = 64 - unks_right - unks_left;
  const auto try_rep = [&](const MaskedLong& rep_goal) -> Res {
    const MaskedLong l = rep_goal.divide_unsigned(r);
    if (l.multiply(r).agrees(goal)) return solve(&x, l, vals, cur, hints | hint::kRepetition, description);
    return nullptr;
  };
  if (jbitcount(goal.mask()) == known) {
    int reps = (unks_right + known - 1) / known;
    std::int64_t rep_msk = goal.mask(), rep_val = goal.value();
    for (int i = 0; i < reps; ++i) {
      rep_msk = jshr(rep_msk, known) | rep_msk;
      rep_val = jshr(rep_val, known) | rep_val;
    }
    if (reps > 0) {
      const MaskedLong right_goal = MaskedLong::from_mask_and_value(rep_msk, rep_val);
      sol = tracker.attempt([&] { return try_rep(right_goal); });
      if (sol != nullptr) return sol;
    }
    reps = (unks_left + known - 1) / known;
    for (int i = 0; i < reps; ++i) rep_val = jshl(rep_val, known) | rep_val;
    for (int i = unks_left - 1; i >= 0; --i) {
      rep_msk = jshr(-1, i);
      const MaskedLong left_goal = MaskedLong::from_mask_and_value(rep_msk, rep_val);
      sol = tracker.attempt([&] { return try_rep(left_goal); });
      if (sol != nullptr) return sol;
    }
  }
  return tracker.best(r, goal);
}

// --- shifts with both sides unknown -----------------------------------------------------

Res shift_two_sided(const Expr& e, const MaskedLong& goal, const Vals& vals, const Res& cur, unsigned hints, const std::string& description) {
  const bool left = e.kind == K::LeftShift;
  const unsigned mine = left ? hint::kLeftShift : hint::kRightShift;
  if ((hints & mine) != 0) throw NeedsBackfill("_two_sided_");
  const unsigned with = hints | mine;
  const auto attempt = [&](int shift) -> Res {
    try {
      const MaskedLong reqr = MaskedLong::from_long(shift);
      const MaskedLong reql = compute_left(e.kind, reqr, goal);
      const Res lres = solve(e.left, reql, vals, cur, with, description);
      if (lres->is_error()) throw SolverError("Solving left failed");
      const Res rres = solve(e.right, reqr, vals, cur, hints, description);
      if (rres->is_error()) throw SolverError("Solving right failed");
      Res sol = rec::combine(lres, rres);
      if (sol == nullptr) throw SolverError("Left and right solutions conflict for shift=" + std::to_string(shift));
      return sol;
    } catch (const SolverError&) {
    } catch (const UnsupportedOp&) {
    }
    return nullptr;
  };
  if (left) {
    const int max = jntz(goal.value());
    if (max == 64) {
      try {
        Res lres = solve(e.left, goal, vals, cur, with, description);
        if (lres->is_error()) throw SolverError("Solving left:=0 failed");
        return lres;
      } catch (const SolverError&) {
      } catch (const UnsupportedOp&) {
      }
    }
    for (int shift = max; shift >= 0; --shift) {
      if (Res sol = attempt(shift)) return sol;
    }
  } else {
    const int max = jnlz(goal.value());
    for (int shift = 0; shift <= max; ++shift) {
      if (Res sol = attempt(shift)) return sol;
    }
  }
  throw NeedsBackfill("_two_sided_");
}

// --- OR with both sides unknown (OrExpressionSolver) ---------------------------------------

const Expr kZero{};  // ConstantValue(0)

void collect_components(const Expr& e, std::int64_t shift, std::map<std::int64_t, const Expr*>& fields, const Vals& vals, const Res& cur) {
  if (e.kind == K::Or) {
    collect_components(need(e.left), shift, fields, vals, cur);
    collect_components(need(e.right), shift, fields, vals, cur);
    return;
  }
  if (e.kind == K::LeftShift || e.kind == K::RightShift) {
    std::optional<MaskedLong> adj;
    try {
      adj = expr_value(e.right, vals, cur);
    } catch (const NeedsBackfill&) {
      throw SolverError("Variable shifts break field catenation solver");
    }
    if (!adj || !adj->fully_defined()) throw SolverError("Variable shifts break field catenation solver");
    collect_components(need(e.left), e.kind == K::LeftShift ? jadd(shift, adj->value()) : jsub(shift, adj->value()), fields, vals, cur);
    return;
  }
  const bool had = fields.contains(shift);
  fields[shift] = &e;
  if (had) throw SolverError("Two 'fields' at the same shift indicates conflict");
}

Res try_catenation(const Expr& e, const MaskedLong& goal, const Vals& vals, const Res& cur, unsigned hints, const std::string& description) {
  std::map<std::int64_t, const Expr*> fields;
  collect_components(e, 0, fields, vals, cur);
  fields.try_emplace(0, &kZero);
  fields[64] = &kZero;
  std::int64_t lo = 0;
  const Expr* field = nullptr;
  Res result = rec::nop(description);
  for (const auto& [hi, fe] : fields) {
    if (hi == 0) {
      field = fe;
      continue;
    }
    const MaskedLong part = goal.shift_left(jsub(64, hi)).shift_right_positional(jadd(jsub(64, hi), lo));
    const Res sol = solve(field, part, vals, cur, hints, description + " with shift " + std::to_string(lo));
    if (sol->is_error()) return sol;
    result = rec::combine(result, sol);
    if (result == nullptr) throw SolverError("Solutions to individual fields produced conflict");
    lo = hi;
    field = fe;
  }
  return result;
}

MaskedLong circ_shift_f(const MaskedLong& gval, int size, int dir, const MaskedLong& goal) { return goal.shift_circular(gval, size, 1 - dir); }

MaskedLong circ_shift_g(const MaskedLong& fval, int size, int dir, const MaskedLong& goal) {
  for (int i = 0; i < size; ++i) {
    if (fval.shift_circular(i, size, dir).agrees(goal)) return MaskedLong::from_long(i);
  }
  throw SolverError("Cannot solve for the circular shift amount");
}

Res solve_circular(const Expr* value, const Expr* shift_exp, int size, int dir, const MaskedLong& goal, const Vals& vals, const Res& cur, unsigned hints,
                   const std::string& description) {
  std::optional<MaskedLong> v = expr_value(value, vals, cur);
  std::optional<MaskedLong> sh = expr_value(shift_exp, vals, cur);
  if (v && !v->fully_defined()) v.reset();
  if (sh && sh->fully_defined()) sh.reset();  // Java's test is inverted (Q15)
  if (v && sh) throw AssertionFailed("Should not have constants when solving special forms");
  if (v) return solve(shift_exp, circ_shift_g(*v, size, dir, goal), vals, cur, hints, description);
  if (sh) return solve(value, circ_shift_f(*sh, size, dir, goal), vals, cur, hints, description);
  if ((hints & hint::kCircularShift) != 0) throw SolverError("Already guessing circular shift amount. Try to express a double-shift as a shift by sum.");
  const unsigned with = hints | hint::kCircularShift;
  for (int shift = 0; shift < size; ++shift) {
    try {
      const MaskedLong req_shift = MaskedLong::from_long(shift);
      const MaskedLong req_value = circ_shift_f(req_shift, size, dir, goal);
      const Res res_value = solve(value, req_value, vals, cur, with, description);
      if (res_value->is_error()) throw SolverError("Solving f failed: " + res_value->error);
      const Res res_shift = solve(shift_exp, req_shift, vals, cur, hints, description);
      if (res_shift->is_error()) throw SolverError("Solving g failed: " + res_shift->error);
      Res sol = rec::combine(res_value, res_shift);
      if (sol == nullptr) throw SolverError("value and shift solutions conflict for shift=" + std::to_string(shift));
      return sol;
    } catch (const SolverError&) {
    } catch (const UnsupportedOp&) {
    }
  }
  throw SolverError("Could not solve circular shift with variable bits and shift amount");
}

Res try_circular(const Expr& e, const MaskedLong& goal, const Vals& vals, const Res& cur, unsigned hints, const std::string& description) {
  const Expr& l = need(e.left);
  const Expr& r = need(e.right);
  int leftdir = 0;
  if (l.kind == K::LeftShift && r.kind == K::RightShift) {
    leftdir = 0;
  } else if (l.kind == K::RightShift && r.kind == K::LeftShift) {
    leftdir = 1;
  } else {
    throw SolverError("Not a circular shift");
  }
  if (!expr_equals(need(l.left), need(r.left))) throw SolverError("Not a circular shift");
  const Expr* shift_exp = nullptr;
  int size = -1, dir = -1;
  const Expr& s1 = need(l.right);
  const Expr& s2 = need(r.right);
  const auto known_size = [&](const Expr& c) -> std::optional<int> {
    const std::optional<MaskedLong> cc = expr_value(&c, vals, cur);
    if (!cc) npe("a circular shift's size");
    if (cc->fully_defined()) return static_cast<int>(static_cast<std::int32_t>(cc->value()));
    return std::nullopt;
  };
  if (s1.kind == K::Sub) {
    shift_exp = s1.right;
    if (expr_equals(need(shift_exp), s2)) {
      if (auto sz = known_size(need(s1.left))) {
        dir = 1 - leftdir;
        size = *sz;
      }
    }
  }
  if (dir == -1 && s2.kind == K::Sub) {
    shift_exp = s2.right;
    if (expr_equals(need(shift_exp), s1)) {
      if (auto sz = known_size(need(s2.left))) {
        dir = leftdir;
        size = *sz;
      }
    }
  }
  if (dir == -1) throw SolverError("Not a circular shift (or of known size)");
  return solve_circular(l.left, shift_exp, size, dir, goal, vals, cur, hints, description);
}

/// The expression matchers (sleigh/expr/match), enough for MATCHERS.neqConst.
struct Matcher {
  enum class Type : std::uint8_t { Any, Binary, Commutative, Constant, FieldSize, Operand, Unary };
  Type type = Type::Any;
  std::vector<K> ops;  ///< empty: any expression
  const Matcher* left = nullptr;
  const Matcher* right = nullptr;
  std::int64_t value = 0;
};
using Bindings = std::map<const Matcher*, const Expr*>;

bool identically_defined(const Expr& a, const Expr& b) {
  if (a.kind != b.kind) return false;
  switch (a.kind) {
    case K::EndInstruction:
    case K::Next2Instruction:
    case K::StartInstruction: return true;
    case K::Constant: return a.value == b.value;
    case K::Minus:
    case K::Not: return identically_defined(need(a.left), need(b.left));
    case K::TokenField:
    case K::ContextField: return a.bit_start == b.bit_start && a.bit_end == b.bit_end && a.sign_bit == b.sign_bit;
    case K::OperandValue: return a.constructor == b.constructor && a.operand == b.operand;
    default: return identically_defined(need(a.left), need(b.left)) && identically_defined(need(a.right), need(b.right));
  }
}

bool match(const Matcher& m, const Expr* e, Bindings& result, std::deque<Expr>& scratch) {
  if (e == nullptr) return false;
  if (!m.ops.empty() && std::ranges::find(m.ops, e->kind) == m.ops.end()) return false;
  bool details = true;
  switch (m.type) {
    case Matcher::Type::Any: break;
    case Matcher::Type::Binary: details = match(*m.left, e->left, result, scratch) && match(*m.right, e->right, result, scratch); break;
    case Matcher::Type::Commutative: {
      std::set<const Matcher*> reset;
      for (const auto& [k, v] : result) reset.insert(k);
      if (match(*m.left, e->left, result, scratch) && match(*m.right, e->right, result, scratch)) {
        details = true;
      } else {
        std::erase_if(result, [&](const auto& kv) { return !reset.contains(kv.first); });
        details = match(*m.right, e->left, result, scratch) && match(*m.left, e->right, result, scratch);
      }
      break;
    }
    case Matcher::Type::Constant: details = e->value == m.value; break;
    case Matcher::Type::FieldSize: {
      Expr size;
      size.kind = K::Constant;
      size.value = e->bit_end - e->bit_start + 1;
      scratch.push_back(size);
      details = match(*m.left, &scratch.back(), result, scratch);
      break;
    }
    case Matcher::Type::Operand: {
      const Operand& sym = e->constructor->operands[static_cast<std::size_t>(e->operand)];
      details = match(*m.left, defining_expression(sym), result, scratch);
      break;
    }
    case Matcher::Type::Unary: details = match(*m.left, e->left, result, scratch); break;
  }
  if (!details) return false;
  const auto it = result.find(&m);
  if (it == result.end()) {
    result.emplace(&m, e);
    return true;
  }
  const Expr* already = it->second;
  it->second = e;
  return identically_defined(*already, *e);
}

/// MATCHERS: `fld != val`, as SLEIGH compiles it.
struct NeqMatchers {
  Matcher val{Matcher::Type::Any, {K::Constant}};
  Matcher size{Matcher::Type::Any, {K::Constant}};
  Matcher fld{Matcher::Type::FieldSize, {K::ContextField, K::TokenField}, &size};
  Matcher opnd1{Matcher::Type::Operand, {K::OperandValue}, &fld};
  Matcher sub1{Matcher::Type::Binary, {K::Sub}, &opnd1, &val};
  Matcher shr1{Matcher::Type::Binary, {K::RightShift}, &sub1, &size};
  Matcher one1{Matcher::Type::Constant, {K::Constant}, nullptr, nullptr, 1};
  Matcher and1{Matcher::Type::Commutative, {K::And}, &shr1, &one1};
  Matcher opnd2{Matcher::Type::Operand, {K::OperandValue}, &fld};
  Matcher sub2{Matcher::Type::Binary, {K::Sub}, &val, &opnd2};
  Matcher shr2{Matcher::Type::Binary, {K::RightShift}, &sub2, &size};
  Matcher one2{Matcher::Type::Constant, {K::Constant}, nullptr, nullptr, 1};
  Matcher and2{Matcher::Type::Commutative, {K::And}, &shr2, &one2};
  Matcher neq{Matcher::Type::Commutative, {K::Or}, &and1, &and2};
};
const NeqMatchers kMatchers;

Res or_two_sided(const Expr& e, const MaskedLong& goal, const Vals& vals, const Res& cur, unsigned hints, const std::string& description) {
  try {
    return try_catenation(e, goal, vals, cur, hints, description);
  } catch (const JavaException&) {
  }
  try {
    return try_circular(e, goal, vals, cur, hints, description);
  } catch (const JavaException&) {
  }
  Bindings bindings;
  std::deque<Expr> scratch;
  if (match(kMatchers.neq, &e, bindings, scratch)) {
    const std::int64_t value = bindings.at(&kMatchers.val)->value;
    const Expr* field = bindings.at(&kMatchers.fld);
    Res solution = solve(field, MaskedLong::from_long(value), vals, cur, hints, description);
    if (goal == MaskedLong::from_mask_and_value(0, 1)) return solution;
    if (goal == MaskedLong::from_mask_and_value(1, 1)) {
      if (solution->is_error()) return rec::nop(description);
      if (solution->is_backfill()) throw AssertionFailed("a backfill solving not-equals");
      const Res forbidden = rec::with_description(solution, "Solved 'not equals'");
      return rec::with_forbids(rec::nop(description), {forbidden});
    }
  }
  throw SolverError("Could not solve two-sided OR");
}

Res solve_binary(const Expr& e, const MaskedLong& goal, const Vals& vals, const Res& cur, unsigned hints, const std::string& description) {
  std::optional<MaskedLong> l = expr_value(e.left, vals, cur);
  std::optional<MaskedLong> r = expr_value(e.right, vals, cur);
  if (l && !l->fully_defined()) l.reset();
  if (r && !r->fully_defined()) r.reset();
  try {
    if (l && r) return check_const_agrees(compute(e.kind, *l, *r), goal, description);
    if (l) {
      if (e.kind == K::Mult) return mult_solve_side(need(e.right), *l, goal, vals, cur, hints, description);
      return solve_right_side_default(e, *l, goal, vals, cur, hints, description);
    }
    if (r) {
      if (e.kind == K::Mult) return mult_solve_side(need(e.left), *r, goal, vals, cur, hints, description);
      return solve_left_side_default(e, *r, goal, vals, cur, hints, description);
    }
    if (e.kind == K::LeftShift || e.kind == K::RightShift) return shift_two_sided(e, goal, vals, cur, hints, description);
    if (e.kind == K::Or) return or_two_sided(e, goal, vals, cur, hints, description);
    throw NeedsBackfill("_two_sided_");
  } catch (const NeedsBackfill&) {
    throw;
  } catch (const SolverError& err) {
    return rec::error(err.what(), description);
  }
}

Res solve_impl(const Expr& e, const MaskedLong& goal, const Vals& vals, const Res& cur, unsigned hints, const std::string& description) {
  switch (e.kind) {
    case K::Constant: return check_const_agrees(MaskedLong::from_long(e.value), goal, description);
    case K::TokenField:
    case K::ContextField:
      if (!goal.is_in_range(e.max_value(), e.sign_bit)) return rec::error("Value " + goal.str() + " is not valid for " + e.str(), description);
      return e.kind == K::TokenField ? rec::instr_only(PatternBlock::from_field(e.place(), goal), description)
                                     : rec::context_only(PatternBlock::from_field(e.place(), goal), description);
    case K::StartInstruction: throw AssertionFailed("INTERNAL: Should never be asked to solve for inst_start");
    case K::EndInstruction: throw AssertionFailed("INTERNAL: Should never be asked to solve for inst_next");
    case K::Next2Instruction: throw AssertionFailed("INTERNAL: Should never be asked to solve for inst_next2");
    case K::OperandValue: {
      const Constructor& cons = *e.constructor;
      const Operand& sym = cons.operands[static_cast<std::size_t>(e.operand)];
      const Expr* patexp = defining_expression(sym);
      if (patexp == nullptr) {
        if (goal == MaskedLong::ZERO) return rec::nop(description);
        return rec::error("Operand " + sym.name + " is undefined and does not agree with child requirements", description);
      }
      const Res result = solve(patexp, goal, vals, cur, hints, description);
      if (result->is_error()) return rec::error(result->error, "Solution to " + sym.name + " := " + goal.str() + " = " + patexp->str(), {result});
      return rec::shift(result, compute_offset(sym, cons));
    }
    case K::Minus:
    case K::Not: {
      const std::optional<MaskedLong> u = expr_value(e.left, vals, cur);
      if (u && u->fully_defined()) return check_const_agrees(compute_unary(e.kind, *u), goal, description);
      return solve(e.left, compute_unary(e.kind, goal), vals, cur, hints, description);
    }
    default: return solve_binary(e, goal, vals, cur, hints, description);
  }
}

}  // namespace

const Expr* defining_expression(const Operand& sym) {
  if (sym.expression != nullptr) return sym.expression;
  if (sym.defining == nullptr) return nullptr;
  if (sym.defining->kind == Symbol::Kind::Subtable) throw JavaException("SleighException", "Cannot use subtable in expression");
  return sym.defining->pattern;
}

int compute_offset(const Operand& sym, const Constructor& cons) {
  int offset = sym.rel_offset;
  if (sym.offset_base != -1) {
    const Operand& base = cons.operands[static_cast<std::size_t>(sym.offset_base)];
    offset += base.min_length;
    offset += compute_offset(base, cons);
  }
  return offset;
}

Res solve(const Expr* exp, const MaskedLong& goal, const Vals& vals, const Res& cur, unsigned hints, const std::string& description) {
  return solve_impl(need(exp), goal, vals, cur, hints, description);
}

std::optional<MaskedLong> expr_value(const Expr* exp, const Vals& vals, const Res& cur) {
  const Expr& e = need(exp);
  switch (e.kind) {
    case K::Constant: return MaskedLong::from_long(e.value);
    case K::TokenField:
    case K::ContextField:
      if (cur == nullptr) return std::nullopt;
      return value_for_resolution(exp, vals, cur);
    case K::StartInstruction: return MaskedLong::from_long(need_val(vals, "inst_start"));
    case K::EndInstruction: {
      const auto it = vals.find("inst_next");
      if (it == vals.end()) throw NeedsBackfill("inst_next");
      return MaskedLong::from_long(it->second);
    }
    case K::Next2Instruction: {
      const auto it = vals.find("inst_next2");
      if (it == vals.end()) throw NeedsBackfill("inst_next2");
      return MaskedLong::from_long(it->second);
    }
    case K::OperandValue: {
      const Constructor& cons = *e.constructor;
      const Operand& sym = cons.operands[static_cast<std::size_t>(e.operand)];
      const Expr* patexp = defining_expression(sym);
      if (patexp == nullptr) return MaskedLong::ZERO;
      const int shamt = compute_offset(sym, cons);
      return expr_value(patexp, vals, cur == nullptr ? nullptr : rec::truncate(cur, shamt));
    }
    case K::Minus:
    case K::Not: {
      const std::optional<MaskedLong> v = expr_value(e.left, vals, cur);
      if (v) return compute_unary(e.kind, *v);
      return std::nullopt;
    }
    default: {
      const std::optional<MaskedLong> l = expr_value(e.left, vals, cur);
      const std::optional<MaskedLong> r = expr_value(e.right, vals, cur);
      if (l && r) return compute(e.kind, *l, *r);
      return std::nullopt;
    }
  }
}

int instruction_length(const Expr* exp) {
  const Expr& e = need(exp);
  switch (e.kind) {
    case K::TokenField: return e.byte_end + 1;
    case K::Constant:
    case K::ContextField:
    case K::StartInstruction:
    case K::EndInstruction:
    case K::Next2Instruction: return 0;
    case K::OperandValue: {
      const Constructor& cons = *e.constructor;
      const Operand& sym = cons.operands[static_cast<std::size_t>(e.operand)];
      if (sym.expression == nullptr) return 0;  // the defining expression only (Q19)
      return instruction_length(sym.expression) + compute_offset(sym, cons);
    }
    case K::Minus:
    case K::Not: return instruction_length(e.left);
    default: return std::max(instruction_length(e.left), instruction_length(e.right));
  }
}

MaskedLong value_for_resolution(const Expr* exp, const Vals& vals, const Res& rc) {
  const Expr& e = need(exp);
  switch (e.kind) {
    case K::Constant: return MaskedLong::from_long(e.value);
    case K::TokenField: {
      const int size = e.byte_end - e.byte_start + 1;
      MaskedLong res = rc->ins.read_bytes(e.byte_start, size);
      if (!e.big_endian) res = res.byte_swap(size);
      res = res.shift_right(std::int64_t{e.shift});
      return e.sign_bit ? res.sign_extend(e.bit_end - e.bit_start + 1) : res.zero_extend(e.bit_end - e.bit_start + 1);
    }
    case K::ContextField: {
      const int size = e.byte_end - e.byte_start + 1;
      MaskedLong res = rc->ctx.read_bytes(e.byte_start, size);
      res = res.shift_right(std::int64_t{e.shift});
      return e.sign_bit ? res.sign_extend(e.bit_end - e.bit_start + 1) : res.zero_extend(e.bit_end - e.bit_start + 1);
    }
    case K::StartInstruction: return MaskedLong::from_long(need_val(vals, "inst_start"));
    case K::EndInstruction: {
      const auto it = vals.find("inst_next");
      return it == vals.end() ? MaskedLong::UNKS : MaskedLong::from_long(it->second);
    }
    case K::Next2Instruction: {
      const auto it = vals.find("inst_next2");
      return it == vals.end() ? MaskedLong::UNKS : MaskedLong::from_long(it->second);
    }
    case K::OperandValue: {
      const Operand& sym = e.constructor->operands[static_cast<std::size_t>(e.operand)];
      const Expr* patexp = defining_expression(sym);
      if (patexp == nullptr) return MaskedLong::ZERO;
      return value_for_resolution(patexp, vals, rc);
    }
    case K::Minus:
    case K::Not: return compute_unary(e.kind, value_for_resolution(e.left, vals, rc));
    default: return compute(e.kind, value_for_resolution(e.left, vals, rc), value_for_resolution(e.right, vals, rc));
  }
}

Res solve_or_backfill(const Expr* exp, const MaskedLong& goal, const Vals& vals, const Res& cur, const std::string& description) {
  try {
    return solve(exp, goal, vals, cur, 0, description);
  } catch (const NeedsBackfill&) {
    return rec::backfill(exp, goal, instruction_length(exp), description);
  }
}

Res solve_or_backfill(const Expr* exp, std::int64_t goal, int bits, const Vals& vals, const Res& cur, const std::string& description) {
  const std::int64_t msk = bits == 0 || bits >= 64 ? -1 : ~jshl(-1, bits);
  return solve_or_backfill(exp, MaskedLong::from_mask_and_value(msk, goal), vals, cur, description);
}

}  // namespace geryon::assembler
