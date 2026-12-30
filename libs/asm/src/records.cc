#include "geryon/asm/records.hh"

#include <algorithm>

namespace geryon::assembler {

namespace {

thread_local bool t_wild = false;

std::shared_ptr<Resolution> copy(const Res& r) {
  auto out = std::make_shared<Resolution>(*r);
  out->forget_hash();
  return out;
}

/// A patterns record with the fields its builders set: description, constructor, children, right,
/// blocks, sets.
std::shared_ptr<Resolution> patterns_like(const Res& r) {
  auto out = std::make_shared<Resolution>();
  out->kind = Resolution::Kind::Patterns;
  out->description = r->description;
  out->cons = r->cons;
  out->children = r->children;
  out->right = r->right;
  out->ins = r->ins;
  out->ctx = r->ctx;
  out->backfills = r->backfills;
  out->forbids = r->forbids;
  out->wild = r->wild;
  out->op_info = r->op_info;  // the wild builders' opInfo = this.opInfo
  return out;
}

void add_info(std::vector<WildInfo>& set, const WildInfo& info) {
  if (std::ranges::find(set, info) == set.end()) set.push_back(info);
}

bool infos_equal(const std::vector<WildInfo>& a, const std::vector<WildInfo>& b) {
  if (a.size() != b.size()) return false;
  return std::ranges::all_of(a, [&](const WildInfo& x) { return std::ranges::find(b, x) != b.end(); });
}

/// An expression's hash: Java's, with each class's Class.hashCode() replaced by its kind's number
/// (only consistency within a run matters for backfills).
std::int32_t expr_hash(const Expr& e) {
  switch (e.kind) {
    case Expr::Kind::TokenField: {
      std::int32_t h = e.bit_start;
      h = jfold(h, e.bit_end);
      h = jfold(h, java_hash(e.sign_bit));
      return jfold(h, java_hash(e.big_endian));
    }
    case Expr::Kind::ContextField: {
      std::int32_t h = e.bit_start;
      h = jfold(h, e.bit_end);
      return jfold(h, java_hash(e.sign_bit));
    }
    case Expr::Kind::Constant: return java_hash(e.value);
    case Expr::Kind::OperandValue: return jfold(e.operand, e.constructor != nullptr ? jfold(e.constructor->table->id, e.constructor->id) : 0);
    case Expr::Kind::StartInstruction: return java_hash(std::string_view("[inst_start]"));
    case Expr::Kind::EndInstruction: return java_hash(std::string_view("[inst_next]"));
    case Expr::Kind::Next2Instruction: return java_hash(std::string_view("[inst_next2]"));
    case Expr::Kind::Minus:
    case Expr::Kind::Not: return jfold(static_cast<std::int32_t>(e.kind), expr_hash(*e.left));
    default: return jfold(jfold(expr_hash(*e.left), static_cast<std::int32_t>(e.kind)), expr_hash(*e.right));
  }
}

/// Java's Set.equals over records: as many, and each of one equal to some of the other.
bool sets_equal(const std::vector<Res>& a, const std::vector<Res>& b, bool identity) {
  if (a.size() != b.size()) return false;
  for (const Res& x : a) {
    const bool found = std::ranges::any_of(b, [&](const Res& y) { return identity ? x == y : (x->hash() == y->hash() && resolution_equals(x, y)); });
    if (!found) return false;
  }
  return true;
}

/// Adds `r` to a HashSet of records unless an equal one is there.
void set_add(std::vector<Res>& set, const Res& r, bool identity) {
  for (const Res& x : set) {
    if (identity ? x == r : (x->hash() == r->hash() && resolution_equals(x, r))) return;
  }
  set.push_back(r);
}

/// getAllRight: this, its right, its right's right …
std::vector<Res> all_right(const Res& r) {
  std::vector<Res> out;
  for (Res at = r; at != nullptr; at = at->right) out.push_back(at);
  return out;
}

}  // namespace

std::string WildInfo::str() const {
  std::string p = "[";
  for (std::size_t i = 0; i < path.size(); ++i) p += (i != 0 ? ", " : "") + path[i]->loc();
  p += "]";
  std::string c = "null";
  if (choice) c = std::holds_alternative<std::int64_t>(*choice) ? std::to_string(std::get<std::int64_t>(*choice)) : std::get<std::string>(*choice);
  return "WildOperandInfo[wildcard=" + wildcard + ", path=" + p + ", location=" + location.str() + ", expression=" + (expression != nullptr ? expression->str() : "null") +
         ", choice=" + c + "]";
}

std::int32_t WildInfo::hash() const {
  // Java's has identity hashes in it (the path's semantics, the expression); only consistency
  // within a run matters, for the sets' dedupe.
  std::int32_t h = java_hash(std::string_view(wildcard));
  h = jfold(h, location.hash());
  h = jfold(h, static_cast<std::int32_t>(path.size()));
  h = jfold(h, expression != nullptr ? expr_hash(*expression) : 0);
  if (choice) h = jfold(h, std::holds_alternative<std::int64_t>(*choice) ? java_hash(std::get<std::int64_t>(*choice)) : java_hash(std::string_view(std::get<std::string>(*choice))));
  return h;
}

std::int32_t Resolution::hash() const {
  if (hash_) return *hash_;
  std::int32_t h = 0;
  switch (kind) {
    case Kind::Patterns: {
      std::int32_t backfill_sum = 0, forbid_sum = 0;
      for (const Res& b : backfills) backfill_sum = jiadd(backfill_sum, b->hash());
      for (const Res& f : forbids) forbid_sum = jiadd(forbid_sum, f->hash());
      h = jiadd(h, ins.hash());
      h = jimul(h, 31);
      h = jiadd(h, ctx.hash());
      h = jimul(h, 31);
      h = jiadd(h, backfill_sum);
      h = jimul(h, 31);
      h = jiadd(h, forbid_sum);
      if (wild) {
        // DefaultWildAssemblyResolvedPatterns.computeHash: then the set's (its elements' sum).
        std::int32_t info_sum = 0;
        for (const WildInfo& i : op_info) info_sum = jiadd(info_sum, i.hash());
        h = jiadd(jimul(h, 31), info_sum);
      }
      break;
    }
    case Kind::Error: h = java_hash(std::string_view(error)); break;
    case Kind::Backfill: {
      h = exp != nullptr ? expr_hash(*exp) : 0;
      h = jfold(h, goal.hash());
      h = jfold(h, inslen);
      h = jfold(h, offset);
      break;
    }
  }
  hash_ = h;
  return h;
}

bool resolution_equals(const Res& a, const Res& b) {
  if (a == b) return true;
  if (a == nullptr || b == nullptr || a->kind != b->kind) return false;
  switch (a->kind) {
    case Resolution::Kind::Patterns:
      return a->wild == b->wild && a->ins.equals(b->ins) && a->ctx.equals(b->ctx) && sets_equal(a->backfills, b->backfills, true) &&
             sets_equal(a->forbids, b->forbids, false) && infos_equal(a->op_info, b->op_info);
    case Resolution::Kind::Error: return a->error == b->error;
    case Resolution::Kind::Backfill: return false;  // identity
  }
  return false;
}

std::optional<std::string> Resolution::constructor_tree() const {
  if (cons == nullptr) return std::nullopt;
  std::string s = cons->loc();
  std::vector<std::string> subs;
  for (const Res& c : children) {
    if (c == nullptr || !c->is_patterns()) continue;
    if (auto t = c->constructor_tree()) subs.push_back(*t);
  }
  if (subs.empty()) return s;
  s += '[';
  for (std::size_t i = 0; i < subs.size(); ++i) {
    if (i != 0) s += ',';
    s += subs[i];
  }
  return s + ']';
}

std::string Resolution::line() const {
  switch (kind) {
    case Kind::Patterns:
      return (wild ? "WILD:" : "") + constructor_tree().value_or("null") + ":ins:" + ins.str() + ",ctx:" + ctx.str() + " (" + description + ")";
    case Kind::Error: return error + " (" + description + ")";
    case Kind::Backfill:
      return "Backfill (len:" + std::to_string(inslen) + ",off:" + std::to_string(offset) + ") " + goal.str() + " := " + (exp != nullptr ? exp->str() : "null") +
             " (" + description + ")";
  }
  return {};
}

std::string Resolution::str(const std::string& indent) const {
  std::string sb = indent + line();
  const bool plain_children = !children.empty();
  const bool has = plain_children || (is_patterns() && (!backfills.empty() || !forbids.empty()));
  if (!has) return sb;
  sb += ":\n";
  const std::string inner = indent + "  ";
  if (is_patterns() && !op_info.empty()) {
    // DefaultWildAssemblyResolvedPatterns.childrenToString: "opInfo\n:", each, then the rest.
    sb += inner + "opInfo\n:";
    for (const WildInfo& i : op_info) sb += inner + "  " + i.str() + "\n";
  }
  std::string kids;
  if (plain_children) {
    std::string c;
    for (const Res& child : children) c += (child != nullptr ? child->str(inner) : inner + "null") + "\n";
    c.pop_back();
    kids += c + "\n";
  }
  if (is_patterns()) {
    for (const Res& b : backfills) kids += inner + "backfill: " + b->str() + "\n";
    // forbids in their set's order
    std::vector<std::int32_t> hashes;
    for (const Res& f : forbids) hashes.push_back(f->hash());
    for (const std::size_t i : java_hash_order(hashes)) kids += inner + "forbidden: " + forbids[i]->str() + "\n";
  }
  kids.pop_back();
  return sb + kids;
}

int Resolution::instruction_length() const {
  if (kind == Kind::Backfill) return offset + inslen;
  int len = ins.length();
  for (const Res& b : backfills) len = std::max(len, b->instruction_length());
  return len;
}

int Resolution::defined_instruction_length() const {
  const auto& m = ins.mask();
  int i = static_cast<int>(m.size()) - 1;
  for (; i >= 0; --i) {
    if (m[static_cast<std::size_t>(i)] != 0) break;
  }
  return ins.offset() + i + 1;
}

namespace rec {

WildScope::WildScope(bool on) : before_(t_wild) { t_wild = on; }
WildScope::~WildScope() { t_wild = before_; }
bool wild_records() { return t_wild; }

Res with_wild_info(const Res& r, WildInfo info) {
  auto out = patterns_like(r);
  add_info(out->op_info, info);
  return out;
}

Res nop(std::string description, std::vector<Res> children, Res right) {
  auto r = std::make_shared<Resolution>();
  r->wild = t_wild;
  r->description = std::move(description);
  r->children = std::move(children);
  r->right = std::move(right);
  return r;
}

Res error(std::string error, std::string description, std::vector<Res> children, Res right) {
  auto r = std::make_shared<Resolution>();
  r->kind = Resolution::Kind::Error;
  r->error = std::move(error);
  r->description = std::move(description);
  r->children = std::move(children);
  r->right = std::move(right);
  return r;
}

Res error_from(std::string msg, const Res& res) { return error(std::move(msg), res->description, res->children, res->right); }

Res backfill(const Expr* exp, MaskedLong goal, int inslen, std::string description) {
  auto r = std::make_shared<Resolution>();
  r->kind = Resolution::Kind::Backfill;
  r->exp = exp;
  r->goal = goal;
  r->inslen = inslen;
  r->description = std::move(description);
  return r;
}

Res instr_only(PatternBlock ins, std::string description) {
  auto r = std::make_shared<Resolution>();
  r->wild = t_wild;
  r->ins = std::move(ins);
  r->description = std::move(description);
  return r;
}

Res context_only(PatternBlock ctx, std::string description) {
  auto r = std::make_shared<Resolution>();
  r->wild = t_wild;
  r->ctx = std::move(ctx);
  r->description = std::move(description);
  return r;
}

Res from_pattern(const DisjointPattern& pattern, int min_len, std::string description, const Constructor* cons) {
  auto r = std::make_shared<Resolution>();
  r->wild = t_wild;
  r->ins = PatternBlock::from_pattern(pattern.block(false), min_len).value_or(PatternBlock::nop());
  r->ctx = PatternBlock::from_pattern(pattern.block(true), 0).value_or(PatternBlock::nop());
  r->description = std::move(description);
  r->cons = cons;
  return r;
}

Res shift(const Res& r, int amount) {
  switch (r->kind) {
    case Resolution::Kind::Error: return r;
    case Resolution::Kind::Backfill: {
      auto out = copy(r);
      out->offset += amount;
      return out;
    }
    case Resolution::Kind::Patterns: break;
  }
  if (amount == 0) return r;
  auto out = patterns_like(r);
  out->ins = r->ins.shift(amount);
  out->backfills.clear();
  for (const Res& b : r->backfills) set_add(out->backfills, shift(b, amount), true);
  out->forbids.clear();
  for (const Res& f : forbids_in_order(r)) set_add(out->forbids, shift(f, amount), false);
  out->op_info.clear();
  for (WildInfo i : r->op_info) {
    i.location = i.location.shift(amount);
    add_info(out->op_info, i);
  }
  return out;
}

Res truncate(const Res& r, int amount) {
  if (amount == 0) return r;
  auto out = std::make_shared<Resolution>();
  out->wild = r->wild;  // its operand infos aren't kept (the wild builder doesn't override truncate)
  out->description = "Truncated: " + r->description;
  out->cons = r->cons;
  out->right = r->right;
  out->ins = r->ins.truncate(amount);
  out->ctx = r->ctx;
  return out;
}

Res combine(const Res& r, const Res& that) {
  auto ins = r->ins.combine(that->ins);
  if (!ins) return nullptr;
  auto ctx = r->ctx.combine(that->ctx);
  if (!ctx) return nullptr;
  auto out = patterns_like(r);
  out->ins = std::move(*ins);
  out->ctx = std::move(*ctx);
  for (const Res& b : that->backfills) set_add(out->backfills, b, true);
  for (const WildInfo& i : that->op_info) add_info(out->op_info, i);
  // new HashSet<>(this.forbids), addAll(that.forbids): each copied in its set's order.
  if (!that->forbids.empty() || !r->forbids.empty()) {
    out->forbids = forbids_in_order(r);
    for (const Res& f : forbids_in_order(that)) set_add(out->forbids, f, false);
  }
  return out;
}

Res combine_backfill(const Res& r, const Res& bf) {
  auto out = patterns_like(r);
  set_add(out->backfills, bf, true);
  return out;
}

Res combine_less_backfill(const Res& r, const Res& that, const Res& bf) {
  auto c = combine(r, that);
  if (c == nullptr) return nullptr;
  auto out = copy(c);
  std::erase(out->backfills, bf);
  return out;
}

Res with_forbids(const Res& r, const std::vector<Res>& more) {
  auto out = patterns_like(r);
  out->forbids = forbids_in_order(r);
  for (const Res& f : more) set_add(out->forbids, f, false);
  return out;
}

Res with_description(const Res& r, std::string description) {
  auto out = patterns_like(r);
  out->description = std::move(description);
  return out;
}

Res with_constructor(const Res& r, const Constructor* cons) {
  auto out = patterns_like(r);
  out->cons = cons;
  return out;
}

Res with_context(const Res& r, PatternBlock ctx) {
  auto out = patterns_like(r);
  out->ctx = std::move(ctx);
  return out;
}

Res with_right(const Res& r, Res right) {
  if (r->is_backfill()) throw AssertionFailed("withRight of a backfill");
  if (r->is_error()) return error(r->error, r->description, r->children, std::move(right));
  auto out = patterns_like(r);
  out->right = std::move(right);
  return out;
}

Res write_context_op(const Res& r, const ContextOpPlace& cop, const MaskedLong& val) {
  auto out = patterns_like(r);
  out->ctx = r->ctx.write_context_op(cop, val);
  return out;
}

Res mask_out(const Res& r, const ContextOpPlace& cop) {
  auto out = patterns_like(r);
  out->ctx = r->ctx.mask_out(cop);
  return out;
}

Res nop_left_sibling(const Res& r) {
  auto out = std::make_shared<Resolution>();
  out->description = "nop-left";
  out->right = r;
  out->ins = r->ins;
  out->ctx = r->ctx;
  out->backfills = r->backfills;
  out->forbids = r->forbids;
  out->wild = r->wild;
  out->op_info = r->op_info;
  return out;
}

Res parent(const Res& r, std::string description, int n) {
  if (r->is_backfill()) throw AssertionFailed("parent of a backfill");
  const std::vector<Res> all = all_right(r);
  if (r->is_error()) return error(r->error, std::move(description), all);
  if (n < 0 || static_cast<std::size_t>(n) >= all.size()) {
    throw JavaException("IndexOutOfBoundsException", "Index " + std::to_string(n) + " out of bounds for length " + std::to_string(all.size()));
  }
  auto out = patterns_like(r);
  out->description = std::move(description);
  out->children.assign(all.begin(), all.begin() + n);
  out->right = all[static_cast<std::size_t>(n)];
  return out;
}

bool bits_equal(const Res& a, const Res& b) { return a->ins.equals(b->ins) && a->ctx.equals(b->ctx); }

std::vector<Res> forbids_in_order(const Res& r) {
  std::vector<std::int32_t> hashes;
  for (const Res& f : r->forbids) hashes.push_back(f->hash());
  std::vector<Res> out;
  for (const std::size_t i : java_hash_order(hashes)) out.push_back(r->forbids[i]);
  return out;
}

Res check_not_forbidden(const Res& r) {
  std::vector<Res> kept;
  for (const Res& f : forbids_in_order(r)) {
    const Res check = combine(r, f);
    if (check == nullptr) continue;
    set_add(kept, f, false);
    if (bits_equal(check, r)) return error_from("The result is forbidden by " + f->str(), r);
  }
  auto out = patterns_like(r);
  out->forbids = std::move(kept);
  return out;
}

}  // namespace rec

}  // namespace geryon::assembler
