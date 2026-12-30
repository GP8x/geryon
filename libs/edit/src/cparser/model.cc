// The data types CParser and ApplyFunctionSignatureCmd see: lookups as
// DataTypeManagerDB.findDataTypes does them, lengths as Java reports them, and isEquivalent.

#include "geryon/edit/c_header.hh"
#include "model.hh"

#include <algorithm>
#include <charconv>
#include <map>
#include <set>
#include <tuple>

namespace geryon::edit::cparser {

namespace {

constexpr std::string_view kDataPackage = "ghidra.program.model.data.";
/// The parser's own limit: as deep as a comparison follows types before giving up.
constexpr int kMaxDepth = 400;
constexpr std::int64_t kMaxComparisons = 1'000'000;

const program::DataTypeRecord* record(const Environment& env, const TypeRef& t) {
  return t && t->kind == Type::Kind::Stored ? env.types->find(t->id) : nullptr;
}

/// A stored built-in's own type (BuiltinDB.getDataType).
const compat::BuiltinType* stored_builtin(const Environment& env, const TypeRef& t) {
  const program::DataTypeRecord* r = record(env, t);
  return r != nullptr && r->kind == program::TypeKind::Builtin ? r->builtin : nullptr;
}

const compat::BuiltinType* any_builtin(const Environment& env, const TypeRef& t) {
  if (t && t->kind == Type::Kind::Builtin) return t->builtin;
  return stored_builtin(env, t);
}

bool builtin_is(const compat::BuiltinType* b, std::string_view simple) {
  return b != nullptr && b->class_name.size() == kDataPackage.size() + simple.size() && b->class_name.starts_with(kDataPackage) &&
         b->class_name.ends_with(simple);
}

int builtin_length(const Environment& env, const compat::BuiltinType& b, bool cloned, bool aligned) {
  if (!cloned && env.builtin_organization) {
    const std::span<const int> lengths = aligned ? b.aligned_length : b.length;
    if (*env.builtin_organization < lengths.size()) return lengths[*env.builtin_organization];
  }
  const auto m = env.types->builtin_metrics(b.class_name);
  return aligned ? m.aligned_length : m.length;
}

/// Where getPointerArrayDecorations' (( \*\d*)|(\[\d+\]))+$ starts: the name's length for none.
std::size_t decorations_start(std::string_view name) {
  const auto digit = [](char c) { return c >= '0' && c <= '9'; };
  std::size_t start = name.size();
  while (true) {
    std::size_t q = start;
    while (q > 0 && digit(name[q - 1])) --q;
    if (q >= 2 && name[q - 1] == '*' && name[q - 2] == ' ') {
      start = q - 2;
      continue;
    }
    if (start >= 3 && name[start - 1] == ']') {
      std::size_t d = start - 1;
      while (d > 0 && digit(name[d - 1])) --d;
      if (d < start - 1 && d >= 1 && name[d - 1] == '[') {
        start = d - 1;
        continue;
      }
    }
    return start;
  }
}

/// DataTypeUtilities.getNameWithoutConflict(String): the decorations (" *", "[n]") kept.
std::string without_conflict(std::string_view name) {
  const std::size_t at = decorations_start(name);
  return std::string(program::without_conflict(name.substr(0, at))) + std::string(name.substr(at));
}

/// DataTypeUtilities.getConflictValue(String): -1 for none, 0 for ".conflict", else its number.
int conflict_value(std::string_view name) {
  const std::string_view base = name.substr(0, decorations_start(name));
  if (program::without_conflict(base).size() == base.size()) return -1;
  std::size_t p = base.rfind(".conflict") + 9;
  if (p < base.size() && base[p] == '_') ++p;
  if (p == base.size()) return 0;
  int value = 0;
  const auto [end, ec] = std::from_chars(base.data() + p, base.data() + base.size(), value);
  return ec == std::errc() && end == base.data() + base.size() ? value : -1;
}

/// DataTypeNameComparator.compare, given each name without .conflict and its conflict value.
int compare_names(std::string_view name1, int conflict1, std::string_view name2, int conflict2) {
  const std::size_t len1 = name1.size(), len2 = name2.size();
  const std::size_t len = std::min(len1, len2);
  std::size_t base_len = len;
  int case_compare = 0;
  const auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; };
  for (std::size_t i = 0; i < len; ++i) {
    const char c1 = name1[i], c2 = name2[i];
    const char l1 = lower(c1), l2 = lower(c2);
    if (l1 == ' ') {
      if (l2 == ' ') {
        base_len = i;
        break;
      }
      return -1;
    }
    if (l2 == ' ') return 1;
    if (l1 != l2) return static_cast<unsigned char>(l1) - static_cast<unsigned char>(l2);
    if (case_compare == 0) case_compare = static_cast<unsigned char>(c1) - static_cast<unsigned char>(c2);
  }
  if (len1 > base_len && name1[base_len] != ' ') return 1;
  if (len2 > base_len && name2[base_len] != ' ') return -1;
  if (case_compare != 0) return case_compare;
  if (conflict1 != conflict2) return conflict1 - conflict2;
  return name1.compare(name2);
}

/// A type's path name (DataType.getPathName) as isEquivalent compares them.
std::string path_name(const Environment& env, const TypeRef& t) {
  if (!t) return "";
  switch (t->kind) {
    case Type::Kind::Default: return "/undefined";
    case Type::Kind::Builtin: return "/" + std::string(t->builtin->name);
    case Type::Kind::Stored: return env.types->path(t->id);
    case Type::Kind::Pointer: {
      const std::string target = path_name(env, t->target);
      return (target.empty() ? std::string("/") : target) + " *";
    }
    case Type::Kind::Array: return path_name(env, t->target) + "[" + std::to_string(t->count) + "]";
    case Type::Kind::Structure:
    case Type::Kind::Union:
    case Type::Kind::Enum: return "/" + t->name;
    case Type::Kind::Function: {
      std::string out;
      for (const std::string& c : t->function->category) out += "/" + c;
      return out + "/" + t->function->name;
    }
  }
  return "";
}

/// DataTypeUtilities.isSameDataType: the same object, or the same stored type.
bool same(const TypeRef& a, const TypeRef& b) {
  if (a == b) return true;
  if (!a || !b) return false;
  if (a->kind == Type::Kind::Stored && b->kind == Type::Kind::Stored) return a->id == b->id;
  return a->kind == Type::Kind::Default && b->kind == Type::Kind::Default;
}

/// One isEquivalent and what it asks on the way. DataTypeManagerDB's EquivalenceCache: a program
/// function definition against another type is worked out once while any such is outstanding,
/// and asked again while it's being worked out, compares their paths without .conflict.
struct Equivalence {
  const Environment& env;
  using Key = std::tuple<std::int64_t, bool, std::uintptr_t>;  // the definition, the other's id or object
  std::map<Key, std::optional<bool>> pairs;
  int outstanding = 0;
  bool too_deep = false;
  std::int64_t steps = 0;  // past kMaxComparisons, too costly
  /// PointerDataType's and PointerDB's isEquivalentActive: the pointers (a stored one by its id,
  /// as the manager's cache gives one object an id) whose targets are being compared. Asked again
  /// meanwhile, as a definition that points to itself asks, a pointer is equivalent.
  std::set<std::pair<bool, std::uintptr_t>> active;
};

bool equivalent_at(Equivalence& q, const TypeRef& a, const TypeRef& b, int depth);

bool same_or_equivalent_at(Equivalence& q, const TypeRef& a, const TypeRef& b, int depth) {
  if (same(a, b)) return true;
  if (!a || !b) return false;
  // A program type is asked first (it's the DataTypeDB).
  if (b->kind == Type::Kind::Stored) return equivalent_at(q, b, a, depth);
  return equivalent_at(q, a, b, depth);
}

/// What a function definition's signature is, the program's or the parser's.
struct Signature {
  std::string name;
  std::optional<std::string> comment;
  TypeRef result;
  std::vector<TypeRef> params;
  bool varargs = false, noreturn = false;
  std::string convention;
};

std::optional<Signature> signature_of(const Environment& env, const TypeRef& t) {
  if (!t) return std::nullopt;
  if (t->kind == Type::Kind::Function) {
    Signature s{t->function->name, std::nullopt, t->function->result ? t->function->result : default_type(), {}, t->function->varargs, t->function->noreturn,
                t->function->convention};
    for (const Argument& a : t->function->arguments) s.params.push_back(a.type);
    return s;
  }
  const program::DataTypeRecord* r = record(env, t);
  if (r == nullptr || r->kind != program::TypeKind::FunctionDef) return std::nullopt;
  Signature s{r->name, r->comment, stored(r->target), {}, (r->flags & 1) != 0, (r->flags & 2) != 0, env.types->calling_convention_name(r->calling_convention)};
  for (const program::TypeParameter& p : r->params) s.params.push_back(stored(p.type));
  return s;
}

/// FunctionDefinitionDB.isEquivalentSignature, or FunctionDefinitionDataType's, of a (this) and b,
/// in Java's order.
bool equivalent_functions(Equivalence& q, const TypeRef& a, const TypeRef& b, int depth) {
  const Environment& env = q.env;
  const auto x = signature_of(env, a), y = signature_of(env, b);
  if (!x || !y) return false;
  const bool flags = x->varargs == y->varargs && x->noreturn == y->noreturn && x->convention == y->convention;
  if (a->kind == Type::Kind::Stored) {
    // The program's: names without .conflict, the comments' text, and its own types asking first
    // (its return by isSameOrEquivalentDataType, its ParameterDefinitionDBs their own).
    if (!equals_ignore_conflict(y->name, x->name)) return false;
    if (!(y->comment ? x->comment && *y->comment == *x->comment : !x->comment)) return false;
    if (!same_or_equivalent_at(q, x->result, y->result, depth + 1) || !flags || x->params.size() != y->params.size()) return false;
    for (std::size_t i = 0; i < x->params.size(); ++i) {
      if (!equivalent_at(q, x->params[i], y->params[i], depth + 1)) return false;
    }
    return true;
  }
  // The parser's: the name exactly, compareComment, and the other's types asking first (its
  // return by isSameOrEquivalentDataType, its parameters as the other's ParameterDefinitions
  // compare: a program definition's as ParameterDefinitionDB, a parsed one's as
  // ParameterDefinitionImpl).
  if (y->name != x->name) return false;
  if (!(x->comment ? y->comment && *x->comment == *y->comment : !y->comment)) return false;
  if (!same_or_equivalent_at(q, y->result, x->result, depth + 1) || !flags || x->params.size() != y->params.size()) return false;
  for (std::size_t i = 0; i < x->params.size(); ++i) {
    const bool equal = b->kind == Type::Kind::Stored ? equivalent_at(q, y->params[i], x->params[i], depth + 1) : same_or_equivalent_at(q, y->params[i], x->params[i], depth + 1);
    if (!equal) return false;
  }
  return true;
}

bool equivalent_at(Equivalence& q, const TypeRef& a, const TypeRef& b, int depth) {
  const Environment& env = q.env;
  if (!a || !b) return false;
  if (depth > kMaxDepth) {
    q.too_deep = true;
    return false;
  }
  if (++q.steps > kMaxComparisons) return false;
  if (same(a, b)) return true;
  if (a->kind == Type::Kind::Default || b->kind == Type::Kind::Default) return false;
  // Built-ins: of the same class (BuiltinDB defers to its own).
  if (const compat::BuiltinType* x = any_builtin(env, a); x != nullptr && x->kind == "builtin") {
    const compat::BuiltinType* y = any_builtin(env, b);
    return y != nullptr && y->class_name == x->class_name;
  }
  if (is_pointer(env, a)) {
    if (!is_pointer(env, b)) return false;
    const auto dependant = [&](const TypeRef& t) {
      if (t->kind == Type::Kind::Pointer) return true;
      if (const program::DataTypeRecord* r = record(env, t); r != nullptr && r->kind == program::TypeKind::Pointer) return r->length <= 0;
      const compat::BuiltinType* bt = any_builtin(env, t);
      return bt != nullptr && bt->name == "pointer";
    };
    if (dependant(a) != dependant(b)) return false;
    if (!dependant(a) && length(env, a) != length(env, b)) return false;
    const TypeRef x = element(env, a), y = element(env, b);
    if (!x) return !y;
    if (!y) return false;
    if (same(x, y)) return true;
    if (!equals_ignore_conflict(path_name(env, x), path_name(env, y))) return false;
    const std::pair<bool, std::uintptr_t> self{a->kind == Type::Kind::Stored, a->kind == Type::Kind::Stored ? static_cast<std::uintptr_t>(a->id) : reinterpret_cast<std::uintptr_t>(a.get())};
    if (!q.active.insert(self).second) return true;
    // Its own target asks (getDataType().isEquivalent, DataTypeDB.isEquivalent).
    const bool result = equivalent_at(q, x, y, depth + 1);
    q.active.erase(self);
    return result;
  }
  if (is_array(env, a)) {
    if (!is_array(env, b) || elements(env, a) != elements(env, b)) return false;
    // Its own element asks (the program's array is equivalent at once over the same one), and a
    // Dynamic one's element lengths must match.
    const TypeRef x = element(env, a), y = element(env, b);
    if (a->kind == Type::Kind::Stored && same(x, y)) return true;
    if (!equivalent_at(q, x, y, depth + 1)) return false;
    const auto element_length = [&](const TypeRef& t) {
      const program::DataTypeRecord* r = record(env, t);
      return r != nullptr ? r->length : t->element_length;
    };
    return !is_dynamic(env, x) || element_length(a) == element_length(b);
  }
  if (is_typedef(env, a)) {
    if (!is_typedef(env, b) || !equals_ignore_conflict(name(env, a), name(env, b))) return false;
    const TypeRef x = typedef_target(env, a), y = typedef_target(env, b);
    return same(x, y) || equivalent_at(q, x, y, depth + 1);
  }
  if (is_function(env, a)) {
    if (a->kind != Type::Kind::Stored) return equivalent_functions(q, a, b, depth);
    // getCachedEquivalence, then putCachedEquivalence; the cache goes once none is outstanding.
    const Equivalence::Key key{a->id, b->kind == Type::Kind::Stored, b->kind == Type::Kind::Stored ? static_cast<std::uintptr_t>(b->id) : reinterpret_cast<std::uintptr_t>(b.get())};
    if (const auto it = q.pairs.find(key); it != q.pairs.end()) {
      if (it->second) return *it->second;
      return equals_ignore_conflict(path_name(env, a), path_name(env, b));
    }
    q.pairs.emplace(key, std::nullopt);
    ++q.outstanding;
    const bool result = equivalent_functions(q, a, b, depth);
    q.pairs[key] = result;
    if (--q.outstanding == 0) q.pairs.clear();
    return result;
  }
  if (is_composite(env, a)) {
    // Only empty ones meet here: a placeholder against an empty structure or union.
    if (!is_composite(env, b)) return false;
    const auto shape = [&](const TypeRef& t) {
      if (const program::DataTypeRecord* r = record(env, t)) return std::pair{r->is_union, r->num_components == 0 && r->packing >= 0};
      return std::pair{t->kind == Type::Kind::Union, true};
    };
    return shape(a) == shape(b) && shape(a).second;
  }
  if (is_enum(env, a)) {
    if (!is_enum(env, b) || length(env, a) != length(env, b)) return false;
    const auto empty = [&](const TypeRef& t) {
      const program::DataTypeRecord* r = record(env, t);
      return r == nullptr || r->values.empty();
    };
    return empty(a) && empty(b);
  }
  return false;
}

}  // namespace

bool equals_ignore_conflict(std::string_view a, std::string_view b) { return without_conflict(a) == without_conflict(b); }

TypeRef make(Type::Kind kind) {
  auto t = std::make_shared<Type>();
  t->kind = kind;
  return t;
}

TypeRef stored(std::int64_t id) {
  if (id == 0) return default_type();
  TypeRef t = make(Type::Kind::Stored);
  t->id = id;
  return t;
}

TypeRef builtin(const compat::BuiltinType& b, bool cloned) {
  TypeRef t = make(Type::Kind::Builtin);
  t->builtin = &b;
  t->cloned = cloned;
  return t;
}

TypeRef pointer_to(TypeRef target) {
  TypeRef t = make(Type::Kind::Pointer);
  t->target = std::move(target);
  return t;
}

Type::~Type() {
  std::vector<TypeRef> pending;
  const auto take = [&](Type& t) {
    const auto own = [&](TypeRef& r) {
      if (r && r.use_count() == 1) pending.push_back(std::move(r));
    };
    own(t.target);
    if (t.function && t.function.use_count() == 1) {
      own(t.function->result);
      for (Argument& a : t.function->arguments) own(a.type);
    }
  };
  take(*this);
  while (!pending.empty()) {
    TypeRef next = std::move(pending.back());
    pending.pop_back();
    take(*next);  // what it held comes here, so it goes with nothing left to release
  }
}

Nesting nesting(const TypeRef& root) {
  if (!root) return {};
  Nesting out;
  std::map<const Type*, int> known;
  std::set<const Type*> entered;  // met again below itself, it holds itself
  // Depth-first by hand: a node is worked out once what it holds is.
  std::vector<std::pair<const Type*, bool>> todo{{root.get(), false}};
  const auto held = [](const Type& t, const auto& each) {
    if (t.target) each(*t.target);
    if (t.function) {
      if (t.function->result) each(*t.function->result);
      for (const Argument& a : t.function->arguments) {
        if (a.type) each(*a.type);
      }
    }
  };
  while (!todo.empty()) {
    auto [t, ready] = todo.back();
    todo.pop_back();
    if (known.contains(t)) continue;
    if (!ready) {
      if (!entered.insert(t).second) continue;
      todo.emplace_back(t, true);
      held(*t, [&](const Type& c) {
        if (known.contains(&c)) return;
        if (entered.contains(&c)) {
          out.holds_itself = true;
        } else {
          todo.emplace_back(&c, false);
        }
      });
      continue;
    }
    int depth = 0;
    held(*t, [&](const Type& c) {
      const auto it = known.find(&c);
      depth = std::max(depth, (it != known.end() ? it->second : 0) + 1);
    });
    known[t] = depth;
  }
  out.depth = known[root.get()];
  return out;
}

std::set<const Type*> reachable(const TypeRef& from) {
  std::set<const Type*> seen;
  std::vector<const Type*> todo{from.get()};
  while (!todo.empty()) {
    const Type* t = todo.back();
    todo.pop_back();
    if (t == nullptr || !seen.insert(t).second) continue;
    todo.push_back(t->target.get());
    if (t->function) {
      todo.push_back(t->function->result.get());
      for (const Argument& a : t->function->arguments) todo.push_back(a.type.get());
    }
  }
  return seen;
}

TypeRef default_type() {
  static const TypeRef kDefault = make(Type::Kind::Default);
  return kDefault;
}

const compat::BuiltinType* builtin_class(const Environment& env, std::string_view simple_name) {
  const std::string wanted = std::string(kDataPackage) + std::string(simple_name);
  const auto it = std::ranges::lower_bound(env.builtins, std::string_view(wanted), {}, &compat::BuiltinType::class_name);
  return it != env.builtins.end() && it->class_name == wanted ? &*it : nullptr;
}

bool is_function(const Environment& env, const TypeRef& t) {
  if (!t) return false;
  if (t->kind == Type::Kind::Function) return true;
  const program::DataTypeRecord* r = record(env, t);
  return r != nullptr && r->kind == program::TypeKind::FunctionDef;
}

bool is_typedef(const Environment& env, const TypeRef& t) {
  if (!t) return false;
  const program::DataTypeRecord* r = record(env, t);
  if (r != nullptr) return r->kind == program::TypeKind::Typedef;
  return t->kind == Type::Kind::Builtin && t->builtin->kind == "typedef";
}

bool is_pointer(const Environment& env, const TypeRef& t) {
  if (!t) return false;
  if (t->kind == Type::Kind::Pointer) return true;
  if (const program::DataTypeRecord* r = record(env, t)) return r->kind == program::TypeKind::Pointer || (r->builtin != nullptr && r->builtin->kind == "pointer");
  return t->kind == Type::Kind::Builtin && t->builtin->kind == "pointer";
}

bool is_array(const Environment& env, const TypeRef& t) {
  if (!t) return false;
  if (t->kind == Type::Kind::Array) return true;
  const program::DataTypeRecord* r = record(env, t);
  return r != nullptr && r->kind == program::TypeKind::Array;
}

bool is_void(const Environment& env, const TypeRef& t) { return builtin_is(any_builtin(env, t), "VoidDataType"); }

bool is_composite(const Environment& env, const TypeRef& t) {
  if (!t) return false;
  if (t->kind == Type::Kind::Structure || t->kind == Type::Kind::Union) return true;
  const program::DataTypeRecord* r = record(env, t);
  return r != nullptr && r->kind == program::TypeKind::Composite;
}

bool is_enum(const Environment& env, const TypeRef& t) {
  if (!t) return false;
  if (t->kind == Type::Kind::Enum) return true;
  const program::DataTypeRecord* r = record(env, t);
  return r != nullptr && r->kind == program::TypeKind::Enum;
}

bool is_dynamic(const Environment& env, const TypeRef& t) {
  const compat::BuiltinType* b = any_builtin(env, t);
  return b != nullptr && b->kind == "builtin" && env.types->builtin_metrics(b->class_name).length < 0;
}

bool is_integer(const TypeRef& t) {
  return t && t->kind == Type::Kind::Builtin && (t->builtin->repr == "AbstractIntegerDataType" || builtin_is(t->builtin, "BooleanDataType"));
}

bool is_signed(const Environment& env, const TypeRef& t) {
  if (!is_integer(t)) return false;
  if (builtin_is(t->builtin, "CharDataType")) {
    // CharDataType: as its manager's data organization says (the default one's is signed).
    return t->cloned ? env.types->organization().signed_char : true;
  }
  return t->builtin->is_signed == 1;
}

TypeRef typedef_target(const Environment& env, const TypeRef& t) {
  if (const program::DataTypeRecord* r = record(env, t); r != nullptr && r->kind == program::TypeKind::Typedef) return stored(r->target);
  if (t && t->kind == Type::Kind::Builtin && t->builtin->kind == "typedef") {
    const std::string_view base = t->builtin->base.starts_with('/') ? t->builtin->base.substr(1) : t->builtin->base;
    for (const compat::BuiltinType& b : env.builtins) {
      if (b.name == base) return builtin(b, t->cloned);
    }
  }
  return nullptr;
}

TypeRef typedef_base(const Environment& env, const TypeRef& t) {
  TypeRef at = t;
  for (int depth = 0; depth < kMaxDepth && is_typedef(env, at); ++depth) {
    TypeRef next = typedef_target(env, at);
    if (!next) break;
    at = next;
  }
  return at;
}

TypeRef element(const Environment& env, const TypeRef& t) {
  if (!t) return nullptr;
  if (t->kind == Type::Kind::Pointer || t->kind == Type::Kind::Array) return t->target;
  if (const program::DataTypeRecord* r = record(env, t); r != nullptr && (r->kind == program::TypeKind::Pointer || r->kind == program::TypeKind::Array)) {
    return r->target >= 0 ? stored(r->target) : nullptr;
  }
  return nullptr;
}

int elements(const Environment& env, const TypeRef& t) {
  if (!t) return 0;
  if (t->kind == Type::Kind::Array) return t->count;
  const program::DataTypeRecord* r = record(env, t);
  return r != nullptr && r->kind == program::TypeKind::Array ? r->count : 0;
}

int length(const Environment& env, const TypeRef& t) {
  if (!t) return 1;
  switch (t->kind) {
    case Type::Kind::Default: return 1;
    case Type::Kind::Builtin: return builtin_length(env, *t->builtin, t->cloned, false);
    case Type::Kind::Stored: return env.types->length(t->id);
    case Type::Kind::Pointer: return env.types->organization().pointer_size;
    case Type::Kind::Array:
      // "0-length datatype instance not supported"; Java's int multiply wraps.
      return t->count == 0 ? 1 : static_cast<int>(static_cast<std::uint32_t>(t->count) * static_cast<std::uint32_t>(t->element_length));
    case Type::Kind::Structure:
    case Type::Kind::Union: return 1;  // "positive length required"
    case Type::Kind::Enum: return t->length;
    case Type::Kind::Function: return -1;
  }
  return 1;
}

int aligned_length(const Environment& env, const TypeRef& t) {
  if (!t) return 1;
  switch (t->kind) {
    case Type::Kind::Builtin: return builtin_length(env, *t->builtin, t->cloned, true);
    case Type::Kind::Stored: return env.types->aligned_length(t->id);
    default: return length(env, t);
  }
}

std::string name(const Environment& env, const TypeRef& t) {
  if (!t) return "null";
  switch (t->kind) {
    case Type::Kind::Default: return "undefined";
    case Type::Kind::Builtin: return std::string(t->builtin->name);
    case Type::Kind::Stored: return env.types->name(t->id);
    case Type::Kind::Pointer: return t->target ? name(env, t->target) + " *" : "pointer";
    case Type::Kind::Array: return name(env, t->target) + "[" + std::to_string(t->count) + "]";
    case Type::Kind::Structure:
    case Type::Kind::Union:
    case Type::Kind::Enum: return t->name;
    case Type::Kind::Function: return t->function->name;
  }
  return "";
}

TypeRef clone(const Environment& env, const TypeRef& t) {
  if (t && t->kind == Type::Kind::Builtin && !t->cloned) return builtin(*t->builtin, true);
  if (t && t->kind == Type::Kind::Array) {
    // ArrayDataType.clone: one in its element's manager, when that isn't the program's, is made
    // again over the cloned element, whose aligned length is the element length now.
    TypeRef element = clone(env, t->target);
    if (element == t->target) return t;
    TypeRef a = make(Type::Kind::Array);
    a->count = t->count;
    a->element_length = aligned_length(env, element);
    a->target = std::move(element);
    return a;
  }
  return t;
}

TypeRef opposite_signedness(const Environment& env, const TypeRef& t) {
  if (!is_integer(t)) return t;
  static constexpr std::pair<std::string_view, std::string_view> kPairs[] = {
      {"SignedByteDataType", "ByteDataType"},         {"ShortDataType", "UnsignedShortDataType"},
      {"IntegerDataType", "UnsignedIntegerDataType"}, {"LongDataType", "UnsignedLongDataType"},
      {"LongLongDataType", "UnsignedLongLongDataType"}, {"SignedCharDataType", "UnsignedCharDataType"},
      {"SignedWordDataType", "WordDataType"},         {"SignedDWordDataType", "DWordDataType"},
      {"SignedQWordDataType", "QWordDataType"},       {"Integer16DataType", "UnsignedInteger16DataType"},
      {"Integer3DataType", "UnsignedInteger3DataType"}, {"Integer5DataType", "UnsignedInteger5DataType"},
      {"Integer6DataType", "UnsignedInteger6DataType"}, {"Integer7DataType", "UnsignedInteger7DataType"},
      {"Int8TDataType", "UInt8TDataType"},            {"Int16TDataType", "UInt16TDataType"},
      {"Int32TDataType", "UInt32TDataType"},          {"Int64TDataType", "UInt64TDataType"},
      {"PointerSizedIntegerDataType", "UnsignedPointerSizedIntegerDataType"},
  };
  for (const auto& [s, u] : kPairs) {
    const std::string_view to = builtin_is(t->builtin, s) ? u : builtin_is(t->builtin, u) ? s : std::string_view();
    if (to.empty()) continue;
    if (const compat::BuiltinType* b = builtin_class(env, to)) return builtin(*b, t->cloned);
  }
  if (builtin_is(t->builtin, "CharDataType")) {
    const compat::BuiltinType* b = builtin_class(env, is_signed(env, t) ? "UnsignedCharDataType" : "SignedCharDataType");
    if (b != nullptr) return builtin(*b, t->cloned);
  }
  return t;
}

SortedTypes::SortedTypes(const Environment& env) {
  for (const program::DataTypeRecord* t : env.types->listed()) {
    std::string name = env.types->name(t->id);
    std::string plain = without_conflict(name);
    const int conflict = conflict_value(name);
    sorted_.push_back({std::move(name), std::move(plain), env.types->type_category(t->id), conflict, t});
  }
  std::ranges::stable_sort(sorted_, [](const Entry& a, const Entry& b) {
    const int c = compare_names(a.plain, a.conflict, b.plain, b.conflict);
    return c != 0 ? c < 0 : a.category < b.category;
  });
}

std::vector<std::int64_t> SortedTypes::find(std::string_view wanted) const {
  std::vector<std::int64_t> out;
  if (std::ranges::all_of(wanted, [](char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'; })) return out;
  if (wanted == "undefined") return {0};
  // Collections.binarySearch for a root typedef of the base name.
  const std::string base = without_conflict(wanted);
  // The exemplar's name as DataTypeNameComparator takes it.
  const std::string base_plain = without_conflict(base);
  const int base_conflict = conflict_value(base);
  const std::string_view root = "/";
  std::ptrdiff_t low = 0, high = static_cast<std::ptrdiff_t>(sorted_.size()) - 1;
  std::size_t index = sorted_.size();
  bool found = false;
  while (low <= high) {
    const std::ptrdiff_t mid = (low + high) / 2;
    const Entry& e = sorted_[static_cast<std::size_t>(mid)];
    const int c = compare_names(e.plain, e.conflict, base_plain, base_conflict);
    const int cmp = c != 0 ? c : std::string_view(e.category).compare(root);
    if (cmp < 0) {
      low = mid + 1;
    } else if (cmp > 0) {
      high = mid - 1;
    } else {
      index = static_cast<std::size_t>(mid);
      found = true;
      break;
    }
  }
  if (!found) index = static_cast<std::size_t>(low);
  // While getNameWithoutConflict(dt) is the base: a built-in's (other than a pointer) is its name.
  for (; index < sorted_.size(); ++index) {
    const Entry& e = sorted_[index];
    const program::DataTypeRecord* t = e.type;
    const bool plain = t->kind == program::TypeKind::Builtin && (t->builtin == nullptr || t->builtin->kind != "pointer");
    if ((plain ? e.name : e.plain) != base) break;
    out.push_back(t->id);
  }
  return out;
}

TypeRef find_builtin(const Environment& env, std::string_view wanted) {
  if (wanted.empty()) return nullptr;
  if (wanted == "undefined") return default_type();
  for (const compat::BuiltinType& b : env.builtins) {
    if (b.name == wanted) return builtin(b, false);
  }
  return nullptr;
}

bool equivalent(const Environment& env, const TypeRef& a, const TypeRef& b) { return equivalent_within_depth(env, a, b).value_or(false); }

std::expected<bool, std::string> equivalent_within_depth(const Environment& env, const TypeRef& a, const TypeRef& b) {
  Equivalence q{env, {}, 0, false, 0, {}};
  const bool result = equivalent_at(q, a, b, 0);
  if (q.too_deep) return std::unexpected(std::string("nested too deeply"));
  if (q.steps > kMaxComparisons) return std::unexpected(std::string("too costly to compare"));
  return result;
}

bool same_or_equivalent(const Environment& env, const TypeRef& a, const TypeRef& b) {
  Equivalence q{env, {}, 0, false, 0, {}};
  return same_or_equivalent_at(q, a, b, 0);
}

std::optional<TypeRef> check_type(const Environment& env, const TypeRef& given, bool void_ok, std::string& why) {
  TypeRef t = given ? given : default_type();
  if (given && is_dynamic(env, t)) {
    why = "Dynamic and Factory data types are not permitted: " + name(env, t);
    return std::nullopt;
  }
  const TypeRef base = is_typedef(env, t) ? typedef_base(env, t) : t;
  if (is_function(env, base)) {
    t = pointer_to(t);
  } else if (is_array(env, base) && elements(env, base) == 0) {
    t = pointer_to(element(env, base));
  }
  t = clone(env, t);
  if (is_void(env, base)) {
    if (!void_ok) {
      why = "The void type is not permitted - allowed for function return use only";
      return std::nullopt;
    }
    return t;
  }
  if (length(env, t) <= 0) {
    why = "Unsupported data type length (" + std::to_string(length(env, t)) + "): " + name(env, t);
    return std::nullopt;
  }
  return t;
}

}  // namespace geryon::edit::cparser

namespace geryon::edit {

int compare_type_names(std::string_view a, std::string_view b) {
  // DataTypeNameComparator.compare.
  return cparser::compare_names(cparser::without_conflict(a), cparser::conflict_value(a), cparser::without_conflict(b), cparser::conflict_value(b));
}

}  // namespace geryon::edit
