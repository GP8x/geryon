#include "type_equivalence.hh"

#include <algorithm>
#include <vector>

namespace geryon::diff::detail {

using program::DataTypeRecord;
using program::TypeKind;

namespace {

[[nodiscard]] bool equals_ignore_conflict(std::string_view a, std::string_view b) { return program::without_conflict(a) == program::without_conflict(b); }

/// EnumValues.getNames' order: by value, then by name, each with its comment.
struct EnumEntry {
  std::string name;
  std::int64_t value = 0;
  std::string comment;
};
[[nodiscard]] std::vector<EnumEntry> enum_entries(const DataTypeRecord& t) {
  std::vector<EnumEntry> out;
  for (std::size_t i = 0; i < t.values.size(); ++i) {
    out.push_back({t.values[i].first, t.values[i].second, i < t.value_comments.size() ? t.value_comments[i].value_or("") : std::string()});
  }
  std::ranges::stable_sort(out, [](const EnumEntry& x, const EnumEntry& y) { return x.value != y.value ? x.value < y.value : x.name < y.name; });
  return out;
}

}  // namespace

bool TypeEquivalence::dynamic(const program::DataTypeManager& m, std::int64_t id) const {
  const DataTypeRecord* t = m.find(id);
  return t != nullptr && t->kind == TypeKind::Builtin && t->builtin != nullptr && m.builtin_metrics(t->builtin->class_name).length < 0;
}

bool TypeEquivalence::equivalent(std::int64_t x, std::int64_t y) {
  // DataType.DEFAULT (undefined) is only itself.
  if (x == 0 || y == 0) return x == y;
  if (program::type_kind(x) == TypeKind::BitField || program::type_kind(y) == TypeKind::BitField) {
    // BitFieldDataType.isEquivalent: its effective bit size and its base.
    const auto fx = a_.bitfield(x), fy = b_.bitfield(y);
    if (!fx || !fy || fx->bit_size != fy->bit_size) return false;
    return equivalent(fx->base.value_or(-1), fy->base.value_or(-1)) || (!fx->base && !fy->base);
  }
  const DataTypeRecord* tx = a_.find(x);
  const DataTypeRecord* ty = b_.find(y);
  if (tx == nullptr || ty == nullptr) return tx == ty;
  if (tx->kind != ty->kind) return false;
  switch (tx->kind) {
    case TypeKind::Builtin: return tx->builtin != nullptr && ty->builtin != nullptr && tx->builtin->class_name == ty->builtin->class_name;
    case TypeKind::Pointer: {
      // PointerDB.isEquivalent.
      if ((tx->length <= 0) != (ty->length <= 0)) return false;
      if (tx->length > 0 && tx->length != ty->length) return false;
      const bool nx = tx->target <= 0 && tx->target != 0, ny = ty->target <= 0 && ty->target != 0;  // a pointer to nothing
      if (nx || ny) return nx == ny;
      if (!equals_ignore_conflict(a_.path(tx->target), b_.path(ty->target))) return false;
      const std::pair key{x, y};
      if (pointers_.contains(key)) return true;
      pointers_.insert(key);
      const bool r = equivalent(tx->target, ty->target);
      pointers_.erase(key);
      return r;
    }
    case TypeKind::Array: {
      // ArrayDB.isEquivalent.
      if (tx->count != ty->count) return false;
      if (!equivalent(tx->target, ty->target)) return false;
      return !(dynamic(a_, tx->target) && tx->length != ty->length);
    }
    case TypeKind::Typedef: return typedef_(*tx, *ty);
    case TypeKind::Enum: {
      // EnumDB.isEquivalent.
      if (!equals_ignore_conflict(tx->name, ty->name) || tx->length != ty->length || tx->values.size() != ty->values.size()) return false;
      const std::vector<EnumEntry> ex = enum_entries(*tx), ey = enum_entries(*ty);
      for (std::size_t i = 0; i < ex.size(); ++i) {
        if (ex[i].name != ey[i].name || ex[i].value != ey[i].value || ex[i].comment != ey[i].comment) return false;
      }
      return true;
    }
    case TypeKind::Composite: return composite(*tx, *ty);
    case TypeKind::FunctionDef: return function(*tx, *ty);
    default: return false;
  }
}

bool TypeEquivalence::typedef_(const DataTypeRecord& x, const DataTypeRecord& y) {
  // TypedefDB.isEquivalent; the settings definitions are the base's, compared by kind.
  const bool ax = (x.flags & 1) != 0, ay = (y.flags & 1) != 0;  // TYPEDEF_FLAG_AUTONAME
  if (ax != ay || (!ax && !equals_ignore_conflict(x.name, y.name))) return false;
  const auto base_kind = [](const program::DataTypeManager& m, const DataTypeRecord& t) {
    const DataTypeRecord* at = &t;
    for (int i = 0; at != nullptr && at->kind == TypeKind::Typedef && i < 64; ++i) at = m.find(at->target);
    return at == nullptr ? TypeKind::Builtin : at->kind;
  };
  if ((base_kind(a_, x) == TypeKind::Pointer) != (base_kind(b_, y) == TypeKind::Pointer)) return false;
  if (x.pointer_type != y.pointer_type || x.offset_mask != y.offset_mask || x.component_offset != y.component_offset) return false;
  const auto setting = [](const DataTypeRecord& t, std::string_view name) -> const std::variant<std::int64_t, std::string>* {
    for (const auto& [n, v] : t.settings) {
      if (n == name) return &v;
    }
    return nullptr;
  };
  const auto shift = [&](const DataTypeRecord& t) {
    const auto* v = setting(t, "offset_shift");
    return v != nullptr && std::holds_alternative<std::int64_t>(*v) ? std::get<std::int64_t>(*v) : 0;
  };
  const auto space = [&](const DataTypeRecord& t) {
    const auto* v = setting(t, "addr_space_name");
    return v != nullptr && std::holds_alternative<std::string>(*v) ? std::get<std::string>(*v) : std::string();
  };
  if (shift(x) != shift(y) || space(x) != space(y)) return false;
  return equivalent(x.target, y.target);
}

bool TypeEquivalence::composite(const DataTypeRecord& x, const DataTypeRecord& y) {
  // StructureDB.isEquivalent and UnionDB.isEquivalent, getCachedEquivalence's answer for a pair
  // still being worked out being whether their paths agree.
  if (x.is_union != y.is_union) return false;
  const std::pair key{x.id, y.id};
  if (const auto it = cache_.find(key); it != cache_.end()) return it->second ? *it->second : equals_ignore_conflict(a_.path(x.id), b_.path(y.id));
  cache_.emplace(key, std::nullopt);
  const auto done = [&](bool r) {
    cache_[key] = r;
    return r;
  };
  if (x.packing != y.packing || x.min_alignment != y.min_alignment) return done(false);
  if (!x.is_union && x.packing < 0 && (x.length == 0 ? 0 : a_.length(x.id)) != (y.length == 0 ? 0 : b_.length(y.id))) return done(false);
  if (x.components.size() != y.components.size()) return done(false);
  const bool packed = x.packing >= 0;
  for (std::size_t i = 0; i < x.components.size(); ++i) {
    // DataTypeComponentDB.isEquivalent.
    const program::TypeComponent& cx = x.components[i];
    const program::TypeComponent& cy = y.components[i];
    if ((!packed && cx.offset != cy.offset) || cx.name != cy.name || cx.comment != cy.comment) return done(false);
    if (cx.length != cy.length && dynamic(a_, cx.type)) return done(false);
    if (!equivalent(cx.type, cy.type)) return done(false);
  }
  return done(true);
}

bool TypeEquivalence::function(const DataTypeRecord& x, const DataTypeRecord& y) {
  // FunctionDefinitionDB.isEquivalent, then isEquivalentSignature.
  const std::pair key{x.id, y.id};
  if (const auto it = cache_.find(key); it != cache_.end()) return it->second ? *it->second : equals_ignore_conflict(a_.path(x.id), b_.path(y.id));
  cache_.emplace(key, std::nullopt);
  const auto done = [&](bool r) {
    cache_[key] = r;
    return r;
  };
  if (!equals_ignore_conflict(x.name, y.name) || x.comment != y.comment || a_.calling_convention_name(x.calling_convention) != b_.calling_convention_name(y.calling_convention) ||
      (x.flags & 3) != (y.flags & 3)) {
    return done(false);
  }
  if (!equivalent(std::max<std::int64_t>(x.target, 0), std::max<std::int64_t>(y.target, 0))) return done(false);
  if (x.params.size() != y.params.size()) return done(false);
  for (std::size_t i = 0; i < x.params.size(); ++i) {
    if (!equivalent(x.params[i].type, y.params[i].type)) return done(false);
  }
  return done(true);
}

}  // namespace geryon::diff::detail
