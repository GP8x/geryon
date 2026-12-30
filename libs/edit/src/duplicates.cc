// The Duplicates view's engine.

#include "geryon/edit/duplicates.hh"

#include <algorithm>
#include <map>

#include "geryon/edit/data_type.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/data_types.hh"

namespace geryon::edit {

using program::DataTypeRecord;
using program::TypeKind;

bool DuplicateGroup::all_equivalent() const {
  return std::ranges::all_of(equivalent, [](bool e) { return e; });
}

Result<std::vector<DuplicateGroup>> find_duplicates(Editor& ed, const std::string& category, bool across_categories) {
  const program::DataTypeManager& types = ed.types();
  const std::string under = category.empty() || category == "/" ? std::string("/") : (category.ends_with("/") ? category : category + "/");
  // By the name without its suffix, its kind (a typedef Foo and a structure Foo.conflict aren't
  // copies), and (unless across categories) its category.
  struct Key {
    std::string name;
    TypeKind kind;
    std::string category;
    auto operator<=>(const Key&) const = default;
  };
  std::map<Key, std::vector<std::int64_t>> by_name;
  for (const DataTypeRecord* t : types.listed()) {
    if (t->kind != TypeKind::Composite && t->kind != TypeKind::Enum && t->kind != TypeKind::Typedef && t->kind != TypeKind::FunctionDef) continue;
    if (under != "/" && !types.path(t->id).starts_with(under)) continue;
    by_name[Key{std::string(program::without_conflict(t->name)), t->kind, across_categories ? std::string() : types.type_category(t->id)}].push_back(t->id);
  }
  std::vector<DuplicateGroup> out;
  for (auto& [key, ids] : by_name) {
    if (ids.size() < 2) continue;
    DuplicateGroup g;
    g.name = key.name;
    // The one of the plain name first, then by path.
    std::ranges::stable_sort(ids, [&](std::int64_t a, std::int64_t b) {
      const bool a_plain = types.name(a) == key.name, b_plain = types.name(b) == key.name;
      if (a_plain != b_plain) return a_plain;
      return types.path(a) < types.path(b);
    });
    g.types = ids;
    auto first = ed.view_now(ids.front());
    if (!first) return std::unexpected(first.error());
    for (std::size_t i = 0; i < ids.size(); ++i) {
      if (i == 0) {
        g.equivalent.push_back(true);
        continue;
      }
      auto other = ed.view_now(ids[i]);
      if (!other) return std::unexpected(other.error());
      auto same = ed.equivalent(*first, *other);
      if (!same) return std::unexpected(same.error());
      g.equivalent.push_back(*same);
    }
    out.push_back(std::move(g));
  }
  return out;
}

Result<std::vector<MemberText>> names_to_take(Editor& ed, std::int64_t kept, const std::vector<std::int64_t>& others) {
  std::vector<MemberText> out;
  auto mine = ed.view_now(kept);
  if (!mine) return std::unexpected(mine.error());
  const DataType& k = **mine;
  if (!k.is_composite()) return out;
  const bool is_union = k.kind == DataType::Kind::Union;
  for (const DataType::Component& c : k.components) {
    MemberText take;
    take.ordinal = c.ordinal;
    for (const std::int64_t id : others) {
      auto theirs = ed.view_now(id);
      if (!theirs) return std::unexpected(theirs.error());
      for (const DataType::Component& o : (*theirs)->components) {
        const bool same_place = is_union ? o.ordinal == c.ordinal : o.offset == c.offset;
        if (!same_place || o.length != c.length) continue;
        if (!c.name && !take.name && o.name) take.name = o.name;
        if (!c.comment && !take.comment && o.comment) take.comment = o.comment;
      }
    }
    if (take.name || take.comment) out.push_back(std::move(take));
  }
  return out;
}

std::optional<std::string> plain_name_after_merge(const program::DataTypeManager& types, std::int64_t kept, const std::vector<std::int64_t>& others) {
  const DataTypeRecord* me = types.find(kept);
  if (me == nullptr) return std::nullopt;
  const std::string_view base = program::without_conflict(me->name);
  if (base == me->name) return std::nullopt;
  const std::string category = types.type_category(kept);
  for (const std::int64_t id : others) {
    if (types.name(id) == base && types.type_category(id) == category) return std::string(base);
  }
  return std::nullopt;
}

std::vector<std::int64_t> conflict_copies(const program::DataTypeManager& types, std::int64_t id) {
  std::vector<std::int64_t> out;
  const DataTypeRecord* me = types.find(id);
  if (me == nullptr) return out;
  const std::string_view base = program::without_conflict(me->name);
  const std::string category = types.type_category(id);
  for (const DataTypeRecord* t : types.listed()) {
    if (t->id == id || t->kind != me->kind || program::without_conflict(t->name) != base) continue;
    if (types.type_category(t->id) == category) out.push_back(t->id);
  }
  return out;
}

std::optional<std::int64_t> same_type_in(const program::DataTypeManager& types, std::int64_t universal_id, program::TypeKind kind) {
  if (universal_id == 0) return std::nullopt;
  for (const DataTypeRecord& t : types.all()) {
    if (t.universal_id == universal_id && t.kind == kind) return t.id;
  }
  return std::nullopt;
}

}  // namespace geryon::edit
